// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Proves remote search roots in the default search path (#391) under the
// chained primary type: Kit publishes neuray's Nucleus and `https://` MDL
// roots there, and a bare MDL name found only under one must resolve to that
// root's routed identifier, in list order with local directories.
//
// The roots are fake routed ones: a bridge that routes only the prefixes a
// test lists, answers stat from an object map, and can make every stat under
// a prefix fail, slowly, with a chosen status. Covered:
// - a name only under a remote root resolves to its routed identifier, which
//   opens, has the route's timestamp and asset info, and composes as a
//   sublayer; its identifier stays bare;
// - list order holds between local and remote entries, both ways;
// - a root no route serves is skipped with no probe, and is searched as soon
//   as a route serves it (roots are set before sign-in);
// - an unreachable root is skipped without failing later roots, and backs off
//   so a second lookup makes no probe and does not wait; a failing root that
//   holds the name is never returned; other errors skip without backoff;
// - a failure a cache scope replays starts no backoff, so a root that
//   recovered is probed again for another name (#415);
// - NotFound everywhere resolves to nothing;
// - a candidate that disappears after the search probe stays quiet on the
//   URI resolver's recheck, and a later root still supplies the name;
// - a storage that does not verify existence still probes, uncached;
// - readers resolving while the setter alternates lists see one whole list's
//   answer each time.
//
// Built with OVS_SEARCH_PATH_REMOTE_OVSTORAGE, it instead runs the core of
// that proof over a real ovstorage stack: an `alias` layer maps an
// `omniverse://` root onto a `file` root, so the concrete bridge's routing
// (`root_info_for`) and NotFound mapping decide.

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/diagnosticMgr.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/resolverScopedCache.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"
#if defined(OVS_SEARCH_PATH_REMOTE_OVSTORAGE)
#    include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#    include "support/platform.hpp"
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#if defined(_WIN32)
#    include <process.h>
#else
#    include <unistd.h>
#endif

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

namespace fs = std::filesystem;
namespace ovsr = ovstorage::usd_resolver;

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

class ScopedResolveWarningCheck final : public TfDiagnosticMgr::Delegate
{
public:
    ScopedResolveWarningCheck() { TfDiagnosticMgr::GetInstance().AddDelegate(this); }
    ~ScopedResolveWarningCheck() override
    {
        TfDiagnosticMgr::GetInstance().RemoveDelegate(this);
        for (const auto& warning : m_warnings)
        {
            require(warning.rfind("ovstorage-usd-resolver: could not resolve", 0) != 0,
                "unexpected resolver warning: " + warning);
        }
    }

    void IssueWarning(const TfWarning& warning) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_warnings.push_back(warning.GetCommentary());
    }
    void IssueError(const TfError&) override {}
    void IssueStatus(const TfStatus&) override {}
    void IssueFatalError(const TfCallContext&, const std::string&) override { std::abort(); }

private:
    std::mutex m_mutex;
    std::vector<std::string> m_warnings;
};

const std::string kNucleus = "omniverse://nucleus.test/mdl/";
const std::string kCdn = "https://cdn.test/mdl/";
const std::string kLater = "omniverse://later.test/mdl/";
const std::string kFlaky = "omniverse://flaky.test/mdl/";
const std::string kDenied = "omniverse://denied.test/mdl/";
constexpr std::uint64_t kMtimeNanos = 1700000000000000000ULL;
constexpr auto kFlakyDelay = std::chrono::milliseconds(300);

// What the bridge routes and how its stats answer; every stat is recorded.
struct Routes
{
    std::mutex mutex;
    std::vector<std::string> routed;
    std::map<std::string, ovsr::StorageStatus> failing;
    std::vector<std::string> stats;

    void route(const std::string& prefix)
    {
        std::lock_guard<std::mutex> lock(mutex);
        routed.push_back(prefix);
    }

    // Stats under `prefix` recorded since the last call for it.
    std::size_t takeStats(const std::string& prefix)
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto count = std::count_if(stats.begin(), stats.end(),
            [&prefix](const std::string& stat) { return stat.rfind(prefix, 0) == 0; });
        stats.erase(std::remove_if(stats.begin(), stats.end(),
                        [&prefix](const std::string& stat) { return stat.rfind(prefix, 0) == 0; }),
            stats.end());
        return static_cast<std::size_t>(count);
    }
};

class RoutedRootsBridge final : public ovsr::StorageBridge
{
public:
    RoutedRootsBridge(std::shared_ptr<ovsr::test_support::ObjectMap> objects, std::shared_ptr<Routes> routes)
        : m_inner(std::move(objects)),
          m_routes(std::move(routes))
    {
    }

    ovsr::StorageCapabilities capabilities() const override { return m_inner.capabilities(); }

    bool routesIdentifier(std::string_view identifier) const override
    {
        std::lock_guard<std::mutex> lock(m_routes->mutex);
        return std::any_of(m_routes->routed.begin(), m_routes->routed.end(),
            [identifier](const std::string& root) { return identifier.substr(0, root.size()) == root; });
    }

    ovsr::StorageAddressRootsResult listAddressRoots() const override
    {
        std::lock_guard<std::mutex> lock(m_routes->mutex);
        return { ovsr::StorageStatus::success(), m_routes->routed };
    }

    ovsr::StorageStatResult stat(std::string_view identifier) override
    {
        std::optional<ovsr::StorageStatus> failure;
        {
            std::lock_guard<std::mutex> lock(m_routes->mutex);
            m_routes->stats.emplace_back(identifier);
            for (const auto& [prefix, status] : m_routes->failing)
            {
                if (identifier.substr(0, prefix.size()) == prefix)
                {
                    failure = status;
                }
            }
        }
        if (failure)
        {
            // A server that is down answers slowly, as a connect timeout does.
            if (failure->code == ovsr::StorageErrorCode::Unavailable)
            {
                std::this_thread::sleep_for(kFlakyDelay);
            }
            return { *failure, std::nullopt };
        }
        auto result = m_inner.stat(identifier);
        if (result.metadata)
        {
            result.metadata->mtimeUnixNanos = kMtimeNanos;
        }
        return result;
    }

    ovsr::StorageReadResult read(const ovsr::StorageReadRequest& request) override { return m_inner.read(request); }
    ovsr::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        return m_inner.materialize(identifier);
    }
    ovsr::StorageWriteResult write(const ovsr::StorageWriteRequest& request) override { return m_inner.write(request); }

private:
    ovsr::test_support::FakeStorageBridge m_inner;
    std::shared_ptr<Routes> m_routes;
};

std::shared_ptr<ovsr::ResolverStorage> makeStorage(
    const std::shared_ptr<ovsr::test_support::ObjectMap>& objects,
    const std::shared_ptr<Routes>& routes,
    bool verifiesExistence,
    ovsr::ResolverOptions options = ovsr::defaultResolverOptions())
{
    options.resolveVerifiesExistence = verifiesExistence;
    options.storageBridgeFactory = [objects, routes]() { return std::make_unique<RoutedRootsBridge>(objects, routes); };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "the routed-roots storage is created");
    return created.storage;
}

fs::path fixtureRoot()
{
#if defined(_WIN32)
    const int processId = _getpid();
#else
    const int processId = getpid();
#endif
    return fs::temp_directory_path() / ("ovstorage-usd-resolver-search-path-remote-" + std::to_string(processId));
}

void writeFile(const fs::path& path, const std::string& text)
{
    fs::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
}

bool samePath(const std::string& actual, const fs::path& expected)
{
    std::error_code error;
    return !actual.empty() && fs::equivalent(fs::path(actual), expected, error) && !error;
}

std::string resolve(const std::string& assetPath)
{
    return ArGetResolver().Resolve(assetPath).GetPathString();
}

std::string readAll(const std::shared_ptr<ArAsset>& asset)
{
    if (!asset)
    {
        return {};
    }
    std::string text(asset->GetSize(), '\0');
    asset->Read(text.data(), text.size(), 0);
    return text;
}

// Readers resolve while the setter alternates [local, nucleus] and
// [nucleus, local]: `Shared.mdl` is under both, so each answer is one whole
// list's, and `OnlyRemote.mdl` is under the nucleus root in either list. The
// overlap rule is search_path_smoke's: every reader resolves once before the
// setter starts, and the setter keeps swapping until the readers have done
// kOverlapResolutions more.
void checkConcurrentResolution(const fs::path& local)
{
    constexpr int kReaders = 4;
    constexpr long kOverlapResolutions = 1000;
    constexpr int kMinimumSwaps = 400;
    constexpr auto kCap = std::chrono::seconds(60);

    require(ovsr::setDefaultSearchPath({ local.string(), kNucleus }).ok(), "set [local, nucleus] before the readers");
    std::atomic<bool> stop{ false };
    std::atomic<int> ready{ 0 };
    std::atomic<long> resolutions{ 0 };
    std::atomic<int> wrong{ 0 };
    std::string firstWrong;
    std::mutex wrongMutex;
    auto reader = [&]() {
        bool counted = false;
        while (!stop.load())
        {
            const std::string shared = resolve("Shared.mdl");
            const std::string remote = resolve("OnlyRemote.mdl");
            if ((!samePath(shared, local / "Shared.mdl") && shared != kNucleus + "Shared.mdl") ||
                remote != kNucleus + "OnlyRemote.mdl")
            {
                if (wrong.fetch_add(1) == 0)
                {
                    std::lock_guard<std::mutex> lock(wrongMutex);
                    firstWrong = shared + " | " + remote;
                }
            }
            resolutions.fetch_add(1);
            if (!counted)
            {
                counted = true;
                ready.fetch_add(1);
            }
        }
    };
    std::vector<std::thread> readers;
    for (int index = 0; index < kReaders; ++index)
    {
        readers.emplace_back(reader);
    }
    const auto deadline = std::chrono::steady_clock::now() + kCap;
    while (ready.load() < kReaders && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::yield();
    }
    const bool started = ready.load() == kReaders;
    const long before = resolutions.load();
    int swaps = 0;
    while (started && std::chrono::steady_clock::now() < deadline &&
        (swaps < kMinimumSwaps || resolutions.load() - before < kOverlapResolutions))
    {
        ovsr::setDefaultSearchPath(swaps % 2 ? std::vector<std::string>{ local.string(), kNucleus }
                                             : std::vector<std::string>{ kNucleus, local.string() });
        ++swaps;
    }
    const long overlapped = resolutions.load() - before;
    stop = true;
    for (auto& thread : readers)
    {
        thread.join();
    }
    require(started, "every reader resolved once before the setter started");
    require(overlapped >= kOverlapResolutions,
        "readers resolved " + std::to_string(overlapped) + " times while the setter ran " + std::to_string(swaps) +
            " swaps (want at least " + std::to_string(kOverlapResolutions) + ")");
    require(wrong.load() == 0,
        "every concurrent resolution is one whole list's answer: " + std::to_string(wrong.load()) + " wrong, first '" +
            firstWrong + "'");
}

#if defined(OVS_SEARCH_PATH_REMOTE_OVSTORAGE)
// A bare name under an `omniverse://` root a real stack routes: found, opened
// through the stack, missed with NotFound, and an unrouted root skipped.
int runOverRealStack(const std::string& pluginResources, const std::string& ovstoragePlugins)
{
    const auto root = fixtureRoot();
    fs::remove_all(root);
    const auto local = root / "local";
    writeFile(local / "LocalOnly.mdl", "mdl 1.0; // local\n");
    writeFile(root / "nucleus" / "mdl" / "OnlyRemote.mdl", "mdl 1.0; // through the stack\n");
    writeFile(root / "nucleus" / "mdl" / "nvidia" / "core_definitions.mdl", "mdl 1.0; // core\n");
    const std::string fileRoot = ovsr::test_support::fileRootUrl(root / "nucleus");
    const std::string aliasRoot = "omniverse://nucleus.invalid/";
    const std::string unrouted = "omniverse://unrouted.invalid/mdl/";
    const auto configPath = root / "stack.toml";
    writeFile(configPath,
        "[ovstorage]\n"
        "root = \"alias\"\n\n"
        "[ovstorage.layers.alias]\n"
        "inner = \"file\"\n\n"
        "[[ovstorage.layers.alias.aliases]]\n"
        "from = \"" + aliasRoot + "\"\n"
        "to = \"" + fileRoot + "\"\n\n"
        "[ovstorage.layers.file]\n\n"
        "[[ovstorage.connections]]\n"
        "backend_kind = \"file\"\n"
        "config = { root = \"" + fileRoot + "\" }\n");
    const auto originalDirectory = fs::current_path();
    fs::create_directories(root / "cwd");
    fs::current_path(root / "cwd");

    ovsr::OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.configPath = configPath;
    bridgeOptions.pluginDirectory = ovstoragePlugins;
    auto options = ovsr::defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    options.storageBridgeFactory = ovsr::ovStorageBridgeFactory(std::move(bridgeOptions));
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "the stack-backed storage is created: " + created.status.message);
    if (created.ok() && created.storage)
    {
        PlugRegistry::GetInstance().RegisterPlugins(pluginResources);
        ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
        ovsr::setDefaultResolverStorage(created.storage);
        require(ovsr::setDefaultSearchPath({ unrouted, local.string(), aliasRoot + "mdl" }).ok(),
            "set [unrouted, local, nucleus]");
        const std::string found = resolve("OnlyRemote.mdl");
        require(found == aliasRoot + "mdl/OnlyRemote.mdl", "a name under the routed root resolves to it: " + found);
        require(readAll(ArGetResolver().OpenAsset(ArResolvedPath(found))).find("through the stack") != std::string::npos,
            "the result opens through the stack");
        const std::string nested = resolve("nvidia/core_definitions.mdl");
        require(nested == aliasRoot + "mdl/nvidia/core_definitions.mdl", "a nested name resolves: " + nested);
        const std::string localFound = resolve("LocalOnly.mdl");
        require(samePath(localFound, local / "LocalOnly.mdl"), "a local name resolves past the unrouted root");
        require(resolve("Missing.mdl").empty(), "the stack's NotFound is a miss everywhere");
        ovsr::setDefaultSearchPath({});
        ovsr::setDefaultResolverStorage(nullptr);
    }
    fs::current_path(originalDirectory);
    std::error_code removeError;
    fs::remove_all(root, removeError);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " remote search-root stack smoke failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "remote search-root stack smoke passed\n";
    return EXIT_SUCCESS;
}
#endif

} // namespace

int main(int argc, char** argv)
{
#if defined(OVS_SEARCH_PATH_REMOTE_OVSTORAGE)
    if (argc != 3)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory> <ovstorage-plugin-directory>\n";
        return EXIT_FAILURE;
    }
    return runOverRealStack(argv[1], argv[2]);
#endif
    // --race: only the concurrency check (the ThreadSanitizer leg).
    const bool race = argc == 3 && std::string(argv[2]) == "--race";
    if (argc != 2 && !race)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory> [--race]\n";
        return EXIT_FAILURE;
    }
    const auto root = fixtureRoot();
    fs::remove_all(root);
    const auto local = root / "local";
    const auto anchorDir = root / "anchor";
    writeFile(local / "Shared.mdl", "mdl 1.0; // local\n");
    writeFile(local / "LocalOnly.mdl", "mdl 1.0; // local only\n");
    writeFile(anchorDir / "layer.usda", "#usda 1.0\n");
    writeFile(root / "stage" / "root.usda", "#usda 1.0\n(\n    subLayers = [@RemoteLayer.usda@]\n)\n");
    const auto originalDirectory = fs::current_path();
    const auto scratch = root / "cwd";
    fs::create_directories(scratch);
    fs::current_path(scratch);

    auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
    (*objects)[kNucleus + "OnlyRemote.mdl"] = ovsr::test_support::bytes("mdl 1.0; // nucleus\n");
    (*objects)[kNucleus + "Shared.mdl"] = ovsr::test_support::bytes("mdl 1.0; // nucleus shared\n");
    (*objects)[kNucleus + "nvidia/core_definitions.mdl"] = ovsr::test_support::bytes("mdl 1.0; // core\n");
    (*objects)[kNucleus + "RemoteLayer.usda"] = ovsr::test_support::bytes("#usda 1.0\ndef Xform \"FromRemote\" {}\n");
    (*objects)[kCdn + "OnlyCdn.mdl"] = ovsr::test_support::bytes("mdl 1.0; // cdn\n");
    (*objects)[kCdn + "Shared.mdl"] = ovsr::test_support::bytes("mdl 1.0; // cdn shared\n");
    (*objects)[kLater + "Later.mdl"] = ovsr::test_support::bytes("mdl 1.0; // later\n");
    (*objects)[kFlaky + "OnlyFlaky.mdl"] = ovsr::test_support::bytes("mdl 1.0; // flaky\n");
    (*objects)[kFlaky + "AlsoFlaky.mdl"] = ovsr::test_support::bytes("mdl 1.0; // also flaky\n");
    (*objects)[kDenied + "OnlyDenied.mdl"] = ovsr::test_support::bytes("mdl 1.0; // denied\n");

    auto routes = std::make_shared<Routes>();
    for (const auto& prefix : { kNucleus, kCdn, kFlaky, kDenied })
    {
        routes->route(prefix);
    }
    routes->failing[kFlaky] = ovsr::StorageStatus::error(ovsr::StorageErrorCode::Unavailable, "server is down");
    routes->failing[kDenied] = ovsr::StorageStatus::error(ovsr::StorageErrorCode::PermissionDenied, "no access");

    std::mutex traceMutex;
    std::vector<std::string> traceOperations;
    auto options = ovsr::defaultResolverOptions();
    options.traceSink = [&](const ovsr::ResolverTraceEvent& event) {
        std::lock_guard<std::mutex> lock(traceMutex);
        traceOperations.push_back(event.operation + " " + event.identifier);
    };
    const auto storage = makeStorage(objects, routes, /*verifiesExistence=*/true, std::move(options));
    const auto unverified = makeStorage(objects, routes, /*verifiesExistence=*/false);
    // A second storage with its own routes, through which the flaky root is
    // reachable: another context's credentials or network path.
    auto healthyRoutes = std::make_shared<Routes>();
    healthyRoutes->route(kFlaky);
    const auto healthy = makeStorage(objects, healthyRoutes, /*verifiesExistence=*/true);
    if (!storage || !unverified || !healthy)
    {
        fs::current_path(originalDirectory);
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    require(TfType::Find(ArGetUnderlyingResolver()).GetTypeName() == ovsr::kPrimaryResolverTypeName,
        "OpenUSD's primary resolver is the chained primary type");
    // As Kit registers it: unbound reads, the MDL compiler's among them, are
    // served by the default storage.
    ovsr::setDefaultResolverStorage(storage);
    ArResolver& resolver = ArGetResolver();

    // Found under a remote root only, in list order with local entries.
    if (!race)
    {
        // Written without a trailing slash, kept so by the getter, searched as
        // a directory.
        const std::vector<std::string> list = { local.string(), "omniverse://nucleus.test/mdl", kCdn };
        const auto status = ovsr::setDefaultSearchPath(list);
        require(status.ok(), "local and remote roots are accepted: " + status.message);
        require(ovsr::getDefaultSearchPath() == list, "the getter returns the entries as written");

        const std::string remote = resolve("OnlyRemote.mdl");
        require(remote == kNucleus + "OnlyRemote.mdl", "a name only under a remote root resolves to it: " + remote);
        require(resolve("nvidia/core_definitions.mdl") == kNucleus + "nvidia/core_definitions.mdl",
            "a nested name resolves under the remote root: " + resolve("nvidia/core_definitions.mdl"));
        require(samePath(resolve("Shared.mdl"), local / "Shared.mdl"),
            "a local directory earlier in the list wins over a remote root: " + resolve("Shared.mdl"));
        require(resolve("OnlyCdn.mdl") == kCdn + "OnlyCdn.mdl",
            "a later remote root serves a name the earlier ones lack: " + resolve("OnlyCdn.mdl"));
        {
            ScopedResolveWarningCheck warnings;
            require(resolve("Missing.mdl").empty(), "NotFound under every root resolves to nothing");
        }

        // The result is the routed identifier's: it opens through the route,
        // and the calls Ar dispatches by the bare name reach the route too.
        require(readAll(resolver.OpenAsset(ArResolvedPath(remote))).find("nucleus") != std::string::npos,
            "the remote result opens with the route's bytes");
        const ArTimestamp timestamp = resolver.GetModificationTimestamp("OnlyRemote.mdl", ArResolvedPath(remote));
        require(timestamp.IsValid() && timestamp.GetTime() == static_cast<double>(kMtimeNanos) / 1e9,
            "the bare name's timestamp is the route's");
        require(!resolver.GetAssetInfo("OnlyRemote.mdl", ArResolvedPath(remote)).version.empty(),
            "the bare name's asset info is the route's");

        // Identifiers stay bare (#369), so resolution goes through the list.
        require(resolver.CreateIdentifier("OnlyRemote.mdl") == "OnlyRemote.mdl", "an unanchored MDL name stays bare");
        const std::string anchored =
            resolver.CreateIdentifier("OnlyRemote.mdl", ArResolvedPath((anchorDir / "layer.usda").string()));
        require(anchored == "OnlyRemote.mdl", "an MDL name missing next to a local layer stays bare: " + anchored);

        // A bare sublayer composes from the remote root.
        const auto stage = UsdStage::Open((root / "stage" / "root.usda").string());
        require(stage && stage->GetPrimAtPath(SdfPath("/FromRemote")),
            "a bare sublayer only under a remote root composes");
        const auto layer = SdfLayer::Find("RemoteLayer.usda");
        require(layer && layer->GetResolvedPath().GetPathString() == kNucleus + "RemoteLayer.usda",
            "the bare sublayer is read from the remote root: " +
                (layer ? layer->GetResolvedPath().GetPathString() : std::string("(none)")));
    }

    // Delete the first candidate between the search's stat and the URI
    // resolver's verifying stat. Zero positive TTL forces the second stat.
    if (!race)
    {
        const auto candidate = kNucleus + "Moved.mdl";
        const auto fallback = kCdn + "Moved.mdl";
        (*objects)[candidate] = ovsr::test_support::bytes("first root");
        (*objects)[fallback] = ovsr::test_support::bytes("later root");
        std::vector<ovsr::StorageErrorCode> candidateStats;
        auto probeOptions = ovsr::defaultResolverOptions();
        probeOptions.resolveExistencePositiveTtl = std::chrono::milliseconds(0);
        probeOptions.traceSink = [&](const ovsr::ResolverTraceEvent& event) {
            if (event.operation == "stat.end" && event.identifier == candidate)
            {
                candidateStats.push_back(event.status.code);
                if (event.status.ok())
                {
                    objects->erase(candidate);
                }
            }
        };
        const auto probing = makeStorage(objects, routes, /*verifiesExistence=*/true, std::move(probeOptions));
        if (probing)
        {
            require(ovsr::setDefaultSearchPath({ kNucleus, kCdn }).ok(), "set two roots for the disappearing candidate");
            ovsr::ScopedDefaultContext context(probing);
            ScopedResolveWarningCheck warnings;
            require(resolve("nested/../Moved.mdl") == fallback,
                "a candidate lost on recheck falls through to the normalized identifier under the next root");
            require(candidateStats == std::vector<ovsr::StorageErrorCode>{
                        ovsr::StorageErrorCode::Success, ovsr::StorageErrorCode::NotFound },
                "the first candidate was present for the search probe and missing at the URI resolver's recheck");
        }
    }

    // List order the other way: a remote root earlier in the list wins.
    if (!race)
    {
        require(ovsr::setDefaultSearchPath({ kCdn, kNucleus, local.string() }).ok(), "set [cdn, nucleus, local]");
        require(resolve("Shared.mdl") == kCdn + "Shared.mdl",
            "the first remote root holding the name wins: " + resolve("Shared.mdl"));
        require(samePath(resolve("LocalOnly.mdl"), local / "LocalOnly.mdl"),
            "a local directory after remote roots still serves its names");
    }

    // A root no route serves is skipped with no probe, and searched as soon as
    // a route serves it: hosts publish roots before sign-in adds the route.
    if (!race)
    {
        require(ovsr::setDefaultSearchPath({ kLater, local.string() }).ok(), "set [later, local]");
        routes->takeStats(kLater);
        require(resolve("Later.mdl").empty(), "a name under an unrouted root does not resolve");
        require(samePath(resolve("LocalOnly.mdl"), local / "LocalOnly.mdl"), "an unrouted root does not stop later roots");
        require(routes->takeStats(kLater) == 0, "an unrouted root is never probed");
        routes->route(kLater);
        require(resolve("Later.mdl") == kLater + "Later.mdl",
            "the root is searched once a route serves it: " + resolve("Later.mdl"));
    }

    // An unreachable root is skipped without failing later roots, and backs
    // off: the next lookup makes no probe and does not wait for one.
    if (!race)
    {
        require(ovsr::setDefaultSearchPath({ kFlaky, kDenied, kNucleus, local.string() }).ok(),
            "set [flaky, denied, nucleus, local]");
        routes->takeStats(kFlaky);
        routes->takeStats(kDenied);
        const auto first = std::chrono::steady_clock::now();
        const std::string found = resolve("OnlyRemote.mdl");
        const auto firstTook = std::chrono::steady_clock::now() - first;
        require(found == kNucleus + "OnlyRemote.mdl",
            "an unreachable and a denied root do not fail a later remote root: " + found);
        require(routes->takeStats(kFlaky) == 1, "the unreachable root is probed once");
        require(routes->takeStats(kDenied) == 1, "the denied root is probed once");
        require(firstTook >= kFlakyDelay, "the first lookup waited for the unreachable root's probe");

        const auto second = std::chrono::steady_clock::now();
        const std::string later = resolve("LocalOnly.mdl");
        const auto secondTook = std::chrono::steady_clock::now() - second;
        require(samePath(later, local / "LocalOnly.mdl"), "a later local root still resolves while a root backs off");
        require(routes->takeStats(kFlaky) == 0, "a root backing off is not probed again");
        require(secondTook < kFlakyDelay / 2,
            "a lookup during the backoff does not wait for the unreachable root: " +
                std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(secondTook).count()) + " ms");
        require(routes->takeStats(kDenied) == 1, "a root that refuses one name keeps being asked about others");

        {
            ScopedResolveWarningCheck warnings;
            require(resolve("Missing.mdl").empty(), "NotFound under every answering root resolves to nothing");
        }
        require(resolve("OnlyDenied.mdl").empty(), "a root whose probe fails is never returned, even if it holds the name");
        {
            std::lock_guard<std::mutex> lock(traceMutex);
            require(std::any_of(traceOperations.begin(), traceOperations.end(),
                        [](const std::string& event) { return event.rfind("search_path.root_unreachable ", 0) == 0; }),
                "the backoff is traced");
        }

        // A host reporting changed address roots ends the backoff.
        routes->route("omniverse://new-root.test/");
        require(ovsr::refreshAddressRoots(storage).changed, "the storage sees the new root");
        routes->takeStats(kFlaky);
        require(resolve("OnlyFlaky.mdl").empty(), "the unreachable root still holds nothing provable");
        require(routes->takeStats(kFlaky) == 1, "changed address roots end the backoff");
        require(resolve("OnlyRemote.mdl") == kNucleus + "OnlyRemote.mdl", "lookups continue past it");
        require(routes->takeStats(kFlaky) == 0, "the new probe started a new backoff");

        // A change that covers no asked address sends no notice (#409) but
        // still ends the backoff.
        routes->route("omniverse://unasked-root.test/");
        const auto unasked = ovsr::refreshAddressRoots(storage);
        require(unasked.status.ok() && unasked.changed && !unasked.coversAskedAddress && !unasked.notified,
            "a root covering no asked address is a change with no notice");
        routes->takeStats(kFlaky);
        require(resolve("OnlyFlaky.mdl").empty(), "the unreachable root still holds nothing provable");
        require(routes->takeStats(kFlaky) == 1, "a refresh that sends no notice still ends the backoff");
        require(resolve("OnlyRemote.mdl") == kNucleus + "OnlyRemote.mdl" && routes->takeStats(kFlaky) == 0,
            "the probe after it started a new backoff");

        // A successful refresh that finds the roots unchanged ends it too: a
        // server that reconnects under the same root changes no listing.
        const auto unchanged = ovsr::refreshAddressRoots(storage);
        require(unchanged.status.ok() && !unchanged.changed && !unchanged.notified,
            "an unchanged refresh sends nothing");
        require(resolve("OnlyFlaky.mdl").empty() && routes->takeStats(kFlaky) == 1,
            "an unchanged refresh ends the backoff");

        // So does a new list.
        require(ovsr::setDefaultSearchPath({ kFlaky, local.string() }).ok(), "set [flaky, local]");
        require(samePath(resolve("LocalOnly.mdl"), local / "LocalOnly.mdl"), "a new list resolves");
        require(routes->takeStats(kFlaky) == 1, "a new list starts every root reachable");
    }

    // Backoff belongs to the serving storage: a root one storage found
    // unreachable is still probed through another storage that reaches it,
    // and that storage's success does not end the first one's backoff.
    if (!race)
    {
        // A list unlike the last one, so every root starts reachable.
        require(ovsr::setDefaultSearchPath({ kFlaky, kNucleus, local.string() }).ok(), "set [flaky, nucleus, local]");
        routes->takeStats(kFlaky);
        healthyRoutes->takeStats(kFlaky);
        require(resolve("OnlyFlaky.mdl").empty(), "the default storage cannot reach the flaky root");
        require(routes->takeStats(kFlaky) == 1, "the default storage probes the flaky root, then backs off");
        {
            ovsr::ScopedDefaultContext scope(healthy, "healthy");
            const std::string found = resolve("OnlyFlaky.mdl");
            require(found == kFlaky + "OnlyFlaky.mdl",
                "a storage that reaches the root finds names under it during another storage's backoff: " + found);
            require(healthyRoutes->takeStats(kFlaky) == 1, "the other storage probes the root itself");
        }
        require(resolve("OnlyFlaky.mdl").empty(), "the default storage still skips the root");
        require(routes->takeStats(kFlaky) == 0, "another storage's success does not end this storage's backoff");
    }

    // A cache scope keeps the failed stat of a name under an unreachable
    // root (#415). Replaying it is not a new observation: it must not start
    // another backoff, or a root that has recovered would stay skipped for
    // every name, in this scope and outside it.
    if (!race)
    {
        // A list unlike the last one, so every root starts reachable.
        require(ovsr::setDefaultSearchPath({ kFlaky, local.string() }).ok(), "set [flaky, local]");
        routes->takeStats(kFlaky);
        {
            ArResolverScopedCache scope;
            require(resolve("OnlyFlaky.mdl").empty(), "inside a cache scope the unreachable root holds nothing provable");
            require(routes->takeStats(kFlaky) == 1, "the scope's lookup probes the unreachable root once");

            // The server comes back, and the host's refresh, which finds the
            // same roots, ends the backoff. It drops nothing from the scope.
            ovsr::StorageStatus down;
            {
                std::lock_guard<std::mutex> lock(routes->mutex);
                down = routes->failing[kFlaky];
                routes->failing.erase(kFlaky);
            }
            const auto unchanged = ovsr::refreshAddressRoots(storage);
            require(unchanged.status.ok() && !unchanged.changed, "the refresh finds the roots unchanged");

            // Another spelling of the same name: the scope has no Resolve
            // result for it, but its stat of the object answers.
            require(resolve("nested/../OnlyFlaky.mdl").empty(),
                "the scope replays the failed stat for another spelling of the name");
            require(routes->takeStats(kFlaky) == 0, "the replay reaches no bridge");

            const std::string recovered = resolve("AlsoFlaky.mdl");
            require(recovered == kFlaky + "AlsoFlaky.mdl",
                "a replayed failure starts no backoff, so the recovered root is probed for another name: " +
                    recovered);
            require(routes->takeStats(kFlaky) == 1, "that probe is the scope's one existence stat of the other name");

            std::lock_guard<std::mutex> lock(routes->mutex);
            routes->failing[kFlaky] = down;
        }
    }

    // A storage that does not verify existence still asks the route, once per
    // lookup, uncached.
    if (!race)
    {
        require(ovsr::setDefaultSearchPath({ kNucleus }).ok(), "set [nucleus]");
        ovsr::ScopedDefaultContext scope(unverified, "unverified");
        routes->takeStats(kNucleus);
        for (int lookup = 0; lookup < 2; ++lookup)
        {
            const std::string found = resolve("OnlyRemote.mdl");
            require(found == kNucleus + "OnlyRemote.mdl",
                "a storage that does not verify existence finds a remote name: " + found);
            require(routes->takeStats(kNucleus) == 1, "each lookup stats the route once, uncached");
        }
        require(resolve("Missing.mdl").empty(), "and misses a name the route lacks");
    }

    // Concurrency: readers see one whole list's answer while the setter swaps.
    checkConcurrentResolution(local);

    ovsr::setDefaultSearchPath({});
    ovsr::setDefaultResolverStorage(nullptr);
    fs::current_path(originalDirectory);
    std::error_code removeError;
    fs::remove_all(root, removeError);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " remote search-root smoke failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "remote search-root smoke passed\n";
    return EXIT_SUCCESS;
}
