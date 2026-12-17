// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/diagnosticMgr.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/resolverScopedCache.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/usd/stage.h>
#ifdef OVS_TEST_HAS_USD_SHADE
#include <pxr/usd/usdShade/udimUtils.h>
#endif

#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "support/fake_storage_bridge.hpp"
#include "support/platform.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{
using namespace ovstorage::usd_resolver;

int failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

constexpr char warningPrefix[] = "ovstorage-usd-resolver: could not resolve";
constexpr char redactedProviderMessage[] = "request=/O'Brien.usda?<redacted> returned 404";

std::string expectedWarning(const std::string& redactedIdentifier)
{
    return std::string(warningPrefix) + " '" + redactedIdentifier
        + "': not_found: " + redactedProviderMessage;
}

class WarningRecorder final : public TfDiagnosticMgr::Delegate
{
public:
    WarningRecorder() { TfDiagnosticMgr::GetInstance().AddDelegate(this); }
    ~WarningRecorder() override { TfDiagnosticMgr::GetInstance().RemoveDelegate(this); }

    void IssueWarning(const TfWarning& warning) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_warnings.push_back(warning.GetCommentary());
    }
    void IssueError(const TfError&) override {}
    void IssueStatus(const TfStatus&) override {}
    void IssueFatalError(const TfCallContext&, const std::string&) override { std::abort(); }

    std::vector<std::string> take()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<std::string> result;
        result.swap(m_warnings);
        return result;
    }

    std::vector<std::string> takeResolveWarnings()
    {
        // Usd/Pcp can also report a failure to open or compose a layer.
        auto result = take();
        result.erase(std::remove_if(result.begin(), result.end(), [](const std::string& text) {
            return text.rfind(warningPrefix, 0) != 0;
        }), result.end());
        return result;
    }

private:
    std::mutex m_mutex;
    std::vector<std::string> m_warnings;
};

// Give the fake bridge a route for one file URL too, so a missing local form
// reaches the URI resolver's existence check through the chained primary.
class RoutedBridge final : public StorageBridge
{
public:
    RoutedBridge(std::shared_ptr<test_support::ObjectMap> objects, std::string local)
        : m_fake(std::move(objects)), m_local(std::move(local))
    {
    }

    bool routesIdentifier(std::string_view id) const override { return id == m_local || m_fake.routesIdentifier(id); }
    StorageCapabilities capabilities() const override { return m_fake.capabilities(); }
    StorageStatResult stat(std::string_view id) override
    {
        auto result = m_fake.stat(id);
        if (result.status.code == StorageErrorCode::NotFound)
        {
            result.status.message = "request=/O'Brien.usda?X-Amz-Signature=test-signature returned 404";
        }
        return result;
    }
    StorageReadResult read(const StorageReadRequest& request) override { return m_fake.read(request); }
    StorageMaterializeResult materialize(std::string_view id) override { return m_fake.materialize(id); }
    StorageWriteResult write(const StorageWriteRequest& request) override { return m_fake.write(request); }

private:
    test_support::FakeStorageBridge m_fake;
    std::string m_local;
};
} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    using namespace ovstorage::usd_resolver;
    auto options = defaultResolverOptions();
    const auto scheme = options.remoteUriSchemes.front();
    const auto base = scheme + "://alice:secret-pass@example.com/scene/";
    const auto redacted = scheme + "://example.com/scene/";
    const std::string query = "?X-Amz-Signature=secret-signature";
    const auto root = base + "root.usda" + query;
    const auto absent = base + "absent.usda" + query;
    const auto local = test_support::fileUrl("resolve-diagnostics-local.usda");
    auto objects = std::make_shared<test_support::ObjectMap>();
#ifdef OVS_TEST_HAS_USD_SHADE
    const auto presentTile = base + "albedo1001.exr";
    (*objects)[presentTile] = test_support::bytes("tile");
    const auto versionedTile = base + "albedo_v21001.exr";
    (*objects)[versionedTile] = test_support::bytes("tile");
#endif
    (*objects)[root] = test_support::bytes(R"(#usda 1.0
(
    subLayers = [@missing-sub.usda@]
)
def "World" (
    references = @missing-ref.usda@</Ref>
)
{
}
)");

    std::mutex traceMutex;
    std::multiset<std::pair<std::string, std::string>> tracedMisses;
    std::set<std::string> resolveMissMessages;
    options.traceSink = [&](const ResolverTraceEvent& event) {
        if (event.status.code == StorageErrorCode::NotFound)
        {
            std::lock_guard<std::mutex> lock(traceMutex);
            tracedMisses.emplace(event.operation, event.identifier);
            if (event.operation == "resolve.end")
            {
                resolveMissMessages.insert(event.status.message);
            }
        }
    };
    options.resolveVerifiesExistence = true;
    options.storageBridgeFactory = [objects, local]() { return std::make_unique<RoutedBridge>(objects, local); };
    const auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "create verifying storage");
    if (!storage.ok())
    {
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    require(setPrimaryLocalFormRouting(LocalFormRouting::Route).ok(), "route the test's local file URL");
    ArSetPreferredResolver(kPrimaryResolverTypeName);
    auto& resolver = ArGetResolver();
    ArResolverContextBinder binder(makeOpenUsdResolverContext(storage.storage, "verifying"));
    WarningRecorder recorder;
    const auto stage = UsdStage::Open(root);
    require(static_cast<bool>(stage), "existing root opens with missing composition arcs");
    const auto composition = recorder.takeResolveWarnings();
    // OpenUSD can resolve either dependency more than once. Exact set equality
    // also rejects leaks of userinfo or signatures and a warning for the root.
    require(std::set<std::string>(composition.begin(), composition.end()) == std::set<std::string>{
                expectedWarning(redacted + "missing-sub.usda"), expectedWarning(redacted + "missing-ref.usda") },
        "composition warnings identify only the redacted missing sublayer and reference");

    {
        TfErrorMark mark;
        require(!UsdStage::Open(absent), "absent root fails to open");
        mark.Clear(); // UsdStage's own error for the missing root.
    }
    const auto redactedAbsent = redacted + "absent.usda?<redacted>";
    const auto absentWarning = expectedWarning(redactedAbsent);
    const auto rootWarnings = recorder.takeResolveWarnings();
    {
        // UsdStage can call Resolve repeatedly for the missing root.
        std::lock_guard<std::mutex> lock(traceMutex);
        const auto resolves = tracedMisses.count({ "resolve.end", redactedAbsent });
        require(resolveMissMessages == std::set<std::string>{redactedProviderMessage},
            "the trace sink receives the signed request target with its signature removed");
        require(resolves > 0 && rootWarnings == std::vector<std::string>(resolves, absentWarning),
            "absent stage posts one redacted root warning per NotFound resolve.end (" +
                std::to_string(rootWarnings.size()) + " warnings, " + std::to_string(resolves) + " resolves)");
    }

    TfErrorMark mark;
    const auto lookup = base + "not-yet-created.usda";
    const auto saveAs = base + "save-as-target.usda";
    {
        ExpectedMissScope outer;
        {
            ExpectedMissScope inner;
            require(!SdfLayer::Find(lookup), "registry lookup returns no layer for an uncreated object");
        }
        const auto layer = SdfLayer::CreateAnonymous("edit.usda");
        require(static_cast<bool>(layer), "created an anonymous layer for save-as");
        if (layer)
        {
            layer->SetIdentifier(saveAs);
            require(layer->GetIdentifier() == saveAs, "assigned the uncreated remote identifier");
        }
        require(recorder.takeResolveWarnings().empty(), "Find and SetIdentifier handle their misses quietly");
        {
            std::lock_guard<std::mutex> lock(traceMutex);
            for (const auto* name : { "not-yet-created.usda", "save-as-target.usda" })
            {
                require(tracedMisses.count({ "resolve.end", redacted + name }) > 0,
                    "Sdf's internal lookup still traces the missing " + std::string(name));
            }
        }

        const auto context = resolver.GetCurrentContext();
        ArResolvedPath workerResult;
        std::thread worker([&] {
            ArResolverContextBinder workerBinder(context);
            workerResult = resolver.Resolve(lookup);
        });
        worker.join();
        require(!workerResult && recorder.takeResolveWarnings() ==
                std::vector<std::string>{expectedWarning(redacted + "not-yet-created.usda")},
            "another thread using the same context still warns for the same missing layer");
    }
    require(!resolver.Resolve(lookup), "the uncreated layer still resolves empty after the scope");
    require(recorder.takeResolveWarnings() ==
            std::vector<std::string>{expectedWarning(redacted + "not-yet-created.usda")},
        "the calling thread resumes warnings after the outer scope");

    const auto edit = base + "new-edit.usda";
    require(!resolveForExistenceCheck(edit), "a handled pre-create probe returns an empty path");
    require(recorder.take().empty(), "the handled pre-create miss posts no warning");
    (*objects)[edit] = test_support::bytes("#usda 1.0\n");
    require(static_cast<bool>(UsdStage::Open(edit)), "a layer created after the probe opens");
    require(recorder.take().empty(), "the create-then-open workflow stays quiet");
    {
        ArResolverScopedCache scope;
        require(!resolveForExistenceCheck(absent), "the scoped probe returns an empty path for the missing root");
        require(recorder.take().empty(), "the scoped handled miss posts no warning");
        require(!resolver.Resolve(absent), "the ordinary lookup reuses the scoped empty result");
        require(recorder.take().empty(), "a cache hit posts no new resolver warning");
    }
    require(!resolver.Resolve(absent), "missing root resolves empty");
    require(recorder.take() == std::vector<std::string>{absentWarning},
        "direct missing-root resolve posts exactly one warning");
    const auto metadata = base + "metadata.usda";
    resolver.GetAssetInfo(metadata, ArResolvedPath(metadata));
    resolver.GetModificationTimestamp(metadata, ArResolvedPath(metadata));
    require(recorder.take().empty(), "missing metadata posts no warning");

    require(!resolver.Resolve(base + "tex.1001.png"), "missing UDIM tile resolves empty");
    require(recorder.take().empty(), "concrete tile probe posts no warning");
    require(!resolver.Resolve(base + "albedo1002.exr"), "missing glued UDIM tile resolves empty");
    require(recorder.take().empty(), "glued tile probe posts no warning");
    require(!resolver.Resolve(base + "albedo1100.exr"), "last discovery tile resolves empty");
    require(recorder.take().empty(), "the upper discovery boundary stays quiet");
    for (const auto* name : {"albedo1000.exr", "albedo1101.exr", "wood_2048.png", "sky_4096.exr", "logo2024.png"})
    {
        require(!resolver.Resolve(base + name), "missing numbered texture resolves empty");
        require(recorder.take() == std::vector<std::string>{expectedWarning(redacted + name)},
            "a texture outside the discovery range posts a warning for " + std::string(name));
    }
#ifdef OVS_TEST_HAS_USD_SHADE
    const auto tiles = UsdShadeUdimUtils::ResolveUdimTilePaths(base + "albedo<UDIM>.exr", {});
    require(tiles == std::vector<UsdShadeUdimUtils::ResolvedPathAndTile>{ { presentTile, "1001" } },
        "UDIM discovery returns the one existing tile");
    require(recorder.takeResolveWarnings().empty(),
        "sparse UDIM discovery posts no resolver warnings for missing glued tiles");
    {
        std::lock_guard<std::mutex> lock(traceMutex);
        require(tracedMisses.count({ "resolve.end", redacted + "albedo1003.exr" }) >= 1,
            "UDIM discovery probed a missing glued tile");
    }

    const auto versionedTiles = UsdShadeUdimUtils::ResolveUdimTilePaths(base + "albedo_v2<UDIM>.exr", {});
    require(versionedTiles == std::vector<UsdShadeUdimUtils::ResolvedPathAndTile>{ { versionedTile, "1001" } },
        "UDIM discovery finds the existing tile even when a digit touches the tag");
    // Ar receives the same concrete name as for an ordinary numbered file.
    const auto versionedWarnings = recorder.takeResolveWarnings();
    require(std::find(versionedWarnings.begin(), versionedWarnings.end(),
                expectedWarning(redacted + "albedo_v21002.exr")) != versionedWarnings.end(),
        "a missing tile whose number merges with the version retains its ordinary missing-file warning");
#endif
    require(!resolver.Resolve(base + "shot.1002.usda" + query), "missing numbered layer resolves empty");
    require(recorder.take() == std::vector<std::string>{expectedWarning(redacted + "shot.1002.usda?<redacted>")},
        "missing numbered layer posts one redacted warning");
    require(!resolver.Resolve(base + "shot1002.usda" + query), "missing glued numbered layer resolves empty");
    require(recorder.take() == std::vector<std::string>{expectedWarning(redacted + "shot1002.usda?<redacted>")},
        "missing glued numbered layer posts one redacted warning");
    require(!resolver.Resolve(base + "tex.png"), "missing texture resolves empty");
    require(recorder.take() == std::vector<std::string>{expectedWarning(redacted + "tex.png")},
        "missing ordinary texture posts one warning");
    require(!resolver.Resolve(base + "1001/tex11002.png?tile=1003"), "ordinary numbered texture resolves empty");
    require(recorder.take() == std::vector<std::string>{expectedWarning(redacted + "1001/tex11002.png?<redacted>")},
        "a five-digit run in the filename and tile numbers in the directory and query do not suppress a warning");

    require(!resolver.Resolve(local), "routed missing file URL resolves empty");
    require(recorder.take().empty(), "routed local miss posts no warning");
    require(resolver.CreateIdentifier("OmniPBR.mdl", ArResolvedPath(root)) == "OmniPBR.mdl",
        "missing sibling MDL module keeps its bare name");
    require(recorder.take().empty(), "MDL look-here-first probe posts no warning");
    require(setDefaultSearchPath({ redacted }).ok(), "set remote search root");
    require(!resolver.Resolve("resolve-diagnostics-search.usda"), "missing search-root candidate resolves empty");
    require(recorder.take().empty(), "search-root miss posts no warning");

    const auto unchecked = test_support::makeStorage(objects);
    require(unchecked.ok(), "create storage with verification off");
    if (unchecked.ok())
    {
        ArResolverContextBinder uncheckedBinder(makeOpenUsdResolverContext(unchecked.storage, "unchecked"));
        require(resolver.Resolve(absent) == ArResolvedPath(absent), "verification off preserves the identifier");
        require(recorder.take().empty(), "unchecked resolve posts no warning");
    }
    require(mark.IsClean(), "direct resolver calls post no TF errors");
    {
        std::lock_guard<std::mutex> lock(traceMutex);
        for (const auto& id : { redactedAbsent, redacted + "missing-sub.usda",
                 redacted + "missing-ref.usda", redacted + "tex.1001.png", local })
        {
            require(tracedMisses.count({ "resolve.end", id }) >= 1, "resolve.end retains NotFound for " + id);
        }
        require(tracedMisses.count({ "stat.end", redacted + "metadata.usda" }) == 2,
            "both metadata queries reached the missing object");
        require(tracedMisses.count({ "stat.end", redacted + "OmniPBR.mdl" }) >= 1,
            "MDL look-here-first checked the missing sibling");
        require(tracedMisses.count({ "stat.end", redacted + "resolve-diagnostics-search.usda" }) >= 1,
            "the search walk checked the missing remote candidate");
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
