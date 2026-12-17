// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The chained primary resolver type over a real ovstorage stack (D-0019 item
// 3, #329): an identifier is ours exactly when the stack's live route
// (`root_info_for`) claims it, including under a root added after startup,
// as a storage-service connection's roots appear after connect.
//
// `file:` URLs and native paths are local forms that reach the stack only
// because the host opts into `Route`.
//
// The host builds a `file` stack with one root and binds it. A layer under
// that root is ours: it resolves to itself, opens with the stack's bytes and
// composes its relative sublayer. A layer under a second directory is
// unrouted: identifier creation keeps its `file:` URL absolute and
// the primary type resolves it as a local form, to its native path (D-0019
// item 8, #330). The host then adds a connection for that directory to the
// running stack with `ovstorage_add_connection`. With nothing rebuilt or
// rebound, the same layer resolves to itself through the stack and its stage
// composes.
//
// After adding the connection, the host calls `refreshAddressRoots`, which
// reports the added root and sends one `ArNotice::ResolverChanged` affecting
// the bound context (D-0019 item 11, #331). Before the change it sends
// nothing. Removing the connection with `ovstorage_remove_connection` sends
// the notice again, and the layer no longer resolves. Rotating a connection
// (removed, then added again for the same root) sends nothing.
//
// `file:` is the scheme here because the built-in `file` backend needs no
// provider plugin and the build never advertises it, so Ar sends it to the
// primary type, as it sends a storage-service root's `omniverse://`.

#include "../support/platform.hpp"

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/host_stack_builder.hpp"

#include "ovstorage_cxx17.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/notice.h>
#include <pxr/base/tf/type.h>
#include <pxr/base/tf/weakBase.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/notice.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

namespace ovsr = ovstorage::usd_resolver;

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
    else
    {
        std::cout << "PASS: " << message << '\n';
    }
}

void writeFile(const std::filesystem::path& path, const std::string& text)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
}

std::string readAssetText(const std::shared_ptr<ArAsset>& asset)
{
    std::string text(asset->GetSize(), '\0');
    text.resize(asset->Read(text.data(), text.size(), 0));
    return text;
}

bool definesPrims(const UsdStageRefPtr& stage, const std::vector<std::string>& paths)
{
    if (!stage)
    {
        return false;
    }
    for (const std::string& path : paths)
    {
        if (!stage->GetPrimAtPath(SdfPath(path)))
        {
            return false;
        }
    }
    return true;
}

// The outcome of one `ovstorage_add_connection` or
// `ovstorage_remove_connection`, delivered on any thread.
struct ConnectionChange
{
    std::mutex mutex;
    std::condition_variable done;
    bool completed = false;
    ovstorage_status_t status = OVSTORAGE_STATUS_OK;
    std::string connectionId;

    void complete(ovstorage_status_t result, std::string id)
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            status = result;
            connectionId = std::move(id);
            completed = true;
        }
        done.notify_all();
    }

    bool wait()
    {
        std::unique_lock<std::mutex> lock(mutex);
        done.wait(lock, [this]() { return completed; });
        return status == OVSTORAGE_STATUS_OK;
    }
};

void onConnectionAdded(
    ovstorage_status_t status,
    ovstorage_connection_t* connection,
    const ovstorage_error_t* /* error */,
    void* userData)
{
    std::string id = connection != nullptr && connection->id != nullptr ? connection->id : "";
    ovstorage_destroy_connection(connection);
    static_cast<ConnectionChange*>(userData)->complete(status, std::move(id));
}

void onConnectionRemoved(ovstorage_status_t status, const ovstorage_error_t* /* error */, void* userData)
{
    static_cast<ConnectionChange*>(userData)->complete(status, {});
}

// Add a `file` connection rooted at `root` to the `files` layer of a running
// stack, as a host does when a connection is made after startup. Returns the
// new connection's id, empty on failure.
std::string addFileRoot(const ovstorage_cxx17::Stack& stack, const std::filesystem::path& root)
{
    ovstorage_cxx17::ConnectionRequest request("file");
    request.config("root", ovsr::test_support::fileRootUrl(root));
    ovstorage_connection_request_t* slot = request.release();
    ConnectionChange state;
    ovstorage_add_connection(stack.raw(), "files", &slot, nullptr, &onConnectionAdded, &state);
    // Frees a request the call declined; a no-op on the NULL it leaves
    // behind when it took the request.
    ovstorage_destroy_connection_request(slot);
    return state.wait() ? state.connectionId : std::string();
}

// Remove a connection from the `files` layer of a running stack, as a host
// does when a connection goes away (a sign-out).
bool removeConnection(const ovstorage_cxx17::Stack& stack, const std::string& connectionId)
{
    ConnectionChange state;
    ovstorage_remove_connection(stack.raw(), "files", connectionId.c_str(), nullptr, &onConnectionRemoved, &state);
    return state.wait();
}

// Every `ArNotice::ResolverChanged` sent while it lives, with whether it
// affects `watched`.
class ResolverChangedRecorder : public TfWeakBase
{
public:
    explicit ResolverChangedRecorder(ArResolverContext watched)
        : m_watched(std::move(watched))
    {
        m_key = TfNotice::Register(TfCreateWeakPtr(this), &ResolverChangedRecorder::handle);
    }

    ~ResolverChangedRecorder() { TfNotice::Revoke(m_key); }

    std::vector<bool> take() { return std::exchange(m_notices, {}); }

private:
    void handle(const ArNotice::ResolverChanged& notice) { m_notices.push_back(notice.AffectsContext(m_watched)); }

    ArResolverContext m_watched;
    std::vector<bool> m_notices;
    TfNotice::Key m_key;
};

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <resolver-plugin-resource-dir>\n";
        return EXIT_FAILURE;
    }
    const auto scratch = std::filesystem::temp_directory_path() / "ovstorage-usd-resolver-primary-chained-live-root";
    std::filesystem::remove_all(scratch);
    const auto first = scratch / "first";
    const auto late = scratch / "late";
    std::filesystem::create_directories(first);
    std::filesystem::create_directories(late);
    writeFile(first / "root.usda", "#usda 1.0\n(\n    subLayers = [@./sub.usda@]\n)\n\ndef \"Root\"\n{\n}\n");
    writeFile(first / "sub.usda", "#usda 1.0\n\ndef \"Sub\"\n{\n}\n");
    writeFile(late / "late.usda", "#usda 1.0\n(\n    subLayers = [@./late_sub.usda@]\n)\n\ndef \"Late\"\n{\n}\n");
    writeFile(late / "late_sub.usda", "#usda 1.0\n\ndef \"LateSub\"\n{\n}\n");
    const std::string firstLayer = ovsr::test_support::fileUrl(first / "root.usda");
    const std::string lateLayer = ovsr::test_support::fileUrl(late / "late.usda");

    // The host's stack, with only the first root, and a second reference to
    // it the host keeps after the bridge adopts the first.
    std::string message;
    auto registry = ovsr::test_support::createHostRegistry(message);
    ovstorage_cxx17::Stack stack = ovsr::test_support::buildHostFileStack(registry, first, message);
    require(stack.valid(), "the host builds a one-root file stack: " + message);
    if (!stack.valid())
    {
        return EXIT_FAILURE;
    }
    auto retained = ovstorage_cxx17::Stack::retain(stack.raw());
    require(static_cast<bool>(retained), "the host keeps a reference to its running stack");
    if (!retained)
    {
        return EXIT_FAILURE;
    }
    const ovstorage_cxx17::Stack hostStack = std::move(retained).value();
    ovsr::OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.layerHandle = std::move(stack);
    auto options = ovsr::defaultResolverOptions();
    options.storageBridgeFactory = ovsr::ovStorageBridgeFactory(std::move(bridgeOptions));
    // Whether a resolve went through the stack: the URI type traces each one
    // it serves ("resolve.begin"); a local resolve makes no storage call. A
    // routed file: URL and a local one both resolve to the native path (#370),
    // so the resolved string no longer tells them apart.
    auto traced = std::make_shared<std::pair<std::mutex, std::vector<std::string>>>();
    // Existence is verified, as a host such as Kit runs it, so a routed
    // file: URL the stack does not hold resolves to nothing.
    options.resolveVerifiesExistence = true;
    // A missing answer is kept far longer than the test, so only an
    // invalidation, never expiry, clears one (#370's one-key check below).
    options.resolveExistenceNegativeTtl = std::chrono::minutes(10);
    options.traceSink = [traced](const ovsr::ResolverTraceEvent& event) {
        if (event.operation == "resolve.begin" || event.operation == "open_asset.begin" ||
            event.operation == "stat.begin")
        {
            std::lock_guard<std::mutex> lock(traced->first);
            traced->second.push_back(event.operation + " " + event.identifier);
        }
        else if (event.operation == "resolve_existence_cache.hit" &&
            event.status.code == ovsr::StorageErrorCode::NotFound)
        {
            // The storage's existence check answered from a missing answer it
            // keeps, with no stat.
            std::lock_guard<std::mutex> lock(traced->first);
            traced->second.push_back("kept miss " + event.identifier);
        }
    };
    const auto throughStack = [traced](const std::string& operation, const std::string& identifier) {
        std::lock_guard<std::mutex> lock(traced->first);
        const bool found = std::find(traced->second.begin(), traced->second.end(), operation + " " + identifier) !=
            traced->second.end();
        traced->second.clear();
        return found;
    };
    const auto resolvedThroughStack = [throughStack](const std::string& identifier) {
        return throughStack("resolve.begin", identifier);
    };
    const auto clearTrace = [traced]() {
        std::lock_guard<std::mutex> lock(traced->first);
        traced->second.clear();
    };
    const auto takeTrace = [traced]() {
        std::lock_guard<std::mutex> lock(traced->first);
        return std::exchange(traced->second, {});
    };
    const auto isNative = [](const ArResolvedPath& resolved, const std::filesystem::path& file) {
        return resolved && resolved.GetPathString().rfind("file:", 0) != 0 &&
            std::filesystem::equivalent(ovsr::host_detail::pathFromUtf8(resolved.GetPathString()), file);
    };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "the storage over the host's stack is created");
    if (!created.ok() || !created.storage)
    {
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route).ok(),
        "the host routes local forms (not the default, #439)");
    ArSetPreferredResolver("OvStorageUsdPrimaryResolver");
    ArResolver& resolver = ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::FindByName("OvStorageUsdPrimaryResolver"),
        "the chained type is OpenUSD's primary resolver");
    const ArResolverContext context = ovsr::makeOpenUsdResolverContext(created.storage, "live-root");
    ResolverChangedRecorder notices(context);
    std::string lateConnection;
    {
        ArResolverContextBinder binder(context);

        clearTrace();
        const ArResolvedPath firstResolved = resolver.Resolve(firstLayer);
        require(isNative(firstResolved, first / "root.usda") && resolvedThroughStack(firstLayer),
            "a layer under the stack's root resolves through the stack to its native path: " +
                firstResolved.GetPathString());
        const auto asset = resolver.OpenAsset(firstResolved);
        require(asset && readAssetText(asset).find("def \"Root\"") != std::string::npos &&
                throughStack("open_asset.begin", firstLayer),
            "a layer under the stack's root opens through the stack under its file: URL");
        require(resolver.Resolve(ovsr::test_support::fileUrl(first / "missing.usda")).empty(),
            "a routed file: URL the stack does not hold resolves to nothing");

        // One file, two spellings, one existence-cache key (#370): a miss
        // cached under the file:/ spelling answers the file:/// spelling, and
        // a write made through the file:/// spelling clears it. Resolve never
        // answers from a kept miss, so the storage's own existence check,
        // which the MDL and search-root probes use and which does reuse one,
        // shows both.
        const std::string createdCanonical = ovsr::test_support::fileUrl(first / "created.usda");
        const std::string createdShort = "file:/" + createdCanonical.substr(std::string("file:///").size());
        require(resolver.Resolve(createdShort).empty(), "a file:/ spelling of a file not yet written resolves to nothing");
        clearTrace();
        require(created.storage->resolveExistence(createdCanonical, ovsr::CachedAbsence::Reuse).status.code ==
                ovsr::StorageErrorCode::NotFound,
            "before the write, the probes find the file missing under its file:/// spelling");
        {
            const std::vector<std::string> events = takeTrace();
            const bool kept = std::find(events.begin(), events.end(), "kept miss " + createdCanonical) != events.end();
            const bool statted = std::any_of(events.begin(), events.end(),
                [](const std::string& event) { return event.rfind("stat.begin ", 0) == 0; });
            require(kept && !statted,
                "from the miss Resolve kept for the file:/ spelling, with no stat: the two spellings share one key");
        }
        {
            const ArResolvedPath target = resolver.ResolveForNewAsset(createdCanonical);
            const auto writable = resolver.OpenAssetForWrite(target, ArResolver::WriteMode::Replace);
            const std::string text = "#usda 1.0\n";
            require(writable && writable->Write(text.data(), text.size(), 0) == text.size() && writable->Close(),
                "the file is written through its file:/// spelling");
        }
        require(created.storage->resolveExistence(createdCanonical, ovsr::CachedAbsence::Reuse).status.ok(),
            "after the write, the probes find the file: the write through the file:/// spelling cleared that miss, "
            "which the negative TTL would have kept for ten minutes");
        require(isNative(resolver.Resolve(createdShort), first / "created.usda"),
            "and the file:/ spelling resolves");

        // A package member is never written through its outer archive: the
        // route is asked the archive's URL, so the member is refused first,
        // through the decorated file: URL and the native spelling alike.
        writeFile(first / "pkg.usdz", "original");
        const std::string pkgUrl = ovsr::test_support::fileUrl(first / "pkg.usdz");
        const std::string pkgNative = ovsr::test_support::pathToUtf8(first / "pkg.usdz");
        for (const std::string& member : { pkgUrl + "[inner.usda]:SDF_FORMAT_ARGS:target=default",
                                           pkgNative + "[inner.usda]:SDF_FORMAT_ARGS:target=default" })
        {
            std::string whyNot;
            require(!resolver.CanWriteAssetToPath(ArResolvedPath(member), &whyNot) &&
                    whyNot.find("package-inner") != std::string::npos,
                "a package member is not writable: " + member + " (" + whyNot + ")");
            require(!resolver.OpenAssetForWrite(ArResolvedPath(member), ArResolver::WriteMode::Replace),
                "a package member does not open for write: " + member);
        }
        std::ifstream pkg(first / "pkg.usdz", std::ios::binary);
        require(std::string(std::istreambuf_iterator<char>(pkg), {}) == "original",
            "the package's outer bytes are unchanged");

        // Unrouted, the file: URL is a local form (D-0019 item 8): it keeps
        // its spelling and resolves to the native path of the file on disk,
        // without the stack.
        require(resolver.CreateIdentifier(lateLayer) == lateLayer,
            "before its root is connected, a file: URL keeps its form");
        clearTrace();
        const ArResolvedPath localResolved = resolver.Resolve(lateLayer);
        require(isNative(localResolved, late / "late.usda") && !resolvedThroughStack(lateLayer),
            "before its root is connected, the file: URL resolves locally to its native path");

        auto refreshed = ovsr::refreshAddressRoots(created.storage);
        require(refreshed.status.ok() && !refreshed.changed && notices.take().empty(),
            "before the stack changes, refreshAddressRoots reports no change and sends no notice: "
                + refreshed.status.message);

        lateConnection = addFileRoot(hostStack, late);
        require(!lateConnection.empty(), "the host adds a connection for the second root to the running stack");

        refreshed = ovsr::refreshAddressRoots(created.storage);
        require(refreshed.status.ok() && refreshed.changed && refreshed.removed.empty() &&
                refreshed.added.size() == 1 && lateLayer.rfind(refreshed.added.front(), 0) == 0,
            "after the connection is added, refreshAddressRoots reports its root as added");
        require(notices.take() == std::vector<bool>{ true },
            "after the connection is added, one ResolverChanged notice affects the bound context");

        const ArResolvedPath lateResolved = resolver.Resolve(lateLayer);
        require(isNative(lateResolved, late / "late.usda") && resolvedThroughStack(lateLayer),
            "after its root is connected, the same layer resolves through the stack to its native path");
        const auto lateAsset = resolver.OpenAsset(lateResolved);
        require(lateAsset && readAssetText(lateAsset).find("def \"Late\"") != std::string::npos &&
                throughStack("open_asset.begin", lateLayer),
            "after its root is connected, the layer opens through the stack under its file: URL");
    }

    require(definesPrims(UsdStage::Open(firstLayer, context), { "/Root", "/Sub" }),
        "a stage under the first root composes its relative sublayer through the stack");
    // The same layer named in the path-absolute `file:/` form, which the
    // stack routes too: its relative sublayer is joined in that form.
    const std::string absoluteForm = "file:/" + firstLayer.substr(std::string("file:///").size());
    {
        ArResolverContextBinder binder(context);
        clearTrace();
        // The route is asked the canonical file:/// URL, whatever the
        // caller's spelling (#370).
        require(firstLayer.rfind("file:///", 0) == 0 && isNative(resolver.Resolve(absoluteForm), first / "root.usda") &&
                resolvedThroughStack(firstLayer),
            "a layer named as file:/ under the stack's root resolves through the stack, asked as file:///, to its "
            "native path");
        // Joined against the file:/ form itself. Sdf anchors a layer's
        // relative paths on its resolved path, which is native for a routed
        // file: URL (#370), so its sublayers' identifiers are native paths.
        require(resolver.CreateIdentifier("./sub.usda", ArResolvedPath(absoluteForm)) ==
                "file:/" + ovsr::test_support::fileUrl(first / "sub.usda").substr(std::string("file:///").size()),
            "a relative path under a file:/ anchor joins in the file:/ form");
    }
    require(definesPrims(UsdStage::Open(absoluteForm, context), { "/Root", "/Sub" }),
        "a stage named as file:/ composes its relative sublayer through the stack");
    require(definesPrims(UsdStage::Open(lateLayer, context), { "/Late", "/LateSub" }),
        "a stage under the added root composes its relative sublayer through the stack");

    // The host removes the connection: the notice is sent again, and the
    // layer under its root is no longer routed. Its file: URL is then a local
    // form again (D-0019 item 8): it resolves to the same native path, but
    // locally, without the stack.
    require(removeConnection(hostStack, lateConnection), "the host removes the second root's connection");
    const auto removed = ovsr::refreshAddressRoots(created.storage);
    require(removed.status.ok() && removed.changed && removed.added.empty() && removed.removed.size() == 1 &&
            lateLayer.rfind(removed.removed.front(), 0) == 0,
        "after the connection is removed, refreshAddressRoots reports its root as removed");
    require(notices.take() == std::vector<bool>{ true },
        "after the connection is removed, one ResolverChanged notice affects the bound context");
    {
        ArResolverContextBinder binder(context);
        clearTrace();
        const ArResolvedPath unrouted = resolver.Resolve(lateLayer);
        require(isNative(unrouted, late / "late.usda") && !resolvedThroughStack(lateLayer),
            "after its root is removed, the layer no longer resolves through the stack, only locally to its native path");
        require(isNative(resolver.Resolve(firstLayer), first / "root.usda") && resolvedThroughStack(firstLayer),
            "after another root is removed, a layer under the first root still resolves through the stack");
    }

    // A rotation on a backend without `ovstorage_replace_connection`: the
    // connection is removed and one for the same root is added, with a new
    // connection id. The roots are the same, so nothing is sent.
    lateConnection = addFileRoot(hostStack, late);
    require(!lateConnection.empty() && ovsr::refreshAddressRoots(created.storage).changed &&
            notices.take() == std::vector<bool>{ true },
        "the second root is connected again, with one notice");
    require(removeConnection(hostStack, lateConnection), "the host removes the connection to rotate it");
    const std::string rotated = addFileRoot(hostStack, late);
    require(!rotated.empty() && rotated != lateConnection,
        "the host adds a new connection for the same root, with a new connection id");
    const auto rotation = ovsr::refreshAddressRoots(created.storage);
    require(rotation.status.ok() && !rotation.changed && rotation.added.empty() && rotation.removed.empty(),
        "after the rotation, refreshAddressRoots reports no change");
    require(notices.take().empty(), "a rotation that keeps the same root sends no notice");

    std::filesystem::remove_all(scratch);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " primary_chained_live_root failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "primary_chained_live_root passed\n";
    return EXIT_SUCCESS;
}
