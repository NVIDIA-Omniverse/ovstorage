// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The chained primary resolver type (D-0019, #327). One scenario per process,
// because OpenUSD chooses its primary resolver once per process.
//
// `local`: with `ArSetPreferredResolver(OvStorageUsdPrimaryResolver)` before
//   the first `ArGetResolver()`, a local path resolves, opens and saves
//   exactly as with `ArDefaultResolver`, the default downstream: the same
//   identifiers, resolved paths, metadata, filesystem assets and saved bytes,
//   and the same per-scope Resolve caching stock Ar gives it.
// `forwarding`: a recording fake downstream, chosen through the host API
//   (`setPrimaryDownstreamResolver`, openusd_host.hpp), receives every call
//   D-0019's inventory forwards, with the arguments given and its results
//   returned unchanged. It declares no scoped caches, so it never receives
//   cache scopes, and a repeated Resolve within one scope reaches it once. A
//   routed remote identifier is served by the storage and never reaches the
//   downstream. Repeating its Resolve in the same scope makes zero bridge
//   route queries.
// `forwarding-scoped`: a recording fake downstream whose plugInfo declares
//   `implementsScopedCaches` receives every cache scope with its scope data
//   kept, and decides its own caching of forwarded resolves; the primary type
//   still caches its routed resolves per scope.
// `not-selected`: a host that prefers `ArDefaultResolver` can open local
//   files. Bound ovstorage receives no remote reads, and dispatch verification
//   tells the host how to select the chained primary.
// `routing`: D-0019 items 3 to 7 (#329). An identifier under a live route of
//   a scheme outside the default list is ours, including under a root
//   added while the storage is bound; an unrouted `scheme://` identifier
//   stays absolute (a Kit `test_resolve_paths`-shaped `dasset://` sublayer
//   fixture), and so does a relative path under an unrouted `scheme://`
//   anchor (Kit's `test_duplicate`), while ArDefaultResolver never sees an
//   unrouted URL (so a save cannot write `<cwd>/omniverse:/...`); drive
//   letters are never schemes; any other relative path takes its anchor's
//   class; a package path routes by its outer path; and a bare relative path
//   is forwarded.
//   The host opts into `Route` so local forms reach the stack through Ar's
//   dispatch, with ArDefaultResolver as the downstream.
// `routing-forwarded`: the same rules with a recording downstream chosen
//   through the host API, to see exactly what reaches the downstream and
//   with which anchor.
// `unadvertised`: #442. A layer whose scheme is outside the core list opens
//   once the stack routes it, as a remote root's sublayer and as a stage root;
//   both schemes avoid other plugins' URI resolvers. No rebuild adds the scheme.
// `root-notice`: D-0019 item 11 (#331). An `omniverse://`-style identifier
//   that did not resolve before its root existed resolves after the root
//   appears and the host calls `refreshAddressRoots`, which sends one
//   `ArNotice::ResolverChanged`; a stage holding the storage resyncs its
//   asset paths. Removing the root sends it again, and the identifier stops
//   resolving. A rotation that keeps the roots sends nothing. The notice
//   affects only contexts holding the storage, plus contexts with no
//   ovstorage object while the storage is the process default for unbound
//   reads.

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/notice.h>
#include <pxr/base/tf/pathUtils.h>
#include <pxr/base/tf/type.h>
#include <pxr/base/tf/weakBase.h>
#include <pxr/base/vt/dictionary.h>
#include <pxr/base/vt/value.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/defaultResolverContext.h>
#include <pxr/usd/ar/defineResolver.h>
#include <pxr/usd/ar/filesystemAsset.h>
#include <pxr/usd/ar/filesystemWritableAsset.h>
#include <pxr/usd/ar/notice.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/resolverScopedCache.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/assetPath.h>
#include <pxr/usd/sdf/fileFormat.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/zipFile.h>
#include <pxr/usd/usd/attribute.h>
#include <pxr/usd/usd/notice.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

namespace ovsr = ovstorage::usd_resolver;

constexpr const char* kPrimaryTypeName = ovsr::kPrimaryResolverTypeName;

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

std::string readFile(const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << stream.rdbuf();
    return buffer.str();
}

std::string readAssetText(const std::shared_ptr<ArAsset>& asset, const std::string& description)
{
    return ovsr::test_support::readAssetText(asset, description, require);
}

// Every call the fake downstream receives, as "<call> <argument>".
struct Recorder
{
    std::mutex mutex;
    std::vector<std::string> calls;
};

Recorder& recorder()
{
    static Recorder instance;
    return instance;
}

void record(std::string call)
{
    std::lock_guard<std::mutex> lock(recorder().mutex);
    recorder().calls.push_back(std::move(call));
}

std::vector<std::string> takeCalls()
{
    std::lock_guard<std::mutex> lock(recorder().mutex);
    return std::exchange(recorder().calls, {});
}

std::size_t countCalls(const std::vector<std::string>& calls, const std::string& call)
{
    return static_cast<std::size_t>(std::count(calls.begin(), calls.end(), call));
}

// Calls whose name (the text before the first space) is `name`.
std::size_t countNamed(const std::vector<std::string>& calls, const std::string& name)
{
    return static_cast<std::size_t>(std::count_if(calls.begin(), calls.end(), [&name](const std::string& call) {
        return call.compare(0, name.size(), name) == 0 && (call.size() == name.size() || call[name.size()] == ' ');
    }));
}

} // namespace

// A context object only the fake downstream creates, to see its part of a
// merged context.
struct OvsTestRecordingContext
{
    std::string tag;

    bool operator==(const OvsTestRecordingContext& other) const { return tag == other.tag; }
    bool operator<(const OvsTestRecordingContext& other) const { return tag < other.tag; }
};

inline std::size_t hash_value(const OvsTestRecordingContext& context)
{
    return std::hash<std::string>()(context.tag);
}

PXR_NAMESPACE_OPEN_SCOPE
AR_DECLARE_RESOLVER_CONTEXT(OvsTestRecordingContext);
PXR_NAMESPACE_CLOSE_SCOPE

// The recording fake downstream. Its results are recognizable, so the test
// can tell that the primary type returned them unchanged. Its resolved paths
// are not local forms: the primary type opens and writes a native local
// resolved path itself, whichever resolver returned it (D-0019 item 8).
class OvsTestRecordingDownstreamBase : public ArResolver
{
protected:
    std::string _CreateIdentifier(const std::string& assetPath, const ArResolvedPath& anchorAssetPath) const override
    {
        record("CreateIdentifier " + assetPath + " @" + anchorAssetPath.GetPathString());
        return "downstream-id:" + assetPath;
    }

    std::string _CreateIdentifierForNewAsset(
        const std::string& assetPath,
        const ArResolvedPath& anchorAssetPath) const override
    {
        record("CreateIdentifierForNewAsset " + assetPath + " @" + anchorAssetPath.GetPathString());
        return "downstream-new-id:" + assetPath;
    }

    ArResolvedPath _Resolve(const std::string& assetPath) const override
    {
        record("Resolve " + assetPath);
        return ArResolvedPath("downstream:/" + assetPath);
    }

    ArResolvedPath _ResolveForNewAsset(const std::string& assetPath) const override
    {
        record("ResolveForNewAsset " + assetPath);
        return ArResolvedPath("downstream-new:/" + assetPath);
    }

    void _BindContext(const ArResolverContext& context, VtValue* bindingData) override
    {
        const auto* object = context.Get<OvsTestRecordingContext>();
        record("BindContext " + (object ? object->tag : std::string("<none>")));
        *bindingData = VtValue(std::string("binding-data"));
    }

    void _UnbindContext(const ArResolverContext& context, VtValue* bindingData) override
    {
        record("UnbindContext " +
            (bindingData->IsHolding<std::string>() ? bindingData->UncheckedGet<std::string>() : std::string("<none>")));
    }

    ArResolverContext _CreateDefaultContext() const override
    {
        record("CreateDefaultContext");
        return ArResolverContext(OvsTestRecordingContext{ "default" });
    }

    ArResolverContext _CreateDefaultContextForAsset(const std::string& assetPath) const override
    {
        record("CreateDefaultContextForAsset " + assetPath);
        return ArResolverContext(OvsTestRecordingContext{ "for-asset:" + assetPath });
    }

    ArResolverContext _CreateContextFromString(const std::string& contextStr) const override
    {
        record("CreateContextFromString " + contextStr);
        return ArResolverContext(OvsTestRecordingContext{ "from-string:" + contextStr });
    }

    void _RefreshContext(const ArResolverContext& context) override
    {
        const auto* object = context.Get<OvsTestRecordingContext>();
        record("RefreshContext " + (object ? object->tag : std::string("<none>")));
    }

    ArResolverContext _GetCurrentContext() const override
    {
        record("GetCurrentContext");
        return ArResolverContext(OvsTestRecordingContext{ "current" });
    }

    bool _IsContextDependentPath(const std::string& assetPath) const override
    {
        record("IsContextDependentPath " + assetPath);
        return true;
    }

    std::string _GetExtension(const std::string& assetPath) const override
    {
        record("GetExtension " + assetPath);
        return "downstream-ext";
    }

    ArAssetInfo _GetAssetInfo(const std::string& assetPath, const ArResolvedPath& resolvedPath) const override
    {
        record("GetAssetInfo " + assetPath + " " + resolvedPath.GetPathString());
        ArAssetInfo info;
        info.version = "downstream-version";
        return info;
    }

    ArTimestamp _GetModificationTimestamp(
        const std::string& assetPath,
        const ArResolvedPath& resolvedPath) const override
    {
        record("GetModificationTimestamp " + assetPath + " " + resolvedPath.GetPathString());
        return ArTimestamp(42.0);
    }

    std::shared_ptr<ArAsset> _OpenAsset(const ArResolvedPath& resolvedPath) const override
    {
        record("OpenAsset " + resolvedPath.GetPathString());
        return nullptr;
    }

    bool _CanWriteAssetToPath(const ArResolvedPath& resolvedPath, std::string* whyNot) const override
    {
        record("CanWriteAssetToPath " + resolvedPath.GetPathString());
        if (whyNot != nullptr)
        {
            *whyNot = "downstream refuses";
        }
        return false;
    }

    std::shared_ptr<ArWritableAsset> _OpenAssetForWrite(
        const ArResolvedPath& resolvedPath,
        WriteMode /* writeMode */) const override
    {
        record("OpenAssetForWrite " + resolvedPath.GetPathString());
        return nullptr;
    }

    // Records the scope data it is handed: "<new>" for a new scope, else the
    // data it stored when that scope began.
    void _BeginCacheScope(VtValue* cacheScopeData) override
    {
        if (cacheScopeData->IsHolding<std::string>())
        {
            record("BeginCacheScope " + cacheScopeData->UncheckedGet<std::string>());
            return;
        }
        record("BeginCacheScope <new>");
        *cacheScopeData = VtValue(std::string("downstream-scope"));
    }

    void _EndCacheScope(VtValue* cacheScopeData) override
    {
        record("EndCacheScope " +
            (cacheScopeData->IsHolding<std::string>() ? cacheScopeData->UncheckedGet<std::string>()
                                                       : std::string("<none>")));
    }

    bool _IsRepositoryPath(const std::string& path) const override
    {
        record("IsRepositoryPath " + path);
        return true;
    }
};

// Declares no scoped caches in its plugInfo.
class OvsTestRecordingDownstream final : public OvsTestRecordingDownstreamBase
{
};

// Declares `implementsScopedCaches: true` in its plugInfo.
class OvsTestRecordingScopedDownstream final : public OvsTestRecordingDownstreamBase
{
};

AR_DEFINE_RESOLVER(OvsTestRecordingDownstream, ArResolver);
AR_DEFINE_RESOLVER(OvsTestRecordingScopedDownstream, ArResolver);

namespace
{

// A plugInfo.json for the fake downstream types, which live in this
// executable: an empty LibraryPath makes the plugin load without a library,
// as OpenUSD's own monolithic plugins do.
void writeRecordingDownstreamPlugInfo(const std::filesystem::path& directory)
{
    std::filesystem::create_directories(directory);
    writeFile(directory / "plugInfo.json",
        "{\n"
        "  \"Plugins\": [\n"
        "    {\n"
        "      \"Info\": { \"Types\": {\n"
        "        \"OvsTestRecordingDownstream\": {\n"
        "          \"bases\": [ \"ArResolver\" ], \"implementsContexts\": true },\n"
        "        \"OvsTestRecordingScopedDownstream\": {\n"
        "          \"bases\": [ \"ArResolver\" ], \"implementsContexts\": true,\n"
        "          \"implementsScopedCaches\": true }\n"
        "      } },\n"
        "      \"LibraryPath\": \"\",\n"
        "      \"Name\": \"ovs test recording downstream\",\n"
        "      \"ResourcePath\": \".\",\n"
        "      \"Root\": \".\",\n"
        "      \"Type\": \"library\"\n"
        "    }\n"
        "  ]\n"
        "}\n");
}

// The fake bridge's objects, with a live route only for identifiers under
// `root`: per-identifier route ownership, as ovstorage's `root_info_for`
// decides it.
class HostRoutedBridge final : public ovsr::StorageBridge
{
public:
    HostRoutedBridge(std::shared_ptr<ovsr::test_support::ObjectMap> objects, std::string root)
        : m_inner(std::move(objects)),
          m_root(std::move(root))
    {
    }

    ovsr::StorageCapabilities capabilities() const override { return m_inner.capabilities(); }
    bool routesIdentifier(std::string_view identifier) const override
    {
        return identifier.substr(0, m_root.size()) == m_root;
    }
    ovsr::StorageStatResult stat(std::string_view identifier) override { return m_inner.stat(identifier); }
    ovsr::StorageReadResult read(const ovsr::StorageReadRequest& request) override { return m_inner.read(request); }
    ovsr::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        return m_inner.materialize(identifier);
    }
    ovsr::StorageWriteResult write(const ovsr::StorageWriteRequest& request) override
    {
        return m_inner.write(request);
    }

private:
    ovsr::test_support::FakeStorageBridge m_inner;
    std::string m_root;
};

// Runs a callback the first time the primary type asks whether it routes an
// identifier, which it does while classifying a call, after taking its
// serving-storage snapshot and before delegating to the routed engine.
class SwappingBridge final : public ovsr::StorageBridge
{
public:
    SwappingBridge(std::shared_ptr<ovsr::test_support::ObjectMap> objects, bool canWrite)
        : m_inner(std::move(objects))
    {
        m_inner.setCanWrite(canWrite);
    }

    // Arms the callback; it fires once, on the next routing question.
    static void arm(std::function<void()> callback) { onRoute() = std::move(callback); }
    // Arms a callback that fires once, on the next write-capability question:
    // the routed engine asks it inside a delegated write check, the primary type
    // never does.
    static void armWriteCheck(std::function<void()> callback) { onWriteCheck() = std::move(callback); }

    ovsr::StorageCapabilities capabilities() const override { return m_inner.capabilities(); }
    bool routesIdentifier(std::string_view identifier) const override
    {
        if (auto callback = std::exchange(onRoute(), nullptr))
        {
            callback();
        }
        return m_inner.routesIdentifier(identifier);
    }
    bool canWriteRoute(std::string_view identifier) const override
    {
        if (auto callback = std::exchange(onWriteCheck(), nullptr))
        {
            callback();
        }
        return m_inner.canWriteRoute(identifier);
    }
    ovsr::StorageStatResult stat(std::string_view identifier) override { return m_inner.stat(identifier); }
    ovsr::StorageReadResult read(const ovsr::StorageReadRequest& request) override { return m_inner.read(request); }
    ovsr::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        return m_inner.materialize(identifier);
    }
    ovsr::StorageWriteResult write(const ovsr::StorageWriteRequest& request) override
    {
        return m_inner.write(request);
    }

private:
    static std::function<void()>& onRoute()
    {
        static thread_local std::function<void()> callback;
        return callback;
    }
    static std::function<void()>& onWriteCheck()
    {
        static thread_local std::function<void()> callback;
        return callback;
    }

    ovsr::test_support::FakeStorageBridge m_inner;
};

bool isPrimaryType(const ArResolver& resolver)
{
    return TfType::Find(resolver) == TfType::FindByName(kPrimaryTypeName);
}

void localScenario(const std::filesystem::path& scratch)
{
    ArSetPreferredResolver(kPrimaryTypeName);
    ArResolver& resolver = ArGetResolver();
    require(isPrimaryType(ArGetUnderlyingResolver()),
        "ArSetPreferredResolver before the first ArGetResolver() makes the chained type OpenUSD's primary resolver");
    const std::unique_ptr<ArResolver> stock = ArCreateResolver(TfType::Find<ArDefaultResolver>());

    const auto rootPath = scratch / "root.usda";
    const auto subPath = scratch / "sub.usda";
    writeFile(rootPath, "#usda 1.0\n(\n    subLayers = [@./sub.usda@]\n)\n\ndef \"Root\"\n{\n}\n");
    writeFile(subPath, "#usda 1.0\n\ndef \"Sub\"\n{\n}\n");
    const std::string root = rootPath.string();
    const ArResolvedPath rootAnchor(root);

    // Identifiers.
    require(resolver.CreateIdentifier(root) == stock->CreateIdentifier(root),
        "an absolute local identifier matches ArDefaultResolver's");
    require(resolver.CreateIdentifier("./sub.usda", rootAnchor) == stock->CreateIdentifier("./sub.usda", rootAnchor),
        "a relative identifier anchored to a local layer matches ArDefaultResolver's");
    require(resolver.CreateIdentifier("sub.usda", rootAnchor) == stock->CreateIdentifier("sub.usda", rootAnchor),
        "a search-path identifier anchored to a local layer matches ArDefaultResolver's");
    require(resolver.CreateIdentifierForNewAsset("new.usda", rootAnchor) ==
            stock->CreateIdentifierForNewAsset("new.usda", rootAnchor),
        "a new-asset identifier anchored to a local layer matches ArDefaultResolver's");

    // Resolution and metadata.
    const ArResolvedPath resolved = resolver.Resolve(root);
    require(resolved && resolved == stock->Resolve(root), "a local path resolves to ArDefaultResolver's resolved path");
    const std::string missing = (scratch / "missing.usda").string();
    require(!resolver.Resolve(missing) && !stock->Resolve(missing), "a missing local path resolves empty, as stock");
    const std::string newPath = (scratch / "new.usda").string();
    require(resolver.ResolveForNewAsset(newPath) == stock->ResolveForNewAsset(newPath),
        "a new local asset resolves as with ArDefaultResolver");
    require(resolver.GetExtension(root) == stock->GetExtension(root), "the extension matches ArDefaultResolver's");
    require(resolver.IsContextDependentPath("sub.usda") == stock->IsContextDependentPath("sub.usda") &&
            resolver.IsContextDependentPath(root) == stock->IsContextDependentPath(root),
        "context dependence matches ArDefaultResolver's");
    const ArTimestamp timestamp = resolver.GetModificationTimestamp(root, resolved);
    require(timestamp.IsValid() && timestamp == stock->GetModificationTimestamp(root, resolved),
        "the modification timestamp matches ArDefaultResolver's");
    require(resolver.GetAssetInfo(root, resolved) == stock->GetAssetInfo(root, resolved),
        "the asset info matches ArDefaultResolver's");
    std::string whyNot;
    require(resolver.CanWriteAssetToPath(resolved, &whyNot) == stock->CanWriteAssetToPath(resolved, nullptr),
        "the write check matches ArDefaultResolver's");
    const ArResolverContext context = resolver.CreateDefaultContextForAsset(root);
    const ArResolverContext stockContext = stock->CreateDefaultContextForAsset(root);
    const auto* defaultContext = context.Get<ArDefaultResolverContext>();
    const auto* stockDefaultContext = stockContext.Get<ArDefaultResolverContext>();
    require(defaultContext != nullptr && stockDefaultContext != nullptr && *defaultContext == *stockDefaultContext,
        "the default context for a local asset carries ArDefaultResolver's context object");

    // Reads: an ArFilesystemAsset, so .usdc can memory-map. Scoped so the
    // open file is closed before the save below: Windows cannot replace a
    // file that still has an open handle.
    {
        const auto asset = resolver.OpenAsset(resolved);
        require(std::dynamic_pointer_cast<ArFilesystemAsset>(asset) != nullptr,
            "a local path opens as an ArFilesystemAsset");
        if (asset)
        {
            require(readAssetText(asset, "local read") == readFile(rootPath),
                "the local asset's bytes are the file's");
            require(asset->GetFileUnsafe().first != nullptr, "the local asset exposes its file handle");
        }
    }

    // Writes: an ArFilesystemWritableAsset.
    {
        const ArResolvedPath target = resolver.ResolveForNewAsset(newPath);
        const auto writable = resolver.OpenAssetForWrite(target, ArResolver::WriteMode::Replace);
        require(std::dynamic_pointer_cast<ArFilesystemWritableAsset>(writable) != nullptr,
            "a local path opens for write as an ArFilesystemWritableAsset");
        if (writable)
        {
            const std::string text = "#usda 1.0\n# written\n";
            require(writable->Write(text.data(), text.size(), 0) == text.size() && writable->Close(),
                "the local writable asset writes and closes");
            require(readFile(newPath) == text, "the written bytes reach the local file");
        }
    }

    // A stage composes and saves.
    {
        const UsdStageRefPtr stage = UsdStage::Open(root);
        require(stage && stage->GetPrimAtPath(SdfPath("/Root")) && stage->GetPrimAtPath(SdfPath("/Sub")),
            "a local stage with a relative sublayer composes");
        if (stage)
        {
            std::vector<std::string> used;
            for (const SdfLayerHandle& layer : stage->GetUsedLayers())
            {
                if (!layer->IsAnonymous())
                {
                    used.push_back(layer->GetRealPath());
                }
            }
            std::sort(used.begin(), used.end());
            std::vector<std::string> expected{
                resolved.GetPathString(), stock->Resolve(subPath.string()).GetPathString() };
            std::sort(expected.begin(), expected.end());
            require(used == expected, "the local stage uses exactly its two layers, at ArDefaultResolver's paths");
            stage->DefinePrim(SdfPath("/Added"));
            const SdfLayerHandle layer = stage->GetRootLayer();
            require(layer->Save(), "the local root layer saves");
            std::string exported;
            layer->ExportToString(&exported);
            require(readFile(rootPath) == exported, "the saved file holds exactly the layer's content");
        }
    }

    // Stock Ar caches an ArDefaultResolver primary's resolves per scope. The
    // chained type keeps that: within a scope, a file removed after its
    // first resolve still resolves; after the scope, it does not.
    {
        const auto cachedPath = scratch / "cached.usda";
        writeFile(cachedPath, "#usda 1.0\n");
        const std::string cached = cachedPath.string();
        {
            ArResolverScopedCache scope;
            const ArResolvedPath first = resolver.Resolve(cached);
            std::filesystem::remove(cachedPath);
            require(first && resolver.Resolve(cached) == first,
                "within a cache scope a repeated local resolve reaches the default downstream once");
        }
        require(!resolver.Resolve(cached), "after the cache scope the removed file no longer resolves");
    }
}

void notSelectedScenario(const std::filesystem::path& scratch)
{
    ArSetPreferredResolver("ArDefaultResolver");
    ArResolver& resolver = ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::Find<ArDefaultResolver>(),
        "ArSetPreferredResolver(\"ArDefaultResolver\") keeps stock Ar as the primary resolver");

    const auto localPath = scratch / "local.usda";
    writeFile(localPath, "#usda 1.0\n# local\n");
    const ArResolvedPath local = resolver.Resolve(localPath.string());
    require(local.GetPathString() == localPath.string(), "a local path resolves through stock Ar");
    const auto localAsset = resolver.OpenAsset(local);
    require(std::dynamic_pointer_cast<ArFilesystemAsset>(localAsset) != nullptr &&
            readAssetText(localAsset, "local read") == "#usda 1.0\n# local\n",
        "a local path opens through stock Ar");

    const std::string scheme = ovsr::defaultResolverOptions().remoteUriSchemes.front();
    const std::string remote = scheme + "://example.com/root.usda";
    auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
    (*objects)[remote] = ovsr::test_support::bytes("#usda 1.0\n# remote\n");
    const auto created = ovsr::test_support::makeStorageCapturingBridge(objects);
    require(created.ok(), "the fake-bridge storage is created");
    if (!created.ok())
    {
        return;
    }

    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(created.result.storage, "not-selected"));
    const std::size_t materializedBefore = created.bridge->materializeCallCount();
    const std::size_t statsBefore = created.bridge->statCallCount();
    require(!resolver.Resolve(remote), "stock Ar cannot resolve the remote object in the bound storage");
    require(!resolver.OpenAsset(ArResolvedPath(remote)), "stock Ar cannot open the remote object by its resolved path");
    require(created.bridge->materializeCallCount() == materializedBefore, "the remote open never materializes the object");
    require(created.bridge->statCallCount() == statsBefore, "the remote lookup never stats the object");

    const auto status = ovsr::verifyResolverDispatch();
    require(status.code == ovsr::StorageErrorCode::Unavailable, "dispatch verification reports ovstorage unavailable");
    require(status.message.find(ovsr::kPrimaryResolverTypeName) != std::string::npos &&
            status.message.find("ArDefaultResolver") != std::string::npos &&
            status.message.find("ArSetPreferredResolver") != std::string::npos,
        "dispatch verification names both resolvers and tells the host how to select the primary: " + status.message);
}

// The forwarding scenarios' storage: a fake bridge holding one remote layer,
// writable, with a trace sink counting the routed engine's resolve events.
struct ForwardingFixture
{
    std::string scheme;
    std::string remote;
    std::string remoteNew;
    std::shared_ptr<ovsr::test_support::ObjectMap> objects;
    ovsr::test_support::FakeStorageBridge* bridge = nullptr;
    std::shared_ptr<ovsr::ResolverStorage> storage;
    std::function<std::size_t()> remoteResolveCount;
    // `create_identifier.begin` events this storage has traced: nonzero only
    // when the routed engine, serving through this storage, made the join.
    std::function<std::size_t()> createIdentifierCount;

    bool ok() const { return storage != nullptr && bridge != nullptr; }
};

ForwardingFixture makeForwardingFixture()
{
    ForwardingFixture fixture;
    fixture.scheme = ovsr::defaultResolverOptions().remoteUriSchemes.front();
    fixture.remote = fixture.scheme + "://example.com/root.usda";
    fixture.remoteNew = fixture.scheme + "://example.com/new.usda";
    fixture.objects = std::make_shared<ovsr::test_support::ObjectMap>();
    (*fixture.objects)[fixture.remote] = ovsr::test_support::bytes("#usda 1.0\n# remote\n");
    auto traceMutex = std::make_shared<std::mutex>();
    auto remoteResolves = std::make_shared<std::size_t>(0);
    auto createIdentifiers = std::make_shared<std::size_t>(0);
    auto options = ovsr::defaultResolverOptions();
    ovsr::test_support::FakeStorageBridge** bridge = &fixture.bridge;
    options.storageBridgeFactory = [objects = fixture.objects, bridge]() {
        auto created = std::make_unique<ovsr::test_support::FakeStorageBridge>(objects);
        created->setCanWrite(true);
        *bridge = created.get();
        return created;
    };
    options.traceSink = [traceMutex, remoteResolves, createIdentifiers,
                            remote = fixture.remote](const ovsr::ResolverTraceEvent& event) {
        std::lock_guard<std::mutex> lock(*traceMutex);
        if (event.operation == "resolve.begin" && event.identifier == remote)
        {
            ++*remoteResolves;
        }
        if (event.operation == "create_identifier.begin")
        {
            ++*createIdentifiers;
        }
    };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage && fixture.bridge != nullptr, "the fake-bridge storage is created");
    if (created.ok())
    {
        fixture.storage = created.storage;
    }
    fixture.remoteResolveCount = [traceMutex, remoteResolves]() {
        std::lock_guard<std::mutex> lock(*traceMutex);
        return *remoteResolves;
    };
    fixture.createIdentifierCount = [traceMutex, createIdentifiers]() {
        std::lock_guard<std::mutex> lock(*traceMutex);
        return *createIdentifiers;
    };
    return fixture;
}

void forwardingScenario()
{
    const TfType recordingType = TfType::FindByName("OvsTestRecordingDownstream");
    require(!recordingType.IsUnknown(), "the fake downstream type is registered");

    const ForwardingFixture fixture = makeForwardingFixture();
    if (!fixture.ok())
    {
        return;
    }
    const std::string& scheme = fixture.scheme;
    const std::string& remote = fixture.remote;
    const std::string& remoteNew = fixture.remoteNew;
    const auto& objects = fixture.objects;
    ovsr::test_support::FakeStorageBridge* const bridge = fixture.bridge;
    const std::shared_ptr<ovsr::ResolverStorage>& storage = fixture.storage;
    const auto& remoteResolveCount = fixture.remoteResolveCount;
    // The process default supplies our part of a created context. It also
    // serves unbound reads and writes; the unrouted identifiers below are
    // forwarded either way, and the no-default case is exercised explicitly.
    ovsr::setDefaultResolverStorage(storage);

    // The host API chooses the downstream, before OpenUSD constructs the
    // primary type.
    const ovsr::StorageStatus chosen = ovsr::setPrimaryDownstreamResolver(recordingType);
    require(chosen.ok(), "the host API chooses the recording downstream by TfType: " + chosen.message);
    ArSetPreferredResolver(kPrimaryTypeName);
    ArResolver& resolver = ArGetResolver();
    ArResolver& primary = ArGetUnderlyingResolver();
    require(isPrimaryType(primary), "the chained type is OpenUSD's primary resolver");
    takeCalls();

    // Every forwarded call, through Ar's dispatch, for an unrouted identifier.
    const std::string unrouted = "unrouted/asset.usda";
    const ArResolvedPath unroutedResolved("downstream:/" + unrouted);
    require(resolver.CreateIdentifier(unrouted) == "downstream-id:" + unrouted,
        "CreateIdentifier returns the downstream's identifier");
    require(resolver.CreateIdentifierForNewAsset(unrouted) == "downstream-new-id:" + unrouted,
        "CreateIdentifierForNewAsset returns the downstream's identifier");
    require(resolver.Resolve(unrouted) == unroutedResolved, "Resolve returns the downstream's resolved path");
    require(resolver.ResolveForNewAsset(unrouted).GetPathString() == "downstream-new:/" + unrouted,
        "ResolveForNewAsset returns the downstream's resolved path");
    require(resolver.GetExtension(unrouted) == "downstream-ext", "GetExtension returns the downstream's extension");
    require(resolver.IsContextDependentPath(unrouted), "IsContextDependentPath returns the downstream's answer");
    require(resolver.IsRepositoryPath(unrouted), "IsRepositoryPath returns the downstream's answer");
    require(resolver.GetAssetInfo(unrouted, unroutedResolved).version == "downstream-version",
        "GetAssetInfo returns the downstream's asset info");
    require(resolver.GetModificationTimestamp(unrouted, unroutedResolved) == ArTimestamp(42.0),
        "GetModificationTimestamp returns the downstream's timestamp");
    require(!resolver.OpenAsset(unroutedResolved), "OpenAsset returns the downstream's asset");
    std::string whyNot;
    require(!resolver.CanWriteAssetToPath(unroutedResolved, &whyNot) && whyNot == "downstream refuses",
        "CanWriteAssetToPath returns the downstream's answer and reason");
    require(!resolver.OpenAssetForWrite(unroutedResolved, ArResolver::WriteMode::Replace),
        "OpenAssetForWrite returns the downstream's writable asset");

    const auto hasBoth = [&storage](const ArResolverContext& context, const std::string& tag) {
        const auto* ours = context.Get<ovsr::OpenUsdResolverContext>();
        const auto* downstream = context.Get<OvsTestRecordingContext>();
        return ours != nullptr && ours->storage() == storage && downstream != nullptr && downstream->tag == tag;
    };
    require(hasBoth(resolver.CreateDefaultContext(), "default"),
        "CreateDefaultContext merges ours with the downstream's");
    require(hasBoth(resolver.CreateDefaultContextForAsset(unrouted), "for-asset:" + unrouted),
        "CreateDefaultContextForAsset merges ours with the downstream's for the same asset path");
    require(hasBoth(resolver.CreateContextFromString("search-paths"), "from-string:search-paths"),
        "CreateContextFromString merges ours with the downstream's from the same string");
    resolver.RefreshContext(ArResolverContext(OvsTestRecordingContext{ "refresh" }));
    const ArResolverContext current = resolver.GetCurrentContext();
    const auto* currentObject = current.Get<OvsTestRecordingContext>();
    require(currentObject != nullptr && currentObject->tag == "current",
        "GetCurrentContext includes the downstream's current context");
    {
        ArResolverContextBinder binder(ArResolverContext(OvsTestRecordingContext{ "bound" }));
    }

    const auto forwarded = takeCalls();
    for (const std::string& call : {
             "CreateIdentifier " + unrouted + " @",
             "CreateIdentifierForNewAsset " + unrouted + " @",
             "Resolve " + unrouted,
             "ResolveForNewAsset " + unrouted,
             "GetExtension " + unrouted,
             "IsContextDependentPath " + unrouted,
             "IsRepositoryPath " + unrouted,
             "GetAssetInfo " + unrouted + " " + unroutedResolved.GetPathString(),
             "GetModificationTimestamp " + unrouted + " " + unroutedResolved.GetPathString(),
             "OpenAsset " + unroutedResolved.GetPathString(),
             "CanWriteAssetToPath " + unroutedResolved.GetPathString(),
             "OpenAssetForWrite " + unroutedResolved.GetPathString(),
             std::string("CreateDefaultContext"),
             "CreateDefaultContextForAsset " + unrouted,
             std::string("CreateContextFromString search-paths"),
             std::string("RefreshContext refresh"),
             std::string("GetCurrentContext"),
             std::string("BindContext bound"),
             std::string("UnbindContext binding-data"),
         })
    {
        require(countCalls(forwarded, call) >= 1, "the downstream receives `" + call + "`");
    }

    // The primary serves a routed remote identifier through its routed engine.
    {
        ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(storage, "routed"));
        takeCalls();
        const std::size_t materializedBefore = bridge->materializeCallCount();
        const std::size_t statsBefore = bridge->statCallCount();
        const std::size_t resolvesBefore = remoteResolveCount();
        const ArResolvedPath routed(remote);
        require(primary.CreateIdentifier(remote) == remote, "the routed engine preserves the remote identifier");
        require(primary.CreateIdentifierForNewAsset(remoteNew) == remoteNew,
            "the routed engine preserves the remote new-asset identifier");
        require(primary.Resolve(remote) == routed, "a routed identifier resolves to itself");
        require(remoteResolveCount() == resolvesBefore + 1, "the routed resolve reaches the storage");
        require(primary.ResolveForNewAsset(remoteNew).GetPathString() == remoteNew,
            "a routed new asset resolves to itself");
        require(primary.GetExtension(remote) == "usda", "the routed engine returns the remote identifier's extension");
        require(!primary.IsContextDependentPath(remote), "a routed identifier is not context-dependent");
        require(!primary.IsRepositoryPath(remote), "a routed identifier is not a repository path");
        const auto asset = primary.OpenAsset(routed);
        require(asset && readAssetText(asset, "routed read") == "#usda 1.0\n# remote\n",
            "a routed identifier opens with the storage's bytes");
        require(bridge->materializeCallCount() == materializedBefore + 1, "the routed open reaches the bridge");
        primary.GetModificationTimestamp(remote, routed);
        const ArAssetInfo info = primary.GetAssetInfo(remote, routed);
        require(bridge->statCallCount() >= statsBefore + 2, "routed metadata calls reach the bridge");
        require(info.resolverInfo.IsHolding<VtDictionary>() &&
                info.resolverInfo.UncheckedGet<VtDictionary>().count("url") == 1,
            "routed asset info includes the URL");
        const ArResolvedPath routedNew(remoteNew);
        require(primary.CanWriteAssetToPath(routedNew, &whyNot), "a routed write check is the storage's");
        const auto writable = primary.OpenAssetForWrite(routedNew, ArResolver::WriteMode::Replace);
        require(writable != nullptr, "a routed identifier opens for write through the storage");
        if (writable)
        {
            const std::string text = "#usda 1.0\n# written\n";
            require(writable->Write(text.data(), text.size(), 0) == text.size() && writable->Close(),
                "the routed write commits");
            require(objects->count(remoteNew) == 1, "the routed write reaches the bridge");
        }
        const auto calls = takeCalls();
        require(calls.empty(), "a routed remote identifier never reaches the downstream");
        for (const auto& call : calls)
        {
            std::cerr << "  unexpected downstream call: " << call << '\n';
        }
    }

    // With no serving storage (nothing bound, no default) the same identifier
    // is unrouted and forwarded, write side included. An unrouted `scheme://`
    // new-asset identifier stays absolute (D-0019 item 4); the other calls are
    // forwarded.
    {
        ovsr::setDefaultResolverStorage(nullptr);
        takeCalls();
        const std::string unboundNew = remoteNew + ".no-default";
        const ArResolvedPath routedNew(unboundNew);
        require(primary.Resolve(remote).GetPathString() == "downstream:/" + remote,
            "with no serving storage a remote identifier is forwarded");
        require(primary.CreateIdentifierForNewAsset(unboundNew) == unboundNew,
            "with no serving storage a new-asset identifier is unrouted and stays absolute");
        primary.ResolveForNewAsset(unboundNew);
        primary.CanWriteAssetToPath(routedNew, &whyNot);
        primary.OpenAssetForWrite(routedNew, ArResolver::WriteMode::Replace);
        const auto calls = takeCalls();
        require(countCalls(calls, "Resolve " + remote) == 1, "the downstream receives the unrouted remote resolve");
        require(countNamed(calls, "CreateIdentifierForNewAsset") == 0,
            "the absolute new-asset identifier never reaches the downstream");
        for (const std::string& call :
             { "ResolveForNewAsset " + unboundNew, "CanWriteAssetToPath " + unboundNew, "OpenAssetForWrite " + unboundNew })
        {
            require(countCalls(calls, call) == 1,
                "with no default and nothing bound, the downstream receives `" + call + "`");
        }
        require(objects->count(unboundNew) == 0, "with no default nothing is written to the storage");
        ovsr::setDefaultResolverStorage(storage);
    }

    // The process default serves unbound reads and writes: with nothing bound
    // a routed write is ours, like the read of the same identifier, and never
    // reaches the downstream. A bound storage still wins,
    // and one whose route is refused does not fall back to the default.
    {
        const ForwardingFixture other = makeForwardingFixture();
        const std::string unboundNew = remoteNew + ".unbound";
        const std::string boundNew = remoteNew + ".bound";
        const std::string refusedNew = remoteNew + ".refused";
        ovsr::setDefaultResolverStorage(storage);
        takeCalls();
        require(primary.Resolve(remote) == ArResolvedPath(remote),
            "with a default and nothing bound, a read is ours");
        // A relative new-asset path under a routed anchor is joined by the
        // routed engine through the serving storage. With no serving storage the
        // anchor is unrouted and, as a `scheme://` anchor, the primary type
        // joins it as a URL itself (D-0019), so the string is the same either
        // way. Which one joined it shows in the default's trace: a
        // `create_identifier` event only when the default served the call.
        const std::string relativeNew = scheme + "://example.com/unbound-relative.usda";
        const std::size_t joinEventsBefore = fixture.createIdentifierCount();
        require(primary.CreateIdentifierForNewAsset("unbound-relative.usda", ArResolvedPath(remote)) == relativeNew,
            "with a default a relative new-asset path under a routed anchor is joined by the default");
        require(fixture.createIdentifierCount() > joinEventsBefore,
            "with a default the routed engine joins through the default, which traces the join");
        require(countNamed(takeCalls(), "CreateIdentifierForNewAsset") == 0,
            "the joined new-asset identifier never reaches the downstream");
        require(primary.CreateIdentifierForNewAsset(unboundNew) == unboundNew,
            "with a default an absolute new-asset identifier is unchanged");
        require(primary.ResolveForNewAsset(unboundNew).GetPathString() == unboundNew,
            "with a default a new asset resolves through the default");
        require(primary.CanWriteAssetToPath(ArResolvedPath(unboundNew), &whyNot),
            "with a default the write check is the default's");
        const auto unboundAsset = primary.OpenAssetForWrite(ArResolvedPath(unboundNew), ArResolver::WriteMode::Replace);
        require(unboundAsset != nullptr, "with a default a routed identifier opens for write");
        if (unboundAsset)
        {
            const std::string text = "#usda 1.0\n# unbound write\n";
            require(unboundAsset->Write(text.data(), text.size(), 0) == text.size() && unboundAsset->Close(),
                "the unbound write commits");
        }
        require(objects->count(unboundNew) == 1 && other.objects->count(unboundNew) == 0,
            "the unbound write lands in the default's storage");
        {
            const auto calls = takeCalls();
            for (const char* name :
                 { "CreateIdentifierForNewAsset", "ResolveForNewAsset", "CanWriteAssetToPath", "OpenAssetForWrite" })
            {
                require(countNamed(calls, name) == 0,
                    std::string("with a default, `") + name + "` never reaches the downstream");
            }
        }

        // An explicit binding of another storage overrides the default.
        {
            ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(other.storage, "override"));
            require(primary.CanWriteAssetToPath(ArResolvedPath(boundNew), &whyNot),
                "a bound storage serves the write check");
            const auto boundAsset = primary.OpenAssetForWrite(ArResolvedPath(boundNew), ArResolver::WriteMode::Replace);
            require(boundAsset != nullptr, "a bound storage opens the identifier for write");
            if (boundAsset)
            {
                const std::string text = "#usda 1.0\n# bound write\n";
                require(boundAsset->Write(text.data(), text.size(), 0) == text.size() && boundAsset->Close(),
                    "the bound write commits");
            }
            require(other.objects->count(boundNew) == 1 && objects->count(boundNew) == 0,
                "a bound storage overrides the unbound-calls default for the write");
        }

        // A bound storage that cannot write refuses; it does not borrow the default's capability.
        {
            auto readOnlyOptions = ovsr::defaultResolverOptions();
            readOnlyOptions.storageBridgeFactory = [objects]() {
                return std::make_unique<ovsr::test_support::FakeStorageBridge>(objects);
            };
            auto readOnly = ovsr::createResolverStorage(std::move(readOnlyOptions));
            require(readOnly.ok() && readOnly.storage, "a read-only storage is created");
            ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(readOnly.storage, "read-only"));
            require(!primary.OpenAssetForWrite(ArResolvedPath(refusedNew), ArResolver::WriteMode::Replace)
                    && objects->count(refusedNew) == 0,
                "a bound read-only storage's refusal does not fall back to the default");
        }

        // With no default the default serves no unbound write and the
        // downstream receives the calls.
        ovsr::setDefaultResolverStorage(nullptr);
        takeCalls();
        primary.OpenAssetForWrite(ArResolvedPath(unboundNew + "2"), ArResolver::WriteMode::Replace);
        require(countCalls(takeCalls(), "OpenAssetForWrite " + unboundNew + "2") == 1
                && objects->count(unboundNew + "2") == 0,
            "with no default an unbound write is forwarded");
        // An unrouted `scheme://` anchor is joined as a URL by the primary
        // type itself and never forwarded (D-0019): the same identifier, but
        // not served through the default, so the default traces no join.
        {
            takeCalls();
            const std::size_t before = fixture.createIdentifierCount();
            require(primary.CreateIdentifierForNewAsset("unbound-relative.usda", ArResolvedPath(remote)) == relativeNew,
                "with no default a relative new-asset path under the anchor still joins to the same identifier");
            require(fixture.createIdentifierCount() == before,
                "with no default nothing serves the unbound new-asset join");
            require(countNamed(takeCalls(), "CreateIdentifierForNewAsset") == 0,
                "with no default that join is made by the primary type, not forwarded");
        }
        ovsr::setDefaultResolverStorage(storage);
    }

    // One storage serves a whole unbound call. Swap the process default
    // on this thread, while the primary asks the initial storage for its route.
    {
        struct Side
        {
            std::shared_ptr<ovsr::test_support::ObjectMap> objects = std::make_shared<ovsr::test_support::ObjectMap>();
            std::shared_ptr<std::atomic<int>> events = std::make_shared<std::atomic<int>>(0);
            std::shared_ptr<ovsr::ResolverStorage> storage;
        };
        const auto makeSide = [&](bool swapping, bool canWrite) {
            Side side;
            auto sideOptions = ovsr::defaultResolverOptions();
            sideOptions.storageBridgeFactory = [objects = side.objects, swapping, canWrite]()
                -> std::unique_ptr<ovsr::StorageBridge> {
                if (swapping)
                {
                    return std::make_unique<SwappingBridge>(objects, canWrite);
                }
                auto bridge = std::make_unique<ovsr::test_support::FakeStorageBridge>(objects);
                bridge->setCanWrite(canWrite);
                return bridge;
            };
            sideOptions.traceSink = [events = side.events](const ovsr::ResolverTraceEvent&) { ++*events; };
            auto created = ovsr::createResolverStorage(std::move(sideOptions));
            require(created.ok() && created.storage, "a race-test storage is created");
            side.storage = std::move(created.storage);
            return side;
        };
        const std::string raceNew = remoteNew + ".race";

        // `first` is the default when the call starts; `second` replaces it
        // mid-call. The delegated call must run on `first`.
        const auto swapDuring = [&](const Side& first, const Side& second, const std::function<void()>& call) {
            ovsr::setDefaultResolverStorage(first.storage);
            first.events->store(0);
            second.events->store(0);
            SwappingBridge::arm([&] {
                ovsr::setDefaultResolverStorage(second.storage);
            });
            call();
            require(ovsr::getDefaultResolverStorage() == second.storage, "the default was replaced during the call");
            ovsr::setDefaultResolverStorage(nullptr);
        };

        {
            const Side first = makeSide(true, false);
            const Side second = makeSide(false, false);
            const std::string url = "s3://bucket/snapshot.usda";
            const ArResolvedPath path(url);
            (*first.objects)[url] = ovsr::test_support::bytes("initial storage");
            (*second.objects)[url] = ovsr::test_support::bytes("replacement storage");
            swapDuring(first, second, [&] {
                const auto outer = resolver.OpenAsset(path);
                require(outer && readAssetText(outer, "in-flight S3 open") == "initial storage",
                    "the open materializes through the storage that classified it");
                const auto next = resolver.OpenAsset(path);
                require(next && readAssetText(next, "next S3 open") == "replacement storage",
                    "the next open uses the replacement storage");
            });
            const auto checkRead = [&](const std::function<void()>& call, const char* operation) {
                swapDuring(first, second, call);
                require(first.events->load() > 0 && second.events->load() == 0,
                    std::string(operation) + " uses the storage that classified the read");
            };
            checkRead([&] { resolver.CreateIdentifier("child.usda", path); }, "CreateIdentifier");
            checkRead([&] { resolver.Resolve(url); }, "Resolve");
            checkRead([&] { resolver.GetAssetInfo(url, path); }, "GetAssetInfo");
            checkRead([&] { resolver.GetModificationTimestamp(url, path); }, "GetModificationTimestamp");
        }
        {
            Side first = makeSide(true, true);
            Side second = makeSide(false, true);
            swapDuring(first, second, [&] {
                const auto asset = primary.OpenAssetForWrite(ArResolvedPath(raceNew), ArResolver::WriteMode::Replace);
                require(asset != nullptr, "the write opens although the default was replaced mid-call");
                if (asset)
                {
                    const std::string text = "#usda 1.0\n# race\n";
                    require(asset->Write(text.data(), text.size(), 0) == text.size() && asset->Close(),
                        "the write commits");
                }
            });
            require(first.objects->count(raceNew) == 1 && second.objects->count(raceNew) == 0,
                "a default replaced mid-call does not switch the write to the new default's storage");
        }
        {
            // The first storage can write and the replacement cannot: the
            // answer comes from the storage that classified the call.
            Side first = makeSide(true, true);
            Side second = makeSide(false, false);
            bool canWrite = false;
            swapDuring(first, second, [&] { canWrite = primary.CanWriteAssetToPath(ArResolvedPath(raceNew), &whyNot); });
            require(canWrite, "the write check is the classifying storage's, not the replacement's");
        }
        {
            Side first = makeSide(true, true);
            Side second = makeSide(false, true);
            swapDuring(first, second, [&] {
                require(primary.ResolveForNewAsset(raceNew).GetPathString() == raceNew,
                    "the new asset resolves through the classifying storage");
            });
            require(first.events->load() > 0 && second.events->load() == 0,
                "a default replaced mid-call does not switch new-asset resolution to the new default");
        }
        {
            Side first = makeSide(true, true);
            Side second = makeSide(false, true);
            swapDuring(first, second, [&] {
                require(primary.CreateIdentifierForNewAsset("race-relative.usda", ArResolvedPath(remote))
                        == scheme + "://example.com/race-relative.usda",
                    "the relative new asset is joined through the classifying storage");
            });
            require(first.events->load() > 0 && second.events->load() == 0,
                "a default replaced mid-call does not switch new-asset identifier creation to the new default");
        }

        // The pin serves only the call the primary type delegates. An
        // independent write started on the same thread, through Ar's
        // dispatcher, is classified by the primary using the current default,
        // here one whose bridge cannot write, so the nested write is refused
        // while the outer write still runs on its snapshot.
        const auto nestedWrite = [&](const std::string& identifier) {
            return resolver.OpenAssetForWrite(ArResolvedPath(identifier), ArResolver::WriteMode::Replace);
        };
        {
            // Reentrant while the primary type classifies.
            Side first = makeSide(true, true);
            Side readsOnly = makeSide(false, false);
            const std::string nestedNew = remoteNew + ".nested-classify";
            ovsr::setDefaultResolverStorage(first.storage);
            std::shared_ptr<ArWritableAsset> nested;
            bool nestedRan = false;
            SwappingBridge::arm([&] {
                ovsr::setDefaultResolverStorage(readsOnly.storage);
                nested = nestedWrite(nestedNew);
                nestedRan = true;
            });
            const auto outer = primary.OpenAssetForWrite(ArResolvedPath(raceNew + ".outer1"), ArResolver::WriteMode::Replace);
            require(nestedRan, "the reentrant write ran while the primary type classified");
            require(nested == nullptr, "a reentrant URI write during classification reads the current read-only default");
            require(outer != nullptr, "the outer write still opens on its snapshot");
            ovsr::setDefaultResolverStorage(nullptr);
        }
        {
            // Reentrant from inside the routed engine.
            Side first = makeSide(true, true);
            Side readsOnly = makeSide(false, false);
            const std::string nestedNew = remoteNew + ".nested-delegated";
            ovsr::setDefaultResolverStorage(first.storage);
            std::shared_ptr<ArWritableAsset> nested;
            bool nestedRan = false;
            SwappingBridge::armWriteCheck([&] {
                ovsr::setDefaultResolverStorage(readsOnly.storage);
                nested = nestedWrite(nestedNew);
                nestedRan = true;
            });
            const bool outerCanWrite = primary.CanWriteAssetToPath(ArResolvedPath(raceNew + ".outer2"), &whyNot);
            require(nestedRan, "the reentrant write ran inside the delegated write check");
            require(nested == nullptr, "a reentrant URI write inside the delegated call reads the current read-only default");
            require(outerCanWrite, "the outer write check still answers from its snapshot");
            ovsr::setDefaultResolverStorage(nullptr);
        }
        {
            // The routed engine takes the pin for the outer call even though the
            // bound context decides the outer call, so a nested write with an
            // empty context bound reads the current default (read-only here)
            // instead of the outer call's storage.
            Side first = makeSide(true, true);
            Side readsOnly = makeSide(false, false);
            const std::string nestedNew = remoteNew + ".nested-bound";
            ovsr::setDefaultResolverStorage(readsOnly.storage);
            {
                ArResolverContextBinder empty{ ArResolverContext() };
                require(nestedWrite(nestedNew + ".control") == nullptr,
                    "control: with an empty context bound and a read-only default, a URI write is refused");
            }
            std::shared_ptr<ArWritableAsset> nested;
            bool nestedRan = false;
            SwappingBridge::armWriteCheck([&] {
                ArResolverContextBinder empty{ ArResolverContext() };
                nested = nestedWrite(nestedNew);
                nestedRan = true;
            });
            bool outerCanWrite = false;
            {
                ArResolverContextBinder bound(ovsr::makeOpenUsdResolverContext(first.storage, "bound-outer"));
                outerCanWrite = primary.CanWriteAssetToPath(ArResolvedPath(raceNew + ".outer3"), &whyNot);
            }
            require(nestedRan, "the reentrant write ran inside the bound delegated write check");
            require(nested == nullptr,
                "a reentrant unbound URI write inside a bound delegated call reads the current default, not the outer storage");
            require(first.objects->count(nestedNew) == 0, "the reentrant write never reaches the outer call's storage");
            require(outerCanWrite, "the bound outer write check answers from its bound storage");
            ovsr::setDefaultResolverStorage(nullptr);
        }
        ovsr::setDefaultResolverStorage(storage);
    }

    // A bound storage whose scheme is enabled but whose bridge routes
    // nothing (the default, unavailable bridge) does not claim the
    // identifier: identifier creation keeps it absolute and every other
    // call is forwarded.
    {
        auto unroutedStorage = ovsr::createResolverStorage(ovsr::defaultResolverOptions());
        require(unroutedStorage.ok() && unroutedStorage.storage &&
                unroutedStorage.storage->supportsRemoteIdentifier(remote),
            "a storage with the scheme enabled and no routes is created");
        ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(unroutedStorage.storage, "no-routes"));
        takeCalls();
        const ArResolvedPath forwardedPath("downstream:/" + remote);
        require(primary.Resolve(remote) == forwardedPath,
            "with an enabled scheme and no route a remote identifier is forwarded");
        require(primary.CreateIdentifier(remote) == remote,
            "with no route, identifier creation keeps a scheme:// identifier absolute");
        require(!primary.OpenAsset(ArResolvedPath(remote)), "with no route, opening is forwarded");
        require(!primary.CanWriteAssetToPath(ArResolvedPath(remote), &whyNot) && whyNot == "downstream refuses",
            "with no route, the write check is forwarded");
        const auto calls = takeCalls();
        for (const std::string& call : { "Resolve " + remote, "OpenAsset " + remote, "CanWriteAssetToPath " + remote })
        {
            require(countCalls(calls, call) == 1, "with no route the downstream receives `" + call + "`");
        }
        require(countNamed(calls, "CreateIdentifier") == 0,
            "with no route, identifier creation never reaches the downstream");
    }

    // Route ownership is per identifier: under one bound storage, an
    // identifier its bridge routes is ours and one it does not is forwarded.
    {
        auto hostOptions = ovsr::defaultResolverOptions();
        const std::string routedRoot = scheme + "://example.com/";
        hostOptions.storageBridgeFactory = [objects, routedRoot]() {
            return std::make_unique<HostRoutedBridge>(objects, routedRoot);
        };
        auto hostStorage = ovsr::createResolverStorage(std::move(hostOptions));
        require(hostStorage.ok() && hostStorage.storage, "a storage routing one host is created");
        ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(hostStorage.storage, "one-host"));
        takeCalls();
        const std::string elsewhere = scheme + "://elsewhere.example/root.usda";
        require(primary.Resolve(remote) == ArResolvedPath(remote), "an identifier under the routed host is ours");
        require(primary.Resolve(elsewhere).GetPathString() == "downstream:/" + elsewhere,
            "an identifier under a host no route claims is forwarded");
        const auto calls = takeCalls();
        require(countCalls(calls, "Resolve " + remote) == 0 && countCalls(calls, "Resolve " + elsewhere) == 1,
            "only the identifier no route claims reaches the downstream");
    }

    // A downstream without scoped caches never receives cache scopes, and
    // within one scope, nested scopes sharing it included, a repeated resolve
    // reaches it once.
    {
        ArResolverScopedCache scope;
        resolver.Resolve(unrouted);
        resolver.Resolve(unrouted);
        {
            ArResolverScopedCache nested(&scope);
            resolver.Resolve(unrouted);
        }
    }
    {
        const auto calls = takeCalls();
        require(countCalls(calls, "Resolve " + unrouted) == 1,
            "within one cache scope a repeated forwarded resolve reaches the downstream once");
        require(countNamed(calls, "BeginCacheScope") == 0 && countNamed(calls, "EndCacheScope") == 0,
            "a downstream that does not declare scoped caches never receives cache scopes");
    }
    {
        ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(storage, "routed-scope"));
        const std::size_t resolvesBefore = remoteResolveCount();
        const std::size_t routesBefore = bridge->routesIdentifierCallCount();
        {
            ArResolverScopedCache scope;
            const ArResolvedPath first = primary.Resolve(remote);
            const std::size_t routesAfterFirst = bridge->routesIdentifierCallCount();
            require(routesAfterFirst > routesBefore, "the first routed resolve queries the bridge route");
            const ArResolvedPath second = primary.Resolve(remote);
            require(second == first && second == ArResolvedPath(remote),
                "the repeated routed resolve returns the same remote path");
            require(bridge->routesIdentifierCallCount() == routesAfterFirst,
                "the repeated routed resolve makes zero bridge route queries in the same scope");
        }
        require(remoteResolveCount() == resolvesBefore + 1,
            "within one cache scope a repeated routed resolve reaches the storage once");
        const std::size_t routesAfterScope = bridge->routesIdentifierCallCount();
        primary.Resolve(remote);
        require(bridge->routesIdentifierCallCount() > routesAfterScope,
            "resolving after the scope ends queries the bridge route again");
        require(remoteResolveCount() == resolvesBefore + 2, "outside a cache scope a routed resolve is not cached");
    }

    ovsr::setDefaultResolverStorage(nullptr);
}

// A downstream that declares scoped caches receives every scope, with its
// scope data kept, and its own cache decides its resolves.
void forwardingScopedScenario()
{
    const ForwardingFixture fixture = makeForwardingFixture();
    if (!fixture.ok())
    {
        return;
    }
    const std::string& remote = fixture.remote;
    const std::shared_ptr<ovsr::ResolverStorage>& storage = fixture.storage;
    const auto& remoteResolveCount = fixture.remoteResolveCount;

    const ovsr::StorageStatus chosen = ovsr::setPrimaryDownstreamResolver("OvsTestRecordingScopedDownstream");
    require(chosen.ok(), "the host API chooses the scoped recording downstream by name: " + chosen.message);
    ArSetPreferredResolver(kPrimaryTypeName);
    ArGetResolver();
    ArResolver& primary = ArGetUnderlyingResolver();
    require(isPrimaryType(primary), "the chained type is OpenUSD's primary resolver");

    const std::string unrouted = "unrouted/asset.usda";
    takeCalls();
    VtValue scopeData;
    {
        ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(storage, "scoped-routed"));
        const std::size_t resolvesBefore = remoteResolveCount();
        primary.BeginCacheScope(&scopeData);
        require(primary.Resolve(remote) == ArResolvedPath(remote), "the bound storage resolves the routed path");
        primary.Resolve(remote);
        require(remoteResolveCount() == resolvesBefore + 1,
            "the chained type still caches its own routed resolves within a scope");
        primary.Resolve(unrouted);
        primary.Resolve(unrouted);
        primary.EndCacheScope(&scopeData);
    }
    // Reusing the scope data reopens the same scope.
    primary.BeginCacheScope(&scopeData);
    primary.EndCacheScope(&scopeData);
    const auto calls = takeCalls();
    require(countCalls(calls, "BeginCacheScope <new>") == 1 &&
            countCalls(calls, "BeginCacheScope downstream-scope") == 1,
        "a downstream that declares scoped caches receives BeginCacheScope, with its scope data kept on reuse");
    require(countCalls(calls, "EndCacheScope downstream-scope") == 2,
        "a downstream that declares scoped caches receives EndCacheScope with its scope data");
    require(countCalls(calls, "Resolve " + unrouted) == 2,
        "with a routed entry cached, a downstream that declares scoped caches receives both unrouted resolves");

    // Scope data of the wrong shape is a verify failure, but every scope
    // that began is still ended, the downstream's included.
    takeCalls();
    VtValue damagedScope;
    primary.BeginCacheScope(&damagedScope);
    damagedScope = VtValue(std::vector<VtValue>(1));
    TfErrorMark mark;
    primary.EndCacheScope(&damagedScope);
    require(!mark.IsClean(), "ending a scope with wrong-sized scope data is reported");
    mark.Clear();
    require(countNamed(takeCalls(), "EndCacheScope") == 1,
        "the downstream's scope is still ended when the scope data has the wrong size");
}

// The routes of LiveRoutesBridge: address prefixes that can change while the
// storage is bound, as a storage-service root appears after connect. Every
// route query is recorded.
struct LiveRoutes
{
    std::mutex mutex;
    std::vector<std::string> roots;
    std::vector<std::string> queries;
    bool failListings = false;

    void failListing(bool fail)
    {
        std::lock_guard<std::mutex> lock(mutex);
        failListings = fail;
    }

    void add(std::string root)
    {
        std::lock_guard<std::mutex> lock(mutex);
        roots.push_back(std::move(root));
    }

    void set(std::vector<std::string> value)
    {
        std::lock_guard<std::mutex> lock(mutex);
        roots = std::move(value);
    }

    std::vector<std::string> takeQueries()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return std::exchange(queries, {});
    }
};

// The fake bridge's objects, routed only under the live roots, which the
// bridge reads on every query as ovstorage's `root_info_for` does.
class LiveRoutesBridge final : public ovsr::StorageBridge
{
public:
    LiveRoutesBridge(std::shared_ptr<ovsr::test_support::ObjectMap> objects, std::shared_ptr<LiveRoutes> routes)
        : m_inner(std::move(objects)),
          m_routes(std::move(routes))
    {
        m_inner.setCanWrite(true);
    }

    ovsr::StorageCapabilities capabilities() const override { return m_inner.capabilities(); }
    bool canWriteRoute(std::string_view identifier) const override { return m_inner.canWriteRoute(identifier); }
    bool canWriteIfMatchRoute(std::string_view identifier) const override
    {
        return m_inner.canWriteIfMatchRoute(identifier);
    }
    bool canWriteNoOverwriteRoute(std::string_view identifier) const override
    {
        return m_inner.canWriteNoOverwriteRoute(identifier);
    }
    ovsr::StorageWriteAccessResult checkWriteAccess(std::string_view identifier) override
    {
        return m_inner.checkWriteAccess(identifier);
    }
    bool routesIdentifier(std::string_view identifier) const override
    {
        std::lock_guard<std::mutex> lock(m_routes->mutex);
        m_routes->queries.emplace_back(identifier);
        return std::any_of(m_routes->roots.begin(), m_routes->roots.end(), [identifier](const std::string& root) {
            return identifier.substr(0, root.size()) == root;
        });
    }
    ovsr::StorageAddressRootsResult listAddressRoots() const override
    {
        std::lock_guard<std::mutex> lock(m_routes->mutex);
        if (m_routes->failListings)
        {
            return { ovsr::StorageStatus::error(ovsr::StorageErrorCode::Timeout, "listing timed out"), {} };
        }
        return { ovsr::StorageStatus::success(), m_routes->roots };
    }
    ovsr::StorageStatResult stat(std::string_view identifier) override { return m_inner.stat(identifier); }
    ovsr::StorageReadResult read(const ovsr::StorageReadRequest& request) override { return m_inner.read(request); }
    ovsr::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        return m_inner.materialize(identifier);
    }
    ovsr::StorageWriteResult write(const ovsr::StorageWriteRequest& request) override
    {
        return m_inner.write(request);
    }

private:
    ovsr::test_support::FakeStorageBridge m_inner;
    std::shared_ptr<LiveRoutes> m_routes;
};

// Exercise routing outside the default scheme list, as with an `omniverse://` root.
std::string unadvertisedScheme()
{
    for (const std::string scheme : { "omniverse", "ovs-unadvertised" })
    {
        if (!ovsr::isRemoteIdentifier(scheme + "://host/x.usda"))
        {
            return scheme;
        }
    }
    return {};
}

// A USDZ holding one layer, `inner.usda`, defining /Inner/Child.
std::vector<std::uint8_t> makeUsdz(const std::filesystem::path& scratch)
{
    const auto source = scratch / "usdz-source";
    std::filesystem::create_directories(source);
    writeFile(source / "inner.usda", "#usda 1.0\n\ndef \"Inner\"\n{\n    def \"Child\"\n    {\n    }\n}\n");
    const auto package = scratch / "pkg.usdz";
    SdfZipFileWriter writer = SdfZipFileWriter::CreateNew(package.string());
    require(writer.AddFile((source / "inner.usda").string(), "inner.usda") == "inner.usda" && writer.Save(),
        "the USDZ fixture is written");
    const std::string text = readFile(package);
    return { text.begin(), text.end() };
}

bool definesPrims(const UsdStageRefPtr& stage, const std::vector<std::string>& paths)
{
    return stage && std::all_of(paths.begin(), paths.end(), [&stage](const std::string& path) {
        return static_cast<bool>(stage->GetPrimAtPath(SdfPath(path)));
    });
}

bool queried(const std::vector<std::string>& queries, const std::string& prefix)
{
    return std::any_of(queries.begin(), queries.end(), [&prefix](const std::string& query) {
        return query.compare(0, prefix.size(), prefix) == 0;
    });
}

// What both routing scenarios share: a routed root outside the default scheme
// list, with a layer, its relative sublayer and a USDZ the layer
// references by a relative package path; a second root that appears only when
// a scenario adds it; a bound storage over a live-routes bridge; and a local
// layer whose sublayers are a `dasset://` asset and a relative local file, as
// in Kit's `omni.kit.usd.layers` `test_resolve_paths`.
struct RoutingFixture
{
    std::string scheme;
    std::string root;
    std::string rootLayer;
    std::string subLayer;
    std::string package;
    std::string packaged;
    std::string lateRoot;
    std::string lateLayer;
    // A routed root in the path-absolute form, with no authority.
    std::string absoluteRoot;
    std::string dasset = "dasset://foo/bar.usd";
    std::filesystem::path kitDirectory;
    std::string kitRoot;
    std::shared_ptr<ovsr::test_support::ObjectMap> objects;
    std::shared_ptr<LiveRoutes> routes;
    ArResolverContext context;

    bool ok() const { return !context.IsEmpty(); }
};

RoutingFixture makeRoutingFixture(const std::filesystem::path& scratch)
{
    RoutingFixture fixture;
    fixture.scheme = unadvertisedScheme();
    require(!fixture.scheme.empty(), "a scheme outside the default list is available");
    if (fixture.scheme.empty())
    {
        return fixture;
    }
    fixture.root = fixture.scheme + "://host.example/";
    fixture.rootLayer = fixture.root + "scenes/root.usda";
    fixture.subLayer = fixture.root + "scenes/sub.usda";
    fixture.package = fixture.root + "scenes/pkg.usdz";
    fixture.packaged = fixture.package + "[inner.usda]";
    fixture.lateRoot = fixture.scheme + "://late.example/";
    fixture.lateLayer = fixture.lateRoot + "late.usda";
    fixture.absoluteRoot = fixture.scheme + ":/abs/";
    fixture.objects = std::make_shared<ovsr::test_support::ObjectMap>();
    auto& objects = *fixture.objects;
    objects[fixture.rootLayer] = ovsr::test_support::bytes(
        "#usda 1.0\n(\n    subLayers = [@./sub.usda@]\n)\n\n"
        "def \"Root\" (\n    references = @./pkg.usdz[inner.usda]@</Inner>\n)\n{\n}\n");
    objects[fixture.subLayer] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"Sub\"\n{\n}\n");
    objects[fixture.package] = makeUsdz(scratch);
    objects[fixture.lateLayer] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"Late\"\n{\n}\n");

    fixture.routes = std::make_shared<LiveRoutes>();
    fixture.routes->add(fixture.root);
    fixture.routes->add(fixture.absoluteRoot);
    // Routes a drive letter would match if it were ever asked as a scheme.
    fixture.routes->add("C:");
    fixture.routes->add("c:");
    auto options = ovsr::defaultResolverOptions();
    options.storageBridgeFactory = [objects = fixture.objects, routes = fixture.routes]() {
        return std::make_unique<LiveRoutesBridge>(objects, routes);
    };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "the live-routes storage is created");
    if (!created.ok() || !created.storage)
    {
        return fixture;
    }

    fixture.kitDirectory = scratch / "kit";
    std::filesystem::create_directories(fixture.kitDirectory / "moved");
    const auto kitRootPath = fixture.kitDirectory / "root.usda";
    writeFile(kitRootPath,
        "#usda 1.0\n(\n    subLayers = [\n        @dasset://foo/bar.usd@,\n        @./sub.usda@\n    ]\n)\n");
    writeFile(fixture.kitDirectory / "sub.usda", "#usda 1.0\n\ndef \"LocalSub\"\n{\n}\n");
    fixture.kitRoot = kitRootPath.string();
    fixture.context = ovsr::makeOpenUsdResolverContext(created.storage, "routing");
    return fixture;
}

// D-0019 items 3 to 7 (#329) end to end, through Ar's dispatch, with the
// default downstream, ArDefaultResolver.
void routingScenario(const std::filesystem::path& scratch)
{
    const RoutingFixture fixture = makeRoutingFixture(scratch);
    if (!fixture.ok())
    {
        return;
    }
    const std::string& root = fixture.root;
    const std::string& rootLayer = fixture.rootLayer;
    const std::string& subLayer = fixture.subLayer;
    const std::string& package = fixture.package;
    const std::string& packaged = fixture.packaged;
    const std::string& lateLayer = fixture.lateLayer;
    const std::string& dasset = fixture.dasset;
    const std::string& kitRoot = fixture.kitRoot;
    const ArResolvedPath kitAnchor(kitRoot);
    const auto& routes = fixture.routes;
    const ArResolverContext& context = fixture.context;

    require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route).ok(),
        "the host routes local forms (not the default, #439)");
    ArSetPreferredResolver(kPrimaryTypeName);
    ArResolver& resolver = ArGetResolver();
    require(isPrimaryType(ArGetUnderlyingResolver()), "the chained type is OpenUSD's primary resolver");
    const std::unique_ptr<ArResolver> stock = ArCreateResolver(TfType::Find<ArDefaultResolver>());

    ArResolverContextBinder binder(context);
    routes->takeQueries();

    // 1. An identifier under a live routed root is ours, whatever its scheme.
    {
        require(resolver.Resolve(rootLayer) == ArResolvedPath(rootLayer),
            "an identifier under a routed root outside the default scheme list resolves to itself");
        const auto asset = resolver.OpenAsset(ArResolvedPath(rootLayer));
        require(asset && readAssetText(asset, "routed read").find("def \"Root\"") != std::string::npos,
            "an identifier under a routed root opens with the storage's bytes");
        const ArAssetInfo info = resolver.GetAssetInfo(rootLayer, ArResolvedPath(rootLayer));
        require(info.resolverInfo.IsHolding<VtDictionary>() &&
                info.resolverInfo.UncheckedGet<VtDictionary>().count("url") == 1,
            "a routed identifier's asset info comes from the storage");

        // A new layer under the routed root saves through the storage: the
        // new-asset identifier, its resolution, the write check and the open
        // for write are all ours.
        const std::string newLayer = root + "scenes/new.usda";
        std::string whyNot;
        require(resolver.CanWriteAssetToPath(ArResolvedPath(newLayer), &whyNot),
            "a new layer under a routed root is writable through the storage: " + whyNot);
        const SdfLayerRefPtr created = SdfLayer::CreateNew(newLayer);
        require(created && created->GetIdentifier() == newLayer, "a new layer is created under the routed root");
        if (created)
        {
            created->SetComment("saved through the storage");
            require(created->Save() && fixture.objects->count(newLayer) == 1,
                "the new layer saves to the bridge under the routed root");
        }
    }

    // A root added after startup routes at once: before, its identifiers
    // are unrouted; after, they are ours, with the storage still bound.
    {
        require(resolver.CreateIdentifier(lateLayer) == lateLayer && !resolver.Resolve(lateLayer),
            "before its root exists, an identifier stays absolute and the downstream resolves it empty");
        routes->add(fixture.lateRoot);
        require(resolver.Resolve(lateLayer) == ArResolvedPath(lateLayer),
            "after its root appears, the same identifier resolves through the storage");
        const UsdStageRefPtr stage = UsdStage::Open(lateLayer, context);
        require(definesPrims(stage, { "/Late" }), "after its root appears, a stage opens under it");
    }

    // 2. An unknown scheme stays absolute: identifier creation returns it
    //    unchanged, never anchored or normalized, with or without a serving
    //    storage.
    {
        const std::string unnormalized = "dasset://foo/./a/../bar.usd";
        require(resolver.CreateIdentifier(dasset, kitAnchor) == dasset &&
                resolver.CreateIdentifierForNewAsset(dasset, kitAnchor) == dasset &&
                resolver.CreateIdentifier(unnormalized, kitAnchor) == unnormalized,
            "a scheme:// identifier no route claims is returned unchanged by identifier creation");
        require(stock->CreateIdentifier(dasset, kitAnchor) != dasset,
            "ArDefaultResolver alone would anchor it as a relative path (D8)");
        require(resolver.CreateIdentifier(dasset, ArResolvedPath(rootLayer)) == dasset,
            "an unknown scheme stays absolute under a routed anchor");
        {
            ArResolverContextBinder unbound(ArResolverContext{ ovsr::OpenUsdResolverContext() });
            require(resolver.CreateIdentifier(dasset, kitAnchor) == dasset,
                "with no serving storage an unknown scheme still stays absolute");
        }

        // A relative path under an unrouted scheme:// anchor is joined as a
        // URL and stays absolute (Kit's omni.usd `test_duplicate` and
        // omni.kit.usd.layers `test_get_sublayer_identifier`). ArDefaultResolver
        // would drop the anchor, and Sdf would then anchor the bare path to the
        // working directory: `<cwd>/omniverse:/fake/...`.
        {
            const ArResolvedPath fakeServer("omniverse://fake-server/test_dir/sublayers/sublayer.usd");
            require(resolver.CreateIdentifier("../references/reference1.usd", fakeServer) ==
                        "omniverse://fake-server/test_dir/references/reference1.usd" &&
                    resolver.CreateIdentifier("./deep/reference2.usd", fakeServer) ==
                        "omniverse://fake-server/test_dir/sublayers/deep/reference2.usd" &&
                    resolver.CreateIdentifierForNewAsset("new.usd", fakeServer) ==
                        "omniverse://fake-server/test_dir/sublayers/new.usd",
                "a relative path under an unrouted scheme:// anchor is joined as a URL");
            require(resolver.CreateIdentifier("sub.usda:SDF_FORMAT_ARGS:target=default", fakeServer) ==
                        "omniverse://fake-server/test_dir/sublayers/sub.usda:SDF_FORMAT_ARGS:target=default",
                "its SDF arguments are kept");
            // An MDL module named by a search-path form can't be checked under
            // an unrouted anchor, so it is left bare to resolve through MDL's
            // search path, as ArDefaultResolver and OmniUsdResolver leave it
            // (#369); other names keep the join above.
            require(resolver.CreateIdentifier("OmniPBR.mdl", fakeServer) == "OmniPBR.mdl" &&
                        resolver.CreateIdentifier("nvidia/searchpath_mat.mdl", fakeServer) == "nvidia/searchpath_mat.mdl" &&
                        resolver.CreateIdentifier("./local.mdl", fakeServer) ==
                            "omniverse://fake-server/test_dir/sublayers/local.mdl",
                "an MDL search-path name under an unrouted scheme:// anchor is bare; a ./ one is joined");
            const SdfLayerRefPtr layer =
                SdfLayer::New(SdfFileFormat::FindByExtension("usda"), "omniverse://fake-server/test_dir/s/l.usda");
            const std::string computed = layer ? layer->ComputeAbsolutePath("../references/r.usd") : std::string();
            require(computed == "omniverse://fake-server/test_dir/references/r.usd",
                "Sdf computes a sublayer's absolute path under an unrouted URL layer as a URL (got " + computed + ")");
            // ArDefaultResolver would take the URL as a relative file path
            // under the working directory. These checks run in a scratch
            // working directory of their own. Where the filesystem allows a
            // `:` in a path component (not Windows), it also holds a stray file
            // at exactly the path ArDefaultResolver would find, so the guards
            // are what keeps it from being resolved or opened. Nothing outside
            // `scratch` is created or removed.
            const std::string fakeNew = "omniverse://fake-server/test_dir/s/new.usda";
            const std::string fakeExisting = "omniverse://fake-server/test_dir/s/l.usda";
            {
                const std::filesystem::path cwd = scratch / "unrouted-url-cwd";
                std::filesystem::create_directories(cwd);
#if !defined(_WIN32)
                std::filesystem::create_directories(cwd / "omniverse:" / "fake-server" / "test_dir" / "s");
                writeFile(cwd / "omniverse:" / "fake-server" / "test_dir" / "s" / "l.usda", "#usda 1.0\n");
#endif
                const std::filesystem::path previous = std::filesystem::current_path();
                std::filesystem::current_path(cwd);
                struct RestoreCwd
                {
                    std::filesystem::path path;
                    ~RestoreCwd() { std::filesystem::current_path(path); }
                } restoreCwd{ previous };

                require(resolver.ResolveForNewAsset(fakeNew).GetPathString() == fakeNew,
                    "an unrouted URL resolves for a new asset to itself");
                require(!resolver.Resolve(fakeExisting),
                    "an unrouted URL resolves to nothing, even with a file at its working-directory reading (POSIX)");
                require(!resolver.OpenAsset(ArResolvedPath(fakeExisting)),
                    "an unrouted URL opens nothing, even with a file at its working-directory reading (POSIX)");
                std::string whyNot;
                require(!resolver.CanWriteAssetToPath(ArResolvedPath(fakeNew), &whyNot) && !whyNot.empty() &&
                            !resolver.OpenAssetForWrite(ArResolvedPath(fakeNew), ArResolver::WriteMode::Replace),
                    "an unrouted URL is not written");
                const std::string withSecrets = "omniverse://user:FAKE_PASSWORD@fake-server/s/new.usda?token=FAKE_TOKEN#FAKE_FRAGMENT";
                whyNot.clear();
                require(!resolver.CanWriteAssetToPath(ArResolvedPath(withSecrets), &whyNot) &&
                            whyNot.find("FAKE_PASSWORD") == std::string::npos &&
                            whyNot.find("FAKE_TOKEN") == std::string::npos &&
                            whyNot.find("FAKE_FRAGMENT") == std::string::npos,
                    "the refusal reason redacts the URL's credentials");

                const SdfLayerRefPtr unsaved = SdfLayer::New(SdfFileFormat::FindByExtension("usda"), fakeNew);
                TfErrorMark mark;
                require(unsaved && !unsaved->Save(), "saving a layer named by an unrouted URL fails");
                mark.Clear();
#if !defined(_WIN32)
                std::error_code noThrow;
                require(!std::filesystem::exists(cwd / "omniverse:" / "fake-server" / "test_dir" / "s" / "new.usda", noThrow),
                    "and writes nothing under the working directory");
#endif
            }
            ArResolverContextBinder unbound(ArResolverContext{ ovsr::OpenUsdResolverContext() });
            require(resolver.CreateIdentifier("./x.usd", fakeServer) == "omniverse://fake-server/test_dir/sublayers/x.usd",
                "with no serving storage it is still joined as a URL");
        }

        // The Kit-shaped fixture: computing each sublayer's absolute path to
        // move the layer elsewhere keeps the `dasset://` sublayer as written
        // and anchors only the relative local one.
        const SdfLayerRefPtr layer = SdfLayer::FindOrOpen(kitRoot);
        require(static_cast<bool>(layer), "the Kit-shaped local layer opens");
        if (layer)
        {
            const std::vector<std::string> sublayers = layer->GetSubLayerPaths();
            require(sublayers == std::vector<std::string>{ dasset, "./sub.usda" },
                "the layer keeps its sublayer paths as written");
            const auto movedPath = fixture.kitDirectory / "moved" / "root.usda";
            const SdfLayerRefPtr moved = SdfLayer::CreateNew(movedPath.string());
            require(static_cast<bool>(moved), "the moved layer is created");
            if (moved)
            {
                for (const std::string& path : sublayers)
                {
                    moved->InsertSubLayerPath(layer->ComputeAbsolutePath(path));
                }
                require(moved->GetSubLayerPaths() ==
                        std::vector<std::string>{ dasset, stock->CreateIdentifier("./sub.usda", kitAnchor) },
                    "resolving the sublayer paths keeps dasset:// absolute and anchors the local one");
                require(moved->Save(), "the moved layer saves");
                require(readFile(movedPath).find("@dasset://foo/bar.usd@") != std::string::npos,
                    "the saved layer holds the dasset:// sublayer unchanged");
            }
            const UsdStageRefPtr stage = UsdStage::Open(kitRoot);
            require(definesPrims(stage, { "/LocalSub" }),
                "a stage over the layer composes its local sublayer despite the unresolved dasset:// one");
            require(!resolver.Resolve(dasset), "the downstream resolves the dasset:// sublayer empty");
        }
    }

    // 3. A drive letter is a local form, never a scheme (D-0019 items 5 and
    //    8): it is asked of a route only as its `file:` URL, never as a `C:`
    //    scheme, even with a route that would match one, and keeps the
    //    caller's form, even under a routed anchor. No such file exists, so it
    //    resolves empty.
    for (const std::string drive : { "C:/x.usd", "c:\\x.usd" })
    {
        routes->takeQueries();
        require(resolver.CreateIdentifier(drive, kitAnchor) == TfNormPath(drive) &&
                resolver.CreateIdentifier(drive, ArResolvedPath(rootLayer)) == TfNormPath(drive) &&
                !resolver.Resolve(drive),
            "`" + drive + "` keeps its form under a local or a routed anchor and resolves empty");
        const auto queries = routes->takeQueries();
        require(!queried(queries, drive.substr(0, 2)) &&
                std::all_of(queries.begin(), queries.end(),
                    [](const std::string& query) { return query.rfind("file:///", 0) == 0; }),
            "`" + drive + "` is asked of a route only as its file: URL");
    }

    // 4. The routed engine joins a relative path under a routed anchor
    //    and resolves it through the storage.
    {
        const ArResolvedPath anchor(rootLayer);
        require(resolver.CreateIdentifier("./sub.usda", anchor) == subLayer,
            "through Ar, a relative path under a routed anchor joins to the routed identifier");
        require(resolver.CreateIdentifier("../other/x.usda", anchor) == root + "other/x.usda",
            "through Ar, a parent-relative path under a routed anchor joins too");
        // SDF arguments do not make a relative path look like a scheme.
        const std::string args = ":SDF_FORMAT_ARGS:target=default";
        require(resolver.CreateIdentifier("sub.usda" + args, anchor) == subLayer + args &&
                resolver.CreateIdentifierForNewAsset("new.usda" + args, anchor) == root + "scenes/new.usda" + args,
            "through Ar, a relative path with SDF arguments under a routed anchor is joined, arguments kept");
        // A path-absolute routed anchor (`scheme:/path`) joins in its own form.
        const std::string& absoluteRoot = fixture.absoluteRoot;
        require(resolver.CreateIdentifier("sub.usda", ArResolvedPath(absoluteRoot + "scenes/root.usda")) ==
                    absoluteRoot + "scenes/sub.usda" &&
                resolver.CreateIdentifier("./sub.usda", ArResolvedPath(absoluteRoot + "scenes/root.usda")) ==
                    absoluteRoot + "scenes/sub.usda",
            "through Ar, a relative path under a path-absolute routed anchor is joined in the anchor's form");
        const UsdStageRefPtr stage = UsdStage::Open(rootLayer, context);
        require(definesPrims(stage, { "/Root", "/Sub", "/Root/Child" }),
            "a routed stage composes its relative sublayer and its relative package reference");
    }

    // 5. A relative path anchored to a native local anchor is
    //    ArDefaultResolver's, SDF arguments or not. Only the anchor is asked
    //    of a route, as its `file:` URL; the relative path never is.
    {
        const std::string withArgs = "sub.usda:SDF_FORMAT_ARGS:target=default";
        routes->takeQueries();
        require(resolver.CreateIdentifier("./sub.usda", kitAnchor) == stock->CreateIdentifier("./sub.usda", kitAnchor),
            "through Ar, a relative path under a local anchor is ArDefaultResolver's");
        require(resolver.CreateIdentifier(withArgs, kitAnchor) == stock->CreateIdentifier(withArgs, kitAnchor),
            "through Ar, a relative path with SDF arguments under a local anchor is ArDefaultResolver's");
        const auto queries = routes->takeQueries();
        require(!queries.empty() && std::all_of(queries.begin(), queries.end(),
                    [](const std::string& query) { return query.rfind("file:///", 0) == 0; }),
            "a relative path with SDF arguments is never asked of a route, only its anchor's file: URL");
    }

    // 6. A package path routes by its outer path; Ar's package resolver
    //    resolves and opens the inner one.
    {
        routes->takeQueries();
        require(resolver.Resolve(packaged) == ArResolvedPath(packaged),
            "a package path under a routed root resolves through us");
        const auto asset = resolver.OpenAsset(ArResolvedPath(packaged));
        require(asset && readAssetText(asset, "packaged read").find("def \"Inner\"") != std::string::npos,
            "Ar's package resolver opens the inner layer from the routed package");
        const auto queries = routes->takeQueries();
        require(queried(queries, package) && !queried(queries, packaged),
            "the route is asked about the outer package, never the inner path");
    }

    // 7. A bare relative identifier with no anchor is ArDefaultResolver's.
    {
        routes->takeQueries();
        require(resolver.CreateIdentifier("sub.usda") == stock->CreateIdentifier("sub.usda") &&
                resolver.Resolve("sub.usda") == stock->Resolve("sub.usda"),
            "through Ar, a bare relative identifier is ArDefaultResolver's");
        require(routes->takeQueries().empty(), "a bare relative identifier is never asked of a route");
    }
}

// The same rules as seen by a recording downstream, chosen through the host
// API: exactly what reaches the downstream, and with which anchor.
void routingForwardedScenario(const std::filesystem::path& scratch)
{
    const RoutingFixture fixture = makeRoutingFixture(scratch);
    if (!fixture.ok())
    {
        return;
    }
    const std::string& root = fixture.root;
    const std::string& rootLayer = fixture.rootLayer;
    const std::string& subLayer = fixture.subLayer;
    const std::string& packaged = fixture.packaged;
    const std::string& lateLayer = fixture.lateLayer;
    const std::string& dasset = fixture.dasset;
    const std::string& kitRoot = fixture.kitRoot;
    const ArResolvedPath kitAnchor(kitRoot);
    const auto& routes = fixture.routes;

    const ovsr::StorageStatus chosen = ovsr::setPrimaryDownstreamResolver("OvsTestRecordingDownstream");
    require(chosen.ok(), "the host API chooses the recording downstream: " + chosen.message);
    require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route).ok(),
        "the host routes local forms (not the default, #439)");
    ArSetPreferredResolver(kPrimaryTypeName);
    ArGetResolver();
    ArResolver& recording = ArGetUnderlyingResolver();
    require(isPrimaryType(recording), "the chained type is OpenUSD's primary resolver");

    ArResolverContextBinder binder(fixture.context);
    takeCalls();
    routes->takeQueries();

    // 1. A routed identifier never reaches the downstream; one under a root
    //    added after startup is forwarded until the root appears.
    {
        require(recording.Resolve(rootLayer) == ArResolvedPath(rootLayer) && takeCalls().empty(),
            "a routed identifier never reaches the downstream");
        const std::string newLayer = root + "scenes/new.usda";
        std::string whyNot;
        recording.CreateIdentifierForNewAsset(newLayer);
        recording.ResolveForNewAsset(newLayer);
        recording.CanWriteAssetToPath(ArResolvedPath(newLayer), &whyNot);
        require(takeCalls().empty(), "the write-side calls for a routed new layer never reach the downstream");
        recording.Resolve(lateLayer);
        require(countCalls(takeCalls(), "Resolve " + lateLayer) == 1,
            "before its root exists, an identifier's resolve is forwarded");
        routes->add(fixture.lateRoot);
        recording.Resolve(lateLayer);
        require(takeCalls().empty(), "after its root appears, the identifier never reaches the downstream");
    }

    // 2. An unknown scheme stays absolute in identifier creation, and every
    //    other call forwards it verbatim.
    {
        require(recording.CreateIdentifier(dasset, kitAnchor) == dasset &&
                recording.CreateIdentifier(dasset, ArResolvedPath(rootLayer)) == dasset,
            "an unknown scheme stays absolute under a local or a routed anchor");
        require(recording.Resolve(dasset).GetPathString() == "downstream:/" + dasset &&
                recording.GetExtension(dasset) == "downstream-ext",
            "every other call forwards an unknown scheme");
        const auto calls = takeCalls();
        require(countNamed(calls, "CreateIdentifier") == 0 && countCalls(calls, "Resolve " + dasset) == 1 &&
                countCalls(calls, "GetExtension " + dasset) == 1,
            "only the non-identifier calls reach the downstream, verbatim");
    }

    // 3. A drive letter is a local form (D-0019 items 5 and 8): ours, even
    //    under a routed anchor, and never asked of a route as a scheme.
    for (const std::string drive : { "C:/x.usd", "c:\\x.usd" })
    {
        routes->takeQueries();
        require(recording.CreateIdentifier(drive, ArResolvedPath(rootLayer)) == TfNormPath(drive) &&
                !recording.Resolve(drive),
            "`" + drive + "` keeps its form under a routed anchor and resolves locally, empty");
        require(takeCalls().empty(), "`" + drive + "` never reaches the downstream");
        require(!queried(routes->takeQueries(), drive.substr(0, 2)), "`" + drive + "` is never asked of a route");
    }

    // 4. A relative path under a routed anchor is joined by the routed engine and
    //    never reaches the downstream.
    {
        const ArResolvedPath anchor(rootLayer);
        require(recording.CreateIdentifier("sub.usda", anchor) == subLayer &&
                recording.CreateIdentifier("../other/x.usda", anchor) == root + "other/x.usda" &&
                recording.CreateIdentifierForNewAsset("new.usda", anchor) == root + "scenes/new.usda",
            "relative and new-asset paths under a routed anchor are joined by the routed engine");
        require(recording.Resolve(subLayer) == ArResolvedPath(subLayer), "the joined identifier resolves through us");
        const std::string args = ":SDF_FORMAT_ARGS:target=default";
        require(recording.CreateIdentifier("sub.usda" + args, anchor) == subLayer + args &&
                recording.CreateIdentifierForNewAsset("new.usda" + args, anchor) == root + "scenes/new.usda" + args,
            "a relative path with SDF arguments under a routed anchor is joined, arguments kept");
        require(recording.CreateIdentifier("sub.usda", ArResolvedPath(fixture.absoluteRoot + "scenes/root.usda")) ==
                fixture.absoluteRoot + "scenes/sub.usda",
            "a relative path under a path-absolute routed anchor is joined in the anchor's form");
        require(takeCalls().empty(), "a relative path under a routed anchor never reaches the downstream");
    }

    // 5. A relative path anchored to a local anchor, and an ambiguous
    //    `name:x.usd`, go to the downstream with the anchor. One under an
    //    unrouted `scheme://` anchor is joined as a URL and never reaches it.
    {
        require(recording.CreateIdentifier("sub.usda", kitAnchor) == "downstream-id:sub.usda" &&
                recording.CreateIdentifier("name:x.usd", ArResolvedPath(rootLayer)) == "downstream-id:name:x.usd",
            "relative paths under local anchors, and ambiguous ones, are forwarded");
        require(recording.CreateIdentifier("sub.usda", ArResolvedPath(dasset)) == "dasset://foo/sub.usda" &&
                recording.CreateIdentifierForNewAsset("../up.usda", ArResolvedPath(dasset)) == "dasset://foo/up.usda",
            "a relative path under an unrouted scheme:// anchor is joined as a URL");
        // With a downstream other than ArDefaultResolver, which may serve the
        // anchor's scheme, an MDL name is joined too (#369).
        require(recording.CreateIdentifier("OmniPBR.mdl", ArResolvedPath(dasset)) == "dasset://foo/OmniPBR.mdl",
            "with another downstream an MDL name under an unrouted anchor keeps the join");
        const auto calls = takeCalls();
        require(countCalls(calls, "CreateIdentifier sub.usda @" + kitRoot) == 1 &&
                countCalls(calls, "CreateIdentifier name:x.usd @" + rootLayer) == 1 &&
                countCalls(calls, "CreateIdentifier sub.usda @" + dasset) == 0 &&
                countNamed(calls, "CreateIdentifierForNewAsset") == 0,
            "the downstream receives the local ones with their anchors, and never the unrouted URL's");
        const std::string withArgs = "sub.usda:SDF_FORMAT_ARGS:target=default";
        routes->takeQueries();
        require(recording.CreateIdentifier(withArgs, kitAnchor) == "downstream-id:" + withArgs &&
                recording.Resolve(withArgs).GetPathString() == "downstream:/" + withArgs,
            "a relative path with SDF arguments under a local anchor is forwarded whole");
        require(countCalls(takeCalls(), "CreateIdentifier " + withArgs + " @" + kitRoot) == 1,
            "the downstream receives it with its arguments and anchor");
        const auto queries = routes->takeQueries();
        require(!queried(queries, "sub.usda") && std::all_of(queries.begin(), queries.end(),
                    [](const std::string& query) { return query.rfind("file:///", 0) == 0; }),
            "a relative path with SDF arguments is never asked of a route, only its anchor's file: URL");
    }

    // 6. A routed package path never reaches the downstream; one whose outer
    //    path is an unrouted scheme:// stays absolute, and a relative one
    //    under a local anchor is forwarded.
    {
        require(recording.Resolve(packaged) == ArResolvedPath(packaged) && takeCalls().empty(),
            "a routed package path never reaches the downstream");
        require(recording.CreateIdentifier("dasset://foo/pkg.usdz[inner.usda]") == "dasset://foo/pkg.usdz[inner.usda]",
            "a package path whose unrouted outer is a scheme:// stays absolute");
        require(recording.CreateIdentifier("pkg.usdz[inner.usda]", kitAnchor) == "downstream-id:pkg.usdz[inner.usda]",
            "a relative package path under a local anchor is forwarded");
        takeCalls();
    }

    // 7. A bare relative identifier with no anchor goes to the downstream.
    {
        routes->takeQueries();
        require(recording.CreateIdentifier("sub.usda") == "downstream-id:sub.usda" &&
                recording.Resolve("sub.usda").GetPathString() == "downstream:/sub.usda",
            "a bare relative identifier with no anchor is forwarded");
        const auto calls = takeCalls();
        require(countCalls(calls, "CreateIdentifier sub.usda @") == 1 && countCalls(calls, "Resolve sub.usda") == 1,
            "the downstream receives the bare relative identifier verbatim");
        require(routes->takeQueries().empty(), "a bare relative identifier is never asked of a route");
    }
}

// #442: a scheme outside the core list (`msc://`, as the nvdm adapter's demo
// uses) is served once the stack routes it, as a remote root's sublayer and
// as the stage root, with no rebuild.
void unadvertisedScenario()
{
    auto storageOptions = ovsr::defaultResolverOptions();
    ArSetPreferredResolver(kPrimaryTypeName);
    require(isPrimaryType(ArGetUnderlyingResolver()), "the chained primary type is selected");
    const auto& registered = ArGetRegisteredURISchemes();
    const auto unclaimed = [&registered](const std::string& scheme) {
        return std::find(registered.begin(), registered.end(), scheme) == registered.end();
    };
    // The outer root must reach the primary too, not another plugin's URI
    // resolver. Prefer https, then any other unclaimed core scheme.
    const auto& remoteSchemes = storageOptions.remoteUriSchemes;
    auto rootScheme = std::find(remoteSchemes.begin(), remoteSchemes.end(), "https");
    if (rootScheme == remoteSchemes.end() || !unclaimed(*rootScheme))
    {
        rootScheme = std::find_if(remoteSchemes.begin(), remoteSchemes.end(), unclaimed);
    }
    require(rootScheme != remoteSchemes.end(), "an unclaimed core scheme is available for the remote root");
    if (rootScheme == remoteSchemes.end())
    {
        return;
    }
    const std::string remoteRoot = *rootScheme + "://remote.example/";

    // Prefer the example scheme, but keep testing primary dispatch even if the
    // core list holds it or another loaded plugin claims it.
    const auto claimed = [&unclaimed](const std::string& scheme) {
        return ovsr::isRemoteIdentifier(scheme + "://store.example/sub.usda") || !unclaimed(scheme);
    };
    std::string scheme = "msc";
    for (unsigned i = 0; claimed(scheme); ++i)
    {
        scheme = i == 0 ? "dss" : "ovs-unadvertised-" + std::to_string(i);
    }
    const std::string storeRoot = scheme + "://store.example/";
    const std::string sub = storeRoot + "sub.usda";
    const std::string root = remoteRoot + "root.usda";

    auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
    (*objects)[root] = ovsr::test_support::bytes(
        "#usda 1.0\n(\n    subLayers = [@" + sub + "@]\n)\n\ndef \"Root\"\n{\n}\n");
    (*objects)[sub] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"Sub\"\n{\n}\n");
    auto routes = std::make_shared<LiveRoutes>();
    routes->set({ remoteRoot, storeRoot });
    storageOptions.storageBridgeFactory = [objects, routes]() {
        return std::make_unique<LiveRoutesBridge>(objects, routes);
    };
    auto created = ovsr::createResolverStorage(std::move(storageOptions));
    require(created.ok() && created.storage, "the routed test storage is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    ArResolverContext context = ovsr::makeOpenUsdResolverContext(created.storage, "unadvertised");
    ArResolverContextBinder binder(context);
    {
        const auto stage = UsdStage::Open(root, context);
        require(definesPrims(stage, { "/Root", "/Sub" }), "the remote root composes the routed " + scheme + " sublayer");
        require(stage && stage->GetCompositionErrors().empty(), "the routed sublayer composes without errors");
    }
    require(queried(routes->takeQueries(), storeRoot), "the chained primary consulted the sublayer's route");
    // Drop the composing stage before opening its sublayer as the stage root.
    const auto stage = UsdStage::Open(sub);
    require(definesPrims(stage, { "/Sub" }) && stage->GetRootLayer()->GetIdentifier() == sub,
        "the routed " + scheme + " layer opens as the stage root with storage bound");
}

} // namespace

// Every `ArNotice::ResolverChanged` sent while it lives, with which of the
// watched contexts each one affects.
class ResolverChangedRecorder : public TfWeakBase
{
public:
    explicit ResolverChangedRecorder(std::vector<ArResolverContext> watched)
        : m_watched(std::move(watched))
    {
        m_key = TfNotice::Register(TfCreateWeakPtr(this), &ResolverChangedRecorder::handle);
    }

    ~ResolverChangedRecorder() { TfNotice::Revoke(m_key); }

    // One entry per notice: whether it affects each watched context, in order.
    std::vector<std::vector<bool>> take() { return std::exchange(m_notices, {}); }

private:
    void handle(const ArNotice::ResolverChanged& notice)
    {
        std::vector<bool> affects;
        for (const ArResolverContext& context : m_watched)
        {
            affects.push_back(notice.AffectsContext(context));
        }
        m_notices.push_back(std::move(affects));
    }

    std::vector<ArResolverContext> m_watched;
    std::vector<std::vector<bool>> m_notices;
    TfNotice::Key m_key;
};

// How many times one stage told its listeners that its resolved asset paths
// may have changed: the `UsdNotice::ObjectsChanged` a stage sends when a
// `ResolverChanged` notice affects its context.
class AssetPathResyncRecorder : public TfWeakBase
{
public:
    explicit AssetPathResyncRecorder(const UsdStageRefPtr& stage)
    {
        m_key = TfNotice::Register(TfCreateWeakPtr(this), &AssetPathResyncRecorder::handle, UsdStagePtr(stage));
    }

    ~AssetPathResyncRecorder() { TfNotice::Revoke(m_key); }

    std::size_t take() { return std::exchange(m_resyncs, 0); }

private:
    void handle(const UsdNotice::ObjectsChanged& notice)
    {
        const auto paths = notice.GetResolvedAssetPathsResyncedPaths();
        if (std::find(paths.begin(), paths.end(), SdfPath::AbsoluteRootPath()) != paths.end())
        {
            ++m_resyncs;
        }
    }

    std::size_t m_resyncs = 0;
    TfNotice::Key m_key;
};

// The resolved path of /Root.texture on `stage`, empty when it does not
// resolve.
std::string resolvedTexture(const UsdStageRefPtr& stage)
{
    SdfAssetPath value;
    const UsdAttribute attribute = stage ? stage->GetAttributeAtPath(SdfPath("/Root.texture")) : UsdAttribute();
    return attribute && attribute.Get(&value) ? value.GetResolvedPath() : std::string();
}

// D-0019 item 11 (#331) through Ar's dispatch, with ArDefaultResolver as the
// downstream: a host's root change reaches resolution and the stages whose
// context holds the storage, and no other stage.
//
// OpenUSD's handling of the notice: a stage re-resolves its asset-path
// values and tells its listeners (`UsdNotice::ObjectsChanged`), and Pcp
// recomposes a sublayer, reference or payload whose computed identifier
// changed. An arc that failed to open under an identifier that stays the same
// (an absolute `omniverse://` path before and after its root appears) is not
// retried until the host reloads the stage, so this scenario observes
// asset-path values and checks that one reload composes such a sublayer.
void rootNoticeScenario()
{
    const std::string scheme = unadvertisedScheme();
    require(!scheme.empty(), "a scheme outside the default list is available");
    if (scheme.empty())
    {
        return;
    }
    const std::string root = scheme + "://first.example/";
    const std::string lateRoot = scheme + "://late.example/";
    const std::string rootLayer = root + "root.usda";
    const std::string lateTexture = lateRoot + "texture.png";
    // A layer whose sublayer is under the late root, for the arc contract.
    const std::string arcLayer = root + "arcs.usda";
    const std::string lateLayer = lateRoot + "late.usda";
    auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
    (*objects)[rootLayer] = ovsr::test_support::bytes(
        "#usda 1.0\n\ndef \"Root\"\n{\n    asset texture = @" + lateTexture + "@\n}\n");
    (*objects)[lateTexture] = ovsr::test_support::bytes("png");
    (*objects)[arcLayer] = ovsr::test_support::bytes(
        "#usda 1.0\n(\n    subLayers = [@" + lateLayer + "@]\n)\n\ndef \"Arcs\"\n{\n}\n");
    (*objects)[lateLayer] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"Late\"\n{\n}\n");

    const auto makeStorage = [&objects](const std::shared_ptr<LiveRoutes>& routes) {
        auto options = ovsr::defaultResolverOptions();
        options.storageBridgeFactory = [objects, routes]() { return std::make_unique<LiveRoutesBridge>(objects, routes); };
        return ovsr::createResolverStorage(std::move(options)).storage;
    };
    auto routes = std::make_shared<LiveRoutes>();
    routes->add(root);
    const auto storage = makeStorage(routes);
    // Another storage that routes the same first root: its contexts and its
    // stage are unrelated to the first storage's roots.
    auto otherRoutes = std::make_shared<LiveRoutes>();
    otherRoutes->add(root);
    const auto other = makeStorage(otherRoutes);
    require(storage && other, "both live-routes storages are created");
    if (!storage || !other)
    {
        return;
    }

    ArSetPreferredResolver(kPrimaryTypeName);
    ArResolver& resolver = ArGetResolver();
    require(isPrimaryType(ArGetUnderlyingResolver()), "the chained type is OpenUSD's primary resolver");

    const ArResolverContext context = ovsr::makeContext(storage, "notice");
    // The same storage under another label, and a merged context holding
    // ArDefaultResolver's part too, as the primary type's default contexts do.
    const ArResolverContext relabelled = ovsr::makeContext(storage, "notice-copy");
    const ArResolverContext merged(
        ovsr::OpenUsdResolverContext(storage, "merged"), ArDefaultResolverContext({ "/search" }));
    const ArResolverContext otherContext = ovsr::makeContext(other, "other");
    const ArResolverContext nullStorage = ovsr::makeContext(nullptr, "null");
    const ArResolverContext empty;
    const ArResolverContext downstreamOnly(ArDefaultResolverContext({ "/search" }));
    ResolverChangedRecorder recorder(
        { context, relabelled, merged, otherContext, nullStorage, empty, downstreamOnly });
    const std::vector<bool> scoped{ true, true, true, false, false, false, false };
    const std::vector<bool> scopedWithDefault{ true, true, true, false, false, true, true };

    const UsdStageRefPtr stage = UsdStage::Open(rootLayer, context);
    const UsdStageRefPtr otherStage = UsdStage::Open(rootLayer, otherContext);
    require(definesPrims(stage, { "/Root" }) && definesPrims(otherStage, { "/Root" }),
        "a stage under each storage opens the layer under the first root");
    AssetPathResyncRecorder stageResyncs(stage);
    AssetPathResyncRecorder otherStageResyncs(otherStage);
    UsdStageRefPtr arcStage;
    {
        TfErrorMark mark;
        arcStage = UsdStage::Open(arcLayer, context);
        mark.Clear();
    }
    require(definesPrims(arcStage, { "/Arcs" }) && !definesPrims(arcStage, { "/Late" }),
        "before its root exists, a sublayer under it does not compose");
    const auto resolvesLate = [&resolver, &context, &lateTexture]() {
        ArResolverContextBinder binder(context);
        return resolver.Resolve(lateTexture) == ArResolvedPath(lateTexture);
    };

    // Before its root exists, the identifier does not resolve.
    require(!resolvesLate() && resolvedTexture(stage).empty(),
        "before its root exists, an identifier and a stage's asset value under it resolve empty");

    // Nothing changed since the storage was created: nothing is sent.
    auto refreshed = ovsr::refreshAddressRoots(storage);
    require(refreshed.status.ok() && !refreshed.changed && recorder.take().empty() && stageResyncs.take() == 0,
        "with the roots unchanged, refreshAddressRoots sends no notice");

    // The root appears: one scoped notice, the stage holding the storage
    // resyncs its asset paths, and the identifier resolves without a reload.
    routes->add(lateRoot);
    refreshed = ovsr::refreshAddressRoots(storage);
    require(refreshed.status.ok() && refreshed.changed && refreshed.added == std::vector<std::string>{ lateRoot },
        "refreshAddressRoots reports the added root");
    require(refreshed.comparedWithPrevious && refreshed.coversAskedAddress && refreshed.notified,
        "the added root covers the late texture's address, asked while no root claimed it, so it is notified");
    auto notices = recorder.take();
    require(notices.size() == 1, "an added root sends one ResolverChanged notice");
    require(!notices.empty() && notices.front() == scoped,
        "the notice affects every context holding the storage and no other context");
    require(stageResyncs.take() == 1, "the stage holding the storage resyncs its resolved asset paths");
    require(otherStageResyncs.take() == 0, "a stage holding another storage is not invalidated");
    require(resolvesLate(), "after the root appears, the same identifier resolves, with no reload");
    require(resolvedTexture(stage) == lateTexture, "after the root appears, the stage's asset value resolves");
    // The arc contract in openusd_host.hpp: the sublayer's identifier did not
    // change, so the notice does not retry it; reloading the stage, which
    // binds the stage's context, does.
    require(!definesPrims(arcStage, { "/Late" }),
        "after the root appears, a failed sublayer whose identifier is unchanged is not retried by the notice");
    arcStage->Reload();
    require(definesPrims(arcStage, { "/Arcs", "/Late" }),
        "after the root appears, UsdStage::Reload composes the sublayer");

    // A rotation: the same roots, listed in another order. Nothing is sent.
    routes->set({ lateRoot, root });
    refreshed = ovsr::refreshAddressRoots(storage);
    require(refreshed.status.ok() && !refreshed.changed && recorder.take().empty() && stageResyncs.take() == 0,
        "a rotation that keeps the same roots sends no notice");

    // The root is removed: one scoped notice, and resolution under it fails.
    routes->set({ root });
    refreshed = ovsr::refreshAddressRoots(storage);
    require(refreshed.changed && refreshed.removed == std::vector<std::string>{ lateRoot },
        "refreshAddressRoots reports the removed root");
    require(refreshed.coversAskedAddress && refreshed.notified,
        "the removed root covers the late texture's address, resolved under it, so it is notified");
    notices = recorder.take();
    require(notices.size() == 1 && notices.front() == scoped, "a removed root sends one scoped notice");
    require(stageResyncs.take() == 1 && otherStageResyncs.take() == 0,
        "only the stage holding the storage resyncs after the removal");
    require(!resolvesLate() && resolvedTexture(stage).empty(),
        "after the root is removed, the identifier and the stage's asset value resolve empty again");

    // With no default registered, the storage is not the process default, so
    // its notice stays scoped and a local stage is left alone.
    ovsr::setDefaultResolverStorage(nullptr);
    routes->add(lateRoot);
    refreshed = ovsr::refreshAddressRoots(storage);
    notices = recorder.take();
    require(refreshed.changed && notices.size() == 1 && notices.front() == scoped,
        "with no default, a storage's notice affects only contexts holding it");
    require(stageResyncs.take() == 1 && otherStageResyncs.take() == 0,
        "with no default, the notice resyncs only the stage holding the storage");

    // The process default also serves contexts with no ovstorage object, so
    // its notice affects those too, but still not another storage's.
    ovsr::setDefaultResolverStorage(storage);
    routes->set({ root });
    refreshed = ovsr::refreshAddressRoots(storage);
    notices = recorder.take();
    require(refreshed.changed && notices.size() == 1 && notices.front() == scopedWithDefault,
        "the default storage also affects contexts with no ovstorage object");
    require(stageResyncs.take() == 1 && otherStageResyncs.take() == 0,
        "the default storage's notice still leaves a stage holding another storage alone");
    // Re-registering the same default changes nothing about reach.
    ovsr::setDefaultResolverStorage(storage);
    routes->add(lateRoot);
    refreshed = ovsr::refreshAddressRoots(storage);
    notices = recorder.take();
    require(refreshed.changed && notices.size() == 1 && notices.front() == scopedWithDefault,
        "the default storage's notice keeps reaching object-less contexts");
    require(stageResyncs.take() == 1 && otherStageResyncs.take() == 0,
        "the default's notice still leaves a stage holding another storage alone");
    ovsr::setDefaultResolverStorage(nullptr);

    // #409: the notice goes out only for a change that covers an address the
    // storage was asked about, or one it cannot compare. The cases above
    // covered one: the late texture's address, asked while no root claimed
    // it, then resolved under the root.
    {
        // A root covering nothing asked (a sign-in that adds an unrelated
        // server): a change, reported, but no notice and no resync.
        const std::string unrelatedRoot = "omniverse://unrelated-409.test/";
        routes->set({ root, lateRoot, unrelatedRoot });
        refreshed = ovsr::refreshAddressRoots(storage);
        require(refreshed.status.ok() && refreshed.changed && refreshed.comparedWithPrevious &&
                refreshed.added == std::vector<std::string>{ unrelatedRoot } && !refreshed.coversAskedAddress &&
                !refreshed.notified,
            "an added root covering no asked address is reported but not notified");
        require(recorder.take().empty() && stageResyncs.take() == 0 && otherStageResyncs.take() == 0,
            "an added root covering no asked address resyncs no stage");
        require(resolvesLate(), "a refresh that sends nothing leaves resolution under the other roots alone");

        // Removing it covers nothing either.
        routes->set({ root, lateRoot });
        refreshed = ovsr::refreshAddressRoots(storage);
        require(refreshed.changed && !refreshed.coversAskedAddress && !refreshed.notified &&
                recorder.take().empty() && stageResyncs.take() == 0,
            "a removed root covering no asked address is not notified");

        // An asked address under the unrelated root makes the next change to
        // it notify: a failed lookup there before the root comes back.
        {
            ArResolverContextBinder binder(context);
            require(!resolver.Resolve(unrelatedRoot + "later.usda"), "nothing resolves under a root that is gone");
        }
        routes->set({ root, lateRoot, unrelatedRoot });
        refreshed = ovsr::refreshAddressRoots(storage);
        notices = recorder.take();
        require(refreshed.changed && refreshed.coversAskedAddress && refreshed.notified && notices.size() == 1 &&
                notices.front() == scoped,
            "an added root covering a lookup that failed sends one scoped notice");
        (void)stageResyncs.take();
        (void)otherStageResyncs.take();

        // An incomplete comparison notifies whatever changed: a storage that
        // was asked nothing, whose previous listing a failed refresh forgot.
        auto quietRoutes = std::make_shared<LiveRoutes>();
        quietRoutes->add("omniverse://quiet-409.test/");
        const auto quiet = makeStorage(quietRoutes);
        require(quiet != nullptr, "a storage asked about nothing is created");
        if (quiet)
        {
            quietRoutes->failListing(true);
            refreshed = ovsr::refreshAddressRoots(quiet);
            require(!refreshed.status.ok() && !refreshed.changed && !refreshed.notified && recorder.take().empty(),
                "a listing error is returned, with no notice");
            quietRoutes->failListing(false);
            quietRoutes->add("omniverse://quiet-409-late.test/");
            refreshed = ovsr::refreshAddressRoots(quiet);
            require(refreshed.changed && !refreshed.comparedWithPrevious && !refreshed.coversAskedAddress &&
                    refreshed.notified,
                "after a listing error, a change covering nothing asked still notifies: the comparison is incomplete");
            notices = recorder.take();
            require(notices.size() == 1 && notices.front() == std::vector<bool>(scoped.size(), false),
                "one notice, scoped to the quiet storage, which none of the recorded contexts hold");
            require(stageResyncs.take() == 0 && otherStageResyncs.take() == 0,
                "the quiet storage's notice resyncs neither stage");
        }

        // Unchanged roots: nothing is sent, as before.
        refreshed = ovsr::refreshAddressRoots(storage);
        require(refreshed.status.ok() && !refreshed.changed && !refreshed.notified && recorder.take().empty(),
            "unchanged roots send nothing");
    }

    // Another storage's roots did not change, and a null storage is refused.
    refreshed = ovsr::refreshAddressRoots(other);
    require(refreshed.status.ok() && !refreshed.changed, "an unrelated storage reports no change");
    refreshed = ovsr::refreshAddressRoots(nullptr);
    require(refreshed.status.code == ovsr::StorageErrorCode::InvalidArgument && !refreshed.changed,
        "a null storage is refused");
    require(recorder.take().empty(), "neither sends a notice");
}

int main(int argc, char** argv)
{
    const std::string scenarioArgument = argc == 3 ? argv[2] : "";
    if (scenarioArgument != "local" && scenarioArgument != "forwarding" && scenarioArgument != "forwarding-scoped" &&
        scenarioArgument != "not-selected" && scenarioArgument != "routing" && scenarioArgument != "routing-forwarded" &&
        scenarioArgument != "unadvertised" && scenarioArgument != "root-notice")
    {
        std::cerr << "usage: " << argv[0]
                  << " <resolver-plugin-resource-dir> local|forwarding|forwarding-scoped|not-selected|routing|"
                     "routing-forwarded|unadvertised|root-notice\n";
        return EXIT_FAILURE;
    }
    const std::string scenario = argv[2];
    const auto scratch =
        std::filesystem::temp_directory_path() / ("ovstorage-usd-resolver-primary-chained-" + scenario);
    std::filesystem::remove_all(scratch);
    std::filesystem::create_directories(scratch);

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    // The fake downstream types are defined in this executable, so every
    // scenario declares their plugin: Ar enumerates every ArResolver type.
    writeRecordingDownstreamPlugInfo(scratch / "downstream");
    PlugRegistry::GetInstance().RegisterPlugins((scratch / "downstream").string());
    if (scenario == "local")
    {
        localScenario(scratch);
    }
    else if (scenario == "not-selected")
    {
        notSelectedScenario(scratch);
    }
    else if (scenario == "forwarding-scoped")
    {
        forwardingScopedScenario();
    }
    else if (scenario == "routing")
    {
        routingScenario(scratch);
    }
    else if (scenario == "routing-forwarded")
    {
        routingForwardedScenario(scratch);
    }
    else if (scenario == "unadvertised")
    {
        unadvertisedScenario();
    }
    else if (scenario == "root-notice")
    {
        rootNoticeScenario();
    }
    else
    {
        forwardingScenario();
    }
    std::filesystem::remove_all(scratch);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " primary_chained " << scenario << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "primary_chained " << scenario << " passed\n";
    return EXIT_SUCCESS;
}
