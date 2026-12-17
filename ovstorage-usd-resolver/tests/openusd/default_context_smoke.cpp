// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// A process default serves unbound reads and writes through the one-argument
// API. Deprecated scopes are ignored and warn once per process. Explicit
// contexts (including null/read-only) still win. Also covers context creation,
// remote-anchor sentinel protection, in-flight ownership, concurrent
// replacement and closed-default retirement.

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/diagnosticMgr.h>
#include <pxr/usd/ar/defaultResolverContext.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/sdf/primSpec.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"
#include "support/stage_acceptance.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

using ovstorage::usd_resolver::test_support::bytes;
using ovstorage::usd_resolver::test_support::ObjectMap;

class ScopeWarnings final : public TfDiagnosticMgr::Delegate
{
public:
    ScopeWarnings() { TfDiagnosticMgr::GetInstance().AddDelegate(this); }
    ~ScopeWarnings() override { TfDiagnosticMgr::GetInstance().RemoveDelegate(this); }
    void IssueError(const TfError&) override {}
    void IssueStatus(const TfStatus&) override {}
    void IssueFatalError(const TfCallContext&, const std::string&) override { std::abort(); }
    void IssueWarning(const TfWarning& warning) override
    {
        if (warning.GetCommentary().find("DefaultStorageScope") == std::string::npos) return;
        if (++count == 1)
        {
            message = warning.GetCommentary();
            if (onWarning) onWarning();
        }
    }
    // There must be only one writer, even when setters race. Read after join.
    std::atomic<int> count{0};
    std::string message;
    std::function<void()> onWarning;
};

// Kit compiles with -Werror and /WX and still registers with an explicit
// scope (omni.storage.resolver's ResolverContext.cpp). The scope surfaces must
// keep compiling there: their deprecation is the run-time warning checked
// below, not a C++ [[deprecated]] attribute that turns this call into an error.
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(error : 4996)
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wdeprecated-declarations"
#endif
ovstorage::usd_resolver::DefaultStorageScope registerLikeKit(
    std::shared_ptr<ovstorage::usd_resolver::ResolverStorage> storage)
{
    ovstorage::usd_resolver::setDefaultResolverStorage(
        std::move(storage), ovstorage::usd_resolver::DefaultStorageScope::ContextsAndUnboundCalls);
    return ovstorage::usd_resolver::getDefaultResolverStorageScope();
}
#if defined(_MSC_VER)
#pragma warning(pop)
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

struct DefaultRetirementObserver
{
    bool& destroyed;
    bool& observedEmptyDefault;
    bool& observedResetScope;
    std::shared_ptr<ovstorage::usd_resolver::ResolverStorage> replacement;

    ~DefaultRetirementObserver()
    {
        observedEmptyDefault =
            ovstorage::usd_resolver::getDefaultResolverStorage() == nullptr;
        observedResetScope =
            ovstorage::usd_resolver::getDefaultResolverStorageScope()
                == ovstorage::usd_resolver::DefaultStorageScope::ContextsOnly;
        ovstorage::usd_resolver::setDefaultResolverStorage(std::move(replacement));
        destroyed = true;
    }
};

// Lets a test hold one materialize call in flight: the call reports that it
// has entered, then waits until the test releases it.
struct MaterializeGate
{
    std::mutex mutex;
    std::condition_variable changed;
    bool entered = false;
    bool released = false;
    std::atomic<bool> bridgeDestroyed{ false };
};

// Delegates to the fake bridge, but holds every `materialize` at the gate and
// records when the bridge is destroyed, so a test can see whether a storage
// outlives a registration change made while a call is using it.
class GatedStorageBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    GatedStorageBridge(std::shared_ptr<ObjectMap> objects, std::shared_ptr<MaterializeGate> gate)
        : m_inner(std::move(objects))
        , m_gate(std::move(gate))
    {
    }

    ~GatedStorageBridge() override
    {
        m_gate->bridgeDestroyed = true;
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        return m_inner.capabilities();
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view identifier) override
    {
        return m_inner.stat(identifier);
    }

    ovstorage::usd_resolver::StorageReadResult read(
        const ovstorage::usd_resolver::StorageReadRequest& request) override
    {
        return m_inner.read(request);
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        {
            std::unique_lock<std::mutex> lock(m_gate->mutex);
            m_gate->entered = true;
            m_gate->changed.notify_all();
            m_gate->changed.wait(lock, [this] { return m_gate->released; });
        }
        return m_inner.materialize(identifier);
    }

    ovstorage::usd_resolver::StorageWriteResult write(
        const ovstorage::usd_resolver::StorageWriteRequest& request) override
    {
        return m_inner.write(request);
    }

private:
    ovstorage::usd_resolver::test_support::FakeStorageBridge m_inner;
    std::shared_ptr<MaterializeGate> m_gate;
};

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    const std::string scheme = ovstorage::usd_resolver::defaultResolverOptions().remoteUriSchemes.front();
    const std::string pluginResourceDirectory = argv[1];
    const auto root = std::filesystem::temp_directory_path() / "ovstorage-usd-resolver-default-context-smoke";
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);

    const std::string stageUrl = scheme + "://example.com/scene/root.usda";
    const std::string unboundControlUrl =
        scheme + "://example.com/scene/unbound-control.usda";
    // Each case opens its own known-present URL so OpenUSD cannot
    // satisfy it from the layer registry populated by an earlier open.
    const std::string unboundUrl = scheme + "://example.com/scene/unbound.usda";
    const std::string threadUrl = scheme + "://example.com/scene/thread.usda";
    const std::string foreignBindingUrl = scheme + "://example.com/scene/foreign-binding.usda";
    const std::string explicitNullUrl = scheme + "://example.com/scene/explicit-null.usda";
    const std::string registeredAgainUrl = scheme + "://example.com/scene/registered-again.usda";
    const std::string writeUrl = scheme + "://example.com/scene/unbound-write.usda";
    auto objects = std::make_shared<ObjectMap>();
    (*objects)[stageUrl] = bytes(
        "#usda 1.0\n"
        "def Xform \"World\"\n"
        "{\n"
        "}\n");
    const std::string scopedRoot = scheme + "://example.com/scoped/root.usda";
    (*objects)[scopedRoot] = bytes(
        "#usda 1.0\n(subLayers = [@child.usda@])\ndef Xform \"ScopedRoot\" {}\n");
    (*objects)[scheme + "://example.com/scoped/child.usda"] = bytes(
        "#usda 1.0\ndef Xform \"ScopedChild\" {}\n");
    for (const auto& url :
         { unboundControlUrl, unboundUrl, threadUrl, foreignBindingUrl, explicitNullUrl, registeredAgainUrl })
    {
        (*objects)[url] = (*objects)[stageUrl];
    }

    ovstorage::usd_resolver::test_support::StageTraceRecorder trace;
    auto options = ovstorage::usd_resolver::defaultResolverOptions();
    options.storageBridgeFactory = [objects]() {
        return std::make_unique<
            ovstorage::usd_resolver::test_support::FakeStorageBridge>(objects);
    };
    options.traceSink = trace.sink();
    auto storage = ovstorage::usd_resolver::createResolverStorage(
        std::move(options));
    require(storage.ok() && static_cast<bool>(storage.storage),
        "test storage is created");
    if (!storage.ok() || !storage.storage)
    {
        return EXIT_FAILURE;
    }

    ScopeWarnings warnings;
    PlugRegistry::GetInstance().RegisterPlugins(pluginResourceDirectory);
    ArSetPreferredResolver(ovstorage::usd_resolver::kPrimaryResolverTypeName);
    ArResolver& resolver = ArGetResolver();

    // Reset any prior registration so the test starts from a known
    // state.
    ovstorage::usd_resolver::setDefaultResolverStorage(nullptr);
    {
        ovstorage::usd_resolver::ScopedDefaultContext scope(storage.storage, "bound-only");
        const auto stage = UsdStage::Open(scopedRoot);
        require(stage && stage->GetPrimAtPath(SdfPath("/ScopedRoot"))
                && stage->GetPrimAtPath(SdfPath("/ScopedChild")),
            "a bound-only storage survives stage context creation and sublayer composition");
    }

    {
        auto unrelated = ovstorage::usd_resolver::createResolverStorage(
            ovstorage::usd_resolver::defaultResolverOptions());
        ovstorage::usd_resolver::setDefaultResolverStorage(unrelated.storage);
        UsdStageRefPtr stage;
        {
            ovstorage::usd_resolver::ScopedDefaultContext scope(storage.storage, "explicit-wins");
            stage = UsdStage::Open(scopedRoot);
        }
        require(static_cast<bool>(stage), "explicit context wins over an unrelated process default");
        if (stage)
        {
            const auto* captured = stage->GetPathResolverContext().Get<
                ovstorage::usd_resolver::OpenUsdResolverContext>();
            require(captured && captured->storage() == storage.storage,
                "stage retains the explicit storage after its binding ends");
            stage->Reload();
            require(static_cast<bool>(stage->GetPrimAtPath(SdfPath("/ScopedChild"))),
                "retained stage context supports later dependency reload");
        }
        ovstorage::usd_resolver::setDefaultResolverStorage(nullptr);
    }

    // (a) The primary merges the downstream search-path context with its
    // storage context. Only the latter depends on a registered default.
    using ovstorage::usd_resolver::OpenUsdResolverContext;
    const auto withoutDefault = resolver.CreateContextFromString("some-config-key");
    require(withoutDefault.Get<OpenUsdResolverContext>() == nullptr,
        "CreateContextFromString omits storage when no default is registered");

    // (b) After `setDefaultResolverStorage`, the resolver overrides
    // return a non-empty context wrapping our storage. This is the
    // manual-plumbing path (`UsdStage::Open(url, resolver.CreateDefaultContextForAsset(url))`).
    ovstorage::usd_resolver::setDefaultResolverStorage(storage.storage);
    const auto defaultFromString = resolver.CreateContextFromString("some-config-key");
    const auto* fromString = defaultFromString.Get<OpenUsdResolverContext>();
    require(fromString && fromString->storage() == storage.storage,
        "CreateContextFromString wraps the registered default storage");

    // (c) The `ScopedDefaultContext` RAII helper is the ergonomic
    // pattern on one thread. Once instantiated, subsequent
    // `UsdStage::Open(url)` calls in this thread-local scope pick up the
    // wrapped storage without an explicit context parameter and without an
    // `Open(url, context)` overload.
    {
        ovstorage::usd_resolver::ScopedDefaultContext scoped;
        trace.clear();
        auto stage = UsdStage::Open(stageUrl);
        require(
            static_cast<bool>(stage),
            "UsdStage::Open on a remote URL succeeds inside a ScopedDefaultContext (no explicit context arg)");
        if (stage)
        {
            const auto observation =
                ovstorage::usd_resolver::test_support::observeStage(stage, trace);
            ovstorage::usd_resolver::test_support::printStageObservation(
                std::cout, observation);
            require(
                ovstorage::usd_resolver::test_support::strictlyAccepts(
                    observation,
                    { { "/World" }, { stageUrl }, { stageUrl } }),
                "default-context stage has the exact prim/layer/open signature "
                "with no trace or composition failures");
        }
    }

    // (d) The same one-argument registration also serves the root read of a
    // plain stage open, without a binder. Use a fresh URL to avoid registry reuse.
    {
        const auto traceSizeBefore = trace.snapshot().size();
        require(static_cast<bool>(UsdStage::Open(unboundControlUrl)),
            "a one-argument default opens an unbound stage after the binder ends");
        require(trace.snapshot().size() > traceSizeBefore,
            "the unbound root read reaches the registered storage");
    }
    require(ovstorage::usd_resolver::getDefaultResolverStorageScope()
            == ovstorage::usd_resolver::DefaultStorageScope::ContextsAndUnboundCalls,
        "the compatibility getter reports the effective unbound-calls behavior");
    const auto joinedRead = resolver.CreateIdentifier("/scene/unbound.usda", ArResolvedPath(stageUrl));
    require(joinedRead == unboundUrl && resolver.Resolve(joinedRead) == ArResolvedPath(unboundUrl),
        "a root-relative read under a remote anchor joins and resolves to its remote URL");

    // (e) The unbound stage captures the default for its dependencies.
    {
        trace.clear();
        auto stage = UsdStage::Open(unboundUrl);
        require(
            static_cast<bool>(stage),
            "UsdStage::Open on a remote URL with nothing bound uses a default that serves unbound reads");
        if (stage)
        {
            const auto observation =
                ovstorage::usd_resolver::test_support::observeStage(stage, trace);
            require(
                ovstorage::usd_resolver::test_support::strictlyAccepts(
                    observation,
                    { { "/World" }, { unboundUrl }, { unboundUrl } }),
                "unbound stage has the exact prim/layer/open signature");
            const auto* captured = stage->GetPathResolverContext().Get<
                ovstorage::usd_resolver::OpenUsdResolverContext>();
            require(captured && captured->storage() == storage.storage,
                "unbound stage captures the registered default for its dependencies");
        }
    }

    // (f) A thread the host does not own reaches that default without
    // binding a context.
    {
        bool opened = false;
        std::thread worker([&] {
            const ArResolvedPath resolved = resolver.Resolve(threadUrl);
            opened = resolved && static_cast<bool>(resolver.OpenAsset(resolved));
        });
        worker.join();
        require(opened, "an unbound worker thread opens a remote asset through the registered default");
    }

    // (g) A binding that holds no ovstorage context, such as the primary
    // resolver's own, leaves the call to that default.
    {
        ArResolverContextBinder binder{ ArResolverContext(ArDefaultResolverContext()) };
        require(
            static_cast<bool>(UsdStage::Open(foreignBindingUrl)),
            "a binding without an ovstorage context uses the registered default");
    }

    // (h) Both existing- and new-asset identifier creation reach the default.
    {
        const auto before = trace.snapshot().size();
        resolver.CreateIdentifierForNewAsset(writeUrl);
        require(trace.snapshot().size() > before, "unbound new-asset creation reaches the default");
        const auto afterNew = trace.snapshot().size();
        resolver.CreateIdentifier(writeUrl);
        require(trace.snapshot().size() > afterNew, "unbound existing-asset creation reaches the default");
    }
    {
        auto writableOptions = ovstorage::usd_resolver::defaultResolverOptions();
        writableOptions.storageBridgeFactory = [objects]() {
            auto bridge = std::make_unique<
                ovstorage::usd_resolver::test_support::FakeStorageBridge>(objects);
            bridge->setCanWrite(true);
            return bridge;
        };
        auto writable = ovstorage::usd_resolver::createResolverStorage(std::move(writableOptions));
        require(writable.ok() && static_cast<bool>(writable.storage), "write-capable storage is created");
        ovstorage::usd_resolver::setDefaultResolverStorage(nullptr);
        const ArResolvedPath target(writeUrl);
        const auto objectCount = objects->size();
        std::string whyNot;
        require(
            !resolver.CanWriteAssetToPath(target, &whyNot),
            "an unbound write check fails closed when no default is registered");
        require(
            whyNot == "no storage route serves " + writeUrl,
            "the unbound write check identifies the unserved write target");
        require(
            !resolver.OpenAssetForWrite(target, ArResolver::WriteMode::Replace),
            "an unbound write open fails closed when no default is registered");
        require(objects->size() == objectCount, "an unbound write reaches no storage");
        // A root-relative reference under a remote layer must not overwrite a local file.
        const std::string slashReference = "/" + (root / "sentinel.usda").relative_path().generic_string();
        std::string backslashReference = slashReference;
        std::replace(backslashReference.begin(), backslashReference.end(), '/', '\\');
        // On Windows both spellings name the sentinel on the current drive.
        // On POSIX a backslash is a filename byte in the working directory.
        const auto previousDirectory = std::filesystem::current_path();
        std::filesystem::current_path(root);
        for (const auto& reference : { slashReference, backslashReference })
        {
            const std::string original = "#usda 1.0\n# local sentinel\n";
            std::ofstream output(reference, std::ios::binary);
            output << original;
            output.close();
            require(static_cast<bool>(output), "local sentinel is written");

            // Only a forward slash replaces the path in a hierarchical URL join.
            const auto expected = scheme + (reference.front() == '/' ? "://example.com" : "://example.com/scene/")
                + reference;
            require(resolver.CreateIdentifier(reference, ArResolvedPath(stageUrl)) == expected,
                reference + " keeps the remote anchor on a read");
            const auto writeId = resolver.CreateIdentifierForNewAsset(reference, ArResolvedPath(stageUrl));
            require(writeId == expected, reference + " keeps the remote anchor on an unbound write");
            const auto writePath = resolver.ResolveForNewAsset(writeId);
            require(writePath == ArResolvedPath(expected) && !resolver.CanWriteAssetToPath(writePath, nullptr),
                "the joined URL refuses unbound writes when no default is registered");
            const auto writer = resolver.OpenAssetForWrite(writePath, ArResolver::WriteMode::Replace);
            require(!writer, "the unbound Replace cannot open the local sentinel");
            if (writer)
            {
                writer->Write("X", 1, 0);
                writer->Close();
            }
            std::ifstream input(reference, std::ios::binary);
            const std::string contents{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
            require(contents == original, reference + " preserves the local sentinel's bytes");
        }
        std::filesystem::current_path(previousDirectory);
        const std::string unc = R"(\\server\share\shot.usda)";
        require(resolver.CreateIdentifier(unc, ArResolvedPath(stageUrl)) == unc &&
                resolver.CreateIdentifierForNewAsset(unc, ArResolvedPath(stageUrl)) == unc,
            "a UNC identifier under the same remote anchor keeps its share spelling");
        {
            ovstorage::usd_resolver::ScopedDefaultContext scope(writable.storage, "bound-writer");
            require(
                resolver.CanWriteAssetToPath(target, nullptr),
                "the same route is writable under a binding");
        }
        ovstorage::usd_resolver::setDefaultResolverStorage(storage.storage);
    }

    // (i) An explicitly bound null storage still decides: the call fails
    // closed and never reaches the default.
    {
        const auto traceSizeBefore = trace.snapshot().size();
        ovstorage::usd_resolver::ScopedDefaultContext scope(nullptr, "explicit-null");
        require(
            !UsdStage::Open(explicitNullUrl),
            "UsdStage::Open fails closed under an explicitly bound null storage");
        require(
            trace.snapshot().size() == traceSizeBefore,
            "an explicitly bound null storage does not reach the default");
    }

    // (j) Re-registering preserves fallback; only clearing removes it.
    {
        ovstorage::usd_resolver::setDefaultResolverStorage(storage.storage);
        require(static_cast<bool>(UsdStage::Open(registeredAgainUrl)),
            "re-registering with one argument still serves unbound reads");
        ovstorage::usd_resolver::setDefaultResolverStorage(nullptr);
        const auto before = trace.snapshot().size();
        require(!resolver.OpenAsset(ArResolvedPath(registeredAgainUrl)),
            "clearing the default refuses an unbound read");
        require(trace.snapshot().size() == before, "the cleared default receives no calls");
    }

    // Two writable object maps identify which storage serves every write.
    {
        namespace ovsr = ovstorage::usd_resolver;
        struct Writer
        {
            std::shared_ptr<ObjectMap> objects = std::make_shared<ObjectMap>();
            std::shared_ptr<std::atomic<int>> events = std::make_shared<std::atomic<int>>(0);
            std::shared_ptr<ovsr::ResolverStorage> storage;
        };
        auto makeWriter = [&](bool canWrite) {
            Writer writer;
            auto writerOptions = ovsr::defaultResolverOptions();
            writerOptions.storageBridgeFactory = [objects = writer.objects, canWrite]() {
                auto bridge = std::make_unique<ovsr::test_support::FakeStorageBridge>(objects);
                bridge->setCanWrite(canWrite);
                return bridge;
            };
            writerOptions.traceSink = [events = writer.events](const ovsr::ResolverTraceEvent&) { ++*events; };
            auto created = ovsr::createResolverStorage(std::move(writerOptions));
            require(created.ok() && static_cast<bool>(created.storage), "a writer storage is created");
            writer.storage = std::move(created.storage);
            return writer;
        };
        auto writeBytes = [&](const std::string& url) {
            auto asset = resolver.OpenAssetForWrite(ArResolvedPath(url), ArResolver::WriteMode::Replace);
            if (!asset)
            {
                return false;
            }
            const std::string payload = "#usda 1.0\n";
            return asset->Write(payload.data(), payload.size(), 0) == payload.size() && asset->Close();
        };
        Writer defaultWriter = makeWriter(true);
        Writer other = makeWriter(true);
        Writer readOnly = makeWriter(false);
        const std::string callsUrl = scheme + "://example.com/calls/unbound.usda";
        const std::string boundUrl = scheme + "://example.com/calls/bound.usda";
        const std::string layerUrl = scheme + "://example.com/calls/layer.usda";
        const std::string workerUrl = scheme + "://example.com/calls/worker.usda";
        const std::string foreignUrl = scheme + "://example.com/calls/foreign.usda";

        ovsr::setDefaultResolverStorage(defaultWriter.storage);
        defaultWriter.events->store(0);
        require(resolver.CreateIdentifierForNewAsset(callsUrl) == callsUrl && defaultWriter.events->load() > 0,
            "an unbound new-asset identifier reaches the default through the one-argument default");
        defaultWriter.events->store(0);
        require(resolver.ResolveForNewAsset(callsUrl) == ArResolvedPath(callsUrl) && defaultWriter.events->load() > 0,
            "an unbound new-asset resolution reaches the default through the one-argument default");
        require(resolver.CanWriteAssetToPath(ArResolvedPath(callsUrl), nullptr),
            "an unbound write check passes over a write-capable default");
        require(writeBytes(callsUrl) && defaultWriter.objects->count(callsUrl) == 1,
            "an unbound write lands in the default's storage");

        // A layer created and saved with nothing bound, as a script would.
        {
            const auto layer = SdfLayer::CreateNew(layerUrl);
            require(static_cast<bool>(layer), "an unbound layer is created through the one-argument default");
            if (layer)
            {
                SdfPrimSpec::New(layer, "FromDefault", SdfSpecifierDef);
                require(layer->Save(), "an unbound layer save succeeds through the one-argument default");
            }
        }
        require(defaultWriter.objects->count(layerUrl) == 1, "the unbound layer save lands in the default's storage");

        // A thread the host does not own writes through the default too.
        {
            bool wrote = false;
            std::thread worker([&] { wrote = writeBytes(workerUrl); });
            worker.join();
            require(wrote && defaultWriter.objects->count(workerUrl) == 1,
                "an unbound worker thread writes through the default");
        }

        // A binding that holds no ovstorage context leaves the write to the default.
        {
            ArResolverContextBinder binder{ ArResolverContext(ArDefaultResolverContext()) };
            require(writeBytes(foreignUrl) && defaultWriter.objects->count(foreignUrl) == 1,
                "a binding without an ovstorage context writes through the default");
        }

        // A bound context wins, for writes as for reads.
        {
            ovsr::ScopedDefaultContext scope(other.storage, "bound-writer");
            defaultWriter.events->store(0);
            require(writeBytes(boundUrl), "a write under a bound context succeeds");
            require(other.objects->count(boundUrl) == 1 && defaultWriter.objects->count(boundUrl) == 0,
                "a bound context overrides the default for the write");
            require(defaultWriter.events->load() == 0, "a write under a bound context never reaches the default");
        }
        {
            // Bound read-only storage: the default's write capability is not borrowed.
            ovsr::ScopedDefaultContext scope(readOnly.storage, "bound-read-only");
            std::string whyNot;
            require(!resolver.CanWriteAssetToPath(ArResolvedPath(boundUrl), &whyNot),
                "a bound read-only storage refuses the write although the default is writable");
            require(!writeBytes(boundUrl + ".ro") && defaultWriter.objects->count(boundUrl + ".ro") == 0,
                "a bound read-only storage's refusal does not fall back to the default");
        }
        {
            // An explicitly bound null storage still decides and fails closed.
            ovsr::ScopedDefaultContext scope(nullptr, "explicit-null-writer");
            defaultWriter.events->store(0);
            require(!resolver.CanWriteAssetToPath(ArResolvedPath(callsUrl), nullptr) && !writeBytes(callsUrl + ".null"),
                "an explicitly bound null storage still fails the write closed");
            require(defaultWriter.events->load() == 0 && defaultWriter.objects->count(callsUrl + ".null") == 0,
                "an explicitly bound null storage never reaches the default");
        }

        require(warnings.count == 0, "canonical registration, clearing and binding emit no deprecation warning");

        // All legacy scopes, and even an unknown value, serve the same reads
        // and writes. Race the first deprecated calls, including a diagnostic
        // delegate that re-enters the setter: exactly one warning, no deadlock.
        std::atomic<bool> reentered{false};
        warnings.onWarning = [&] {
            ovsr::getDefaultResolverStorage();
            ovsr::setDefaultResolverStorage(defaultWriter.storage, ovsr::DefaultStorageScope::ContextsOnly);
            reentered = true;
        };
        std::atomic<bool> start{false};
        std::vector<std::thread> setters;
        for (int i = 0; i != 8; ++i)
        {
            setters.emplace_back([&] {
                while (!start.load()) std::this_thread::yield();
                ovsr::setDefaultResolverStorage(defaultWriter.storage, ovsr::DefaultStorageScope::ContextsOnly);
            });
        }
        start = true;
        for (auto& thread : setters) thread.join();
        warnings.onWarning = {};
        require(warnings.count == 1 && reentered, "deprecated registration warns once across threads and reentry");
        require(warnings.message.find("2.0.0") != std::string::npos
                && warnings.message.find("setDefaultResolverStorage(storage)") != std::string::npos
                && warnings.message.find("set_default_storage(storage)") != std::string::npos,
            "the warning names the removal release and both unscoped replacements");

        for (const auto legacy : { ovsr::DefaultStorageScope::ContextsOnly,
                                  ovsr::DefaultStorageScope::ContextsAndUnboundReads,
                                  ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
                                  static_cast<ovsr::DefaultStorageScope>(99) })
        {
            ovsr::setDefaultResolverStorage(defaultWriter.storage, legacy);
            const auto url = callsUrl + "?legacy=" + std::to_string(static_cast<int>(legacy));
            defaultWriter.events->store(0);
            require(resolver.CreateIdentifierForNewAsset(url) == url && defaultWriter.events->load() > 0,
                "every legacy scope serves unbound new-asset creation");
            defaultWriter.events->store(0);
            require(resolver.ResolveForNewAsset(url) == ArResolvedPath(url) && defaultWriter.events->load() > 0,
                "every legacy scope serves unbound new-asset resolution");
            require(resolver.CanWriteAssetToPath(ArResolvedPath(url), nullptr) && writeBytes(url),
                "every legacy scope serves unbound write checks and writes");
            const auto resolved = resolver.Resolve(url);
            require(resolved && resolver.OpenAsset(resolved), "every legacy scope serves unbound resolution and reads");
            require(static_cast<bool>(UsdStage::Open(url)), "every legacy scope serves an unbound stage open");
            require(ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
                "the compatibility query reports effective behavior, not the ignored scope");
        }
        require(registerLikeKit(defaultWriter.storage) == ovsr::DefaultStorageScope::ContextsAndUnboundCalls
                && ovsr::getDefaultResolverStorage() == defaultWriter.storage,
            "the Kit-shaped scoped registration compiles warning-free and installs the default");
        require(warnings.count == 1, "repeated deprecated calls do not repeat the process warning");
        ovsr::setDefaultResolverStorage(nullptr);
        require(ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsOnly
                && !writeBytes(callsUrl + ".cleared"),
            "clearing the default resets the scope and refuses unbound writes");
        ovsr::setDefaultResolverStorage(storage.storage);
    }

    // (k) Clearing the default while an unbound read is using it. The default
    // slot owns the only reference to the storage, and the worker's read is
    // held inside `materialize` while the test clears the default. The read
    // must keep its storage alive, complete, and return the object's bytes;
    // the storage is released only after the read has finished.
    {
        auto gate = std::make_shared<MaterializeGate>();
        auto gatedOptions = ovstorage::usd_resolver::defaultResolverOptions();
        gatedOptions.storageBridgeFactory = [objects, gate]() {
            return std::make_unique<GatedStorageBridge>(objects, gate);
        };
        auto gated = ovstorage::usd_resolver::createResolverStorage(std::move(gatedOptions));
        require(gated.ok() && static_cast<bool>(gated.storage), "gated storage is created");
        ovstorage::usd_resolver::setDefaultResolverStorage(std::move(gated.storage));

        std::shared_ptr<ArAsset> asset;
        std::thread worker([&] { asset = resolver.OpenAsset(ArResolvedPath(threadUrl)); });
        bool entered = false;
        {
            std::unique_lock<std::mutex> lock(gate->mutex);
            entered = gate->changed.wait_for(
                lock, std::chrono::seconds(30), [&] { return gate->entered; });
        }
        require(entered, "the unbound read reaches the default's bridge");
        ovstorage::usd_resolver::setDefaultResolverStorage(nullptr);
        require(
            !gate->bridgeDestroyed,
            "clearing the default mid-read does not release the storage the read holds");
        {
            std::lock_guard<std::mutex> lock(gate->mutex);
            gate->released = true;
        }
        gate->changed.notify_all();
        worker.join();
        require(static_cast<bool>(asset), "the in-flight unbound read completes after the default is cleared");
        if (asset)
        {
            const std::string text = ovstorage::usd_resolver::test_support::readAssetText(
                asset, "the in-flight unbound read", require);
            const auto& expected = (*objects)[threadUrl];
            require(
                text == std::string(expected.begin(), expected.end()),
                "the in-flight unbound read returns the object's bytes");
        }
        asset.reset();
        require(
            gate->bridgeDestroyed,
            "the storage is released once the in-flight read has finished");
    }

    // (l) Registration changes race unbound reads on another thread. Each
    // registered storage is owned only by the default slot, so clearing it
    // drops the last host reference while the worker may be using it: the
    // call keeps the storage it took, and either completes or fails closed.
    // (k) pins the in-flight case; this loop adds unsynchronized coverage.
    {
        std::atomic<bool> stop{ false };
        std::atomic<int> completed{ 0 };
        std::thread worker([&] {
            const ArResolvedPath resolved(threadUrl);
            while (!stop.load())
            {
                if (resolver.OpenAsset(resolved))
                {
                    ++completed;
                }
            }
        });
        for (int round = 0; round < 1000; ++round)
        {
            auto raceOptions = ovstorage::usd_resolver::defaultResolverOptions();
            raceOptions.storageBridgeFactory = [objects]() {
                return std::make_unique<
                    ovstorage::usd_resolver::test_support::FakeStorageBridge>(objects);
            };
            auto raced = ovstorage::usd_resolver::createResolverStorage(std::move(raceOptions));
            ovstorage::usd_resolver::setDefaultResolverStorage(std::move(raced.storage));
            std::this_thread::yield();
            ovstorage::usd_resolver::setDefaultResolverStorage(nullptr);
        }
        stop = true;
        worker.join();
        std::cout << "registration race: " << completed.load() << " unbound opens completed\n";
        require(!resolver.OpenAsset(ArResolvedPath(threadUrl)),
            "after the race the cleared default serves no unbound call");
    }

    // (m) Closing a registered storage retires it at the next lookup. Use
    // fresh, known-present bytes so a cached layer cannot mask a closed open.
    const std::string closedDefaultUrl = stageUrl + "?closed-default";
    (*objects)[closedDefaultUrl] = (*objects)[stageUrl];
    auto closableOptions = ovstorage::usd_resolver::defaultResolverOptions();
    closableOptions.storageBridgeFactory = [objects]() {
        return std::make_unique<
            ovstorage::usd_resolver::test_support::FakeStorageBridge>(objects);
    };
    closableOptions.traceSink = trace.sink();
    auto closable = ovstorage::usd_resolver::createResolverStorage(
        std::move(closableOptions));
    require(closable.ok() && static_cast<bool>(closable.storage),
        "closable test storage is created");
    if (closable.ok() && closable.storage)
    {
        ovstorage::usd_resolver::setDefaultResolverStorage(closable.storage);
        {
            const auto context = resolver.CreateContextFromString("closable-default");
            const auto* replacement = context.Get<OpenUsdResolverContext>();
            require(replacement && replacement->storage() == closable.storage,
                "an open replacement default creates a context with the replacement storage");
        }
        closable.storage->close();
        require(closable.storage.use_count() == 2,
            "the default slot retains its closed storage until lookup");
        require(ovstorage::usd_resolver::getDefaultResolverStorage() == nullptr,
            "lookup retires a closed default storage");
        require(closable.storage.use_count() == 1,
            "lookup releases the default slot's storage reference");
        require(resolver.CreateContextFromString("closed-default").Get<OpenUsdResolverContext>() == nullptr,
            "CreateContextFromString omits the closed default storage");
        require(resolver.CreateDefaultContext().Get<
                    ovstorage::usd_resolver::OpenUsdResolverContext>() == nullptr,
            "CreateDefaultContext contains no retired storage");
        require(resolver.CreateDefaultContextForAsset(closedDefaultUrl).Get<
                    ovstorage::usd_resolver::OpenUsdResolverContext>() == nullptr,
            "CreateDefaultContextForAsset contains no retired storage");
        {
            ovstorage::usd_resolver::ScopedDefaultContext scoped;
            trace.clear();
            const auto stage = UsdStage::Open(closedDefaultUrl);
            require(!stage, "a closed default fails to open a known-present stage");
            const auto observation =
                ovstorage::usd_resolver::test_support::observeStage(stage, trace);
            require(observation.successfulOpenIdentifiers.empty(),
                "a closed default produces no successful open trace");
        }
    }

    // (n) Each lookup path retires a closed default and resets its
    // scope. Retiring the last storage reference must destroy host-owned
    // option captures outside the slot lock so their cleanup can re-enter.
    enum class RetirementLookup
    {
        Storage,
        Scope,
        UnboundRead,
    };
    const std::string closedUnboundUrl = stageUrl + "?closed-unbound";
    (*objects)[closedUnboundUrl] = (*objects)[stageUrl];
    for (const auto lookup :
         { RetirementLookup::Storage, RetirementLookup::Scope, RetirementLookup::UnboundRead })
    {
        bool observerDestroyed = false;
        bool observedEmptyDefault = false;
        bool observedResetScope = false;
        auto observer = std::shared_ptr<DefaultRetirementObserver>(
            new DefaultRetirementObserver{
                observerDestroyed, observedEmptyDefault, observedResetScope, nullptr });
        auto retirementOptions = ovstorage::usd_resolver::defaultResolverOptions();
        retirementOptions.storageBridgeFactory = [objects]() {
            return std::make_unique<
                ovstorage::usd_resolver::test_support::FakeStorageBridge>(objects);
        };
        retirementOptions.traceSink = [observer, sink = trace.sink()](
            const ovstorage::usd_resolver::ResolverTraceEvent& event) { sink(event); };
        auto retiring = ovstorage::usd_resolver::createResolverStorage(
            std::move(retirementOptions));
        require(retiring.ok() && static_cast<bool>(retiring.storage),
            "storage with a retirement observer is created");
        if (!retiring.ok() || !retiring.storage)
        {
            continue;
        }
        observer.reset();
        std::weak_ptr<ovstorage::usd_resolver::ResolverStorage> weakStorage = retiring.storage;
        ovstorage::usd_resolver::setDefaultResolverStorage(retiring.storage);
        require(ovstorage::usd_resolver::getDefaultResolverStorageScope()
                == ovstorage::usd_resolver::DefaultStorageScope::ContextsAndUnboundCalls,
            "retirement test starts with all unbound calls enabled");
        retiring.storage->close();
        retiring.storage.reset();
        require(!weakStorage.expired() && !observerDestroyed,
            "the default slot retains the closed storage and its option capture until lookup");
        trace.clear();
        if (lookup == RetirementLookup::Storage)
        {
            require(ovstorage::usd_resolver::getDefaultResolverStorage() == nullptr,
                "storage lookup retires a closed default");
        }
        else if (lookup == RetirementLookup::Scope)
        {
            require(ovstorage::usd_resolver::getDefaultResolverStorageScope()
                    == ovstorage::usd_resolver::DefaultStorageScope::ContextsOnly,
                "scope lookup retires a closed default and resets its scope");
        }
        else
        {
            require(!resolver.OpenAsset(ArResolvedPath(closedUnboundUrl)),
                "an unbound read retires a closed default and fails closed");
        }
        require(weakStorage.expired() && observerDestroyed,
            "each lookup releases the default slot's last storage reference");
        require(observedEmptyDefault && observedResetScope,
            "option-capture cleanup re-enters the accessors after storage and scope retirement");
        require(ovstorage::usd_resolver::getDefaultResolverStorageScope()
                == ovstorage::usd_resolver::DefaultStorageScope::ContextsOnly,
            "closed-default retirement leaves the scope reset");
        require(!UsdStage::Open(closedUnboundUrl),
            "a retired default cannot open a known-present stage without a binding");
        require(trace.snapshot().empty(),
            "a retired default receives no storage or resolver traces");
    }

    // (o) Retiring the last storage reference installs a read-enabled default
    // from the option capture's cleanup. Only a subsequent open may use it.
    {
        bool observerDestroyed = false;
        bool observedEmptyDefault = false;
        bool observedResetScope = false;
        auto observer = std::shared_ptr<DefaultRetirementObserver>(
            new DefaultRetirementObserver{
                observerDestroyed, observedEmptyDefault, observedResetScope, storage.storage });
        auto retirementOptions = ovstorage::usd_resolver::defaultResolverOptions();
        retirementOptions.traceSink = [observer](
            const ovstorage::usd_resolver::ResolverTraceEvent&) {};
        auto retiring = ovstorage::usd_resolver::createResolverStorage(
            std::move(retirementOptions));
        require(retiring.ok() && static_cast<bool>(retiring.storage),
            "storage with a retirement observer is created");
        if (retiring.ok() && retiring.storage)
        {
            observer.reset();
            std::weak_ptr<ovstorage::usd_resolver::ResolverStorage> weakStorage =
                retiring.storage;
            ovstorage::usd_resolver::setDefaultResolverStorage(retiring.storage);
            retiring.storage->close();
            retiring.storage.reset();
            require(!weakStorage.expired() && !observerDestroyed,
                "the default slot retains the closed storage and its option capture");
            require(!resolver.OpenAsset(ArResolvedPath(closedUnboundUrl)),
                "a read that retired the default cannot use the replacement for the same open");
            require(weakStorage.expired() && observerDestroyed && observedEmptyDefault && observedResetScope,
                "retirement destroys option captures outside the default-slot lock");
            require(ovstorage::usd_resolver::getDefaultResolverStorage() == storage.storage,
                "option-capture cleanup can register a replacement default");
            require(static_cast<bool>(resolver.OpenAsset(ArResolvedPath(closedUnboundUrl))),
                "the next read opens the same asset on the replacement default");
        }
    }

    // Clean up so the process-static default doesn't leak into other
    // tests running in the same process.
    ovstorage::usd_resolver::setDefaultResolverStorage(nullptr);
    std::filesystem::remove_all(root);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " default-context smoke failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "default-context smoke passed\n";
    return EXIT_SUCCESS;
}
