// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// OpenUSD checkpoint-message acceptance against fake bridges.

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/token.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/sdf/primSpec.h>
#include <pxr/usd/usd/editTarget.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "support/fake_storage_bridge.hpp"
#include "support/stage_acceptance.hpp"

#include <condition_variable>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>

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

using namespace ovstorage::usd_resolver;
using test_support::FakeStorageBridge;
using test_support::ObjectMap;

void requireSingleWrite(
    const FakeStorageBridge& bridge,
    const std::string& identifier,
    const std::optional<std::string>& message,
    const std::string& producer)
{
    const auto& requests = bridge.writeRequests();
    require(requests.size() == 1, producer + " issues exactly one bridge write");
    for (const auto& request : requests)
    {
        require(request.identifier == identifier,
            producer + " writes the intended destination");
        require(request.message == message,
            producer + " carries the expected message");
    }
}

void authorPrim(const SdfLayerHandle& layer, const std::string& name)
{
    require(static_cast<bool>(SdfPrimSpec::New(
        layer, name, SdfSpecifier::SdfSpecifierDef, TfToken("Xform"))),
        "layer accepts prim " + name);
}

// Return results to the joining thread; require() and g_failures are not shared
// between workers. Each new prim makes the layer dirty before Save.
bool saveWithPrim(const SdfLayerHandle& layer, const std::string& name)
{
    return layer && SdfPrimSpec::New(
        layer, name, SdfSpecifier::SdfSpecifierDef, TfToken("Xform")) && layer->Save();
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    const std::string sceneBase =
        defaultResolverOptions().remoteUriSchemes.front() + "://example.com/scene/";
    auto objects = std::make_shared<ObjectMap>();
    auto storageWithBridge = test_support::makeStorageCapturingBridge(objects, true);
    require(storageWithBridge.ok(), "storage creation succeeds");
    if (!storageWithBridge.ok())
    {
        return EXIT_FAILURE;
    }
    auto* bridge = storageWithBridge.bridge;

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    auto context = makeOpenUsdResolverContext(
        storageWithBridge.result.storage, "openusd-write-message-smoke");
    ArResolverContextBinder binder(context);

    // Case 1: the untouched process default is absent for creation and Save.
    {
        const std::string url = sceneBase + "no-message.usda";
        auto layer = SdfLayer::CreateNew(url);
        require(static_cast<bool>(layer), "no-message layer creation succeeds");
        requireSingleWrite(*bridge, url, std::nullopt, "no-message CreateNew");
        bridge->clearWriteRequests();
        if (layer)
        {
            authorPrim(layer, "WithoutMessage");
            require(layer->Save(), "no-message Save succeeds");
        }
        requireSingleWrite(*bridge, url, std::nullopt, "no-message Save");
        clearDefaultWriteMessage();
    }

    // Case 2: changing the default affects subsequent saves of the same layer.
    {
        const std::string url = sceneBase + "set-clear.usda";
        setDefaultWriteMessage("m1");
        bridge->clearWriteRequests();
        auto layer = SdfLayer::CreateNew(url);
        require(static_cast<bool>(layer), "set/clear layer creation succeeds");
        requireSingleWrite(*bridge, url, "m1", "set-default CreateNew");
        bridge->clearWriteRequests();
        if (layer)
        {
            authorPrim(layer, "WithMessage");
            require(layer->Save(), "set-default Save succeeds");
        }
        requireSingleWrite(*bridge, url, "m1", "set-default Save");

        clearDefaultWriteMessage();
        bridge->clearWriteRequests();
        if (layer)
        {
            authorPrim(layer, "AfterClear");
            require(layer->Save(), "cleared-default Save succeeds");
        }
        requireSingleWrite(*bridge, url, std::nullopt, "cleared-default Save");
        clearDefaultWriteMessage();
    }

    // Case 3: Close uses the message captured at open, even after clearing it.
    {
        const std::string url = sceneBase + "captured.usda";
        const std::string m3 = "checkpoint-text-7f3a";
        bridge->clearWriteRequests();
        setDefaultWriteMessage(m3);
        auto resolved = ArGetResolver().ResolveForNewAsset(url);
        require(resolved.GetPathString() == url, "capture destination resolves");
        auto asset = ArGetResolver().OpenAssetForWrite(resolved, ArResolver::WriteMode::Replace);
        clearDefaultWriteMessage();
        require(static_cast<bool>(asset), "capture-at-open asset opens");
        require(bridge->writeRequests().empty(), "opening an asset does not upload");
        if (asset)
        {
            const std::string body = "#usda 1.0\ndef Xform \"Captured\" {}\n";
            require(asset->Write(body.data(), body.size(), 0) == body.size(),
                "capture-at-open Write accepts all bytes");
            require(asset->Close(), "capture-at-open Close succeeds");
        }
        requireSingleWrite(*bridge, url, m3, "capture-at-open Close");
        clearDefaultWriteMessage();
    }

    // Case 4: both dirty layers receive the default during one UsdStage::Save.
    {
        const std::string rootUrl = sceneBase + "root.usda";
        const std::string subUrl = sceneBase + "sub.usda";
        auto stage = UsdStage::CreateNew(rootUrl);
        auto sublayer = SdfLayer::CreateNew(subUrl);
        require(static_cast<bool>(stage), "two-layer stage creation succeeds");
        require(static_cast<bool>(sublayer), "sublayer creation succeeds");
        if (stage && sublayer)
        {
            stage->GetRootLayer()->GetSubLayerPaths().push_back(subUrl);
            require(stage->DefinePrim(SdfPath("/RootPrim"), TfToken("Xform")).IsValid(),
                "root prim authoring succeeds");
            stage->SetEditTarget(UsdEditTarget(sublayer));
            require(stage->DefinePrim(SdfPath("/SubPrim"), TfToken("Xform")).IsValid(),
                "sublayer prim authoring succeeds");
            require(stage->GetRootLayer()->IsDirty() && sublayer->IsDirty(),
                "both stage layers are dirty before Save");
        }
        bridge->clearWriteRequests();
        setDefaultWriteMessage("m4");
        if (stage && sublayer)
        {
            stage->Save();
            require(!stage->GetRootLayer()->IsDirty() && !sublayer->IsDirty(),
                "stage Save leaves both layers clean");
        }
        const auto& requests = bridge->writeRequests();
        require(requests.size() == 2, "stage Save issues exactly two bridge writes");
        std::size_t rootWrites = 0;
        std::size_t subWrites = 0;
        for (const auto& request : requests)
        {
            rootWrites += request.identifier == rootUrl;
            subWrites += request.identifier == subUrl;
            require(request.message == std::optional<std::string>("m4"),
                "each stage Save write carries m4");
        }
        require(rootWrites == 1 && subWrites == 1,
            "stage Save writes each layer identifier exactly once");
        clearDefaultWriteMessage();
    }

    // Case 5: Replace and create-on-missing Update retain their preconditions.
    for (const auto mode : {ArResolver::WriteMode::Replace, ArResolver::WriteMode::Update})
    {
        const bool replace = mode == ArResolver::WriteMode::Replace;
        const std::string producer = replace ? "Replace" : "Update";
        const std::string url = sceneBase + (replace ? "replace.usda" : "update-missing.usda");
        require(objects->count(url) == 0, producer + " destination is missing");
        bridge->clearWriteRequests();
        setDefaultWriteMessage("m5");
        auto resolved = ArGetResolver().ResolveForNewAsset(url);
        require(resolved.GetPathString() == url, producer + " destination resolves");
        auto asset = ArGetResolver().OpenAssetForWrite(resolved, mode);
        require(static_cast<bool>(asset), producer + " opens a writable asset");
        if (asset)
        {
            const std::string body = "#usda 1.0\ndef Xform \"Mode\" {}\n";
            require(asset->Write(body.data(), body.size(), 0) == body.size(),
                producer + " Write accepts all bytes");
            require(asset->Close(), producer + " Close succeeds");
        }
        requireSingleWrite(*bridge, url, "m5", producer);
        for (const auto& request : bridge->writeRequests())
        {
            require(request.precondition.kind == (replace
                    ? StorageWritePrecondition::Kind::Overwrite
                    : StorageWritePrecondition::Kind::Fail),
                producer + " preserves the intended precondition");
        }
        clearDefaultWriteMessage();
    }

    // Case 6: an explicit empty string clears a previously nonempty default.
    {
        const std::string url = sceneBase + "empty-message.usda";
        setDefaultWriteMessage("before-empty");
        setDefaultWriteMessage("");
        bridge->clearWriteRequests();
        auto layer = SdfLayer::CreateNew(url);
        require(static_cast<bool>(layer), "empty-message layer creation succeeds");
        requireSingleWrite(*bridge, url, std::nullopt, "empty-message CreateNew");
        bridge->clearWriteRequests();
        if (layer)
        {
            authorPrim(layer, "EmptyMessage");
            require(layer->Save(), "empty-message Save succeeds");
        }
        requireSingleWrite(*bridge, url, std::nullopt, "empty-message Save");
        clearDefaultWriteMessage();
    }

    // Case 7: B saves while A holds an override; neither fake bridge nor object
    // map is shared between workers, and all observations happen after joining.
    {
        auto storageA = test_support::makeStorageCapturingBridge(
            std::make_shared<ObjectMap>(), true);
        auto storageB = test_support::makeStorageCapturingBridge(
            std::make_shared<ObjectMap>(), true);
        require(storageA.ok() && storageB.ok(), "thread storages are created");
        setDefaultWriteMessage("m1");
        if (storageA.ok() && storageB.ok())
        {
            const std::string urlA = sceneBase + "thread-a.usda";
            const std::string urlB = sceneBase + "thread-b.usda";
            std::mutex mutex;
            std::condition_variable condition;
            bool overrideActive = false;
            bool bFinished = false;
            bool aScopedSaved = false;
            bool aDefaultSaved = false;
            bool bSaved = false;

            std::thread threadA([&] {
                ArResolverContextBinder threadBinder(makeOpenUsdResolverContext(
                    storageA.result.storage, "write-message-thread-a"));
                auto layer = SdfLayer::CreateNew(urlA);
                storageA.bridge->clearWriteRequests();
                {
                    ScopedWriteMessage scoped("m2");
                    {
                        std::lock_guard<std::mutex> lock(mutex);
                        overrideActive = true;
                    }
                    condition.notify_all();
                    {
                        std::unique_lock<std::mutex> lock(mutex);
                        condition.wait(lock, [&] { return bFinished; });
                    }
                    aScopedSaved = saveWithPrim(layer, "Scoped");
                }
                aDefaultSaved = saveWithPrim(layer, "AfterScope");
            });
            std::thread threadB([&] {
                ArResolverContextBinder threadBinder(makeOpenUsdResolverContext(
                    storageB.result.storage, "write-message-thread-b"));
                {
                    std::unique_lock<std::mutex> lock(mutex);
                    condition.wait(lock, [&] { return overrideActive; });
                }
                auto layer = SdfLayer::CreateNew(urlB);
                storageB.bridge->clearWriteRequests();
                bSaved = saveWithPrim(layer, "Default");
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    bFinished = true;
                }
                condition.notify_all();
            });
            threadA.join();
            threadB.join();

            require(aScopedSaved, "thread A saves inside its message scope");
            require(aDefaultSaved, "thread A saves after its message scope");
            require(bSaved, "thread B saves while A holds its message scope");
            requireSingleWrite(*storageB.bridge, urlB, "m1", "thread B Save");
            const auto& requests = storageA.bridge->writeRequests();
            require(requests.size() == 2, "thread A issues exactly two Save writes");
            if (requests.size() == 2)
            {
                require(requests[0].identifier == urlA && requests[1].identifier == urlA,
                    "both thread A saves reach its own bridge destination");
                require(requests[0].message == std::optional<std::string>("m2"),
                    "thread A scoped Save carries m2");
                require(requests[1].message == std::optional<std::string>("m1"),
                    "thread A post-scope Save restores m1");
            }
        }
        clearDefaultWriteMessage();
    }

    // Case 8: nested overrides restore the outer value and then the default;
    // an empty override suppresses the default only until its scope exits.
    {
        const std::string url = sceneBase + "nested-message.usda";
        setDefaultWriteMessage("m1");
        auto layer = SdfLayer::CreateNew(url);
        require(static_cast<bool>(layer), "nested-message layer creation succeeds");
        const auto saveAndCheck = [&](const std::string& name,
                                      const std::optional<std::string>& message) {
            bridge->clearWriteRequests();
            require(saveWithPrim(layer, name), name + " Save succeeds");
            requireSingleWrite(*bridge, url, message, name + " Save");
        };
        {
            ScopedWriteMessage outer("x");
            {
                ScopedWriteMessage inner("y");
                saveAndCheck("InnerScope", "y");
            }
            saveAndCheck("OuterScope", "x");
        }
        saveAndCheck("AfterOuterScope", "m1");
        {
            ScopedWriteMessage empty("");
            saveAndCheck("EmptyScope", std::nullopt);
        }
        saveAndCheck("AfterEmptyScope", "m1");
        clearDefaultWriteMessage();
    }

    // Case 9: trace callbacks expose only the message's byte length, never its
    // text. The UTF-8 suffix distinguishes byte length from character count.
    {
        test_support::StageTraceRecorder trace;
        FakeStorageBridge* traceBridge = nullptr;
        auto options = defaultResolverOptions();
        options.traceSink = trace.sink();
        options.storageBridgeFactory = [&traceBridge] {
            auto fake = std::make_unique<FakeStorageBridge>(std::make_shared<ObjectMap>());
            fake->setCanWrite(true);
            traceBridge = fake.get();
            return fake;
        };
        auto tracedStorage = createResolverStorage(std::move(options));
        require(tracedStorage.ok() && traceBridge, "traced storage creation succeeds");
        if (tracedStorage.ok() && traceBridge)
        {
            ArResolverContextBinder traceBinder(makeOpenUsdResolverContext(
                tracedStorage.storage, "write-message-trace"));
            const std::string url = sceneBase + "trace-message.usda";
            const std::string message = u8"private-checkpoint-7f3a-\u03c0";
            auto layer = SdfLayer::CreateNew(url);
            require(static_cast<bool>(layer), "trace-message layer creation succeeds");
            trace.clear();
            traceBridge->clearWriteRequests();
            setDefaultWriteMessage(message);
            require(saveWithPrim(layer, "WithPrivateMessage"), "traced message Save succeeds");
            requireSingleWrite(*traceBridge, url, message, "traced message Save");

            clearDefaultWriteMessage();
            traceBridge->clearWriteRequests();
            require(saveWithPrim(layer, "WithoutMessage"), "traced no-message Save succeeds");
            requireSingleWrite(*traceBridge, url, std::nullopt, "traced no-message Save");

            std::size_t lengthEvents = 0;
            std::size_t noneEvents = 0;
            for (const auto& event : trace.snapshot())
            {
                require(event.operation.find(message) == std::string::npos &&
                        event.identifier.find(message) == std::string::npos &&
                        event.status.message.find(message) == std::string::npos &&
                        event.message.find(message) == std::string::npos,
                    "trace event fields never contain checkpoint message text");
                if (event.operation == "write.begin" && event.identifier == url)
                {
                    lengthEvents += event.message ==
                        "write message: " + std::to_string(message.size()) + " bytes";
                    noneEvents += event.message == "write message: none";
                }
            }
            require(lengthEvents == 1, "message Save trace reports its exact byte length");
            require(noneEvents == 1, "no-message Save trace reports write message: none");
        }
        clearDefaultWriteMessage();
    }

    if (g_failures != 0)
    {
        std::cerr << g_failures << " OpenUSD write-message smoke failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "OpenUSD write-message acceptance smoke passed\n";
    return EXIT_SUCCESS;
}
