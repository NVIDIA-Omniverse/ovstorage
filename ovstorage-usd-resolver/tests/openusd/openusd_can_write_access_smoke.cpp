// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "../support/platform.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/token.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/primSpec.h>

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "support/fake_storage_bridge.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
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

void requireRejected(ArResolver& resolver, const ArResolvedPath& path,
    const std::string& reason)
{
    std::string whyNot = "stale diagnostic";
    const bool writable = resolver.CanWriteAssetToPath(path, &whyNot);
    require(!writable && whyNot.find(reason) != std::string::npos,
        "reject '" + path.GetPathString() + "' with '" + reason +
        "' (writable=" + (writable ? "true" : "false") + ", whyNot=" + whyNot + ")");
}

} // namespace

int main(int argc, char** argv)
{
    using namespace ovstorage::usd_resolver;
    using namespace ovstorage::usd_resolver::test_support;
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    ArSetPreferredResolver(kPrimaryResolverTypeName);
    const auto schemes = defaultResolverOptions().remoteUriSchemes;
    const std::string sceneBase = schemes.front() + "://example.com/write-access/";
    const std::string locked = sceneBase + "locked.usda";
    const std::string open = sceneBase + "open.usda";
    const std::string unconfigured = sceneBase + "unconfigured.usda";
    const std::string deniedLayer = sceneBase + "denied-layer.usda";
    auto objects = std::make_shared<ObjectMap>();
    for (const auto& address : { locked, open, unconfigured, deniedLayer })
    {
        (*objects)[address] = bytes("#usda 1.0\n");
    }

    std::vector<ResolverTraceEvent> events;
    auto captured = makeStorageCapturingBridge(objects, true,
        [&events](const ResolverTraceEvent& event) { events.push_back(event); });
    require(captured.ok(), "write-capable storage is created");
    if (!captured.ok())
    {
        return EXIT_FAILURE;
    }
    auto& bridge = *captured.bridge;
    const auto context = makeOpenUsdResolverContext(captured.result.storage);
    ArResolverContextBinder binder(context);
    ArResolver& resolver = ArGetResolver();

    std::string whyNot;
    const auto probe = [&](const std::string& address) {
        events.clear();
        bridge.clearWriteAccessChecks();
        whyNot = "stale diagnostic";
        return resolver.CanWriteAssetToPath(ArResolvedPath(address), &whyNot);
    };

    bridge.denyWriteAccess(locked, "acl denies write");
    require(!probe(locked), "an exact ACL denial rejects writing");
    require(whyNot.find(locked) != std::string::npos &&
        whyNot.find("denied") != std::string::npos &&
        whyNot.find("acl denies write") != std::string::npos,
        "exact denial names the address and backend reason: " + whyNot);

    bridge.allowWriteAccess(open);
    require(probe(open) && whyNot.empty(), "an exact allow clears whyNot and permits writing");
    require(bridge.writeAccessChecks() == std::vector<std::string>{ open },
        "allowed target reaches the bound bridge through ArGetResolver");
    require(probe(unconfigured) && whyNot.empty(),
        "an existing object without permission information preserves permissive behavior");
    require(bridge.writeAccessChecks() == std::vector<std::string>{ unconfigured },
        "an existing object does not walk parent prefixes");

    const std::string frozen = sceneBase + "frozen/";
    bridge.denyWriteAccess(frozen, "parent acl denies write");
    require(!probe(frozen + "new.usda"), "a missing child inherits a parent denial");
    require(whyNot.find(frozen) != std::string::npos &&
        whyNot.find("parent acl denies write") != std::string::npos,
        "parent denial names the denying prefix and reason: " + whyNot);
    require(bridge.writeAccessChecks() == std::vector<std::string>{ frozen + "new.usda", frozen },
        "missing target is checked before the nearest denying prefix");
    for (const auto* suffix : { "?redirect=https://elsewhere.example/path/", "#fragment/path/" })
    {
        const std::string decorated = frozen + "nested/new.usda" + suffix;
        require(!probe(decorated) && whyNot.find("parent acl denies write") != std::string::npos,
            "a query or fragment with slashes does not hide the parent denial");
        require(bridge.writeAccessChecks() == std::vector<std::string>{
            decorated, frozen + "nested/", frozen },
            "only URI path prefixes become parent probes through resolver dispatch");
    }

    const std::string free = sceneBase + "free/";
    bridge.allowWriteAccess(free);
    require(probe(free + "new.usda") && whyNot.empty(),
        "a missing child inherits a parent allow and clears whyNot");
    require(bridge.writeAccessChecks() == std::vector<std::string>{ free + "new.usda", free },
        "missing target is checked before the nearest allowing prefix");

    for (const auto code : { StorageErrorCode::Timeout, StorageErrorCode::Unavailable })
    {
        bridge.setWriteAccessStatusOverride(StorageStatus::error(code, "permission probe failed"));
        require(probe(locked) && whyNot.empty(),
            std::string(toString(code)) + " permits an attempt and clears whyNot");
        require(std::any_of(events.begin(), events.end(), [&](const ResolverTraceEvent& event) {
            return (event.operation == "can_write.end" || event.operation == "write_access.end") &&
                event.identifier == locked && event.status.code == code &&
                event.status.message == "permission probe failed";
        }), std::string(toString(code)) + " is preserved in the completion trace for the target");
    }
    bridge.setWriteAccessStatusOverride(std::nullopt);
    require(!probe(locked), "resetting the transient override restores the denial");

    bridge.clearWriteAccessChecks();
    require(resolver.CanWriteAssetToPath(ArResolvedPath(), nullptr) ==
            ArDefaultResolver().CanWriteAssetToPath(ArResolvedPath(), nullptr),
        "the primary forwards an empty path to the downstream resolver");
    const auto localDirectory = std::filesystem::temp_directory_path();
    require(resolver.CanWriteAssetToPath(ArResolvedPath(pathToUtf8(localDirectory)), nullptr),
        "the writable local directory passes the filesystem permission check");

    // Ar intercepts package members before dispatch. Also exercise the selected
    // primary directly so its routed write guard must reject the member.
    const ArResolvedPath member(sceneBase + "archive.usdz[inner.usd]");
    requireRejected(ArGetUnderlyingResolver(), member, "package-inner identifiers are not writable storage objects");
    requireRejected(resolver, member, "Cannot open package-relative paths for write");

    // A binder is thread-local: this worker must not inherit the main thread's
    // writable storage. Read its result only after joining.
    bool unboundWritable = true;
    std::string unboundWhyNot;
    std::thread unbound([&]() {
        unboundWritable = ArGetResolver().CanWriteAssetToPath(ArResolvedPath(open), &unboundWhyNot);
    });
    unbound.join();
    require(!unboundWritable && unboundWhyNot == "no storage route serves " + open,
        "unbound worker rejects writing to the unserved URL: " + unboundWhyNot);

    if (schemes.size() > 1)
    {
        auto options = defaultResolverOptions();
        options.remoteUriSchemes = { schemes.front() };
        FakeStorageBridge* narrowedBridge = nullptr;
        options.storageBridgeFactory = [objects, &narrowedBridge]() {
            auto result = std::make_unique<FakeStorageBridge>(objects);
            result->setCanWrite(true);
            narrowedBridge = result.get();
            return result;
        };
        auto narrowed = createResolverStorage(std::move(options));
        require(narrowed.ok() && narrowedBridge, "scheme-narrowed storage is created");
        if (narrowed.ok() && narrowedBridge)
        {
            ArResolverContextBinder narrowedBinder(makeOpenUsdResolverContext(narrowed.storage));
            const std::string disabled = schemes[1] + "://example.com/disabled.usda";
            std::string reason;
            require(!resolver.CanWriteAssetToPath(ArResolvedPath(disabled + "?token=test"), &reason) &&
                    reason == "no storage route serves " + disabled + "?<redacted>",
                "disabled scheme reports the redacted unserved URL: " + reason);
            require(narrowedBridge->writeAccessChecks().empty(), "disabled scheme never probes access");
        }
    }
    else
    {
        std::cout << "scheme-narrowing case omitted: only one scheme is advertised\n";
    }

    auto readOnly = makeStorageCapturingBridge(objects, false);
    require(readOnly.ok(), "non-writable storage is created");
    if (readOnly.ok())
    {
        ArResolverContextBinder readOnlyBinder(makeOpenUsdResolverContext(readOnly.result.storage));
        requireRejected(resolver, ArResolvedPath(open), "does not advertise write support");
        require(readOnly.bridge->writeAccessChecks().empty(), "route capability gate never probes access");
        require(readOnly.bridge->writeCallCount() == 0, "non-writable route never calls write");
    }
    require(bridge.writeAccessChecks().empty(), "early gates never reach the original access probe");

    auto writeOnly = makeStorageCapturingBridge(objects, true);
    require(writeOnly.ok(), "write-only storage is created");
    if (writeOnly.ok())
    {
        writeOnly.bridge->setCanRead(false);
        ArResolverContextBinder writeOnlyBinder(makeOpenUsdResolverContext(writeOnly.result.storage));
        const std::string target = "s3://example.com/write-access/upload.usda";
        const auto resolved = resolver.ResolveForNewAsset(resolver.CreateIdentifierForNewAsset(target));
        require(resolved == ArResolvedPath(target) && resolver.CanWriteAssetToPath(resolved, nullptr),
            "the primary routes a core write to a write-only bridge");
        const auto writer = resolver.OpenAssetForWrite(resolved, ArResolver::WriteMode::Replace);
        const auto body = bytes("#usda 1.0\n# upload\n");
        require(writer && writer->Write(body.data(), body.size(), 0) == body.size() && writer->Close(),
            "the write-only bridge accepts a Replace write");
        const auto stored = objects->find(target);
        require(stored != objects->end() && stored->second == body && writeOnly.bridge->writeCallCount() == 1 &&
                writeOnly.bridge->materializeCallCount() == 0,
            "Replace delivers the exact bytes without reading the destination");
        {
            TfErrorMark mark;
            require(!resolver.OpenAsset(resolved), "the write-only bridge cannot open the object for reading");
            mark.Clear();
        }
        const ArResolvedPath unrouted("custom://example.com/write-access/upload.usda");
        requireRejected(resolver, unrouted, "no storage route serves");
        require(!resolver.OpenAssetForWrite(unrouted, ArResolver::WriteMode::Replace),
            "a write-only bridge with default route ownership cannot claim a custom scheme");
    }

    // SDK producer proof: a dirty, readable layer cannot Save through a denied
    // address, even though the route advertises write support.
    bridge.denyWriteAccess(deniedLayer, "layer acl denies write");
    auto layer = SdfLayer::FindOrOpen(deniedLayer);
    require(static_cast<bool>(layer), "denied layer remains readable through the bound resolver");
    if (layer)
    {
        auto prim = SdfPrimSpec::New(layer, "World", SdfSpecifierDef, TfToken("Xform"));
        require(static_cast<bool>(prim) && layer->IsDirty(), "authoring a prim makes the layer dirty");
        bridge.clearWriteAccessChecks();
        events.clear();
        const auto writesBefore = bridge.writeCallCount();
        {
            TfErrorMark mark;
            require(!layer->Save(), "SdfLayer::Save rejects per-address write denial");
            mark.Clear();
        }
        require(bridge.writeAccessChecks() == std::vector<std::string>{ deniedLayer },
            "SdfLayer::Save consults the denying address through the resolver");
        require(bridge.writeCallCount() == writesBefore,
            "denied SdfLayer::Save never calls StorageBridge::write");
        require(std::none_of(bridge.writeRequests().begin(), bridge.writeRequests().end(),
            [&](const StorageWriteRequest& request) { return request.identifier == deniedLayer; }),
            "denied layer has no recorded write requests");
        require(objects->at(deniedLayer) == bytes("#usda 1.0\n"), "denied layer bytes remain unchanged");
    }
    require(bridge.writeCallCount() == 0, "permission checks and denied Save perform no writes");

    if (g_failures != 0)
    {
        std::cerr << g_failures << " can-write-access smoke failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "openusd-can-write-access smoke passed\n";
    return EXIT_SUCCESS;
}
