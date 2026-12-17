// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// OpenUSD-level write acceptance smoke. Exercises `SdfLayer::CreateNew`,
// `SdfLayer::Save`, and `UsdStage::Export` against the fake bridge,
// proving OpenUSD's write path calls our resolver overrides with the
// intended Update/Replace mode and the bytes reach the storage bridge.
//
// Uses a fake bridge (not a real ovstorage backend) for two reasons:
//   1. Deterministic CI without network dependencies.
//   2. The current ovstorage HTTP plugin does not implement write —
//      `Capabilities::empty()` in `ovstorage-plugin-http/src/lib.rs`.
//      Real end-to-end writes are verified against S3 via the
//      env-var-gated `live_write_stage` smoke.
//
// Assertions:
//   - `SdfLayer::CreateNew()` creates the initial USDC object, then
//     `SdfLayer::Save()` selects Update with If-Match and preserves bytes
//     outside the producer's writes.
//   - `UsdStage::Export(url)` selects Replace for both missing and existing
//     destinations, discarding old bytes completely.
//   - a competing write between USDC materialization and Save fails closed.
//   - direct `OpenAssetForWrite(Update)` on a missing destination closes with
//     a create-only precondition and round-trips the authored prim.
//   - `SdfLayer::CreateNew` to a missing target succeeds through Replace on
//     routes that refuse or ignore `no_overwrite`, and a loaded USDC layer's
//     `Save()` after the remote object was deleted recreates it create-only
//     on a capable route but fails at open, with the diagnostic naming the
//     route and capability, on routes without create-only.
//   - Reopening the Save and Export destinations composes valid stages with
//     the authored prims (proves USDA/USDC round-trip through the resolver's
//     read+write paths).

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/token.h>
#include <pxr/usd/ar/resolvedPath.h>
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
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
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

using ovstorage::usd_resolver::test_support::bytes;
using ovstorage::usd_resolver::test_support::FakeStorageBridge;
using ovstorage::usd_resolver::test_support::ObjectMap;

void checkFakeWriteAccess()
{
    using namespace ovstorage::usd_resolver;
    const std::string root = defaultResolverOptions().remoteUriSchemes.front() +
        "://example.com/";
    const std::string parent = root + "scene/";
    const std::string target = parent + "nested/new.usda";
    auto objects = std::make_shared<ObjectMap>();
    std::vector<ResolverTraceEvent> events;
    auto captured = test_support::makeStorageCapturingBridge(objects, true,
        [&events](const ResolverTraceEvent& event) { events.push_back(event); });
    require(captured.ok(), "write-access fixture storage is created");
    if (!captured.ok())
    {
        return;
    }
    auto& bridge = *captured.bridge;
    require(bridge.checkWriteAccess(target).outcome == StorageWriteAccessOutcome::Unreported,
        "missing objects default to unreported");
    require(bridge.writeAccessChecks() == std::vector<std::string>{
        target, parent + "nested/", parent, root },
        "missing target records nearest-first parents through the authority root");
    bridge.clearWriteAccessChecks();
    require(bridge.writeAccessChecks().empty(), "recorded checks can be cleared");

    bridge.denyWriteAccess(root, "root is read-only");
    bridge.allowWriteAccess(parent);
    require(bridge.checkWriteAccess(target).outcome == StorageWriteAccessOutcome::Allowed,
        "nearest explicit parent answer wins over a root denial");
    require(bridge.writeAccessChecks() == std::vector<std::string>{
        target, parent + "nested/", parent }, "walk stops at the first explicit answer");
    bridge.denyWriteAccess(parent, "parent is read-only");
    const auto denied = captured.result.storage->checkWriteAccess(target);
    require(denied.outcome == StorageWriteAccessOutcome::Denied &&
        denied.address == parent && denied.reason == "parent is read-only",
        "parent denial preserves address and reason, taking priority over allow");
    require(events.size() == 2 && events.front().operation == "write_access.begin" &&
        events.back().operation == "write_access.end",
        "capturing storage forwards write-access trace events to the supplied sink");

    (*objects)[target] = bytes("existing");
    bridge.clearWriteAccessChecks();
    require(bridge.checkWriteAccess(target).outcome == StorageWriteAccessOutcome::Unreported &&
        bridge.writeAccessChecks() == std::vector<std::string>{ target },
        "existing objects do not inherit parent answers");
    bridge.allowWriteAccess(target);
    require(bridge.checkWriteAccess(target).outcome == StorageWriteAccessOutcome::Allowed,
        "exact allow applies to existing objects");
    bridge.denyWriteAccess(target, "target is read-only");
    require(bridge.checkWriteAccess(target).address == target,
        "exact denial names the target");
    bridge.setWriteAccessStatusOverride(StorageStatus::error(StorageErrorCode::Timeout, "retry"));
    bridge.clearWriteAccessChecks();
    const auto error = bridge.checkWriteAccess(target);
    require(error.outcome == StorageWriteAccessOutcome::Error &&
        error.status.code == StorageErrorCode::Timeout && error.status.message == "retry" &&
        bridge.writeAccessChecks() == std::vector<std::string>{ target },
        "transient override wins over exact answers and records only the target");
    bridge.setWriteAccessStatusOverride(std::nullopt);
    require(bridge.checkWriteAccess(target).outcome == StorageWriteAccessOutcome::Denied,
        "clearing the override restores configured answers");

    bridge.clearWriteAccessChecks();
    require(bridge.checkWriteAccess(parent + "nested/").address == parent &&
        bridge.writeAccessChecks() == std::vector<std::string>{ parent + "nested/", parent },
        "trailing slash is removed before walking to the parent");
    for (const auto* suffix : { "?redirect=https://elsewhere.example/path/",
             "#fragment/path/", "?next=x/y#part/z/" })
    {
        const std::string decorated = target + suffix;
        bridge.clearWriteAccessChecks();
        require(bridge.checkWriteAccess(decorated).address == parent &&
            bridge.writeAccessChecks() == std::vector<std::string>{
                decorated, parent + "nested/", parent },
            "parent prefixes exclude query and fragment slashes while the target stays exact");

        const std::string pathless = root.substr(0, root.size() - 1) + suffix;
        bridge.clearWriteAccessChecks();
        require(bridge.checkWriteAccess(pathless).outcome == StorageWriteAccessOutcome::Unreported &&
            bridge.writeAccessChecks() == std::vector<std::string>{ pathless },
            "a slash in the query or fragment does not supply a URI path");
    }

    std::string deepest = root;
    for (int i = 0; i < 7; ++i)
    {
        deepest += "missing/";
    }
    bridge.clearWriteAccessChecks();
    const auto eighthParent = bridge.checkWriteAccess(deepest + "new.usda");
    require(eighthParent.outcome == StorageWriteAccessOutcome::Denied &&
        eighthParent.address == root && bridge.writeAccessChecks().size() == 9 &&
        bridge.writeAccessChecks().front() == deepest + "new.usda" &&
        bridge.writeAccessChecks().back() == root,
        "the eighth parent probe reaches the authority root and preserves its denial");
    bridge.clearWriteAccessChecks();
    const auto ninthParent = bridge.checkWriteAccess(deepest + "missing/new.usda");
    require(ninthParent.outcome == StorageWriteAccessOutcome::Unreported &&
        bridge.writeAccessChecks().size() == 9 &&
        bridge.writeAccessChecks().front() == deepest + "missing/new.usda" &&
        bridge.writeAccessChecks().back() == root + "missing/",
        "the ninth parent is outside the probe budget and cannot supply a root denial");
    for (const auto& address : { root, root.substr(0, root.size() - 1), std::string() })
    {
        bridge.clearWriteAccessChecks();
        bridge.checkWriteAccess(address);
        require(bridge.writeAccessChecks() == std::vector<std::string>{ address },
            "root and shorter identifiers never walk into the authority or scheme");
    }
    require(bridge.writeCallCount() == 0, "permission checks never write objects");
}

void checkResolverWriteAccess()
{
    using namespace ovstorage::usd_resolver;
    const std::string scheme = defaultResolverOptions().remoteUriSchemes.front();
    const std::string parent = scheme + "://example.com/permissions/";
    const std::string target = parent + "new.usda";
    auto objects = std::make_shared<ObjectMap>();
    std::vector<ResolverTraceEvent> events;
    auto captured = test_support::makeStorageCapturingBridge(objects, true,
        [&events](const ResolverTraceEvent& event) { events.push_back(event); });
    require(captured.ok(), "resolver write-access storage is created");
    if (!captured.ok())
    {
        return;
    }
    ArResolverContextBinder binder(makeOpenUsdResolverContext(captured.result.storage));
    auto& resolver = ArGetResolver();
    auto& bridge = *captured.bridge;
    std::string whyNot;
    const auto probe = [&](const std::string& address) {
        events.clear();
        bridge.clearWriteAccessChecks();
        whyNot = "stale diagnostic";
        return resolver.CanWriteAssetToPath(ArResolvedPath(address), &whyNot);
    };
    const auto requireTrace = [&](StorageErrorCode code, const std::string& message) {
        require(!events.empty() && events.back().operation == "can_write.end" &&
            events.back().status.code == code && events.back().message == message,
            "write-check completion reports the decision and actual status");
    };

    (*objects)[target] = bytes("existing");
    require(probe(target) && whyNot.empty(), "unreported access permits writing with empty whyNot");
    requireTrace(StorageErrorCode::Success, std::string(toString(StorageWriteAccessOutcome::Unreported)));
    bridge.allowWriteAccess(target);
    require(probe(target + ":SDF_FORMAT_ARGS:format=usda") && whyNot.empty(),
        "allowed access permits writing with empty whyNot");
    require(bridge.writeAccessChecks() == std::vector<std::string>{ target },
        "write-access probe receives the normalized provider target");
    requireTrace(StorageErrorCode::Success, std::string(toString(StorageWriteAccessOutcome::Allowed)));

    bridge.denyWriteAccess(target, "object is read-only");
    require(!probe(target) && whyNot == "write access denied at '" + target + "': object is read-only",
        "changed permissions are probed again and name the denying object and reason");
    requireTrace(StorageErrorCode::PermissionDenied, whyNot);
    require(!resolver.CanWriteAssetToPath(ArResolvedPath(target), nullptr),
        "denial also works without a whyNot output");

    bridge.denyWriteAccess(parent, "");
    require(!probe(parent + "missing.usda") &&
        whyNot == "write access denied at '" + parent + "' by the storage backend",
        "parent denial names the parent and supplies the empty-reason fallback");
    require(bridge.writeAccessChecks() == std::vector<std::string>{ parent + "missing.usda", parent },
        "missing target probes the nearest denying parent");

    const std::string secretTarget = scheme +
        "://user:address-secret@example.com/private.usda?token=query-secret";
    bridge.denyWriteAccess(secretTarget,
        "policy denies https://user:reason-secret@example.com/policy?token=policy-secret");
    require(!probe(secretTarget) && whyNot.find("policy denies") != std::string::npos &&
        whyNot.find("example.com/private.usda") != std::string::npos,
        "denial retains useful address and backend reason");
    for (const auto& secret : { "address-secret", "query-secret", "reason-secret", "policy-secret" })
    {
        require(whyNot.find(secret) == std::string::npos, "whyNot redacts credentials");
        for (const auto& event : events)
        {
            require((event.identifier + event.message + event.status.message).find(secret) ==
                std::string::npos, "write-check traces redact credentials");
        }
    }

    for (const auto code : { StorageErrorCode::Timeout, StorageErrorCode::BackendError,
             StorageErrorCode::PermissionDenied, StorageErrorCode::NotFound })
    {
        bridge.setWriteAccessStatusOverride(StorageStatus::error(code, "probe failed"));
        require(probe(target) && whyNot.empty(),
            "probe errors permit the attempt and clear whyNot, even with a prior denial");
        requireTrace(code,
            "write access check failed; permitting the attempt, Close() reports the outcome");
        require(!events.empty() && events.back().status.message == "probe failed",
            "permissive error trace retains the backend status message");
    }

    bridge.setCanWrite(false);
    require(!probe(target) && whyNot ==
        "configured ovstorage backend does not advertise write support for this route",
        "route capability rejection preserves its diagnostic");
    require(bridge.writeAccessChecks().empty(), "route capability gate precedes the access probe");
    require(bridge.writeCallCount() == 0, "resolver permission checks never call write");
}

bool containsBytes(
    const std::vector<std::uint8_t>& haystack,
    const std::vector<std::uint8_t>& needle)
{
    return std::search(
               haystack.begin(), haystack.end(), needle.begin(), needle.end()) !=
        haystack.end();
}

void requireSingleWrite(
    const FakeStorageBridge& bridge,
    const std::string& identifier,
    ovstorage::usd_resolver::StorageWritePrecondition::Kind precondition,
    const std::string& producer)
{
    const auto& requests = bridge.writeRequests();
    require(requests.size() == 1,
        producer + " issues exactly one bridge write");
    if (requests.size() != 1)
    {
        std::cerr << "  observed " << requests.size()
                  << " bridge write request(s):\n";
        for (const auto& request : requests)
        {
            std::cerr << "    " << request.identifier
                      << " precondition="
                      << static_cast<int>(request.precondition.kind)
                      << " bytes=" << request.bytes.size() << '\n';
        }
    }
    if (requests.size() == 1)
    {
        require(requests.front().identifier == identifier,
            producer + " writes the intended destination");
        require(requests.front().precondition.kind == precondition,
            producer + " selects the intended write mode/precondition");
        if (requests.front().precondition.kind != precondition)
        {
            std::cerr << "  observed precondition="
                      << static_cast<int>(requests.front().precondition.kind)
                      << ", expected=" << static_cast<int>(precondition)
                      << '\n';
        }
    }
}

} // namespace

int main(int argc, char** argv)
{
    checkFakeWriteAccess();
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    const auto root = std::filesystem::temp_directory_path() / "ovstorage-usd-resolver-openusd-write-sdflayer-smoke";
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);

    const std::string sceneBase =
        ovstorage::usd_resolver::defaultResolverOptions().remoteUriSchemes.front() +
        "://example.com/scene/";
    auto objects = std::make_shared<ObjectMap>();
    auto storageWithBridge =
        ovstorage::usd_resolver::test_support::makeStorageCapturingBridge(
        objects, /*writable=*/true);
    require(storageWithBridge.ok(), "storage creation succeeds");
    if (!storageWithBridge.ok())
    {
        return EXIT_FAILURE;
    }
    auto& storage = storageWithBridge.result;
    FakeStorageBridge* bridge = storageWithBridge.bridge;

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    checkResolverWriteAccess();
    auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(
        storage.storage, "openusd-write-sdflayer-smoke");
    ArResolverContextBinder binder(context);

    const std::string sdfLayerUrl = sceneBase + "sdflayer.usda";
    const std::string stageExportUrl = sceneBase + "exported.usda";

    // Case 1: SdfLayer::CreateNew on a remote URL, add a prim, Save. Reopen
    // via SdfLayer::FindOrOpen to confirm the layer round-trips.
    //
    // The create/write portion runs in an inner scope so the
    // SdfLayerRefPtr drops before FindOrOpen. Otherwise OpenUSD's layer
    // registry returns the same in-memory object and no bytes are re-read
    // from the resolver, so the "reopened contains the written prim"
    // assertion would pass even if the write path never touched the bridge.
    {
        {
            auto layer = SdfLayer::CreateNew(sdfLayerUrl);
            require(static_cast<bool>(layer), "SdfLayer::CreateNew on remote URL returns valid layer");
            if (layer)
            {
                auto prim = SdfPrimSpec::New(layer, "World", SdfSpecifier::SdfSpecifierDef, TfToken("Xform"));
                require(static_cast<bool>(prim), "PrimSpec creation on new layer succeeds");
                require(layer->Save(), "SdfLayer::Save returns true");
            }
        } // SdfLayerRefPtr drops → layer leaves OpenUSD's registry

        // Bytes reached the bridge under the remote identifier.
        require(objects->find(sdfLayerUrl) != objects->end(),
            "fake bridge received the SdfLayer::Save PUT under the remote URL");

        // Reopen — now genuinely re-reads through the resolver.
        auto reopened = SdfLayer::FindOrOpen(sdfLayerUrl);
        require(static_cast<bool>(reopened), "SdfLayer::FindOrOpen returns the saved layer");
        if (reopened)
        {
            require(static_cast<bool>(reopened->GetPrimAtPath(SdfPath("/World"))),
                "reopened layer contains the written prim");
        }
    }

    // Case 2: UsdStage::Export to a remote URL.
    {
        auto stage = UsdStage::CreateInMemory();
        require(static_cast<bool>(stage), "in-memory stage creation succeeds");
        stage->DefinePrim(SdfPath("/Robot"), TfToken("Xform"));

        bridge->clearWriteRequests();
        require(stage->Export(stageExportUrl), "UsdStage::Export to remote URL succeeds");
        requireSingleWrite(
            *bridge,
            stageExportUrl,
            ovstorage::usd_resolver::StorageWritePrecondition::Kind::Overwrite,
            "UsdStage::Export to a missing destination");
        require(objects->find(stageExportUrl) != objects->end(),
            "fake bridge received the UsdStage::Export PUT");

        auto reopened = UsdStage::Open(stageExportUrl);
        require(static_cast<bool>(reopened), "UsdStage::Open on the exported URL succeeds");
        if (reopened)
        {
            require(reopened->GetPrimAtPath(SdfPath("/Robot")).IsValid(),
                "reopened stage contains the exported prim");
        }
    }

    // Case 3: overwrite. Modify the SdfLayer, Save, reload picks up the new
    // bytes.
    //
    // Same scoping fix as Case 1 — drop the write-side SdfLayerRefPtr
    // before UsdStage::Open so the stage genuinely re-reads through the
    // resolver. Without the scope, OpenUSD would compose against the same
    // in-memory layer object we just modified, so the "fresh stage sees
    // /Camera" assertion would pass even if Close() failed to trigger a
    // fresh materialize from the bridge (no resolver-owned byte cache; the
    // bridge is the single source of truth). Case 3 exists specifically
    // to prove that re-materialize happens; the scope makes the assertion
    // honest.
    {
        {
            auto layer = SdfLayer::FindOrOpen(sdfLayerUrl);
            require(static_cast<bool>(layer), "opening layer for overwrite succeeds");
            if (layer)
            {
                SdfPrimSpec::New(layer, "Camera", SdfSpecifier::SdfSpecifierDef, TfToken("Xform"));
                require(layer->Save(), "overwrite Save returns true");
            }
        } // SdfLayerRefPtr drops → layer leaves OpenUSD's registry

        // Fresh stage open picks up the new prim — genuinely re-reads through
        // the resolver, so it proves Close() triggered a fresh
        // materialize from the bridge (no resolver-owned byte cache; the
        // bridge is the single source of truth).
        auto fresh = UsdStage::Open(sdfLayerUrl);
        require(static_cast<bool>(fresh), "fresh stage open after overwrite succeeds");
        if (fresh)
        {
            require(fresh->GetPrimAtPath(SdfPath("/Camera")).IsValid(),
                "fresh stage sees the newly authored Camera prim");
        }
    }

    // Case 4: USDC (binary crate) round trip. The USDC layer path exercises
    // OpenUSD's binary SDF encoder and reader through the same write path.
    // The ASCII-only USDA cases above don't imply the binary path works,
    // so a dedicated USDC round-trip is required.
    //
    // Same scoping fix as Cases 1 and 3 — drop the write-side
    // SdfLayerRefPtr before the fresh stage open so the binary bytes
    // genuinely go through the resolver's read path, not OpenUSD's
    // in-memory layer object. This is the assertion the binary-round-trip
    // case exists to make.
    const std::string usdcLayerUrl = sceneBase + "binary.usdc";
    {
        bridge->clearWriteRequests();
        {
            auto layer = SdfLayer::CreateNew(usdcLayerUrl);
            require(static_cast<bool>(layer), "SdfLayer::CreateNew on remote USDC URL returns valid layer");
            if (layer)
            {
                requireSingleWrite(
                    *bridge,
                    usdcLayerUrl,
                    ovstorage::usd_resolver::StorageWritePrecondition::Kind::Overwrite,
                    "USDC SdfLayer::CreateNew on a missing destination");
                bridge->clearWriteRequests();
                auto prim = SdfPrimSpec::New(layer, "BinaryWorld", SdfSpecifier::SdfSpecifierDef, TfToken("Xform"));
                require(static_cast<bool>(prim), "PrimSpec creation on new USDC layer succeeds");
                require(layer->Save(), "USDC SdfLayer::Save returns true");
            }
        } // SdfLayerRefPtr drops → layer leaves OpenUSD's registry

        requireSingleWrite(
            *bridge,
            usdcLayerUrl,
            ovstorage::usd_resolver::StorageWritePrecondition::Kind::MatchEtag,
            "USDC SdfLayer::Save to the object created by CreateNew");
        require(objects->find(usdcLayerUrl) != objects->end(),
            "fake bridge received the USDC layer PUT under the remote URL");

        // Reopen through a fresh stage handle — genuinely re-reads the
        // binary blob through the resolver.
        auto fresh = UsdStage::Open(usdcLayerUrl);
        require(static_cast<bool>(fresh), "fresh stage open on USDC URL succeeds");
        if (fresh)
        {
            require(fresh->GetPrimAtPath(SdfPath("/BinaryWorld")).IsValid(),
                "fresh USDC stage contains the authored prim (binary round-trip)");
        }
    }

    // Case 5: Saving an existing USDC layer selects Update. Append an opaque
    // marker outside the valid crate payload; OpenUSD ignores it while reading
    // and does not rewrite that region during its incremental save. The
    // resolver must seed Update from the existing object so the marker survives.
    const auto untouchedMarker = bytes(
        "OVSTORAGE_RESOLVER_UNTOUCHED_USDC_REGION_177");
    {
        auto& existingBytes = objects->at(usdcLayerUrl);
        existingBytes.insert(existingBytes.end(), 1024 * 1024, 0xa5);
        existingBytes.insert(
            existingBytes.end(), untouchedMarker.begin(), untouchedMarker.end());
        bridge->clearWriteRequests();

        {
            auto layer = SdfLayer::FindOrOpen(usdcLayerUrl);
            require(static_cast<bool>(layer),
                "existing USDC layer with opaque tail opens");
            if (layer)
            {
                auto prim = SdfPrimSpec::New(
                    layer,
                    "IncrementalEdit",
                    SdfSpecifier::SdfSpecifierDef,
                    TfToken("Xform"));
                require(static_cast<bool>(prim),
                    "existing USDC layer accepts an incremental edit");
                require(layer->Save(),
                    "existing USDC SdfLayer::Save returns true");
            }
        }

        requireSingleWrite(
            *bridge,
            usdcLayerUrl,
            ovstorage::usd_resolver::StorageWritePrecondition::Kind::MatchEtag,
            "USDC SdfLayer::Save to an existing destination");
        require(containsBytes(objects->at(usdcLayerUrl), untouchedMarker),
            "USDC Update preserves bytes outside the producer's writes");

        auto fresh = UsdStage::Open(usdcLayerUrl);
        require(static_cast<bool>(fresh),
            "fresh stage open after incremental USDC Save succeeds");
        if (fresh)
        {
            require(
                fresh->GetPrimAtPath(SdfPath("/IncrementalEdit")).IsValid(),
                "fresh USDC stage contains the incremental edit");
        }
    }

    // Case 6: Export over an existing object remains Replace. Old bytes are
    // not seeded into the producer's output and therefore disappear entirely.
    const std::string existingExportUrl =
        sceneBase + "existing-export.usda";
    const auto replacedMarker = bytes("OVSTORAGE_RESOLVER_REPLACED_REGION_177");
    {
        (*objects)[existingExportUrl] = bytes(
            "#usda 1.0\n"
            "def Xform \"OldPrim\" {}\n"
            "# OVSTORAGE_RESOLVER_REPLACED_REGION_177\n");
        require(containsBytes(objects->at(existingExportUrl), replacedMarker),
            "existing Export fixture contains the old-byte marker");

        bridge->clearWriteRequests();
        {
            auto stage = UsdStage::CreateInMemory();
            require(static_cast<bool>(stage),
                "replacement in-memory stage creation succeeds");
            stage->DefinePrim(SdfPath("/Replacement"), TfToken("Xform"));
            require(stage->Export(existingExportUrl),
                "UsdStage::Export over an existing destination succeeds");
        }

        requireSingleWrite(
            *bridge,
            existingExportUrl,
            ovstorage::usd_resolver::StorageWritePrecondition::Kind::Overwrite,
            "UsdStage::Export to an existing destination");
        require(!containsBytes(objects->at(existingExportUrl), replacedMarker),
            "Replace discards bytes from the previous object");

        auto fresh = UsdStage::Open(existingExportUrl);
        require(static_cast<bool>(fresh),
            "fresh stage open after replacement Export succeeds");
        if (fresh)
        {
            require(fresh->GetPrimAtPath(SdfPath("/Replacement")).IsValid(),
                "replacement Export contains the new prim");
            require(!fresh->GetPrimAtPath(SdfPath("/OldPrim")).IsValid(),
                "replacement Export does not retain the old prim");
        }
    }

    // Case 7: a competing writer wins after Update materialization but before
    // close. Save must carry the stale seed ETag, report failure, and leave the
    // competing object untouched.
    const std::string conflictUrl =
        sceneBase + "conflicting-save.usdc";
    {
        (*objects)[conflictUrl] = objects->at(usdcLayerUrl);
        const auto competingBytes =
            bytes("competing writer object must survive failed Save");
        bridge->clearWriteRequests();

        {
            auto layer = SdfLayer::FindOrOpen(conflictUrl);
            require(static_cast<bool>(layer),
                "USDC conflict fixture opens before the competing write");
            if (layer)
            {
                bridge->queueReplacementAfterNextMaterialize(
                    conflictUrl, competingBytes);
                auto prim = SdfPrimSpec::New(
                    layer,
                    "LosingEdit",
                    SdfSpecifier::SdfSpecifierDef,
                    TfToken("Xform"));
                require(static_cast<bool>(prim),
                    "USDC conflict fixture accepts the losing edit");
                require(!layer->Save(),
                    "USDC Save reports the conditional-write conflict");
            }
        }

        requireSingleWrite(
            *bridge,
            conflictUrl,
            ovstorage::usd_resolver::StorageWritePrecondition::Kind::MatchEtag,
            "conflicting USDC SdfLayer::Save");
        require(objects->at(conflictUrl) == competingBytes,
            "failed USDC Save leaves the competing object untouched");
    }

    // Case 8: direct Ar-level proof that Update on a missing destination
    // closes create-only. CreateNew selects Replace (see Case 4); the one
    // producer that emits Update for a missing object is a USDC Save after
    // the remote object disappeared, because CrateFile::StartPacking opens
    // Update whenever the crate was loaded from an asset (Cases 10 and 11).
    {
        const std::string url = sceneBase + "update-missing.usda";
        objects->erase(url);
        bridge->clearWriteRequests();

        auto resolved = ArGetResolver().ResolveForNewAsset(url);
        require(resolved.GetPathString() == url,
            "missing Update destination resolves to the remote URL");
        auto asset = ArGetResolver().OpenAssetForWrite(
            resolved, ArResolver::WriteMode::Update);
        require(static_cast<bool>(asset),
            "direct Update on a missing destination opens a writable asset");
        const std::string body = "#usda 1.0\ndef Xform \"UpdateCreated\" {}\n";
        if (asset)
        {
            require(asset->Write(body.data(), body.size(), 0) == body.size(),
                "direct Update writes the complete authored layer");
            require(asset->Close(),
                "direct Update on a missing destination closes successfully");
        }

        requireSingleWrite(
            *bridge,
            url,
            ovstorage::usd_resolver::StorageWritePrecondition::Kind::Fail,
            "direct Update on a missing destination");
        const auto stored = objects->find(url);
        require(stored != objects->end(),
            "direct Update creates the object under the remote URL");
        if (stored != objects->end())
        {
            require(stored->second == bytes(body),
                "direct Update stores exactly the authored bytes");
        }

        auto fresh = UsdStage::Open(url);
        require(static_cast<bool>(fresh),
            "fresh stage open after direct Update creation succeeds");
        if (fresh)
        {
            require(fresh->GetPrimAtPath(SdfPath("/UpdateCreated")).IsValid(),
                "fresh stage contains the prim authored by direct Update");
        }
    }

    // Cases 9 to 11 run on routes that refuse or silently ignore
    // `no_overwrite`, and on one that enforces it, each through its own
    // storage. The route capability decides only the missing-target Update;
    // whole-object creation through Replace never needed it (D-0014).
    {
        namespace ovsr = ovstorage::usd_resolver;
        using Behavior = FakeStorageBridge::NoOverwriteBehavior;
        const std::pair<Behavior, const char*> routes[] = {
            { Behavior::Enforce, "supporting" },
            { Behavior::Refuse, "refusing" },
            { Behavior::Ignore, "ignoring" },
        };
        for (const auto& [behavior, name] : routes)
        {
            const std::string label = std::string(name) + " route";
            const bool capable = behavior == Behavior::Enforce;
            auto selected = ovsr::test_support::makeStorageCapturingBridge(objects, /*writable=*/true);
            require(selected.ok(), label + ": storage is created");
            if (!selected.ok()) continue;
            selected.bridge->setRouteNoOverwriteBehavior(behavior);
            auto selectedContext = ovsr::makeOpenUsdResolverContext(
                selected.result.storage, "openusd-write-sdflayer-" + std::string(name));
            ArResolverContextBinder selectedBinder(selectedContext);

            // Case 9: SdfLayer::CreateNew to a missing target succeeds through
            // Replace on every route, including those without create-only.
            const std::string createUrl = sceneBase + name + "-create-new.usda";
            objects->erase(createUrl);
            selected.bridge->clearWriteRequests();
            {
                auto layer = SdfLayer::CreateNew(createUrl);
                require(static_cast<bool>(layer), label + ": SdfLayer::CreateNew to a missing target succeeds");
            }
            requireSingleWrite(
                *selected.bridge,
                createUrl,
                ovsr::StorageWritePrecondition::Kind::Overwrite,
                label + ": SdfLayer::CreateNew to a missing target");
            require(objects->count(createUrl) == 1, label + ": CreateNew stores the new object");

            // Case 10/11: a loaded USDC layer saves through Update. Delete the
            // remote object after the load; the next Save is an Update on a
            // missing target.
            const std::string usdcUrl = sceneBase + name + "-deleted-after-load.usdc";
            objects->erase(usdcUrl);
            {
                auto layer = SdfLayer::CreateNew(usdcUrl);
                require(static_cast<bool>(layer), label + ": USDC CreateNew succeeds");
                if (!layer) continue;
                auto first = SdfPrimSpec::New(layer, "Loaded", SdfSpecifier::SdfSpecifierDef, TfToken("Xform"));
                require(static_cast<bool>(first) && layer->Save(), label + ": initial USDC Save succeeds");
                require(objects->count(usdcUrl) == 1, label + ": USDC object exists after the initial Save");

                objects->erase(usdcUrl);
                selected.bridge->clearWriteRequests();
                auto second = SdfPrimSpec::New(layer, "AfterDelete", SdfSpecifier::SdfSpecifierDef, TfToken("Xform"));
                require(static_cast<bool>(second), label + ": USDC layer accepts an edit after the remote delete");

                TfErrorMark mark;
                const bool saved = layer->Save();
                std::vector<std::string> errors;
                for (auto it = mark.GetBegin(); it != mark.GetEnd(); ++it)
                {
                    errors.push_back(it->GetCommentary());
                }
                mark.Clear();

                if (capable)
                {
                    // Case 10: the capable route recreates the object create-only.
                    require(saved, label + ": USDC Save after the remote delete succeeds");
                    requireSingleWrite(
                        *selected.bridge,
                        usdcUrl,
                        ovsr::StorageWritePrecondition::Kind::Fail,
                        label + ": USDC Save after the remote delete");
                    require(objects->count(usdcUrl) == 1, label + ": USDC Save recreates the deleted object");
                }
                else
                {
                    // Case 11: routes without create-only fail at open with the
                    // shared diagnostic; nothing is written and the object
                    // stays absent.
                    require(!saved, label + ": USDC Save after the remote delete fails");
                    bool named = false;
                    for (const auto& error : errors)
                    {
                        named = named ||
                            (error.find("supports_no_overwrite_write") != std::string::npos &&
                             error.find(usdcUrl) != std::string::npos);
                    }
                    require(named, label + ": failed Save posts the diagnostic naming the route and capability");
                    require(selected.bridge->writeRequests().empty(), label + ": refused Save writes nothing");
                    require(objects->count(usdcUrl) == 0, label + ": deleted object stays absent after the refused Save");
                }
            }
        }
    }

    std::filesystem::remove_all(root);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " openusd-level write smoke failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "openusd-level write acceptance smoke passed\n";
    return EXIT_SUCCESS;
}
