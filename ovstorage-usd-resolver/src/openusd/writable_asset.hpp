// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// `OvstorageWritableAsset` — the `ArWritableAsset` implementation that
// backs `_OpenAssetForWrite` for URIs this resolver claims. Temp-file
// staging via `TfSafeOutputFile`, whole-object PUT at `Close` through
// `ResolverStorage::write`. The resolver holds no byte cache; the bridge
// remains the byte source of truth, and a write whose outcome may have changed
// the destination invalidates the affected Resolve-existence metadata entry.

#pragma once

#include "ovstorage_usd_resolver/export.hpp"
#include "ovstorage_usd_resolver/storage.hpp"

#include <pxr/base/tf/safeOutputFile.h>
#include <pxr/pxr.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/writableAsset.h>

#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace ovstorage::usd_resolver
{

// Members are exported only for tests/openusd/writable_asset_smoke.cpp, whose
// calls on this final class can be devirtualized. This remains implementation,
// not public API.
class OVS_USD_RESOLVER_TYPE_VISIBLE OvstorageWritableAsset final : public PXR_NS::ArWritableAsset
{
public:
    // Supports `Replace` and `Update` write modes. `Replace` opens
    // an empty temp file; `Update` materializes an existing remote
    // object into the temp first so partial-offset writes see the
    // pre-write bytes, or starts empty when the destination is absent.
    // An `Update` of an existing object follows the selected route's If-Match
    // capability. An `Update` of a missing object requires the selected route
    // to advertise create-only (`supports_no_overwrite_write`); otherwise the
    // open is refused with a `TF_RUNTIME_ERROR` and no bytes are staged or
    // written. The error carries `MissingTargetCreateOnlyRefusal(url)` when a
    // writable route denied the capability, and
    // `MissingTargetCreateOnlyUnconfirmed(url)` when the route could not be
    // asked (the storage is closed, or no writable route claims the
    // identifier). There is no overwrite fallback for a missing target
    // (D-0014).
    OVS_USD_RESOLVER_OPENUSD_API static std::shared_ptr<OvstorageWritableAsset> Open(
        std::shared_ptr<ResolverStorage> storage,
        std::string url,
        PXR_NS::ArResolver::WriteMode writeMode,
        std::optional<std::string> message = std::nullopt);

    // The whyNot-style reason a missing-target `Update` is refused on a
    // writable route that answered that it does not advertise create-only.
    // `Open` posts it as a TF runtime error; `Open` is the single enforcement
    // point, because `_CanWriteAssetToPath` carries no write mode and stays
    // mode-agnostic. Names the route by its redacted identifier and the
    // missing capability `supports_no_overwrite_write`.
    OVS_USD_RESOLVER_OPENUSD_API static std::string MissingTargetCreateOnlyRefusal(std::string_view url);

    // The reason posted instead when the route's create-only support could
    // not be confirmed: the storage is closed, or no writable route claims the
    // identifier, so `canWriteNoOverwriteRoute` answered false without a
    // negative answer from an actual route. The open is refused the same way.
    OVS_USD_RESOLVER_OPENUSD_API static std::string MissingTargetCreateOnlyUnconfirmed(std::string_view url);

    OVS_USD_RESOLVER_OPENUSD_API ~OvstorageWritableAsset() override;

    // Not copyable or movable — the temp file lifetime is tied to the
    // object.
    OvstorageWritableAsset(const OvstorageWritableAsset&) = delete;
    OvstorageWritableAsset& operator=(const OvstorageWritableAsset&) = delete;
    OvstorageWritableAsset(OvstorageWritableAsset&&) = delete;
    OvstorageWritableAsset& operator=(OvstorageWritableAsset&&) = delete;

    // Flush the local temp, PUT its bytes through the storage, then
    // clean up the temp. Returns true only when the storage write
    // succeeded. Failure paths (backend error, permission denied,
    // conflict, network error) all return false. A bridge write whose outcome
    // may have changed the destination still invalidates Resolve-existence
    // metadata; only Conflict, Unsupported, and InvalidArgument preserve it.
    // If the storage was closed after Open, the PUT returns Unavailable,
    // Close returns false, and the cleanup guard removes the staging
    // directory as on any other failure.
    // On exception exits, the exception propagates, no further PUT is
    // attempted, and staging is removed.
    OVS_USD_RESOLVER_OPENUSD_API bool Close() override;

    // Random-access write into the local temp file. Returns the number
    // of bytes written or 0 on error. USD may call this with
    // non-monotonic offsets during Save.
    OVS_USD_RESOLVER_OPENUSD_API std::size_t Write(const void* buffer, std::size_t count, std::size_t offset) override;

    // Test-only failure injection for the local-Close error path.
    //
    // Guards against a silent-data-loss shape: `TfSafeOutputFile::Close`
    // reports rename/flush failures only through `TF_RUNTIME_ERROR`,
    // and if `OvstorageWritableAsset::Close` did not observe the
    // error via a `TfErrorMark`, a failed rename would silently
    // upload the (empty or stale) `m_tempPath` bytes. This static hook posts a
    // synthetic `TF_RUNTIME_ERROR` inside the `TfErrorMark` scope in
    // `Close()`, independently exercising the diagnostic path alongside the
    // real rename-failure regression. Set it immediately before the intended
    // `Close()` call in the test, then reset. Never touched by production.
    OVS_USD_RESOLVER_OPENUSD_API static void SetSimulateCloseFailureForTests(bool enabled);

    // Test-only accessors for regression tests that need to verify no
    // leaked staging data remains on disk (the `m_writeFailed`
    // early-return path in `Close()`, the destructor path, the
    // dirty-`TfErrorMark` Close-failure path, and exception exits from
    // `Close()`). Callers should not depend on the generated path shape.
    const std::filesystem::path& GetTempPathForTests() const { return m_tempPath; }
    const std::filesystem::path& GetTempDirectoryForTests() const { return m_tempDirectory; }

    // Test-only failure injection for the Write() error path.
    //
    // Guards against a sibling silent-data-loss shape for local
    // writes: `Write()` can return 0 to USD (short write /
    // `ArchPWrite` failure) without an in-band way to notify
    // `Close()`, so `Close()` needs an internal latch to abort the
    // PUT after any observed Write failure. Simulating a real
    // `ArchPWrite` failure portably is awkward (would need to
    // invalidate the FD out from under the asset). This static hook,
    // when enabled, forces the next `Write()` call to record a
    // failure and return 0. Set immediately before the intended
    // `Write()`, then reset.
    OVS_USD_RESOLVER_OPENUSD_API static void SetSimulateWriteFailureForTests(bool enabled);

    // Test-only failure injection for allocation during Close() read-back.
    //
    // When enabled, throws std::bad_alloc immediately before reading the
    // closed temp file, before any PUT. This exercises staging cleanup on
    // stack unwinding without exhausting memory. Set immediately before the
    // intended Close() call, then reset. Never touched by production.
    OVS_USD_RESOLVER_OPENUSD_API static void SetSimulateReadbackAllocationFailureForTests(bool enabled);

private:
    // TYPE_VISIBLE gives private members default visibility; on Linux the
    // version script localizes them. The constructor is additionally hidden
    // here; other private members rely on the version script.
#if !defined(_WIN32)
    __attribute__((visibility("hidden")))
#endif
    OvstorageWritableAsset(
        std::shared_ptr<ResolverStorage> storage,
        std::string url,
        std::filesystem::path tempDirectory,
        std::filesystem::path tempPath,
        PXR_NS::TfSafeOutputFile safeFile,
        StorageWritePrecondition closePrecondition,
        std::optional<std::string> message);

    void cleanupTemp() noexcept;

    // Abandon the local temp file safely. Idempotent and a no-op once the
    // safe file is closed. Called by the Close() guard and destructor before
    // `cleanupTemp()`.
    // In Replace mode
    // `TfSafeOutputFile` holds a sibling file that its destructor
    // otherwise renames over `m_tempPath` after we have removed it
    // — leaking one full-size temp per abandoned Replace-mode write,
    // or resurrecting the just-removed temp with the sibling's
    // bytes. `Discard()` closes the sibling and skips the rename; it is
    // documented as invalid on Update files, so gate on `IsOpenForUpdate()`.
    // Update mode has no sibling. Once `Close()` has run, cleanup relies on
    // removing the owned staging directory because OpenUSD clears its sibling
    // pathname even after a rename failure.
    void abandonSafeFile() noexcept;

    std::shared_ptr<ResolverStorage> m_storage;
    std::string m_url;
    std::filesystem::path m_tempDirectory;
    std::filesystem::path m_tempPath;
    PXR_NS::TfSafeOutputFile m_safeFile;
    bool m_closed = false;
    // Latched on the first `Write()` failure. `Close()` consults
    // this before any read-back-and-PUT and hard-stops if set — the
    // caller cannot know a partial `Write()` produced a valid remote
    // object.
    bool m_writeFailed = false;
    // Close-time destination condition chosen at Open: Replace uses
    // Overwrite, Update of an existing object uses MatchEtag when the route
    // supports If-Match (Overwrite otherwise) and the materialization supplied
    // a validator, and Update of a missing object uses Fail so a concurrent
    // creator is not overwritten; a missing object on a route without
    // create-only support never reaches construction.
    StorageWritePrecondition m_closePrecondition;
    // Captured at Open so a host clearing its default after open never drops
    // it from an in-flight save; empty is normalized to nullopt.
    std::optional<std::string> m_message;
};

} // namespace ovstorage::usd_resolver
