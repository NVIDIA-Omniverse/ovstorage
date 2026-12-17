// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "../local_identifier.hpp"
#include "default_storage.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "primary_resolver.hpp"
#include "writable_asset.hpp"
#include "write_message.hpp"

#include <pxr/pxr.h>
#include <pxr/base/tf/diagnostic.h>
#include <pxr/base/tf/pathUtils.h>
#include <pxr/base/tf/scoped.h>
#include <pxr/base/tf/stringUtils.h>
#include <pxr/base/vt/dictionary.h>
#include <pxr/base/vt/value.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/filesystemAsset.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/fileFormat.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{
using ovstorage::usd_resolver::detail::NoStorageCause;
using Clock = std::chrono::steady_clock;

bool claimReadDiagnostic(std::atomic<Clock::rep>& slot)
{
    const auto now = std::max<Clock::rep>(1, Clock::now().time_since_epoch().count());
    auto previous = slot.load(std::memory_order_relaxed);
    while (previous == 0 || Clock::duration(now - previous) >= ovstorage::usd_resolver::detail::kReadDiagnosticInterval)
    {
        if (slot.compare_exchange_weak(previous, now, std::memory_order_relaxed))
        {
            return true;
        }
    }
    return false;
}

} // namespace

void ovstorage::usd_resolver::detail::postNoStorageDiagnostic(NoStorageCause cause, std::string_view identifier)
{
    static std::array<std::atomic<Clock::rep>, 2> lastPost{};
    if (!claimReadDiagnostic(lastPost[static_cast<size_t>(cause)]))
    {
        return;
    }
    std::string text = "ovstorage-usd-resolver: could not open '" +
        redactIdentifierForDiagnostics(identifier) + "': no ovstorage storage reaches this thread: ";
    switch (cause)
    {
        case NoStorageCause::NoDefault:
            text += "no ovstorage context is bound and no process default is registered. ";
            break;
        case NoStorageCause::BoundContextWithoutStorage:
            text += "the bound ovstorage context has no storage. ";
            break;
    }
    text += "Keep ScopedDefaultContext(storage) active from stage creation through the first open, "
        "pass a context with storage to UsdStage::Open(url, context), or, "
        "for calls with no ovstorage context bound, register a process default with "
        "setDefaultResolverStorage(storage) (Python: set_default_storage(storage)). "
        "This diagnostic is posted at most once per ";
    text += std::to_string(kReadDiagnosticInterval.count()) + " s per cause.";
    TF_RUNTIME_ERROR("%s", text.c_str());
}

void ovstorage::usd_resolver::detail::postNoRouteDiagnostic(std::string_view identifier)
{
    const std::string redacted = redactIdentifierForDiagnostics(identifier);
    static std::mutex mutex;
    static std::deque<std::pair<Clock::time_point, std::string>> recent;
    constexpr std::size_t maxRecentIdentifiers = 64;
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto now = Clock::now();
        while (!recent.empty() && now - recent.front().first >= kReadDiagnosticInterval)
        {
            recent.pop_front();
        }
        if (std::any_of(recent.begin(), recent.end(), [&](const auto& entry) { return entry.second == redacted; }))
        {
            return;
        }
        if (recent.size() == maxRecentIdentifiers)
        {
            recent.pop_front();
        }
        recent.emplace_back(now, redacted);
    }
    TF_RUNTIME_ERROR("ovstorage-usd-resolver: no storage route serves '%s'", redacted.c_str());
}

namespace
{
// Set for a single handled probe, including Ar's resolution of a package outer.
thread_local const std::string* expectedMissingObject = nullptr;
// An Sdf operation can handle several misses on its caller's thread.
thread_local std::size_t expectedMissScopeDepth = 0;

void postStorageFailureDiagnostic(
    const char* verb,
    std::string_view identifier,
    const ovstorage::usd_resolver::StorageStatus& status)
{
    using namespace ovstorage::usd_resolver;
    std::string text = std::string("ovstorage-usd-resolver: could not ") + verb + " '" +
        redactIdentifierForDiagnostics(identifier) + "': " + std::string(toString(status.code));
    if (!status.message.empty())
    {
        text += ": " + redactDiagnosticMessage(status.message);
    }
    if (status.code == StorageErrorCode::NotFound)
    {
        TF_WARN("%s", text.c_str());
    }
    else
    {
        TF_RUNTIME_ERROR("%s", text.c_str());
    }
}

// `%3` followed by `hex` in either case, at `position` in `text`.
bool isPercentEscape(std::string_view text, size_t position, char hex)
{
    const char lower = static_cast<char>(hex - 'A' + 'a');
    return position + 3 <= text.size() && text[position] == '%' && text[position + 1] == '3' &&
        (text[position + 2] == hex || text[position + 2] == lower);
}

// Whether a tag's opening delimiter ends just before `position`: `<`, or `%3C`
// in either case.
bool opensTag(std::string_view text, size_t position)
{
    return (position >= 1 && text[position - 1] == '<') ||
        (position >= 3 && isPercentEscape(text, position - 3, 'C'));
}

// Whether a tag's closing delimiter starts at `end`: `>`, or `%3E` in either
// case.
bool closesTag(std::string_view text, size_t end)
{
    return (end < text.size() && text[end] == '>') || isPercentEscape(text, end, 'E');
}

// UDIM tile-set tags: Mari `<UDIM>`, ZBrush `<UVTILE0>`, Mudbox `<UVTILE1>`.
// Each delimiter is raw or percent-encoded, independently: a tool that encodes
// only one of them produces `%3CUDIM>` or `<UDIM%3E`. Percent-encoding hex
// digits are case-insensitive (RFC 3986 section 2.1) and normalizeIdentifier
// preserves their spelling, so `%3C`/`%3c` and `%3E`/`%3e` all delimit a tag;
// tag names stay case-sensitive.
bool isUdimPattern(std::string_view identifier)
{
    for (const std::string_view name :
         { std::string_view("UDIM"), std::string_view("UVTILE0"), std::string_view("UVTILE1") })
    {
        for (size_t position = identifier.find(name); position != std::string_view::npos;
             position = identifier.find(name, position + 1))
        {
            if (opensTag(identifier, position) && closesTag(identifier, position + name.size()))
            {
                return true;
            }
        }
    }
    return false;
}

// The path component of a URI identifier (RFC 3986 section 3): after the
// scheme and any authority, before the query or fragment. Identifiers without
// a scheme are returned whole.
std::string_view uriPathComponent(std::string_view identifier)
{
    if (!ovstorage::usd_resolver::hasUriScheme(identifier))
    {
        return identifier;
    }
    size_t start = identifier.find(':') + 1;
    if (identifier.substr(start, 2) == "//")
    {
        start = std::min(identifier.find_first_of("/?#", start + 2), identifier.size());
    }
    const size_t end = std::min(identifier.find_first_of("?#", start), identifier.size());
    return identifier.substr(start, end - start);
}

// Whether `identifier` names a UDIM tile set: the tag must be in the path of
// the object a storage provider would be asked for. SDF format arguments, a
// package's inner path, and the URI's authority, query and fragment do not
// name that object.
bool namesUdimTileSet(std::string_view identifier)
{
    const std::string object = ovstorage::usd_resolver::storageProviderIdentifier(identifier);
    return isUdimPattern(uriPathComponent(object));
}

bool namesUdimTile(std::string_view identifier)
{
    using namespace ovstorage::usd_resolver;
    const std::string object = storageProviderIdentifier(identifier);
    const std::string_view path = uriPathComponent(object);
    const std::string_view name = path.substr(path.rfind('/') + 1);
    // UsdShade and Storm probe expanded names from 1001 through 1100.
    // The tag in albedo<UDIM>.exr can touch letters.
    constexpr std::string_view digits = "0123456789";
    for (auto start = name.find_first_of(digits); start != name.npos;)
    {
        const auto end = name.find_first_not_of(digits, start);
        const auto number = name.substr(start, end - start);
        if (number.size() == 4 && number >= "1001" && number <= "1100")
        {
            // A numbered layer can name a shot or a frame. Consult registered
            // extensions without loading a format plugin to diagnose a miss.
            const auto extension = TfStringToLower(TfGetExtension(std::string(name)));
            return SdfFileFormat::FindAllFileFormatExtensions().count(extension) == 0;
        }
        start = name.find_first_of(digits, end);
    }
    return false;
}
} // namespace

std::shared_ptr<ovstorage::usd_resolver::ResolverStorage> ovstorage::usd_resolver::detail::storageForRead(
    const OpenUsdResolverContext* context, NoStorageCause* cause)
{
    if (context)
    {
        const auto& storage = context->storage();
        if (cause && !storage)
        {
            *cause = NoStorageCause::BoundContextWithoutStorage;
        }
        return storage;
    }
    auto storage = getDefaultResolverStorage();
    if (cause && !storage)
    {
        *cause = NoStorageCause::NoDefault;
    }
    return storage;
}

class MaterializedOpenUsdAsset final : public PXR_NS::ArAsset
{
public:
    MaterializedOpenUsdAsset(
        ovstorage::usd_resolver::MaterializedAsset lease,
        std::shared_ptr<PXR_NS::ArAsset> fileAsset)
        : m_lease(std::move(lease)),
          m_fileAsset(std::move(fileAsset))
    {
    }

    size_t GetSize() const override
    {
        return m_fileAsset->GetSize();
    }

    std::shared_ptr<const char> GetBuffer() const override
    {
        return m_fileAsset->GetBuffer();
    }

    size_t Read(void* buffer, size_t count, size_t offset) const override
    {
        return m_fileAsset->Read(buffer, count, offset);
    }

    std::pair<FILE*, size_t> GetFileUnsafe() const override
    {
        return m_fileAsset->GetFileUnsafe();
    }

private:
    ovstorage::usd_resolver::MaterializedAsset m_lease;
    std::shared_ptr<PXR_NS::ArAsset> m_fileAsset;
};

// The primary resolver delegates routed identifiers and paths under routed anchors to this engine.
class OvStorageRoutedResolver final : public PXR_NS::ArResolver
{
protected:
    std::string _CreateIdentifier(
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& anchorAssetPath) const override
    {
        return createIdentifier(readStorage(), assetPath, anchorAssetPath, /*forNewAsset=*/false);
    }

    // The new-asset flow belongs to writes, so only a bound context gates it.
    std::string _CreateIdentifierForNewAsset(
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& anchorAssetPath) const override
    {
        return createIdentifier(writeStorage(), assetPath, anchorAssetPath, /*forNewAsset=*/true);
    }

    static std::string createIdentifier(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& anchorAssetPath,
        bool forNewAsset)
    {
        if (assetPath.empty())
        {
            traceOperation(storage.get(), "create_identifier.end", std::string(), {}, "empty assetPath");
            return {};
        }

        traceOperation(storage.get(), "create_identifier.begin", assetPath);
        // An Sdf variable expression is evaluated by Sdf and Pcp, never
        // resolved as written: it stays unchanged, never joined (#393).
        if (ovstorage::usd_resolver::detail::isVariableExpression(assetPath))
        {
            traceOperation(storage.get(), "create_identifier.end", assetPath, {}, "Sdf variable expression");
            return assetPath;
        }
        std::string identifier;
        if (anchorAssetPath)
        {
            identifier = ovstorage::usd_resolver::joinIdentifier(anchorAssetPath.GetPathString(), assetPath);
            // An MDL module named by a search-path form keeps its bare form
            // and resolves through the default search path when it is missing
            // next to the layer, as ArDefaultResolver's look-here-first leaves
            // it (#369). A local file: result is checked on disk first; the
            // primary resolver delegates routed file: URL anchors here.
            // Other names, and new assets, always join.
            if (!forNewAsset &&
                ovstorage::usd_resolver::detail::mdlNameStaysBare(storage.get(), assetPath, identifier))
            {
                const std::string bare = ovstorage::usd_resolver::detail::bareMdlIdentifier(assetPath);
                traceOperation(storage.get(), "create_identifier.end", bare, {}, "MDL module missing next to the layer");
                return bare;
            }
        }
        else
        {
            identifier = ovstorage::usd_resolver::normalizeIdentifier(assetPath);
        }
        if (!storageAllowsIdentifier(storage.get(), identifier))
        {
            traceOperation(
                storage.get(),
                "create_identifier.end",
                identifier,
                disabledSchemeStatus(),
                "identifier scheme is disabled for this resolver storage");
            return {};
        }
        traceOperation(storage.get(), "create_identifier.end", identifier);
        return identifier;
    }

    PXR_NS::ArResolvedPath _Resolve(const std::string& assetPath) const override
    {
        // Whatever an earlier Resolve kept for asset info is not this one's.
        ovstorage::usd_resolver::detail::dropKeptAssetInfoStat();
        // Claimed before a trace sink or bridge can reenter the resolver, as
        // the handled probe below is: the name is for this Resolve only.
        const std::string* const assetInfoObject = ovstorage::usd_resolver::detail::takeAssetInfoObject();
        const bool handledProbe = expectedMissingObject &&
            *expectedMissingObject == ovstorage::usd_resolver::storageProviderIdentifier(assetPath);
        // Claim the intent before invoking a host trace sink or bridge that
        // could reenter the resolver and open another layer on this thread.
        if (handledProbe)
        {
            expectedMissingObject = nullptr;
        }
        const auto storage = readStorage();
        traceOperation(storage.get(), "resolve.begin", assetPath);
        const std::string identifier = ovstorage::usd_resolver::normalizeIdentifier(assetPath);
        if (!storageAllowsIdentifier(storage.get(), identifier))
        {
            traceOperation(
                storage.get(),
                "resolve.end",
                identifier,
                disabledSchemeStatus(),
                "identifier scheme is disabled for this resolver storage");
            return {};
        }

        // A UDIM-tagged identifier names a tile set, not one object: no storage
        // object is ever called `...<UDIM>.png`, so an existence probe always
        // reports NotFound and Resolve would return empty. UsdImaging is not
        // affected (UsdShadeUdimUtils resolves each concrete tile itself), but
        // consumers that take the pattern's resolved path from the stage and
        // expand the tiles themselves are: Kit's OVRTX renderer lost every UDIM
        // texture set (#268). Return the claimed identifier unverified,
        // whether or not any tile exists (D-0010).
        // Only the path of the object that would be probed counts: a tag in SDF
        // format arguments, a package's inner path, or the URI's authority,
        // query or fragment does not name the stored object, so those
        // identifiers keep the existence check. So do concrete tiles.
        if (storage != nullptr && storage->resolveVerifiesExistence() && namesUdimTileSet(identifier))
        {
            traceOperation(
                storage.get(),
                "resolve.end",
                identifier,
                {},
                "UDIM tile-set pattern; existence is not verified");
            return PXR_NS::ArResolvedPath(identifier);
        }
        const std::string providerIdentifier = ovstorage::usd_resolver::storageProviderIdentifier(identifier);
        if (storage != nullptr && storage->resolveVerifiesExistence())
        {
            // Inside a cache scope this is the scope's shared metadata stat of the
            // object, which asset info and the timestamp then read, unless
            // the scope already knows whether the object exists (#415).
            // With no scope open it is an existence-only stat, which a
            // listing-backed metadata cache in the host's stack can answer
            // (#422), and it never takes a missing answer the storage keeps:
            // the caller may have just created the object through another
            // client, as Kit's loader creates a missing edit layer between
            // two Resolves of it. A found answer is reused.
            const auto existence = ovstorage::usd_resolver::detail::routeStat(
                *storage,
                providerIdentifier,
                ovstorage::usd_resolver::ScopedStat::ExistenceThenMetadata,
                ovstorage::usd_resolver::StorageStatFields::None);
            if (existence.status.code == ovstorage::usd_resolver::StorageErrorCode::NotFound)
            {
                traceOperation(
                    storage.get(),
                    "resolve.end",
                    identifier,
                    existence.status,
                    "storage reports that the identifier does not exist");
                // Routed local forms keep OpenUSD's quiet local misses. Tile
                // discovery tries many concrete UDIM numbers that need not exist.
                // A remote search candidate remains a handled probe even on
                // this second check after routeExistence found it.
                if (expectedMissScopeDepth == 0 && !handledProbe &&
                    !ovstorage::usd_resolver::detail::classifyLocalForm(identifier).isLocal() &&
                    !namesUdimTile(identifier))
                {
                    postStorageFailureDiagnostic("resolve", identifier, existence.status);
                }
                return {};
            }
            if (!existence.status.ok())
            {
                return resolvedForAssetInfo(
                    storage,
                    identifier,
                    assetInfoObject != nullptr ? *assetInfoObject : providerIdentifier,
                    existence.status,
                    "existence is unknown; preserving the claimed identifier");
            }
        }
        return resolvedForAssetInfo(
            storage, identifier, assetInfoObject != nullptr ? *assetInfoObject : providerIdentifier);
    }

    PXR_NS::ArResolvedPath _ResolveForNewAsset(const std::string& assetPath) const override
    {
        // New-asset destinations are allowed not to exist, so this path stays
        // scheme-based even when `_Resolve` compatibility probing is enabled.
        // Writability is decided later in `_CanWriteAssetToPath` by consulting
        // the bridge's route capability and per-address write access.
        // What a Resolve kept for asset info must not describe an object this
        // thread is about to create or replace.
        ovstorage::usd_resolver::detail::dropKeptAssetInfoStat();
        const auto storage = writeStorage();
        if (assetPath.empty())
        {
            traceOperation(storage.get(), "resolve_for_new_asset.end", std::string(), {}, "empty assetPath");
            return {};
        }
        const std::string identifier = ovstorage::usd_resolver::normalizeIdentifier(assetPath);
        if (!storageAllowsIdentifier(storage.get(), identifier))
        {
            traceOperation(
                storage.get(),
                "resolve_for_new_asset.end",
                identifier,
                disabledSchemeStatus(),
                "identifier scheme is disabled for this resolver storage");
            return {};
        }
        traceOperation(storage.get(), "resolve_for_new_asset.end", identifier);
        return PXR_NS::ArResolvedPath(identifier);
    }

    std::string _GetExtension(const std::string& assetPath) const override
    {
        return ovstorage::usd_resolver::identifierExtension(assetPath);
    }

    std::shared_ptr<PXR_NS::ArAsset> _OpenAsset(const PXR_NS::ArResolvedPath& resolvedPath) const override
    {
        if (!resolvedPath)
        {
            return {};
        }

        NoStorageCause cause;
        const auto storage = readStorage(&cause);
        if (!storage)
        {
            // No storage can trace this refusal. Report its cause once per interval (#437).
            ovstorage::usd_resolver::detail::postNoStorageDiagnostic(cause, resolvedPath.GetPathString());
            return {};
        }

        // The resolved path may carry SDF format arguments and/or a
        // package inner path. ovstorage's provider only understands
        // the outer asset URL, so strip both before calling into the
        // storage. OpenUSD's package resolver strips brackets before
        // dispatching to us on the plain package path — but the
        // SDF-args-on-package case (`outer[inner]:SDF_FORMAT_ARGS:...`)
        // reaches us with brackets intact, so the package-stripping
        // logic is load-bearing for that combined case (see
        // `package_path_investigation` smoke). The
        // `open_asset.raw_input` trace event captures the raw path
        // before any stripping so a regression is immediately
        // visible.
        const std::string fullPath = resolvedPath.GetPathString();
        traceOperation(storage.get(), "open_asset.raw_input", fullPath);
        const std::string providerIdentifier =
            ovstorage::usd_resolver::storageProviderIdentifier(fullPath);
        if (!servesIdentifier(*storage, providerIdentifier))
        {
            return {};
        }

        // The storage sends `open_asset.begin` / `open_asset.end` to the
        // trace sink; the TF diagnostic reports failure on the calling
        // thread independently of whether a sink is configured.
        auto result = storage->materialize(providerIdentifier);
        if (!result.ok() || !result.asset.valid())
        {
            postStorageFailureDiagnostic("open", fullPath, result.status);
            return {};
        }

        auto fileAsset = PXR_NS::ArFilesystemAsset::Open(PXR_NS::ArResolvedPath(result.asset.path().string()));
        if (!fileAsset)
        {
            return {};
        }

        return std::make_shared<MaterializedOpenUsdAsset>(std::move(result.asset), std::move(fileAsset));
    }

    // After the route capability gate, probe per-address permissions through
    // ResolverStorage::checkWriteAccess without caching. Denied returns false
    // with the denying address and backend reason in whyNot; Allowed and
    // Unreported permit the attempt. Other errors also permit it, tracing the
    // real status: transient failures must not make an asset read-only, just
    // as D-0010's non-NotFound errors do not make an asset absent. Close()
    // remains the authority on whether the write succeeds.
    bool _CanWriteAssetToPath(const PXR_NS::ArResolvedPath& resolvedPath, std::string* whyNot) const override
    {
        auto setWhyNot = [whyNot](const char* reason) {
            if (whyNot != nullptr)
            {
                *whyNot = reason;
            }
        };

        if (!resolvedPath)
        {
            setWhyNot("empty resolvedPath");
            return false;
        }

        const auto target = ovstorage::usd_resolver::storageWriteTargetIdentifier(
            resolvedPath.GetPathString());
        if (!target.has_value())
        {
            setWhyNot("package-inner identifiers are not writable storage objects");
            return false;
        }

        const auto storage = writeStorage();
        if (storage == nullptr)
        {
            setWhyNot("no ovstorage context bound; cannot check backend write capability");
            return false;
        }
        if (!servesIdentifier(*storage, *target))
        {
            setWhyNot("identifier scheme is disabled for this resolver storage");
            return false;
        }

        // Ask the bridge whether *this specific identifier* routes
        // to a write-capable backend. `canWriteRoute` consults the
        // built layer's per-address-root capability bits:
        // `http`/`https` are read-only because the shipped ovstorage
        // HTTP plugin advertises `Capabilities::empty()`; native
        // `s3://` routes advertise write support when the configured
        // S3 layer does. This is a stricter gate than the
        // bridge-global `capabilities().canWrite` — the global would
        // report generic HTTPS URLs as writable if any root in the
        // stack was writable.
        if (!storage->canWriteRoute(*target))
        {
            setWhyNot("configured ovstorage backend does not advertise write support for this route");
            return false;
        }

        // This query carries no write mode, so it stays mode-agnostic: a
        // missing destination on a write-capable route is writable here even
        // when the route cannot enforce create-only, because OpenUSD normally
        // creates it through `Replace` (`SdfLayer::CreateNew`). The single
        // enforcement point for a missing-target `Update` is
        // `OvstorageWritableAsset::Open`, which refuses it with a diagnostic
        // on such a route (D-0014).

        using namespace ovstorage::usd_resolver;
        const auto access = storage->checkWriteAccess(*target);
        setWhyNot("");
        switch (access.outcome)
        {
        case StorageWriteAccessOutcome::Denied:
        {
            const std::string reason = "write access denied at '" +
                redactIdentifierForDiagnostics(access.address) + "'" +
                (access.reason.empty() ? " by the storage backend" :
                    ": " + redactDiagnosticMessage(access.reason));
            setWhyNot(reason.c_str());
            traceOperation(storage.get(), "can_write.end", *target,
                StorageStatus::error(StorageErrorCode::PermissionDenied, reason), reason);
            return false;
        }
        case StorageWriteAccessOutcome::Error:
            traceOperation(storage.get(), "can_write.end", *target, access.status,
                "write access check failed; permitting the attempt, Close() reports the outcome");
            return true;
        case StorageWriteAccessOutcome::Allowed:
        case StorageWriteAccessOutcome::Unreported:
            traceOperation(storage.get(), "can_write.end", *target,
                StorageStatus::success(), std::string(toString(access.outcome)));
            return true;
        }
        return true;
    }

    std::shared_ptr<PXR_NS::ArWritableAsset> _OpenAssetForWrite(
        const PXR_NS::ArResolvedPath& resolvedPath,
        WriteMode writeMode) const override
    {
        // As in `_ResolveForNewAsset`: the write replaces what Resolve saw.
        ovstorage::usd_resolver::detail::dropKeptAssetInfoStat();
        if (!resolvedPath)
        {
            return {};
        }

        const auto storage = writeStorage();
        if (!storage)
        {
            return {};
        }

        const auto target = ovstorage::usd_resolver::storageWriteTargetIdentifier(
            resolvedPath.GetPathString());
        if (!target.has_value() ||
            !servesIdentifier(*storage, *target) ||
            !storage->canWriteRoute(*target))
        {
            return {};
        }
        return ovstorage::usd_resolver::OvstorageWritableAsset::Open(
            storage, *target, writeMode,
            ovstorage::usd_resolver::detail::effectiveWriteMessage());
    }

    // Outside a scope, ask the stack for only the modification time on each
    // call. OpenUSD compares it on reload, but the stack can serve it from a
    // cached listing until the listing expires or is dropped. Inside a scope,
    // the timestamp shares the metadata stat with Resolve and asset info.
    // Return an invalid timestamp when the modification time is unavailable.
    PXR_NS::ArTimestamp _GetModificationTimestamp(
        const std::string& /* assetPath */,
        const PXR_NS::ArResolvedPath& resolvedPath) const override
    {
        if (!resolvedPath)
        {
            return {};
        }
        const auto storage = readStorage();
        if (storage == nullptr)
        {
            return {};
        }
        // Strip SDF format args + package inner path so the provider
        // sees only the outer asset URL, mirroring `_OpenAsset`.
        // Package stripping is load-bearing for the
        // `outer[inner]:SDF_FORMAT_ARGS:...` case where OpenUSD hands
        // us the bracket-bearing path directly (see the
        // `package_path_investigation` smoke).
        const std::string fullPath = resolvedPath.GetPathString();
        traceOperation(storage.get(), "modification_timestamp.raw_input", fullPath);
        const std::string providerIdentifier =
            ovstorage::usd_resolver::storageProviderIdentifier(fullPath);
        if (!servesIdentifier(*storage, providerIdentifier))
        {
            return {};
        }

        auto statResult = ovstorage::usd_resolver::detail::routeStat(
            *storage, providerIdentifier, ovstorage::usd_resolver::ScopedStat::Metadata,
            ovstorage::usd_resolver::StorageStatFields::ModificationTime);
        if (!statResult.status.ok() || !statResult.metadata.has_value() ||
            !statResult.metadata->mtimeUnixNanos.has_value())
        {
            return {};
        }
        // ArTimestamp wraps a double in seconds since the Unix epoch.
        // ovstorage reports nanoseconds; keep sub-second precision
        // through the conversion.
        const double seconds = static_cast<double>(*statResult.metadata->mtimeUnixNanos) / 1e9;
        return PXR_NS::ArTimestamp(seconds);
    }

    // ArAssetInfo.version is the object's entity tag on every route, and
    // stays empty when the provider supplies no tag. resolverInfo carries
    // the URL and the available size and ETag. OpenUSD calls this for a new
    // layer while it holds its layer-registry lock, so the stat was made by
    // the `Resolve` that preceded it on this thread (#483): inside a scope it
    // is the shared layer metadata, outside one the size and entity tag
    // `Resolve` kept. Only a call no such `Resolve` preceded asks the storage
    // here, for size and entity tag.
    PXR_NS::ArAssetInfo _GetAssetInfo(
        const std::string& /* assetPath */,
        const PXR_NS::ArResolvedPath& resolvedPath) const override
    {
        // Taken before the trace event and the early returns below: every
        // GetAssetInfo uses up what Resolve kept, and a resolver call the
        // trace sink makes cannot replace it.
        auto kept = ovstorage::usd_resolver::detail::takeKeptAssetInfoStat();
        PXR_NS::ArAssetInfo info;
        if (!resolvedPath)
        {
            return info;
        }
        const auto storage = readStorage();
        if (storage == nullptr)
        {
            return info;
        }

        const std::string fullPath = resolvedPath.GetPathString();
        traceOperation(storage.get(), "asset_info.raw_input", fullPath);
        const std::string providerIdentifier =
            ovstorage::usd_resolver::storageProviderIdentifier(fullPath);
        if (!servesIdentifier(*storage, providerIdentifier))
        {
            return info;
        }

        auto statResult =
            ovstorage::usd_resolver::detail::assetInfoStat(storage, providerIdentifier, std::move(kept));
        if (!statResult.status.ok() || !statResult.metadata.has_value())
        {
            return info;
        }

        PXR_NS::VtDictionary resolverInfo;
        resolverInfo["url"] = PXR_NS::VtValue(fullPath);
        if (statResult.metadata->size.has_value())
        {
            resolverInfo["size"] = PXR_NS::VtValue(
                static_cast<std::int64_t>(*statResult.metadata->size));
        }
        if (statResult.metadata->entityTag.has_value())
        {
            info.version = *statResult.metadata->entityTag;
            resolverInfo["etag"] = PXR_NS::VtValue(*statResult.metadata->entityTag);
        }
        info.resolverInfo = PXR_NS::VtValue(std::move(resolverInfo));
        return info;
    }

    // Default-context creation preserves the calling thread's explicit
    // binding, including an explicitly null storage. Otherwise it snapshots
    // the host-registered process default. String-based requests deliberately
    // select only the registered process default, as documented below.
    PXR_NS::ArResolverContext _CreateDefaultContext() const override
    {
        // A plain UsdStage::Open captures a default context for composition.
        // Preserve an explicitly bound storage in that captured context so
        // child layers and worker tasks do not fall back to an unrelated default.
        if (const auto* bound = _GetCurrentContextObject<ovstorage::usd_resolver::OpenUsdResolverContext>())
        {
            return PXR_NS::ArResolverContext(*bound);
        }
        auto storage = ovstorage::usd_resolver::getDefaultResolverStorage();
        if (!storage)
        {
            return {};
        }
        return ovstorage::usd_resolver::makeOpenUsdResolverContext(
            std::move(storage), "default");
    }

    // Called by `UsdStage::Open(assetPath)` when the caller does not
    // provide an explicit context. The stage keeps the result for all its
    // later composition. OpenUSD calls this only after it has opened the
    // root layer with nothing bound, so the root read itself needs a binding
    // or a process default (D-0018).
    PXR_NS::ArResolverContext _CreateDefaultContextForAsset(
        const std::string& /* assetPath */) const override
    {
        // A plain UsdStage::Open captures a default context for composition.
        // Preserve an explicitly bound storage in that captured context so
        // child layers and worker tasks do not fall back to an unrelated default.
        if (const auto* bound = _GetCurrentContextObject<ovstorage::usd_resolver::OpenUsdResolverContext>())
        {
            return PXR_NS::ArResolverContext(*bound);
        }
        auto storage = ovstorage::usd_resolver::getDefaultResolverStorage();
        if (!storage)
        {
            return {};
        }
        return ovstorage::usd_resolver::makeOpenUsdResolverContext(
            std::move(storage), "default-for-asset");
    }

    // The contract accepts any string as a request for the default context and
    // preserves it only as a debug-name suffix. It has no configuration or
    // isolation-key semantics. Unlike default-context creation, this explicit
    // request selects the registered process default regardless of bindings.
    PXR_NS::ArResolverContext _CreateContextFromString(
        const std::string& contextStr) const override
    {
        auto storage = ovstorage::usd_resolver::getDefaultResolverStorage();
        if (!storage)
        {
            return {};
        }
        std::string debugName = contextStr.empty()
            ? std::string("from-string")
            : "from-string:" + contextStr;
        return ovstorage::usd_resolver::makeOpenUsdResolverContext(
            std::move(storage), std::move(debugName));
    }

private:
    // Ends a `_Resolve` that returns `identifier`, with `status` and `message`
    // for its `resolve.end` event. For an identifier Sdf can open as a layer
    // it first makes the stat asset info reads, here, before OpenUSD takes
    // its layer-registry lock (#483). The stat never changes what `_Resolve`
    // returns: a storage that does not verify existence still resolves an
    // object the stat found missing. The result is kept last, so a resolver
    // call the trace sink makes on this thread cannot replace it.
    // `assetInfoObject` is the provider object asset info will be asked for:
    // the one `_Resolve` was given, or the one its caller named with
    // `detail::ScopedAssetInfoObject`.
    PXR_NS::ArResolvedPath resolvedForAssetInfo(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& identifier,
        const std::string& assetInfoObject,
        ovstorage::usd_resolver::StorageStatus status = ovstorage::usd_resolver::StorageStatus::success(),
        std::string message = {}) const
    {
        using namespace ovstorage::usd_resolver;
        std::optional<StorageStatResult> assetInfoStat;
        if (storage != nullptr && servesIdentifier(*storage, assetInfoObject) && detail::namesLayer(assetInfoObject))
        {
            assetInfoStat = detail::statForAssetInfo(*storage, assetInfoObject);
        }
        traceOperation(storage.get(), "resolve.end", identifier, std::move(status), std::move(message));
        if (assetInfoStat)
        {
            detail::keepAssetInfoStat(storage, assetInfoObject, std::move(*assetInfoStat));
        }
        return PXR_NS::ArResolvedPath(identifier);
    }

    // The primary has already checked the route. For a known remote scheme,
    // the storage's enabled-scheme list still applies.
    static bool servesIdentifier(
        const ovstorage::usd_resolver::ResolverStorage& storage,
        std::string_view identifier)
    {
        return storage.supportsRemoteIdentifier(identifier) ||
            !ovstorage::usd_resolver::isRemoteIdentifier(identifier);
    }

    static ovstorage::usd_resolver::StorageStatus disabledSchemeStatus()
    {
        return ovstorage::usd_resolver::StorageStatus::error(
            ovstorage::usd_resolver::StorageErrorCode::Unsupported,
            "identifier scheme is disabled for this resolver storage");
    }

    static bool storageAllowsIdentifier(
        ovstorage::usd_resolver::ResolverStorage* storage,
        std::string_view identifier)
    {
        return !ovstorage::usd_resolver::isRemoteIdentifier(identifier) ||
            storage == nullptr || storage->supportsRemoteIdentifier(identifier);
    }

    // A bound ovstorage context decides, including null; otherwise every read
    // uses the process default. The caller holds the returned owner for the
    // whole operation so replacement cannot release a storage still in use.
    std::shared_ptr<ovstorage::usd_resolver::ResolverStorage> readStorage(NoStorageCause* cause = nullptr) const
    {
        using namespace ovstorage::usd_resolver;
        // A routed read always pins a nonempty storage. Consume it before
        // calling the bridge or trace sink, which can reenter the resolver.
        if (auto pinned = detail::takePinnedRoutedStorage(); pinned && *pinned)
        {
            return std::move(*pinned);
        }
        return detail::storageForRead(_GetCurrentContextObject<OpenUsdResolverContext>(), cause);
    }

    // Writes use the same bound-first selection as reads. A write uses what
    // is bound when it runs, not the storage a stage was opened with. When
    // the chained primary type delegates a write here, it has pinned the
    // storage it classified with (`ScopedRoutedStoragePin`), so the write is
    // served by that storage even if the default is replaced mid-call. The
    // lookup takes the pin, so it serves this call only: call it once per
    // entry point, and a reentrant write this call starts reads the default.
    std::shared_ptr<ovstorage::usd_resolver::ResolverStorage> writeStorage() const
    {
        // Take the pin first, even when a bound context decides, so it never
        // outlives the call it was made for.
        auto pinned = ovstorage::usd_resolver::detail::takePinnedRoutedStorage();
        if (const auto* context = _GetCurrentContextObject<ovstorage::usd_resolver::OpenUsdResolverContext>())
        {
            return context->storage();
        }
        if (pinned)
        {
            return std::move(*pinned);
        }
        return ovstorage::usd_resolver::getDefaultResolverStorage();
    }

    // Push a trace event through the serving storage. Silently drops when
    // storage is nullptr — no storage, no sink.
    static void traceOperation(
        ovstorage::usd_resolver::ResolverStorage* storage,
        std::string operation,
        std::string identifier,
        ovstorage::usd_resolver::StorageStatus status =
            ovstorage::usd_resolver::StorageStatus::success(),
        std::string message = {})
    {
        if (storage == nullptr)
        {
            return;
        }
        storage->emitTrace(
            std::move(operation), std::move(identifier), std::move(status), std::move(message));
    }
};

ovstorage::usd_resolver::ExpectedMissScope::ExpectedMissScope() noexcept
{
    ++expectedMissScopeDepth;
}

ovstorage::usd_resolver::ExpectedMissScope::~ExpectedMissScope() noexcept
{
    --expectedMissScopeDepth;
}

PXR_NS::ArResolvedPath ovstorage::usd_resolver::detail::resolveForExistenceCheck(
    const ArResolver& resolver, const std::string& assetPath)
{
    const auto object = storageProviderIdentifier(assetPath);
    const TfScopedVar<const std::string*> probe(expectedMissingObject, &object);
    return resolver.Resolve(assetPath);
}

PXR_NS::ArResolvedPath ovstorage::usd_resolver::resolveForExistenceCheck(const std::string& assetPath)
{
    return detail::resolveForExistenceCheck(ArGetResolver(), assetPath);
}

std::unique_ptr<PXR_NS::ArResolver> ovstorage::usd_resolver::detail::createRoutedResolver()
{
    return std::make_unique<OvStorageRoutedResolver>();
}
