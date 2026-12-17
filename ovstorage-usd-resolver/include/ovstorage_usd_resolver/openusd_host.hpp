// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Host-owned stack API, OpenUSD half.
//
// The first `ArGetResolver()` fixes OpenUSD's primary resolver for the life
// of the process. A host that owns the ovstorage stack follows three rules:
//
//   1. Register the plugin with `registerResolverPlugin(dir, false)` before
//      anything calls `ArGetResolver()`, including implicit calls from
//      `UsdStage::Open`, `SdfLayer` APIs, or libraries the host loads.
//   2. After registration, call `ArSetPreferredResolver(kPrimaryResolverTypeName)`
//      before verifying dispatch or binding a context. Both operations call
//      `ArGetResolver()`, and OpenUSD ignores a preference set later. Set any
//      downstream override with `setPrimaryDownstreamResolver` by the same
//      deadline (the default is `ArDefaultResolver`). The deadline also applies
//      to `setPrimaryNetworkShareAccess` and `setPrimaryLocalFormRouting`.
//      By default local paths stay local.
//   3. Treat a `verifyResolverDispatch()` failure as fatal at startup. The
//      plugin serves no identifiers unless its chained primary resolver is
//      OpenUSD's primary resolver.
//
// This plugin claims no scheme, so a URI resolver another plugin registers
// for a scheme receives that scheme's identifiers before the primary resolver.
//
// Then build the stack, adopt it with `createStorageForStack` or
// `createStorageForSharedStack` (host.hpp), and get its context with
// `makeContext(storage)`. Bind the context with `ArResolverContextBinder`
// around OpenUSD work, or pass it to `UsdStage::Open(url, context)`. Code that
// does OpenUSD work on its own threads captures the bound context with
// `ArGetResolver().GetCurrentContext()` on the creating thread and binds that
// copy on each worker. Every copy of the context keeps the storage alive (see
// `makeContext`). The resolver never builds a fallback stack. A remote call
// with no ovstorage context bound uses the process default for reads and writes
// alike. With no default registered, such a call cannot use ovstorage. With the
// stock `ArDefaultResolver` downstream, the primary refuses remote opens and writes. A
// downstream chosen with `setPrimaryDownstreamResolver` may serve it, so an
// unset default is not a write-denial policy. Any bound ovstorage context
// wins, including null or read-only storage. See `setDefaultResolverStorage`
// (openusd_context.hpp). To select that binding on workers, bind their own copy;
// unbound workers use the default.
//
// C++17. Everything here is header-only, needing OpenUSD and the resolver core
// (`ovstorage::usd_resolver_core`) and calling nothing in the plugin library,
// which OpenUSD loads through its plugInfo.json, except
// `ExpectedMissScope`, `resolveForExistenceCheck`, `setPrimaryDownstreamResolver`,
// `setPrimaryNetworkShareAccess` and `setPrimaryLocalFormRouting` (for opting
// into routed local I/O). These are entry points of the plugin library,
// like `setDefaultResolverStorage` (openusd_context.hpp). In the
// native package the documented link is `ovstorage::usd_resolver_openusd`: it
// supplies all of that through its interface and also makes the plugin
// library a load-time dependency, the same file plugInfo.json names.

#pragma once

#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/plugin.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/resolver.h>

#include <exception>
#include <filesystem>
#include <system_error>
#include <memory>
#include <string>
#include <utility>

namespace ovstorage::usd_resolver
{

// The plugin declares a single type in plugInfo.json, the chained primary
// resolver selected with `ArSetPreferredResolver(kPrimaryResolverTypeName)`.
inline constexpr const char* kResolverPluginName = "ovstorage USD Resolver";
inline constexpr const char* kPrimaryResolverTypeName = "OvStorageUsdPrimaryResolver";

// Use in place of ArGetResolver().Resolve(assetPath) when the caller handles
// a missing result, e.g. by creating a new edit layer. Uses normal Ar dispatch,
// context and cache semantics. With existence verification enabled, a missing
// remote object still resolves empty and emits its usual trace, quietly.
OVS_USD_RESOLVER_OPENUSD_API PXR_NS::ArResolvedPath resolveForExistenceCheck(const std::string& assetPath);

// For operations such as SdfLayer::Find or SetIdentifier that handle missing
// objects and can call Resolve multiple times internally. Suppresses only
// Resolve's verified NotFound warning on this thread. Results, traces and
// cache behavior are unchanged. Scopes nest. Construct and destroy on the
// same thread.
class ExpectedMissScope
{
public:
    OVS_USD_RESOLVER_OPENUSD_API ExpectedMissScope() noexcept;
    OVS_USD_RESOLVER_OPENUSD_API ~ExpectedMissScope() noexcept;

    ExpectedMissScope(const ExpectedMissScope&) = delete;
    ExpectedMissScope& operator=(const ExpectedMissScope&) = delete;
    ExpectedMissScope(ExpectedMissScope&&) = delete;
    ExpectedMissScope& operator=(ExpectedMissScope&&) = delete;
};

namespace host_detail
{

// UTF-8 <-> path without C++20's char8_t / u8path deprecation pitfalls, so
// this header compiles unchanged at C++17 and C++20.
inline std::filesystem::path pathFromUtf8(const std::string& text)
{
#if defined(__cpp_char8_t)
    return std::filesystem::path(std::u8string(text.begin(), text.end()));
#else
    return std::filesystem::u8path(text);
#endif
}

inline std::string pathToUtf8(const std::filesystem::path& path)
{
#if defined(__cpp_char8_t)
    const auto text = path.u8string();
    return std::string(text.begin(), text.end());
#else
    return path.u8string();
#endif
}

// True when the UTF-8 `pathText` names `directory` or something under it,
// compared after resolving symlinks and `.`/`..` on both sides.
inline bool isWithinDirectory(const std::string& pathText, const std::filesystem::path& directory)
{
    try
    {
        std::error_code error;
        const std::filesystem::path path = std::filesystem::weakly_canonical(pathFromUtf8(pathText), error);
        if (error)
        {
            return false;
        }
        const std::filesystem::path root = std::filesystem::weakly_canonical(directory, error);
        if (error)
        {
            return false;
        }
        auto next = path.begin();
        for (const auto& part : root)
        {
            if (part.empty())
            {
                continue; // a trailing separator
            }
            if (next == path.end() || *next != part)
            {
                return false;
            }
            ++next;
        }
        return true;
    }
    catch (const std::exception&)
    {
        return false;
    }
}

} // namespace host_detail

// Confirm the plugin library loads and OpenUSD selected its chained primary
// resolver. Checking the selection constructs OpenUSD's resolver on first use,
// so register the plugin and set the preference first (rules 1 and 2 above).
//
// Returns success when the chained primary is active, or `Unavailable` if
// its type is unregistered, its plugin cannot be loaded, or OpenUSD selected
// another primary resolver.
inline StorageStatus verifyResolverDispatch()
{
    const PXR_NS::TfType type = PXR_NS::TfType::FindByName(kPrimaryResolverTypeName);
    if (type.IsUnknown())
    {
        return StorageStatus::error(StorageErrorCode::Unavailable,
            std::string("the ovstorage resolver type '") + kPrimaryResolverTypeName
                + "' is not registered; call registerResolverPlugin first");
    }

    const PXR_NS::PlugPluginPtr plugin = PXR_NS::PlugRegistry::GetInstance().GetPluginForType(type);
    if (!plugin || !plugin->Load())
    {
        return StorageStatus::error(StorageErrorCode::Unavailable,
            "the ovstorage resolver plugin library '" + (plugin ? plugin->GetPath() : std::string())
                + "' does not load; OpenUSD's diagnostics say why");
    }

    const PXR_NS::TfType chosen = PXR_NS::TfType::Find(PXR_NS::ArGetUnderlyingResolver());
    if (chosen != type)
    {
        return StorageStatus::error(StorageErrorCode::Unavailable,
            "OpenUSD selected '" + chosen.GetTypeName() + "' as its primary resolver. "
            "The ovstorage plugin registers only the chained primary resolver '" + kPrimaryResolverTypeName
                + "' and serves no identifier unless it is OpenUSD's primary resolver. "
                  "Call ArSetPreferredResolver(kPrimaryResolverTypeName) after registration and before "
                  "the first ArGetResolver() (including implicit calls from UsdStage::Open or SdfLayer APIs), "
                  "or use ovstorage_usd_resolver_initialize / initialize(stack) before that first call.");
    }
    return StorageStatus::success();
}

// Register the resolver plugin from `pluginResourceDirectory` (the directory
// containing its plugInfo.json). Relative paths resolve against the current
// directory. Each call, including repeat registrations, checks the result.
//
//   - `InvalidArgument` if the path is empty or invalid, the directory lacks
//     the named plugin, OpenUSD already registered it from another directory,
//     or the plugin does not declare `kPrimaryResolverTypeName`.
//   - With `verifyDispatch` set, return the result of `verifyResolverDispatch()`.
//     Otherwise, valid registration returns success without fixing the primary.
//
// Registration is process-wide and cannot be undone: whatever plugInfo the
// directory holds stays registered with OpenUSD even when a later check here
// returns an error, and the first directory to register a plugin under the
// resolver's name keeps it for the life of the process.
//
// `InvalidArgument` because another directory registered the plugin first
// means OpenUSD will load that copy, not this one, even if it works. A host
// may continue only when that copy is the same build as the resolver
// libraries it links, because `makeContext` hands the host's storage to
// whichever plugin OpenUSD loaded; `verifyResolverDispatch()` checks dispatch,
// not which build answers it. Otherwise treat it as fatal, like a failed
// dispatch check (rule 3).
//
// `verifyDispatch` has no default because the dispatch check constructs
// OpenUSD's resolver, which also fixes the primary resolver. Pass false when
// the host, or a library it loads, may still call `ArSetPreferredResolver`,
// then call `verifyResolverDispatch()` once the primary is chosen. Pass true
// only when nothing will choose a primary resolver later.
inline StorageStatus registerResolverPlugin(
    const std::string& pluginResourceDirectory,
    bool verifyDispatch)
{
    if (pluginResourceDirectory.empty())
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "registerResolverPlugin needs the directory that holds the resolver plugInfo.json");
    }

    // PlugRegistry only accepts absolute plugInfo paths; hosts usually
    // compute this one relative to their own install. The conversions throw
    // for text the platform cannot represent as a path (invalid UTF-8 on
    // Windows).
    std::filesystem::path absoluteDirectory;
    std::string absoluteDirectoryText;
    try
    {
        std::error_code pathError;
        absoluteDirectory =
            std::filesystem::absolute(host_detail::pathFromUtf8(pluginResourceDirectory), pathError);
        if (pathError)
        {
            return StorageStatus::error(StorageErrorCode::InvalidArgument,
                "cannot make the resolver plugin directory absolute: " + pathError.message());
        }
        absoluteDirectoryText = host_detail::pathToUtf8(absoluteDirectory);
    }
    catch (const std::exception& error)
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            std::string("the resolver plugin directory is not a valid path: ") + error.what());
    }

    auto& registry = PXR_NS::PlugRegistry::GetInstance();
    bool registeredByThisCall = false;
    for (const auto& added : registry.RegisterPlugins(absoluteDirectoryText))
    {
        registeredByThisCall = registeredByThisCall || (added && added->GetName() == kResolverPluginName);
    }
    const PXR_NS::PlugPluginPtr plugin = registry.GetPluginWithName(kResolverPluginName);
    if (!plugin)
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "no '" + std::string(kResolverPluginName) + "' plugInfo.json was registered from "
                + pluginResourceDirectory);
    }
    // The name lookup is global, and OpenUSD silently ignores a second copy
    // registered under the same name. The plugin is this directory's when
    // this call registered it or, on a repeat call, when its resources live
    // here (every layout this package installs puts plugInfo.json in its
    // ResourcePath).
    if (!registeredByThisCall && !host_detail::isWithinDirectory(plugin->GetResourcePath(), absoluteDirectory))
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "OpenUSD already registered the '" + std::string(kResolverPluginName) + "' plugin from '"
                + plugin->GetResourcePath() + "', not from '" + pluginResourceDirectory
                + "'; it ignores any other copy of the plugin");
    }

    // The type lookup is global too: another plugin can declare it.
    const PXR_NS::TfType type = PXR_NS::TfType::FindByName(kPrimaryResolverTypeName);
    const PXR_NS::PlugPluginPtr typeOwner = type.IsUnknown() ? PXR_NS::PlugPluginPtr() : registry.GetPluginForType(type);
    if (typeOwner != plugin)
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "the '" + std::string(kResolverPluginName) + "' plugin from '" + pluginResourceDirectory
                + "' does not declare the '" + kPrimaryResolverTypeName + "' type"
                + (typeOwner ? "; plugin '" + typeOwner->GetName() + "' does" : std::string()));
    }

    if (verifyDispatch)
    {
        return verifyResolverDispatch();
    }
    return StorageStatus::success();
}

// Choose the downstream resolver of the chained primary type
// (`kPrimaryResolverTypeName`): the `ArResolver` type that serves every call
// the primary type does not route to the resolver storage, local paths and
// search-path lookups included. Without this call the downstream is
// `ArDefaultResolver`. The primary type creates one instance of the chosen
// type with `ArCreateResolver` when OpenUSD constructs the primary type, at
// the first `ArGetResolver()`, and owns it. The downstream is not registered
// with Ar, so calls reach it only through the primary type. Contexts the
// primary type creates merge the resolver's own context object with the
// downstream's, and a bound context is forwarded to the downstream, which
// reads its own object (an `ArDefaultResolverContext` search path, for
// example) from it.
//
// Call it before the first resolve: in the sequence above, after
// `registerResolverPlugin(dir, false)` and together with any
// `ArSetPreferredResolver`, before `verifyResolverDispatch()` (rule 2). Until
// OpenUSD constructs the primary type, every call replaces the previous
// choice, and the last one stands. From then on the downstream is fixed for
// the life of the process, and a call changes nothing. The by-name form looks
// the name up with `TfType::FindByName`, so the plugin that declares the type
// must be registered first.
//
//   - `InvalidArgument`: an empty or unknown name, an unknown `TfType`, a type
//     that does not derive from `ArResolver`, a type no registered plugin
//     declares (`ArCreateResolver` could not create it), or the primary type
//     itself, which would recurse. The choice is unchanged;
//   - `Unavailable`: OpenUSD has already constructed the primary type: its
//     first `ArGetResolver()`, which the first resolve, context binding, stage
//     open or `verifyResolverDispatch()` makes. The downstream is unchanged,
//     and the message names it.
//
// Both overloads are entry points of the plugin library (see the header
// comment), serialized with each other and with the primary type's
// construction.
OVS_USD_RESOLVER_OPENUSD_API StorageStatus setPrimaryDownstreamResolver(const PXR_NS::TfType& type);
OVS_USD_RESOLVER_OPENUSD_API StorageStatus setPrimaryDownstreamResolver(const std::string& typeName);

// Whether the chained primary type opens network shares (D-0019 item 9).
enum class NetworkShareAccess
{
    Deny,
    Allow,
};

// Allow or deny network shares for the chained primary type
// (`kPrimaryResolverTypeName`). The default is `Deny`.
//
// The primary type owns UNC forms as local identifiers: any path whose first
// two characters are separators, `/` or `\` in any mix (`\\server\share\x`,
// `//server/share/x`, device paths such as `\\.\pipe\x` and
// `\\?\UNC\server\share\x`), and a `file:` URL whose authority is not empty or
// `localhost` or whose path starts with two separators
// (`file://server/share/x`, `file:////server/share/x`). The one exception is
// a local-drive device path, `\\?\C:\x` written with backslashes only and
// with no `.` or `..` segment, which stays a local form like `C:\x`.
//
// Denied, a UNC form is refused at every entry point with no filesystem
// call, so no SMB connection is made: identifier creation and
// `ResolveForNewAsset` return it unchanged, `Resolve` returns empty, and
// opening, writing, the write check (filling `whyNot`), timestamps and asset
// info refuse it. A relative path under a UNC anchor is never forwarded to
// the downstream, and a forwarded `Resolve` whose result is a UNC form is
// refused too. Allowed, on Windows, a UNC form resolves to its native path and
// is read and written with Ar's filesystem assets, as any local path is. On
// Linux and macOS, which have no UNC namespace, UNC forms are refused whatever
// this setting says.
//
// Allowing network shares lets untrusted USD that names `\\host\share\x`
// reach that SMB server, and Windows authenticates to an SMB server with the
// user's credentials automatically. Allow them only when the host trusts
// every layer it opens to name shares, as OmniUsdResolver did for Kit.
//
// Call it before the first resolve, like `setPrimaryDownstreamResolver`: the
// setting is read and fixed for the life of the process when OpenUSD
// constructs the primary type at its first `ArGetResolver()`. Until then
// every call replaces the previous one.
//
//   - `Unavailable`: OpenUSD has already constructed the primary type. The
//     setting is unchanged, and the message names it.
//
// An entry point of the plugin library (see the header comment), serialized
// with the primary type's construction.
OVS_USD_RESOLVER_OPENUSD_API StorageStatus setPrimaryNetworkShareAccess(NetworkShareAccess access);

// How the chained primary type serves a local form that a route of the
// serving storage claims (D-0019 item 8, #392).
enum class LocalFormRouting
{
    // Through the route: the storage serves the form under its `file:` URL,
    // and the stack's policy applies to it.
    Route,
    // Serve locally without querying routes. The default.
    KeepLocal,
};

// Choose how the chained primary type (`kPrimaryResolverTypeName`) serves
// local forms. The default is `KeepLocal`.
//
// Local forms are native paths (`/x`, `C:/x`), UNC forms and `file:` URLs.
// With `Route`, the primary type asks the serving storage's routes about
// each accepted form as its `file:` URL. One a route claims is served through the
// storage: it is read and written through the stack, and a relative path
// under it is joined to its directory, as under any routed anchor, except
// that with `ArDefaultResolver` downstream a search-path name other than a
// UDIM pattern (`tex.png`, `shared.usda`, not `./` or `../`) follows
// look-here-first: joined when the file is next to the anchor, on disk or
// through the route, otherwise left bare to resolve through the search path
// (#417).
//
// With `KeepLocal`, the routes are never asked about a local form, and every
// local form is served exactly as one that no route claims, which is how the
// primary type serves every local form with no serving storage:
//
//   - it resolves to its native path when the file exists (a `file:` URL is
//     decoded), and is read, written and timestamped with Ar's filesystem
//     assets, so `.usdc` stays memory-mapped and a save is written once, in
//     place, atomically, by `ArFilesystemWritableAsset`; asset info is
//     empty, and the write check reads the file's or directory's
//     permissions;
//   - a relative path under a native local anchor goes to the downstream
//     with its anchor, so `ArDefaultResolver`'s look-here-first applies: a
//     search-path name (`tex.png`, `OmniPBR.mdl`, not `./` or `../`) whose
//     file does not exist next to the anchor stays bare and resolves through
//     the bound `ArDefaultResolverContext`'s search path. Under a `file:` or
//     UNC anchor it is joined in the anchor's form with the same rule;
//   - the identifier keeps the caller's form, and UNC forms still follow
//     `setPrimaryNetworkShareAccess`.
//
// Choose `Route` when the stack's `file` layer should serve USD's local
// I/O. When that layer exists for another consumer, the default leaves USD
// using Ar's filesystem assets. Remote identifiers and other non-local forms
// are routed as before; an alias whose remote-looking root maps onto a local
// directory is still served through the stack, because its identifier is not
// a local form.
//
// Call it before the first resolve, like `setPrimaryDownstreamResolver`: the
// choice is read and fixed for the life of the process when OpenUSD
// constructs the primary type at its first `ArGetResolver()`. Until then
// every call replaces the previous one.
//
//   - `Unavailable`: OpenUSD has already constructed the primary type. The
//     choice is unchanged, and the message names it.
//
// An entry point of the plugin library (see the header comment), serialized
// with the primary type's construction.
OVS_USD_RESOLVER_OPENUSD_API StorageStatus setPrimaryLocalFormRouting(LocalFormRouting routing);

// The OpenUSD context for a storage. Bind it with ArResolverContextBinder or
// pass it to UsdStage::Open; worker threads must bind their own copy.
//
// The context holds a counted reference to `storage`, and so does every copy
// of it: a stage opened with it, a live binder, a copy captured with
// `GetCurrentContext()`, and anything that stores one of those. Unless closed,
// the storage and the host's stack live until the last copy is gone, not until
// the host drops its own handle. A host that cannot account for every context
// copy calls `ResolverStorage::close()` instead of waiting for the last copy.
// Copies stay valid, but later remote opens through them fail closed. The host
// may then drop its stack and, once its stages and other materialized-asset
// leases are released, unload its provider plugins and the copy of ovstorage
// that built the stack (host.hpp, "Lifetime").
// The trace sink and its captures still require the lifetime described there,
// through destruction of the last storage reference, even after close().
inline PXR_NS::ArResolverContext makeContext(
    const std::shared_ptr<ResolverStorage>& storage,
    std::string debugName = {})
{
    return makeOpenUsdResolverContext(storage, std::move(debugName));
}

// Tell OpenUSD that `storage`'s address roots may have changed. ovstorage
// reports no such change by itself, so a host calls this after every change
// it makes to the stack's roots: a connection added, removed or replaced (a
// storage-service sign-in, for example), or an alias changed.
//
// The call re-lists the roots (`ResolverStorage::refreshAddressRoots`). When
// the set differs from the previous listing in a way that can change
// something the storage already answered, it sends one
// `ArNotice::ResolverChanged` and sets `notified` in the result (#409): when
// an added or removed root covers an address the storage was asked about
// (`coversAskedAddress`), a lookup that found nothing included, or when there
// was no previous listing to compare with (`comparedWithPrevious` false). A
// change that covers nothing asked, such as a sign-in that adds roots no open
// stage uses, sends nothing, so no stage resyncs. The storage records the
// addresses itself, in the routed form it hands the stack, as they are asked
// (`ResolverStorage::refreshAddressRoots`), so the host needs no scope check
// of its own. With no reload, an `omniverse://` identifier
// that did not resolve before its connection existed resolves once the
// connection is added, and one under a removed root stops resolving: direct
// `Resolve` calls and the asset-path values of affected stages, which
// re-resolve on the notice. Composition arcs are different. OpenUSD
// recomposes a sublayer, reference or payload on the notice only when its
// computed identifier changed, so one that failed to open under an
// identifier that stays the same (an absolute `omniverse://` path) opens only
// when the host reloads the stage with `UsdStage::Reload()`, which binds the
// stage's context. `SdfLayer::Reload` alone is not enough: the recomposition
// it triggers runs with whatever is bound on the calling thread, so with no
// context for the storage bound the arc still fails. When nothing changed, such
// as a connection replaced by one serving the same roots (a credential
// rotation), nothing is sent. A listing error sends nothing either and is
// returned; the next successful call then sends the notice whatever changed,
// because the storage cannot prove nothing changed in between.
//
// Every successful call, changed or not, also ends the backoff of the remote
// roots in the default search path (`setDefaultSearchPath`), so a server that
// reconnected under the same root is searched again at once instead of after
// the window. A listing error leaves the backoff alone.
//
// Scope. `ArNotice::ResolverChanged` is scoped by resolver context, not by
// asset path: Ar asks the notice whether each context is affected, and a stage
// whose context is affected re-resolves all of its asset paths, not only those
// under the changed roots. The notice affects a context that holds an
// `OpenUsdResolverContext` for `storage` (`makeContext`, a default context the
// resolver created for it) and no context holding another storage's, or one
// with a null storage. When `storage` is the process default, the notice
// also affects every context with no ovstorage context object, because the
// default serves every call made under those (D-0018).
//
// The notice is sent synchronously on the calling thread, and stages listening
// for it recompose there. So call it where the host may change its stages: not
// concurrently with composition or edits of a stage the notice affects, and
// not inside an `ArResolverScopedCache` scope, which keeps returning the
// results it cached until it ends. A `ResolverChanged` listener may call it
// again; that call finds nothing new and sends nothing.
//
//   - `InvalidArgument`: `storage` is null;
//   - otherwise, the result of `ResolverStorage::refreshAddressRoots`, with
//     `notified` set when the notice was sent. `Unavailable` for a closed
//     storage and `Unsupported` for a bridge that reports no roots are
//     returned with `changed` false and nothing sent.
//
// An entry point of the plugin library, like `setPrimaryDownstreamResolver`.
OVS_USD_RESOLVER_OPENUSD_API AddressRootsRefreshResult refreshAddressRoots(
    const std::shared_ptr<ResolverStorage>& storage);

} // namespace ovstorage::usd_resolver
