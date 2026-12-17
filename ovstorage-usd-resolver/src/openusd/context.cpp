// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/openusd_context.hpp"

#include "../local_identifier.hpp"
#include "default_storage.hpp"
#include "write_message.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include <pxr/base/arch/fileSystem.h>
#include <pxr/base/tf/diagnostic.h>
#include <pxr/base/tf/fileUtils.h>
#include <pxr/base/tf/getenv.h>
#include <pxr/base/tf/pathUtils.h>
#include <pxr/base/tf/stringUtils.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/defaultResolverContext.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/notice.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/sdf/fileFormat.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver
{

namespace
{

// Process-static default storage, serving all unbound calls. Hosts opt into
// this by calling `setDefaultResolverStorage` during process setup so
// `UsdStage::Open` on a remote URL works without explicitly building and
// binding a context per stage. When no storage is registered the OpenUSD
// resolver's `_CreateDefaultContext*` methods return an empty context —
// same behavior as before the registration API existed.

struct DefaultStorage
{
    std::shared_ptr<ResolverStorage> storage;
};

std::mutex& defaultStorageMutex()
{
    static std::mutex instance;
    return instance;
}

DefaultStorage& defaultStorageSlot()
{
    static DefaultStorage instance;
    return instance;
}

DefaultStorage defaultStorageSnapshot()
{
    DefaultStorage snapshot;
    DefaultStorage retired;
    {
        std::lock_guard<std::mutex> lock(defaultStorageMutex());
        auto& slot = defaultStorageSlot();
        if (slot.storage && slot.storage->isClosed())
        {
            retired = std::exchange(slot, DefaultStorage{});
        }
        snapshot = slot;
    }
    // Dropping the last reference also destroys host-owned option captures,
    // whose cleanup may call the default-storage accessors again.
    return snapshot;
}

// Host entries last handed to `setDefaultSearchPath`, exactly as given, for
// `getDefaultSearchPath`.

std::mutex& searchPathMutex()
{
    static std::mutex instance;
    return instance;
}

std::vector<std::string>& searchPathSlot()
{
    static std::vector<std::string> instance;
    return instance;
}

// The effective default search path the primary type searches (#389): the
// host's entries then PXR_AR_DEFAULT_SEARCH_PATH's, local ones absolute,
// remote roots (#391) in their place. Starts as the variable's entries alone,
// as ArDefaultResolver's own fallback does. Readers copy the pointer under the
// shared lock; the setter swaps it under the exclusive one.
std::shared_mutex& effectiveSearchPathMutex()
{
    static std::shared_mutex instance;
    return instance;
}

std::vector<std::string> environmentSearchPath()
{
    return PXR_NS::TfStringTokenize(PXR_NS::TfGetenv("PXR_AR_DEFAULT_SEARCH_PATH"), ARCH_PATH_LIST_SEP);
}

using SearchPathEntries = std::vector<detail::DefaultSearchPathEntry>;

// A local entry made absolute, as ArDefaultResolverContext makes its entries
// (an entry it drops adds nothing), or a remote root with a fresh health
// record. Every entry here has passed the setter's validation, and the
// environment's entries are always local.
void appendSearchPathEntry(SearchPathEntries& effective, const std::string& entry, bool fromEnvironment)
{
    if (!fromEnvironment)
    {
        if (auto root = detail::remoteSearchRoot(entry))
        {
            effective.push_back({ std::move(*root), std::make_shared<detail::RemoteSearchRootHealth>() });
            return;
        }
    }
    // Named: GetSearchPath returns a reference into the context.
    const PXR_NS::ArDefaultResolverContext context(std::vector<std::string>{ entry });
    for (const auto& absolute : context.GetSearchPath())
    {
        effective.push_back({ absolute, nullptr });
    }
}

std::shared_ptr<const SearchPathEntries> effectiveSearchPath(const std::vector<std::string>& hostEntries)
{
    auto effective = std::make_shared<SearchPathEntries>();
    for (const auto& entry : hostEntries)
    {
        appendSearchPathEntry(*effective, entry, /*fromEnvironment=*/false);
    }
    for (const auto& entry : environmentSearchPath())
    {
        appendSearchPathEntry(*effective, entry, /*fromEnvironment=*/true);
    }
    return effective;
}

std::shared_ptr<const SearchPathEntries>& effectiveSearchPathSlot()
{
    static std::shared_ptr<const SearchPathEntries> instance = effectiveSearchPath({});
    return instance;
}

// Primary-type instances with ArDefaultResolver downstream. Never destroyed:
// the primary type that OpenUSD's resolver holds is destroyed at exit, after
// statics first used during its construction, and its destructor unregisters
// here. A destroyed vector there is undefined behavior; a Windows debug build's
// checked iterators stop at it with an assertion dialog.
std::mutex& searchPathOwnersMutex()
{
    static auto* instance = new std::mutex();
    return *instance;
}

std::vector<const void*>& searchPathOwners()
{
    static auto* instance = new std::vector<const void*>();
    return *instance;
}

std::atomic<bool>& hostSetSearchPath()
{
    static std::atomic<bool> instance{ false };
    return instance;
}

// Held across a whole `setDefaultSearchPath` call so concurrent setters
// cannot interleave publishing the host list with applying the effective
// list. Recursive because a `ResolverChanged` listener on the setter's thread
// may call the setter again.
std::recursive_mutex& searchPathSetterMutex()
{
    static std::recursive_mutex instance;
    return instance;
}

std::mutex& writeMessageMutex()
{
    static std::mutex instance;
    return instance;
}

std::string& writeMessageSlot()
{
    static std::string instance;
    return instance;
}

thread_local std::optional<std::string> t_scopedWriteMessage;

// The storage a `detail::ScopedRoutedStoragePin` on this thread pins; null
// pointer when none is alive (a pinned storage may itself be null).
thread_local const std::shared_ptr<ResolverStorage>* t_pinnedRoutedStorage = nullptr;

// The stat scopes of the cache scopes open on this thread, innermost last
// (`detail::pushCacheScope`).
thread_local std::vector<std::shared_ptr<StatScope>> t_cacheScopes;

// What `Resolve` kept on this thread for the `GetAssetInfo` that follows it
// (`detail::keepAssetInfoStat`).
thread_local std::optional<detail::KeptAssetInfoStat> t_keptAssetInfoStat;

// The object the thread's next `Resolve` prepares asset info for
// (`detail::ScopedAssetInfoObject`).
thread_local const std::string* t_assetInfoObject = nullptr;

} // namespace

void setDefaultResolverStorage(std::shared_ptr<ResolverStorage> storage)
{
    DefaultStorage replaced;
    {
        std::lock_guard<std::mutex> lock(defaultStorageMutex());
        replaced = std::exchange(defaultStorageSlot(), DefaultStorage{ std::move(storage) });
    }
    // The replaced storage may be the last reference; release it unlocked.
}

void setDefaultResolverStorage(std::shared_ptr<ResolverStorage> storage, DefaultStorageScope /*scope*/)
{
    // Claim before calling host diagnostic delegates, outside the slot lock.
    // Unlike call_once, this permits a delegate to re-enter the deprecated
    // setter without deadlocking or issuing another warning.
    static std::atomic_flag warned = ATOMIC_FLAG_INIT;
    if (!warned.test_and_set(std::memory_order_relaxed))
    {
        PXR_NAMESPACE_USING_DIRECTIVE
        TF_WARN("ovstorage-usd-resolver: DefaultStorageScope and the scope argument are deprecated "
            "and will be removed in 2.0.0. The default now serves all unbound reads and writes, "
            "regardless of scope; a bound ovstorage context still wins. Use "
            "setDefaultResolverStorage(storage) (Python: set_default_storage(storage)) without a scope.");
    }
    setDefaultResolverStorage(std::move(storage));
}

std::shared_ptr<ResolverStorage> getDefaultResolverStorage()
{
    // The shared snapshot path also releases retired option captures outside
    // the slot lock, so cleanup may register a replacement default.
    return defaultStorageSnapshot().storage;
}

DefaultStorageScope getDefaultResolverStorageScope()
{
    return defaultStorageSnapshot().storage
        ? DefaultStorageScope::ContextsAndUnboundCalls : DefaultStorageScope::ContextsOnly;
}

namespace detail
{

void clearDefaultResolverStorageIfCurrent(const std::shared_ptr<ResolverStorage>& storage)
{
    std::lock_guard<std::mutex> lock(defaultStorageMutex());
    auto& slot = defaultStorageSlot();
    if (slot.storage == storage)
    {
        // The caller still owns storage while the slot reference is released.
        slot = DefaultStorage{};
    }
}

std::optional<std::string> effectiveWriteMessage()
{
    if (t_scopedWriteMessage)
    {
        return t_scopedWriteMessage->empty() ? std::nullopt : t_scopedWriteMessage;
    }
    std::lock_guard<std::mutex> lock(writeMessageMutex());
    const auto& message = writeMessageSlot();
    return message.empty() ? std::nullopt : std::optional<std::string>(message);
}

ScopedRoutedStoragePin::ScopedRoutedStoragePin(std::shared_ptr<ResolverStorage> storage)
    : m_storage(std::move(storage)),
      m_previous(std::exchange(t_pinnedRoutedStorage, &m_storage))
{
}

ScopedRoutedStoragePin::~ScopedRoutedStoragePin()
{
    t_pinnedRoutedStorage = m_previous;
}

bool isVariableExpression(const std::string& assetPath)
{
    return assetPath.size() > 2 && assetPath.front() == '`' && assetPath.back() == '`';
}

bool isMdlSearchPathName(const std::string& assetPath)
{
    const std::string path = splitSdfFormatArgs(assetPath).assetPath;
    if (path.empty() || path.front() == '/' || path.front() == '\\' || isRemoteIdentifier(path) ||
        path.rfind("./", 0) == 0 || path.rfind("../", 0) == 0 || path.find(':') != std::string::npos)
    {
        return false;
    }
    return PXR_NS::TfStringToLower(PXR_NS::TfGetExtension(path)) == "mdl";
}

std::string bareMdlIdentifier(const std::string& assetPath)
{
    const SdfFormatArgsSplit split = splitSdfFormatArgs(assetPath);
    return PXR_NS::TfNormPath(split.assetPath) + split.suffix;
}

StorageStatResult routeExistence(ResolverStorage* storage, const std::string& identifier, bool* answeredFromScope)
{
    if (answeredFromScope != nullptr)
    {
        *answeredFromScope = false;
    }
    if (storage == nullptr)
    {
        StorageStatResult result;
        result.status = StorageStatus::error(StorageErrorCode::Unavailable, "no storage serves this call");
        return result;
    }
    return routeStat(
        *storage,
        storageProviderIdentifier(normalizeIdentifier(identifier)),
        ScopedStat::Existence,
        StorageStatFields::None,
        answeredFromScope);
}

void pushCacheScope(std::shared_ptr<StatScope> scope)
{
    t_cacheScopes.push_back(std::move(scope));
}

void popCacheScope()
{
    if (!t_cacheScopes.empty())
    {
        t_cacheScopes.pop_back();
    }
}

bool hasActiveStatScope()
{
    return !t_cacheScopes.empty();
}

StorageStatResult routeStat(
    ResolverStorage& storage,
    const std::string& providerIdentifier,
    ScopedStat kind,
    StorageStatFields fields,
    bool* answeredFromScope)
{
    if (hasActiveStatScope())
    {
        return storage.statInScope(*t_cacheScopes.back(), providerIdentifier, kind, answeredFromScope);
    }
    if (answeredFromScope != nullptr)
    {
        *answeredFromScope = false;
    }
    if (kind == ScopedStat::Metadata)
    {
        return storage.stat(providerIdentifier, fields);
    }
    // Either existence kind: cached when the storage verifies existence,
    // otherwise one existence stat of the provider object; either way no
    // metadata is asked for (#422). Resolve's own check never takes a missing
    // answer the storage keeps: its caller may have just created the object
    // through another client. The probes reuse it for the negative TTL.
    return storage.resolveExistence(providerIdentifier,
        kind == ScopedStat::ExistenceThenMetadata ? CachedAbsence::Reprobe : CachedAbsence::Reuse);
}

bool namesLayer(const std::string& providerIdentifier)
{
    // Sdf fixes its extension list the first time anything asks for it, so
    // one copy serves the process. The extension is the one Sdf looks a
    // layer's file format up by: the resolver's, in lower case.
    static const std::set<std::string> extensions = PXR_NS::SdfFileFormat::FindAllFileFormatExtensions();
    const std::string extension = PXR_NS::TfStringToLowerAscii(identifierExtension(providerIdentifier));
    return !extension.empty() && extensions.count(extension) != 0;
}

std::optional<StorageStatResult> statForAssetInfo(ResolverStorage& storage, const std::string& providerIdentifier)
{
    // Inside a scope the scope keeps the result, for every thread that
    // carries it, and one that already holds it makes no stat here.
    const bool scoped = hasActiveStatScope();
    StorageStatResult result;
    // The scoped stat turns a throwing bridge into a failure itself; the
    // unscoped one does not, and `Resolve` must not start throwing for it.
    try
    {
        result = routeStat(
            storage, providerIdentifier, ScopedStat::Metadata, StorageStatFields::Size | StorageStatFields::EntityTag);
    }
    catch (const std::exception& exception)
    {
        result = {};
        result.status = StorageStatus::error(
            StorageErrorCode::BackendError, std::string("asset info stat threw an exception: ") + exception.what());
    }
    catch (...)
    {
        result = {};
        result.status =
            StorageStatus::error(StorageErrorCode::BackendError, "asset info stat threw a non-standard exception");
    }
    return scoped ? std::nullopt : std::optional<StorageStatResult>(std::move(result));
}

ScopedAssetInfoObject::ScopedAssetInfoObject(const std::string& providerIdentifier)
    : m_previous(std::exchange(t_assetInfoObject, &providerIdentifier))
{
}

ScopedAssetInfoObject::~ScopedAssetInfoObject()
{
    t_assetInfoObject = m_previous;
}

const std::string* takeAssetInfoObject()
{
    return std::exchange(t_assetInfoObject, nullptr);
}

void keepAssetInfoStat(
    const std::shared_ptr<ResolverStorage>& storage,
    std::string providerIdentifier,
    StorageStatResult result)
{
    t_keptAssetInfoStat = KeptAssetInfoStat{
        storage, std::move(providerIdentifier), std::move(result), std::chrono::steady_clock::now() };
}

void dropKeptAssetInfoStat()
{
    t_keptAssetInfoStat.reset();
}

std::optional<KeptAssetInfoStat> takeKeptAssetInfoStat()
{
    return std::exchange(t_keptAssetInfoStat, std::nullopt);
}

void restoreKeptAssetInfoStat(std::optional<KeptAssetInfoStat> kept)
{
    t_keptAssetInfoStat = std::move(kept);
}

StorageStatResult assetInfoStat(
    const std::shared_ptr<ResolverStorage>& storage,
    const std::string& providerIdentifier,
    std::optional<KeptAssetInfoStat> kept)
{
    // The same storage instance, not only the same owner: two storages one
    // object owns, reached through aliasing pointers, are different storages.
    if (kept && !hasActiveStatScope() && kept->providerIdentifier == providerIdentifier &&
        kept->storage.lock().get() == storage.get() &&
        std::chrono::steady_clock::now() - kept->keptAt <= kKeptAssetInfoStatMaxAge && !storage->isClosed())
    {
        storage->emitTrace("asset_info.from_resolve", providerIdentifier, kept->result.status,
            "answered from the stat Resolve made on this thread");
        return std::move(kept->result);
    }
    return routeStat(
        *storage, providerIdentifier, ScopedStat::Metadata, StorageStatFields::Size | StorageStatFields::EntityTag);
}

bool routeSaysMissing(ResolverStorage* storage, const std::string& fileUrl)
{
    return storage == nullptr || routeExistence(storage, fileUrl).status.code == StorageErrorCode::NotFound;
}

bool mdlNameStaysBare(ResolverStorage* storage, const std::string& assetPath, const std::string& joined)
{
    if (!isMdlSearchPathName(assetPath))
    {
        return false;
    }
    const std::string outer = splitSdfFormatArgs(joined).assetPath;
    const auto native = localPathFromFileUrl(outer, kHostLocalPlatform);
    if (native && !isUncPath(*native))
    {
        // A folder of that name is no module (#400): bare, and no route is
        // asked.
        if (PXR_NS::TfIsDir(*native, /*resolveSymlinks=*/true))
        {
            return true;
        }
        if (PXR_NS::TfPathExists(*native))
        {
            return false;
        }
        const std::string fileUrl = fileUrlFromNativePath(*native, kHostLocalPlatform);
        return storage == nullptr || !storage->routesIdentifier(fileUrl) || routeSaysMissing(storage, fileUrl);
    }
    return storage == nullptr || !storage->routesIdentifier(joined) ||
        mdlNameMissingThroughRoute(storage, assetPath, joined);
}

bool mdlNameMissingThroughRoute(
    ResolverStorage* storage,
    const std::string& assetPath,
    const std::string& routedIdentifier)
{
    return storage != nullptr && storage->resolveVerifiesExistence() && isMdlSearchPathName(assetPath) &&
        routeExistence(storage, routedIdentifier).status.code == StorageErrorCode::NotFound;
}

std::optional<std::shared_ptr<ResolverStorage>> takePinnedRoutedStorage()
{
    if (t_pinnedRoutedStorage == nullptr)
    {
        return std::nullopt;
    }
    // Taken once: the delegated call that takes it is the only one the pin
    // serves, so a reentrant call it makes reads the default afresh. The
    // pin's destructor still restores the slot it found.
    return *std::exchange(t_pinnedRoutedStorage, nullptr);
}

std::shared_ptr<const std::vector<DefaultSearchPathEntry>> defaultSearchPathSnapshot()
{
    std::shared_lock<std::shared_mutex> lock(effectiveSearchPathMutex());
    return effectiveSearchPathSlot();
}

std::optional<std::string> remoteSearchRoot(const std::string& entry)
{
    if (!hasUriScheme(entry))
    {
        return std::nullopt;
    }
    // `file:` names a local directory, which the host passes as a path; an
    // opaque `name:x` has no authority to search under.
    const auto colon = entry.find(':');
    if (PXR_NS::TfStringToLower(entry.substr(0, colon)) == "file" || entry.compare(colon + 1, 2, "//") != 0)
    {
        return std::nullopt;
    }
    // Userinfo would put credentials into every identifier the root yields and
    // into `getDefaultSearchPath`; a query or fragment would be inherited or
    // dropped by each join; a package member or format arguments name no
    // directory.
    const auto authorityStart = colon + 3;
    const auto pathStart = entry.find('/', authorityStart);
    const std::string authority =
        entry.substr(authorityStart, pathStart == std::string::npos ? std::string::npos : pathStart - authorityStart);
    if (authority.empty() || authority.find('@') != std::string::npos || entry.find_first_of("?#") != std::string::npos ||
        (pathStart != std::string::npos && entry.find_first_of("[]", pathStart) != std::string::npos) ||
        splitSdfFormatArgs(entry).hasArgs)
    {
        return std::nullopt;
    }
    // A root is a directory: without the slash, joining a name would replace
    // its last segment.
    std::string root = normalizeIdentifier(entry);
    if (root.empty() || root.back() != '/')
    {
        root.push_back('/');
    }
    return root;
}

void clearRemoteSearchRootBackoff()
{
    const auto searchPath = defaultSearchPathSnapshot();
    for (const auto& entry : *searchPath)
    {
        if (entry.remote)
        {
            entry.remote->clear();
        }
    }
}

bool hostSetsDefaultSearchPath()
{
    return hostSetSearchPath().load(std::memory_order_acquire);
}

void primaryOwnsSearchPath(const void* instance, bool owns)
{
    std::lock_guard<std::mutex> lock(searchPathOwnersMutex());
    auto& owners = searchPathOwners();
    if (owns)
    {
        owners.push_back(instance);
    }
    else
    {
        owners.erase(std::remove(owners.begin(), owners.end(), instance), owners.end());
    }
}

bool underlyingResolverOwnsSearchPath()
{
    {
        std::lock_guard<std::mutex> lock(searchPathOwnersMutex());
        if (searchPathOwners().empty())
        {
            return false;
        }
    }
    const void* underlying = &PXR_NS::ArGetUnderlyingResolver();
    std::lock_guard<std::mutex> lock(searchPathOwnersMutex());
    const auto& owners = searchPathOwners();
    return std::find(owners.begin(), owners.end(), underlying) != owners.end();
}

} // namespace detail

StorageStatus setDefaultSearchPath(const std::vector<std::string>& directories)
{
    // Validate everything before touching state so a rejected call leaves the
    // list and resolution unchanged. A remote root (#391) is accepted whether
    // or not a storage routes it yet: hosts publish roots at startup, before
    // sign-in adds the route, and the primary type asks the route on every
    // lookup. Any other URI-shaped entry is refused, since OpenUSD would
    // silently absolutise it against the current directory.
    for (std::size_t index = 0; index < directories.size(); ++index)
    {
        const auto& directory = directories[index];
        if (directory.empty() || (hasUriScheme(directory) && !detail::remoteSearchRoot(directory)))
        {
            return StorageStatus::error(
                StorageErrorCode::InvalidArgument,
                "default search path entry " + std::to_string(index) + " ('"
                    + redactIdentifierForDiagnostics(directory)
                    + "') is not supported: entries are non-empty local directories or scheme://authority/path "
                      "directory URLs without userinfo, query, fragment, package member or format arguments; "
                      "a file: URL is passed as its local path");
        }
    }

    std::lock_guard<std::recursive_mutex> setterLock(searchPathSetterMutex());

    // `SetDefaultSearchPath` overrides PXR_AR_DEFAULT_SEARCH_PATH, so append
    // the variable's entries to keep it honoured after the host's. Only local
    // entries reach ArDefaultResolver, which cannot search a remote root and
    // would absolutise it as a relative path.
    std::vector<std::string> localEffective;
    for (const auto& entry : directories)
    {
        if (!hasUriScheme(entry))
        {
            localEffective.push_back(entry);
        }
    }
    for (auto& entry : environmentSearchPath())
    {
        localEffective.push_back(std::move(entry));
    }
    auto absolute = effectiveSearchPath(directories);
    {
        // Stored exactly as given; the effective list is absolute. Publish
        // before calling OpenUSD and release the lock first: the setter sends
        // `ArNotice::ResolverChanged` synchronously, and a listener on this
        // thread may call `getDefaultSearchPath` and must see the new list.
        std::lock_guard<std::mutex> lock(searchPathMutex());
        searchPathSlot() = directories;
    }
    bool changed = false;
    {
        std::unique_lock<std::shared_mutex> lock(effectiveSearchPathMutex());
        if (*effectiveSearchPathSlot() != *absolute)
        {
            effectiveSearchPathSlot() = std::move(absolute);
            changed = true;
        }
    }
    // From now on the primary type searches the locked list, not
    // ArDefaultResolver's static (published after the list, so a reader that
    // sees the flag sees a list the host set).
    hostSetSearchPath().store(true, std::memory_order_release);
    if (!detail::underlyingResolverOwnsSearchPath())
    {
        // ArDefaultResolver resolves search-path names (it is primary, or no
        // primary type is constructed yet): its static is the list, and as
        // OpenUSD documents, this call must not race resolution.
        PXR_NS::ArDefaultResolver::SetDefaultSearchPath(localEffective);
    }
    else if (changed)
    {
        // The primary type searches the locked list; leave ArDefaultResolver's
        // static alone and tell the same contexts OpenUSD's setter would.
        PXR_NS::ArNotice::ResolverChanged([](const PXR_NS::ArResolverContext& context) {
            return context.Get<PXR_NS::ArDefaultResolverContext>() != nullptr;
        }).Send();
    }
    return StorageStatus::success();
}

std::vector<std::string> getDefaultSearchPath()
{
    std::lock_guard<std::mutex> lock(searchPathMutex());
    return searchPathSlot();
}

AddressRootsRefreshResult refreshAddressRoots(const std::shared_ptr<ResolverStorage>& storage)
{
    // An owning copy: a ResolverChanged listener runs inside Send() and may
    // reassign the caller's handle, but the notice names the storage that was
    // refreshed.
    const std::shared_ptr<ResolverStorage> refreshed = storage;
    if (!refreshed)
    {
        AddressRootsRefreshResult refused;
        refused.status = StorageStatus::error(
            StorageErrorCode::InvalidArgument, "refreshAddressRoots needs the storage whose roots changed");
        return refused;
    }
    AddressRootsRefreshResult result = refreshed->refreshAddressRoots();
    if (!result.status.ok())
    {
        return result;
    }
    // A root that came back is searched again at once, not after its backoff,
    // even when the roots are unchanged: a server that reconnects under the
    // same root changes no listing. Done whether or not a notice follows.
    detail::clearRemoteSearchRootBackoff();
    // Only a change that can alter something this storage already answered
    // is worth resyncing stages for (#409): a changed root covering an
    // address it was asked about, or a change it cannot compare.
    if (!result.changed || (result.comparedWithPrevious && !result.coversAskedAddress))
    {
        return result;
    }

    // Which contexts may hold a resolution this storage served. An ovstorage
    // context object decides the serving storage whenever one is bound, even
    // with a null storage, so a context holding one is affected exactly when
    // it holds this storage. A context without one is served by the process
    // default, so it is affected when this storage is that default. The pointer is
    // only compared, never dereferenced.
    const ResolverStorage* changed = refreshed.get();
    const auto registered = defaultStorageSnapshot();
    const bool servesUnbound = registered.storage.get() == changed;
    PXR_NS::ArNotice::ResolverChanged([changed, servesUnbound](const PXR_NS::ArResolverContext& context) {
        if (const auto* object = context.Get<OpenUsdResolverContext>())
        {
            return object->storage().get() == changed;
        }
        return servesUnbound;
    }).Send();
    result.notified = true;
    return result;
}

void setDefaultWriteMessage(std::string message)
{
    std::lock_guard<std::mutex> lock(writeMessageMutex());
    writeMessageSlot() = std::move(message);
}

void clearDefaultWriteMessage()
{
    std::lock_guard<std::mutex> lock(writeMessageMutex());
    writeMessageSlot().clear();
}

ScopedWriteMessage::ScopedWriteMessage(std::string message)
{
    m_previous = std::exchange(t_scopedWriteMessage, std::optional<std::string>(std::move(message)));
}

ScopedWriteMessage::~ScopedWriteMessage()
{
    t_scopedWriteMessage = std::move(m_previous);
}

} // namespace ovstorage::usd_resolver
