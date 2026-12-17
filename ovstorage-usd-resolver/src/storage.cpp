// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/storage.hpp"

#include "ovstorage_usd_resolver/identifier.hpp"
#include "blocking_wait.hpp"
#include "resolve_existence_cache.hpp"
#include "write_message.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <map>
#include <memory>
#include <iterator>
#include <mutex>
#include <optional>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver
{

namespace
{

constexpr std::string_view kStorageClosedMessage = "storage closed";

// The host's blocking-wait hook (#315). `installed` lets a wait skip the
// mutex when no host installed one; `mutex` guards only the copy.
struct InstalledBlockingWaitHook
{
    std::mutex mutex;
    BlockingWaitHook hook;
    std::atomic<bool> installed{ false };
};

InstalledBlockingWaitHook& installedBlockingWaitHook()
{
    static InstalledBlockingWaitHook installed;
    return installed;
}

// Nonzero while this thread holds a resolver lock inside a blocking-wait
// scope it entered before taking that lock.
thread_local std::size_t t_waitsUnderLock = 0;

class CountedLease final : public LocalLeaseHandle
{
public:
    CountedLease(
        std::unique_ptr<LocalLeaseHandle> inner,
        std::shared_ptr<std::atomic<std::size_t>> counter)
        : m_inner(std::move(inner)), m_counter(std::move(counter))
    {
        ++*m_counter;
    }

    ~CountedLease() override
    {
        m_inner.reset();
        --*m_counter;
    }

private:
    std::unique_ptr<LocalLeaseHandle> m_inner;
    std::shared_ptr<std::atomic<std::size_t>> m_counter;
};

bool writeMayHaveChangedDestination(const StorageStatus& status)
{
    switch (status.code)
    {
    case StorageErrorCode::Conflict:
    case StorageErrorCode::Unsupported:
    case StorageErrorCode::InvalidArgument:
        return false;
    default:
        // PermissionDenied semantics are not confirmed with ovstorage, so
        // conservatively invalidate it too: a fresh stat is cheap.
        return true;
    }
}

std::vector<std::string> sortedUniqueRoots(std::vector<std::string> roots)
{
    std::sort(roots.begin(), roots.end());
    roots.erase(std::unique(roots.begin(), roots.end()), roots.end());
    return roots;
}

} // namespace

namespace detail
{

WaitsUnderLock::WaitsUnderLock() noexcept { ++t_waitsUnderLock; }
WaitsUnderLock::~WaitsUnderLock() { --t_waitsUnderLock; }

BlockingWaitScope::BlockingWaitScope()
{
    auto& installed = installedBlockingWaitHook();
    if (t_waitsUnderLock != 0 || !installed.installed.load(std::memory_order_acquire))
    {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(installed.mutex);
        m_hook = installed.hook;
    }
    if (m_hook.enter)
    {
        m_token = m_hook.enter(m_hook.userData);
    }
}

BlockingWaitScope::~BlockingWaitScope()
{
    if (m_hook.leave)
    {
        m_hook.leave(m_hook.userData, m_token);
    }
}

} // namespace detail

using detail::BlockingWaitScope;

struct ResolverStorage::BridgeState
{
    // close() calls cancelPending() without mutex so it can run concurrently
    // with in-flight calls. It destroys the bridge while holding mutex, so a
    // custom bridge's destructor must not call back into this storage.
    explicit BridgeState(std::unique_ptr<StorageBridge> storageBridge)
        : bridge(std::move(storageBridge))
    {
    }

    // A bridge call is a blocking wait (#315). Its scope is the first member,
    // so the hook enters before admission and leaves after the call is
    // released: neither runs under `mutex`. A caller that keeps an outer
    // scope through result publication can cover just this internal call,
    // without suppressing nested waits made by its factory or trace sink.
    class BridgeCall
    {
    public:
        explicit BridgeCall(BridgeState* state, bool waitCovered = false) : m_state(state)
        {
            if (!waitCovered)
            {
                m_wait.emplace();
            }
            if (m_state)
            {
                std::lock_guard<std::mutex> lock(m_state->mutex);
                if (!m_state->closed)
                {
                    ++m_state->inFlight;
                    m_bridge = m_state->bridge.get();
                    return;
                }
            }
            m_state = nullptr;
        }

        BridgeCall(const BridgeCall&) = delete;
        BridgeCall& operator=(const BridgeCall&) = delete;

        ~BridgeCall()
        {
            if (m_state)
            {
                std::lock_guard<std::mutex> lock(m_state->mutex);
                if (--m_state->inFlight == 0)
                {
                    m_state->drained.notify_all();
                }
            }
        }

        StorageBridge* get() const { return m_bridge; }

    private:
        std::optional<BlockingWaitScope> m_wait;
        BridgeState* m_state;
        StorageBridge* m_bridge = nullptr;
    };

    std::mutex mutex;
    std::condition_variable drained;
    std::unique_ptr<StorageBridge> bridge;
    std::size_t inFlight = 0;
    bool released = false;
    std::atomic<bool> closed{ false };
    std::shared_ptr<std::atomic<std::size_t>> liveLeases =
        std::make_shared<std::atomic<std::size_t>>(0);
};

struct ResolverStorage::ResolveExistenceState
{
    using Clock = detail::ResolveExistenceCache::Clock;

    explicit ResolveExistenceState(const ResolverOptions& options)
        : cache(
              options.resolveExistenceCacheMaxEntries,
              options.resolveExistencePositiveTtl,
              options.resolveExistenceNegativeTtl)
    {
    }

    struct InFlightProbe
    {
        StorageStatResult result;
        std::condition_variable completedCondition;
        bool completed = false;
        bool invalidatedByWrite = false;
        // Set when the probe is registered, before its stat is made.
        Clock::time_point startedAt;
    };

    class ProbeCompletionGuard
    {
    public:
        ProbeCompletionGuard(
            ResolveExistenceState& state,
            const std::string& cacheKey,
            std::shared_ptr<InFlightProbe> probe) noexcept
            : m_state(state), m_cacheKey(cacheKey), m_probe(std::move(probe))
        {
        }

        ProbeCompletionGuard(const ProbeCompletionGuard&) = delete;
        ProbeCompletionGuard& operator=(const ProbeCompletionGuard&) = delete;

        ~ProbeCompletionGuard() noexcept
        {
            if (!m_probe)
            {
                return;
            }

            {
                std::lock_guard<std::mutex> lock(m_state.mutex);
                if (!m_probe->completed)
                {
                    m_probe->result.status.code = StorageErrorCode::BackendError;
                    m_probe->result.status.message.clear();
                    m_probe->result.metadata.reset();
                    try
                    {
                        m_probe->result.status.message = "existence probe completion failed";
                    }
                    catch (...)
                    {
                        // The fallback must also work when allocating its message fails.
                    }
                    m_probe->completed = true;
                }
                const auto pending = m_state.inFlight.find(m_cacheKey);
                if (pending != m_state.inFlight.end() && pending->second == m_probe)
                {
                    m_state.inFlight.erase(pending);
                }
            }
            m_probe->completedCondition.notify_all();
        }

        void dismiss() noexcept
        {
            m_probe.reset();
        }

    private:
        ResolveExistenceState& m_state;
        const std::string& m_cacheKey;
        std::shared_ptr<InFlightProbe> m_probe;
    };

    std::mutex mutex;
    // A lookup, an insert and a write's erase are amortized constant work,
    // so `mutex` is not held for a walk of the entries on those paths (#414).
    // Only the clear after a root change is linear in the entries.
    detail::ResolveExistenceCache cache;
    std::unordered_map<std::string, std::shared_ptr<InFlightProbe>> inFlight;
};

// One cache scope's stat results (#415). `mutex` guards `storages` and every
// entry's fields; no other lock is taken while it is held. A storage may
// take it while holding its own list of scopes (dropStatScopeResults).
class StatScope final : public std::enable_shared_from_this<StatScope>
{
public:
    using Clock = std::chrono::steady_clock;

    // One provider object's stat: in flight until `completed`, then kept
    // until the scope ends or a write or root change drops it.
    struct Entry
    {
        StorageStatResult result;
        std::condition_variable completedCondition;
        bool completed = false;
    };
    using Entries = std::unordered_map<std::string, std::shared_ptr<Entry>>;

    // One storage's results, by the stat they came from. The two are kept
    // apart because only the metadata stat asks for size, entity tag and
    // modification time (#422). Its result can also settle existence.
    struct Results
    {
        // From `StorageBridge::statExistence`.
        Entries existence;
        // From `StorageBridge::stat`.
        Entries metadata;

        // Where a stat made for `kind` is kept.
        Entries& of(ScopedStat kind) noexcept
        {
            return kind == ScopedStat::Existence ? existence : metadata;
        }
    };

    // Completes an entry whose stat did not return normally: waiters wake
    // with a failure, and the entry leaves the scope so the next call stats
    // again.
    class EntryCompletionGuard
    {
    public:
        EntryCompletionGuard(
            StatScope& scope,
            const std::shared_ptr<const void>& owner,
            ScopedStat kind,
            const std::string& cacheKey,
            std::shared_ptr<Entry> entry) noexcept
            : m_scope(scope), m_owner(owner), m_kind(kind), m_cacheKey(cacheKey), m_entry(std::move(entry))
        {
        }

        EntryCompletionGuard(const EntryCompletionGuard&) = delete;
        EntryCompletionGuard& operator=(const EntryCompletionGuard&) = delete;

        ~EntryCompletionGuard() noexcept
        {
            if (!m_entry)
            {
                return;
            }

            {
                std::lock_guard<std::mutex> lock(m_scope.mutex);
                if (!m_entry->completed)
                {
                    m_entry->result.status.code = StorageErrorCode::BackendError;
                    m_entry->result.status.message.clear();
                    m_entry->result.metadata.reset();
                    try
                    {
                        m_entry->result.status.message = "scoped stat completion failed";
                    }
                    catch (...)
                    {
                        // The fallback must also work when allocating its message fails.
                    }
                    m_entry->completed = true;
                }
                discardIfCurrentLocked();
            }
            m_entry->completedCondition.notify_all();
        }

        void discardIfCurrentLocked()
        {
            const auto results = m_scope.storages.find(m_owner);
            if (results != m_scope.storages.end())
            {
                Entries& entries = results->second.of(m_kind);
                const auto kept = entries.find(m_cacheKey);
                if (kept != entries.end() && kept->second == m_entry)
                {
                    entries.erase(kept);
                }
            }
        }

        void dismiss() noexcept
        {
            m_entry.reset();
        }

    private:
        StatScope& m_scope;
        const std::shared_ptr<const void>& m_owner;
        const ScopedStat m_kind;
        const std::string& m_cacheKey;
        std::shared_ptr<Entry> m_entry;
    };

    // Results may enter only from a stat that started after this.
    const Clock::time_point began = Clock::now();
    std::mutex mutex;
    // Each storage's results, keyed by its `StatScopeState`. The key keeps
    // that object alive, so another storage can never be given its address.
    std::map<std::shared_ptr<const void>, Results> storages;
};

std::shared_ptr<StatScope> createStatScope()
{
    return std::make_shared<StatScope>();
}

// The scopes that hold, or are about to hold, results of one storage, so a
// write or a root change can reach them. A scope is listed before its first
// result is stored and unlisted once it is gone.
struct ResolverStorage::StatScopeState
{
    std::mutex mutex;
    std::vector<std::weak_ptr<StatScope>> scopes;
};

namespace
{

// A URL reduced to what decides whether a root covers it, the way
// ovstorage's router compares a canonical address with a root
// (`is_ancestor_or_self`): the scheme, the host, and the path's segments.
// Where this cannot reproduce the router exactly it errs toward covering,
// since a missed cover leaves a stage stale while an extra one only costs a
// resync: ports, userinfo, queries and fragments are ignored, the host of a
// `file:` URL is ignored, and paths compare without ASCII case.
struct RoutedForm
{
    std::string scheme;
    std::string host;
    std::vector<std::string> segments;
    // The host could not be put in the router's form (it still holds an
    // escape, a non-ASCII byte that IDNA would rewrite, or whitespace), so it
    // is not compared: any root on the scheme covers it.
    bool hostUncertain = false;
};

// The URL standard's special schemes, whose parser (the `url` crate's, which
// ovstorage uses) reads an authority after any run of `/` and `\`, even none
// (`https:/host/x`, `https:host/x`, `https:\\host\x`).
bool isSpecialScheme(std::string_view scheme)
{
    return scheme == "http" || scheme == "https" || scheme == "ws" || scheme == "wss" || scheme == "ftp" ||
        scheme == "file";
}

// The URL standard's IPv4 number parser: decimal, `0x` hexadecimal, or octal
// with a leading `0`; nothing on an invalid digit or a value past 2^32.
std::optional<std::uint64_t> ipv4Number(std::string_view text)
{
    if (text.empty())
    {
        return std::nullopt;
    }
    unsigned radix = 10;
    if (text.size() >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
    {
        text.remove_prefix(2);
        radix = 16;
    }
    else if (text.size() >= 2 && text[0] == '0')
    {
        text.remove_prefix(1);
        radix = 8;
    }
    std::uint64_t value = 0;
    for (const char c : text)
    {
        unsigned digit = 0;
        if (c >= '0' && c <= '9')
        {
            digit = static_cast<unsigned>(c - '0');
        }
        else if (c >= 'a' && c <= 'f')
        {
            digit = static_cast<unsigned>(c - 'a' + 10);
        }
        else
        {
            return std::nullopt;
        }
        if (digit >= radix)
        {
            return std::nullopt;
        }
        value = value * radix + digit;
        if (value > 0xFFFFFFFFull)
        {
            return std::nullopt;
        }
    }
    return value;
}

// Puts a special scheme's lowercased, decoded host in the form the URL parser
// (and so ovstorage's router) gives it, or returns false when it cannot say
// what that form is. A host that ends in a number is an IPv4 address, written
// however the URL standard allows (`127.1`, `0x7f.0.0.1`, `2130706433`,
// `0177.0.0.1`), and becomes dotted decimal; one that does not parse as IPv4
// makes the URL invalid. A bracketed IPv6 address, and any host with a
// character outside `[a-z0-9.-]` (which IDNA may map or refuse), is not put in
// any form: the caller then covers it with any root on its scheme.
bool canonicalizeSpecialHost(std::string& host)
{
    if (host.empty() || host.front() == '[')
    {
        return host.empty();
    }
    if (!std::all_of(host.begin(), host.end(),
            [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-'; }))
    {
        return false;
    }
    std::vector<std::string_view> parts;
    std::string_view rest = host;
    for (std::size_t dot = rest.find('.'); dot != std::string_view::npos; dot = rest.find('.'))
    {
        parts.push_back(rest.substr(0, dot));
        rest.remove_prefix(dot + 1);
    }
    parts.push_back(rest);
    if (parts.back().empty())
    {
        if (parts.size() == 1)
        {
            return true;
        }
        parts.pop_back();
    }
    // The URL standard's "ends in a number".
    const std::string_view last = parts.back();
    const bool endsInNumber = (!last.empty() && std::all_of(last.begin(), last.end(),
                                                     [](char c) { return c >= '0' && c <= '9'; })) ||
        ipv4Number(last).has_value();
    if (!endsInNumber)
    {
        return true;
    }
    if (parts.size() > 4)
    {
        return false;
    }
    std::vector<std::uint64_t> numbers;
    for (const std::string_view part : parts)
    {
        const auto number = ipv4Number(part);
        if (!number)
        {
            return false;
        }
        numbers.push_back(*number);
    }
    for (std::size_t i = 0; i + 1 < numbers.size(); ++i)
    {
        if (numbers[i] > 255)
        {
            return false;
        }
    }
    if (numbers.back() >= (1ull << (8 * (5 - numbers.size()))))
    {
        return false;
    }
    std::uint64_t address = numbers.back();
    for (std::size_t i = 0; i + 1 < numbers.size(); ++i)
    {
        address += numbers[i] << (8 * (3 - i));
    }
    host = std::to_string((address >> 24) & 0xFF) + "." + std::to_string((address >> 16) & 0xFF) + "." +
        std::to_string((address >> 8) & 0xFF) + "." + std::to_string(address & 0xFF);
    return true;
}

std::string asciiLower(std::string text)
{
    std::transform(text.begin(), text.end(), text.begin(),
        [](unsigned char c) { return static_cast<char>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c); });
    return text;
}

// `%XX` decoded; an escape that is not two hex digits is kept as written.
std::string percentDecoded(std::string_view text)
{
    const auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9')
        {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f')
        {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F')
        {
            return c - 'A' + 10;
        }
        return -1;
    };
    std::string decoded;
    decoded.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i)
    {
        if (text[i] == '%' && i + 2 < text.size())
        {
            const int high = hex(text[i + 1]);
            const int low = hex(text[i + 2]);
            if (high >= 0 && low >= 0)
            {
                decoded.push_back(static_cast<char>(high * 16 + low));
                i += 2;
                continue;
            }
        }
        decoded.push_back(text[i]);
    }
    return decoded;
}

std::optional<RoutedForm> routedForm(const std::string& url)
{
    const std::size_t colon = url.find(':');
    if (colon == std::string::npos || !hasUriScheme(url))
    {
        return std::nullopt;
    }
    RoutedForm form;
    form.scheme = asciiLower(url.substr(0, colon));
    std::string_view rest = std::string_view(url).substr(colon + 1);
    rest = rest.substr(0, rest.find_first_of("?#"));
    // Where the authority starts: after `//` for any scheme, and for a special
    // scheme after any run of slashes and backslashes, as its parser reads it.
    std::optional<std::size_t> authorityStart;
    if (form.scheme == "file")
    {
        // Split off as for any scheme; its host is then not compared (below).
        if (rest.substr(0, 2) == "//")
        {
            authorityStart = 2;
        }
    }
    else if (isSpecialScheme(form.scheme))
    {
        authorityStart = rest.find_first_not_of("/\\");
        if (*authorityStart == std::string_view::npos)
        {
            authorityStart = rest.size();
        }
    }
    else if (rest.substr(0, 2) == "//")
    {
        authorityStart = 2;
    }
    if (authorityStart)
    {
        const std::string_view separators = isSpecialScheme(form.scheme) ? "/\\" : "/";
        const std::size_t end = rest.find_first_of(separators, *authorityStart);
        std::string_view authority = rest.substr(*authorityStart,
            end == std::string_view::npos ? std::string_view::npos : end - *authorityStart);
        rest = end == std::string_view::npos ? std::string_view() : rest.substr(end);
        const std::size_t at = authority.rfind('@');
        if (at != std::string_view::npos)
        {
            authority = authority.substr(at + 1);
        }
        const std::size_t portColon = authority.rfind(':');
        if (portColon != std::string_view::npos && authority.find(']', portColon) == std::string_view::npos)
        {
            authority = authority.substr(0, portColon);
        }
        // The router lowercases the host, and the URL parser decodes a special
        // scheme's host; decoding every scheme's errs toward covering.
        form.host = asciiLower(percentDecoded(authority));
        form.hostUncertain = std::any_of(form.host.begin(), form.host.end(), [](char c) {
            const auto byte = static_cast<unsigned char>(c);
            return c == '%' || byte >= 0x80 || byte <= 0x20 || byte == 0x7F;
        });
        if (!form.hostUncertain && isSpecialScheme(form.scheme) && form.scheme != "file")
        {
            form.hostUncertain = !canonicalizeSpecialHost(form.host);
        }
    }
    // A `file:` URL's host is not compared: the router drops `localhost` and
    // folds `file://srv/C:/` to `file:///C:/`, so ignoring it errs toward
    // covering.
    if (form.scheme == "file")
    {
        form.host.clear();
        form.hostUncertain = false;
    }
    std::string path = asciiLower(percentDecoded(rest));
    std::replace(path.begin(), path.end(), '\\', '/');
    std::size_t start = 0;
    while (start <= path.size())
    {
        const std::size_t end = (std::min)(path.find('/', start), path.size());
        const std::string segment = path.substr(start, end - start);
        if (segment == "..")
        {
            if (!form.segments.empty())
            {
                form.segments.pop_back();
            }
        }
        else if (!segment.empty() && segment != ".")
        {
            form.segments.push_back(segment);
        }
        start = end + 1;
    }
    return form;
}

// The host ovstorage's scheme fallback roots use where a scheme cannot be
// spelled hostless (`http://anonymous-fallback.invalid/`).
constexpr std::string_view kSchemeFallbackPlaceholderHost = "anonymous-fallback.invalid";

// Whether `root` may be a scheme fallback root: `s3:///`, or
// `https://anonymous-fallback.invalid/`, which ovstorage's route table
// answers for any authority on that scheme that no other root routes
// (ovstorage-layer fallback.rs). The listing reaches the storage as bare
// addresses, without the metadata marker that makes such a root a fallback,
// so every root of that shape is taken as one: a marked fallback is never
// missed, and an unmarked hostless root (`mem:///`) costs at most a needless
// resync.
bool mayBeSchemeFallbackRoot(const RoutedForm& root)
{
    return root.segments.empty() && (root.host.empty() || root.host == kSchemeFallbackPlaceholderHost);
}

// Whether a root in `roots` covers `address`.
bool anyRootCovers(const std::vector<RoutedForm>& roots, const std::string& address)
{
    const auto form = routedForm(address);
    return !form || std::any_of(roots.begin(), roots.end(), [&form](const RoutedForm& root) {
        if (root.scheme != form->scheme)
        {
            return false;
        }
        if (mayBeSchemeFallbackRoot(root) || root.hostUncertain || form->hostUncertain)
        {
            return true;
        }
        return root.host == form->host && root.segments.size() <= form->segments.size() &&
            std::equal(root.segments.begin(), root.segments.end(), form->segments.begin());
    });
}

// The distinct addresses a storage has asked its bridge about (#409), in
// the routed form the bridge got, up to ResolverStorage::kMaxAskedAddresses.
// Past that it records nothing more and reports every change as covering
// one. Recording is on every bridge call, so the set is split into shards,
// each with its own lock, and concurrent calls rarely wait on each other; an
// address already recorded costs a hash and one shard lookup.
class AskedAddresses
{
public:
    void record(std::string address)
    {
        if (address.empty() || m_overflowed.load(std::memory_order_acquire))
        {
            return;
        }
        Shard& shard = m_shards[std::hash<std::string>{}(address) % kShards];
        std::lock_guard<std::mutex> lock(shard.mutex);
        if (shard.addresses.count(address) != 0)
        {
            return;
        }
        if (m_count.fetch_add(1, std::memory_order_relaxed) >= ResolverStorage::kMaxAskedAddresses)
        {
            m_count.fetch_sub(1, std::memory_order_relaxed);
            m_overflowed.store(true, std::memory_order_release);
            return;
        }
        shard.addresses.insert(std::move(address));
    }

    bool coveredByAny(const std::vector<std::string>& added, const std::vector<std::string>& removed) const
    {
        if (m_overflowed.load(std::memory_order_acquire))
        {
            return true;
        }
        std::vector<RoutedForm> roots;
        for (const auto* list : { &added, &removed })
        {
            for (const std::string& root : *list)
            {
                auto form = routedForm(root);
                if (!form)
                {
                    // A root that does not parse covers everything.
                    return true;
                }
                roots.push_back(std::move(*form));
            }
        }
        if (roots.empty())
        {
            return false;
        }
        for (const Shard& shard : m_shards)
        {
            std::lock_guard<std::mutex> lock(shard.mutex);
            for (const std::string& address : shard.addresses)
            {
                if (anyRootCovers(roots, address))
                {
                    return true;
                }
            }
        }
        return m_overflowed.load(std::memory_order_acquire);
    }

    void clear()
    {
        for (Shard& shard : m_shards)
        {
            std::lock_guard<std::mutex> lock(shard.mutex);
            shard.addresses.clear();
        }
        m_count.store(0, std::memory_order_relaxed);
        m_overflowed.store(false, std::memory_order_release);
    }

private:
    static constexpr std::size_t kShards = 32;

    struct Shard
    {
        mutable std::mutex mutex;
        std::unordered_set<std::string> addresses;
    };

    std::array<Shard, kShards> m_shards;
    std::atomic<std::size_t> m_count{ 0 };
    std::atomic<bool> m_overflowed{ false };
};

} // namespace

struct ResolverStorage::AddressRootsState
{
    // Held across a whole refresh, bridge listing included.
    std::mutex mutex;
    // The previous successful listing, sorted and without duplicates; empty
    // when there is none to compare with.
    std::optional<std::vector<std::string>> roots;
    // What the storage has asked its bridge about. Its own lock, taken on
    // every bridge call and inside a refresh, after `mutex`.
    AskedAddresses asked;
};

ResolverStorage::ResolverStorage(ResolverOptions options)
    : m_options(std::move(options)),
      m_resolveExistenceState(
          m_options.resolveVerifiesExistence
              ? std::make_unique<ResolveExistenceState>(m_options)
              : nullptr),
      m_addressRootsState(std::make_unique<AddressRootsState>()),
      m_statScopeState(std::make_shared<StatScopeState>())
{
    // One scope covers both bridge construction (which may snapshot roots) and
    // the initial address-roots listing so shutdown cannot split them (#315).
    const BlockingWaitScope wait;
    m_bridgeState = std::make_unique<BridgeState>(createStorageBridge(m_options));
    // The first listing is what the first refresh compares with, so a root
    // the host adds after creating the storage is reported as added.
    auto listed = listAddressRoots(/* waitCovered = */ true);
    if (listed.status.ok())
    {
        m_addressRootsState->roots = sortedUniqueRoots(std::move(listed.roots));
    }
}

ResolverStorage::~ResolverStorage() = default;
ResolverStorage::ResolverStorage(ResolverStorage&&) noexcept = default;
ResolverStorage& ResolverStorage::operator=(ResolverStorage&&) noexcept = default;

std::size_t ResolverStorage::close()
{
    if (!m_bridgeState)
    {
        return 0;
    }
    auto& state = *m_bridgeState;
    // Draining waits for bridge calls on other threads (#315).
    const BlockingWaitScope wait;
    std::unique_lock<std::mutex> lock(state.mutex);
    if (state.closed)
    {
        state.drained.wait(lock, [&state]() { return state.released; });
        return state.liveLeases->load();
    }
    state.closed = true;
    auto* bridge = state.bridge.get();
    lock.unlock();
    try
    {
        bridge->cancelPending();
    }
    catch (...)
    {
        // Even if cancellation fails, drain admitted calls before releasing the bridge.
    }
    lock.lock();
    state.drained.wait(lock, [&state]() { return state.inFlight == 0; });
    state.bridge.reset();
    // Factories may also own stack handles. Keep those captures alive through
    // bridge destruction, then release them without the mutex so their cleanup
    // can re-enter fail-closed storage operations. Concurrent closers must wait
    // until this cleanup has finished too.
    StorageBridgeFactory factory;
    factory.swap(m_options.storageBridgeFactory);
    lock.unlock();
    factory = nullptr;
    lock.lock();
    state.released = true;
    state.drained.notify_all();
    if (m_addressRootsState)
    {
        m_addressRootsState->asked.clear();
    }
    return state.liveLeases->load();
}

bool ResolverStorage::isClosed() const noexcept
{
    return !m_bridgeState || m_bridgeState->closed.load();
}

void ResolverStorage::emitTrace(
    std::string operation,
    std::string identifier,
    StorageStatus status,
    std::string message) const
{
    if (!m_options.traceSink)
    {
        return;
    }

    identifier = redactIdentifierForDiagnostics(identifier);
    status.message = redactDiagnosticMessage(status.message);
    message = redactDiagnosticMessage(message);
    m_options.traceSink({ std::move(operation), std::move(identifier), std::move(status), std::move(message) });
}

MaterializationResult ResolverStorage::materialize(std::string_view identifier)
{
    emitTrace("open_asset.begin", std::string(identifier), StorageStatus::success());

    StorageMaterializeResult bridgeResult;
    {
        BridgeState::BridgeCall call(m_bridgeState.get());
        if (!call.get())
        {
            bridgeResult.status = StorageStatus::error(
                StorageErrorCode::Unavailable, std::string(kStorageClosedMessage));
        }
        else if (isRemoteIdentifier(identifier) && !supportsRemoteIdentifier(identifier))
        {
            bridgeResult.status = StorageStatus::error(
                StorageErrorCode::Unsupported,
                "identifier scheme is disabled for this resolver storage");
        }
        else
        {
            recordAskedAddress(identifier);
            bridgeResult = call.get()->materialize(identifier);
            if (bridgeResult.lease)
            {
                // Register the lease before releasing the call so close() cannot
                // finish draining while this returned lease is still uncounted,
                // even if an error or malformed result will discard it later.
                // If wrapper allocation fails, drop the lease under the call guard.
                auto lease = std::move(bridgeResult.lease);
                bridgeResult.lease = std::make_unique<CountedLease>(
                    std::move(lease), m_bridgeState->liveLeases);
            }
        }
    }

    MaterializationResult result;
    result.status = bridgeResult.status;
    result.metadata = std::move(bridgeResult.metadata);
    if (result.status.ok())
    {
        // The storage's public contract is lease-based: a successful
        // materialize MUST return a non-empty local path AND a
        // non-null `LocalLeaseHandle`. Either missing is a bridge
        // contract violation — either the bridge author forgot to
        // wire one of the two out-fields, or it returned `status.ok()`
        // from an error path. Convert to `BackendError` so callers
        // see `ok() == false` and don't dereference an invalid
        // asset.
        if (bridgeResult.localPath.empty() || !bridgeResult.lease)
        {
            result.status = StorageStatus::error(
                StorageErrorCode::BackendError,
                "bridge returned success without a materialization lease");
        }
        else
        {
            result.asset = MaterializedAsset(
                std::filesystem::path(std::move(bridgeResult.localPath)),
                std::move(bridgeResult.lease));
        }
    }

    emitTrace(
        "open_asset.end",
        std::string(identifier),
        result.status,
        result.status.ok() ? std::string() : result.status.message);
    return result;
}

StorageStatResult ResolverStorage::stat(std::string_view identifier)
{
    return statThroughBridge(identifier, BridgeStat::Metadata);
}

StorageStatResult ResolverStorage::stat(std::string_view identifier, StorageStatFields fields)
{
    return statThroughBridge(identifier, BridgeStat::Fields, fields);
}

StorageStatResult ResolverStorage::statThroughBridge(
    std::string_view identifier, BridgeStat kind, StorageStatFields fields, bool waitCovered)
{
    emitTrace("stat.begin", std::string(identifier), StorageStatus::success());
    StorageStatResult result;
    {
        BridgeState::BridgeCall call(m_bridgeState.get(), waitCovered);
        if (!call.get())
        {
            result.status = StorageStatus::error(
                StorageErrorCode::Unavailable, std::string(kStorageClosedMessage));
        }
        else if (isRemoteIdentifier(identifier) && !supportsRemoteIdentifier(identifier))
        {
            result.status = StorageStatus::error(
                StorageErrorCode::Unsupported,
                "identifier scheme is disabled for this resolver storage");
        }
        else
        {
            recordAskedAddress(identifier);
            switch (kind)
            {
            case BridgeStat::Existence:
                result = call.get()->statExistence(identifier);
                break;
            case BridgeStat::Metadata:
                result = call.get()->stat(identifier);
                break;
            case BridgeStat::Fields:
                result = call.get()->statFields(identifier, fields);
                break;
            }
        }
    }
    emitTrace(
        "stat.end",
        std::string(identifier),
        result.status,
        result.status.ok() ? std::string() : result.status.message);
    return result;
}

StorageStatResult ResolverStorage::statInScope(
    StatScope& scope,
    std::string_view identifier,
    ScopedStat kind,
    bool* answeredFromScope)
{
    if (answeredFromScope != nullptr)
    {
        *answeredFromScope = false;
    }
    const std::string cacheKey = storageProviderIdentifier(normalizeIdentifier(identifier));
    const auto bridgeStat = kind == ScopedStat::Existence ? BridgeStat::Existence : BridgeStat::Metadata;
    if (!m_statScopeState || isClosed())
    {
        return statThroughBridge(cacheKey, bridgeStat);
    }
    const std::shared_ptr<const void> owner = m_statScopeState;

    // A metadata question is answered only by a metadata stat's result: an
    // existence-only result's metadata may lack fields (#422). An existence
    // question, of either kind, is answered by whichever result settles it,
    // Success or NotFound, the scope's existence result first. A stat that
    // failed any other way says nothing about existence, so a failed metadata
    // stat never replaces what an existence stat found.
    const auto findKept = [&cacheKey, kind](StatScope::Results& storageEntries) {
        const auto keptIn = [&cacheKey](StatScope::Entries& entries) {
            const auto kept = entries.find(cacheKey);
            return kept == entries.end() ? std::shared_ptr<StatScope::Entry>() : kept->second;
        };
        const auto settlesExistence = [](const std::shared_ptr<StatScope::Entry>& kept) {
            return kept && kept->completed &&
                (kept->result.status.ok() || kept->result.status.code == StorageErrorCode::NotFound);
        };
        const auto metadataKept = keptIn(storageEntries.metadata);
        if (kind == ScopedStat::Metadata)
        {
            return metadataKept;
        }
        const auto existenceKept = keptIn(storageEntries.existence);
        if (settlesExistence(existenceKept))
        {
            return existenceKept;
        }
        if (settlesExistence(metadataKept))
        {
            return metadataKept;
        }
        // The result of the stat this kind of call would make: in flight, or a
        // failure the scope keeps like any other.
        return kind == ScopedStat::Existence ? existenceKept : metadataKept;
    };

    // Fast path: return a completed entry without entering the blocking-wait hook.
    {
        std::unique_lock<std::mutex> lock(scope.mutex);
        const auto results = scope.storages.find(owner);
        if (results != scope.storages.end())
        {
            if (const auto entry = findKept(results->second); entry && entry->completed)
            {
                auto result = entry->result;
                lock.unlock();
                if (answeredFromScope != nullptr)
                {
                    *answeredFromScope = true;
                }
                emitTrace(
                    "stat_scope.hit",
                    cacheKey,
                    result.status,
                    "answered from the cache scope's stat result");
                return result;
            }
        }
    }

    // Slow path: one BlockingWaitScope spans waiting for an in-flight stat or
    // running the stat and publishing completion before restoring the GIL (#315).
    StorageStatResult result;
    bool hit = false;
    bool coalesced = false;
    {
        const BlockingWaitScope wait;

        std::shared_ptr<StatScope::Entry> entry;
        {
            std::unique_lock<std::mutex> lock(scope.mutex);
            auto results = scope.storages.find(owner);
            if (results == scope.storages.end())
            {
                // List the scope before it can hold a result of this storage, so
                // a write or a root change never misses one.
                lock.unlock();
                {
                    std::lock_guard<std::mutex> listLock(m_statScopeState->mutex);
                    auto& scopes = m_statScopeState->scopes;
                    scopes.erase(
                        std::remove_if(scopes.begin(), scopes.end(),
                            [](const std::weak_ptr<StatScope>& listed) { return listed.expired(); }),
                        scopes.end());
                    scopes.push_back(scope.weak_from_this());
                }
                lock.lock();
                // Another thread may have listed it too; a scope listed twice is
                // only visited twice.
                results = scope.storages.try_emplace(owner).first;
            }

            entry = findKept(results->second);
            if (entry)
            {
                if (entry->completed)
                {
                    result = entry->result;
                    hit = true;
                }
                else
                {
                    lock.unlock();
                    emitTrace(
                        "stat_scope.wait",
                        cacheKey,
                        StorageStatus::success(),
                        "waiting for the cache scope's in-flight stat");
                    std::unique_lock<std::mutex> waitLock(scope.mutex);
                    entry->completedCondition.wait(waitLock, [&entry]() { return entry->completed; });
                    result = entry->result;
                    coalesced = true;
                }
            }
            else
            {
                entry = std::make_shared<StatScope::Entry>();
                results->second.of(kind).emplace(cacheKey, entry);
            }
        }

        if (!hit && !coalesced)
        {
            StatScope::EntryCompletionGuard completionGuard(scope, owner, kind, cacheKey, entry);
            if (kind == ScopedStat::Existence && m_resolveExistenceState)
            {
                // A verifying storage asks through Resolve's probe, so the result is
                // shared with `resolveExistence` callers and their cache. Only a
                // probe that started after the scope began can fill the scope.
                result = probeExistence(cacheKey, &scope.began, nullptr);
            }
            else
            {
                try
                {
                    result = statThroughBridge(cacheKey, bridgeStat, StorageStatFields::None, true);
                }
                catch (const std::exception& exception)
                {
                    result.status = StorageStatus::error(
                        StorageErrorCode::BackendError,
                        std::string("scoped stat threw an exception: ") + exception.what());
                }
                catch (...)
                {
                    result.status = StorageStatus::error(
                        StorageErrorCode::BackendError,
                        "scoped stat threw a non-standard exception");
                }
            }

            {
                // A write or a root change may have dropped the entry meanwhile. It
                // is then no longer in the scope: completing it only answers the
                // callers already waiting on it.
                std::lock_guard<std::mutex> lock(scope.mutex);
                entry->result = result;
                entry->completed = true;
                if (result.status.code == StorageErrorCode::Cancelled)
                {
                    // Waiters already hold the entry. Remove it before unlocking
                    // so a later caller cannot replay the cancellation.
                    completionGuard.discardIfCurrentLocked();
                }
            }
            entry->completedCondition.notify_all();
            completionGuard.dismiss();
        }
    }

    if (hit)
    {
        if (answeredFromScope != nullptr)
        {
            *answeredFromScope = true;
        }
        emitTrace(
            "stat_scope.hit",
            cacheKey,
            result.status,
            "answered from the cache scope's stat result");
    }
    else if (coalesced)
    {
        emitTrace(
            "stat_scope.coalesced",
            cacheKey,
            result.status,
            "reused the cache scope's in-flight stat result");
    }
    return result;
}

bool ResolverStorage::resolveVerifiesExistence() const noexcept
{
    return m_options.resolveVerifiesExistence;
}

StorageStatResult ResolverStorage::resolveExistence(std::string_view identifier)
{
    return resolveExistence(identifier, CachedAbsence::Reuse);
}

StorageStatResult ResolverStorage::resolveExistence(std::string_view identifier, CachedAbsence absence)
{
    // Under `Reprobe` a `NotFound` must come from a stat that started after
    // this call began: the caller may have just created the object through
    // another client, and a missing answer from before that says nothing. The
    // time is taken before the identifier is normalized, so a probe of the
    // same object that starts meanwhile counts as started after the call.
    const auto calledAt = ResolveExistenceState::Clock::now();
    return probeExistence(
        storageProviderIdentifier(normalizeIdentifier(identifier)),
        nullptr,
        absence == CachedAbsence::Reprobe ? &calledAt : nullptr);
}

StorageStatResult ResolverStorage::probeExistence(
    const std::string& cacheKey,
    const std::chrono::steady_clock::time_point* startedAfter,
    const std::chrono::steady_clock::time_point* notFoundStartedAfter)
{
    if (isClosed())
    {
        return statThroughBridge(cacheKey, BridgeStat::Existence);
    }
    if (!m_resolveExistenceState)
    {
        return statThroughBridge(cacheKey, BridgeStat::Existence);
    }

    auto& state = *m_resolveExistenceState;
    // Whether this caller takes `result` from a stat that started at
    // `startedAt`. A tie counts as older: the stat may have started first.
    const auto usable = [startedAfter, notFoundStartedAfter](
                            const StorageStatResult& result, ResolveExistenceState::Clock::time_point startedAt) {
        if (startedAfter != nullptr && !(startedAt > *startedAfter))
        {
            return false;
        }
        return notFoundStartedAfter == nullptr || result.status.code != StorageErrorCode::NotFound ||
            startedAt > *notFoundStartedAfter;
    };

    // Fast path: a usable cached entry needs no blocking wait.
    {
        std::unique_lock<std::mutex> lock(state.mutex);
        ResolveExistenceState::Clock::time_point cachedStartedAt;
        if (const auto* cached =
                state.cache.lookup(cacheKey, ResolveExistenceState::Clock::now(), &cachedStartedAt))
        {
            if (usable(*cached, cachedStartedAt))
            {
                auto result = *cached;
                lock.unlock();
                emitTrace(
                    "resolve_existence_cache.hit",
                    cacheKey,
                    result.status,
                    result.status.ok()
                        ? "positive existence cache hit"
                        : "authoritative negative existence cache hit");
                return result;
            }
        }
    }

    // Slow path: one BlockingWaitScope spans the entire coalescing/Reprobe
    // loop, any bridge stat, and completion publication before restoring the
    // GIL, so shutdown cannot split a Reprobe continuation or strand waiters
    // behind a GIL restore (#315).
    StorageStatResult result;
    bool hit = false;
    bool coalesced = false;
    {
        const BlockingWaitScope wait;

        std::shared_ptr<ResolveExistenceState::InFlightProbe> probe;
        {
            std::unique_lock<std::mutex> lock(state.mutex);
            for (;;)
            {
                // An expired entry is dropped here rather than returned.
                ResolveExistenceState::Clock::time_point cachedStartedAt;
                if (const auto* cached =
                        state.cache.lookup(cacheKey, ResolveExistenceState::Clock::now(), &cachedStartedAt))
                {
                    if (usable(*cached, cachedStartedAt))
                    {
                        result = *cached;
                        hit = true;
                        break;
                    }
                    // Older than this caller accepts, or a missing answer a
                    // `Reprobe` caller does not take: the probe below replaces
                    // it.
                    state.cache.erase(cacheKey);
                }

                const auto pending = state.inFlight.find(cacheKey);
                if (pending == state.inFlight.end())
                {
                    probe = std::make_shared<ResolveExistenceState::InFlightProbe>();
                    probe->startedAt = ResolveExistenceState::Clock::now();
                    state.inFlight.emplace(cacheKey, probe);
                    break;
                }
                probe = pending->second;
                lock.unlock();
                emitTrace(
                    "resolve_existence_cache.wait",
                    cacheKey,
                    StorageStatus::success(),
                    "waiting for the in-flight existence probe");
                lock.lock();
                probe->completedCondition.wait(lock, [&probe]() { return probe->completed; });
                // Cancellation ends this wait even if the probe predates the scope.
                if (probe->result.status.code == StorageErrorCode::Cancelled || usable(probe->result, probe->startedAt))
                {
                    result = probe->result;
                    coalesced = true;
                    break;
                }
                // That probe started too early for this caller, or found nothing
                // a `Reprobe` caller takes, and one key has one probe in flight:
                // now that it is done, look again.
                probe.reset();
            }
        }

        if (!hit && !coalesced)
        {
            ResolveExistenceState::ProbeCompletionGuard completionGuard(state, cacheKey, probe);
            try
            {
                emitTrace(
                    "resolve_existence_cache.miss",
                    cacheKey,
                    StorageStatus::success(),
                    "probing storage for identifier existence");
                result = statThroughBridge(cacheKey, BridgeStat::Existence, StorageStatFields::None, true);
            }
            catch (const std::exception& exception)
            {
                result.status = StorageStatus::error(
                    StorageErrorCode::BackendError,
                    std::string("existence probe threw an exception: ") + exception.what());
            }
            catch (...)
            {
                result.status = StorageStatus::error(
                    StorageErrorCode::BackendError,
                    "existence probe threw a non-standard exception");
            }

            {
                std::lock_guard<std::mutex> lock(state.mutex);
                const bool positive = result.status.ok();
                const bool authoritativeNegative = result.status.code == StorageErrorCode::NotFound;
                if (!probe->invalidatedByWrite && (positive || authoritativeNegative))
                {
                    try
                    {
                        // The cache picks the retention period for the result's class
                        // (none for a zero TTL), reclaims expired entries and evicts
                        // at the bound, in amortized constant work. A failed insertion
                        // leaves the existing entries as they were. It also records
                        // when the probe started, for a caller that accepts only a
                        // stat that started after its cache scope began (#415).
                        state.cache.insert(cacheKey, result, ResolveExistenceState::Clock::now(), probe->startedAt);
                    }
                    catch (...)
                    {
                        // Cache insertion is best-effort; preserve the probe's real result.
                    }
                }

                static_assert(std::is_nothrow_move_assignable_v<StorageStatResult>);
                probe->result = std::move(result);
                probe->completed = true;
                const auto pending = state.inFlight.find(cacheKey);
                if (pending != state.inFlight.end() && pending->second == probe)
                {
                    state.inFlight.erase(pending);
                }

                // Copy the owner's return value only after publishing. If this throws,
                // the guard still wakes waiters with the real result before propagation.
                result = probe->result;
            }
            probe->completedCondition.notify_all();
            completionGuard.dismiss();
        }
    }

    if (hit)
    {
        emitTrace(
            "resolve_existence_cache.hit",
            cacheKey,
            result.status,
            result.status.ok()
                ? "positive existence cache hit"
                : "authoritative negative existence cache hit");
    }
    else if (coalesced)
    {
        emitTrace(
            "resolve_existence_cache.coalesced",
            cacheKey,
            result.status,
            "reused the in-flight existence probe result");
    }
    return result;
}

StorageWriteResult ResolverStorage::write(StorageWriteRequest request)
{
    const auto target = storageWriteTargetIdentifier(request.identifier);
    request.identifier = target.has_value() ? *target : normalizeIdentifier(request.identifier);
    std::string messageDetail = "write message: none";
    if (request.message && !request.message->empty())
    {
        // The concrete bridge drops malformed text. Report its invalidity
        // without changing the request supplied to a host-provided bridge.
        messageDetail = detail::isValidWriteMessage(*request.message)
            ? "write message: " + std::to_string(request.message->size()) + " bytes"
            : "write message: invalid text";
    }
    emitTrace("write.begin", request.identifier, StorageStatus::success(), messageDetail);
    StorageWriteResult result;
    bool calledBridge = false;
    {
        BridgeState::BridgeCall call(m_bridgeState.get());
        if (!call.get())
        {
            result.status = StorageStatus::error(
                StorageErrorCode::Unavailable, std::string(kStorageClosedMessage));
        }
        else if (!target.has_value())
        {
            result.status = StorageStatus::error(
                StorageErrorCode::Unsupported,
                "package-inner identifiers are not writable storage objects");
        }
        else if (isRemoteIdentifier(request.identifier) && !supportsRemoteIdentifier(request.identifier))
        {
            result.status = StorageStatus::error(
                StorageErrorCode::Unsupported,
                "identifier scheme is disabled for this resolver storage");
        }
        else
        {
            recordAskedAddress(request.identifier);
            result = call.get()->write(request);
            calledBridge = true;
        }
    }
    if (!calledBridge)
    {
        emitTrace("write.end", request.identifier, result.status, result.status.message);
        return result;
    }
    // Both invalidations come before any trace event, as in
    // refreshAddressRoots: the sink is host code, and one that throws must
    // not leave a cache or a scope holding the pre-write result. Neither
    // allocates.
    const bool mayHaveChanged = writeMayHaveChangedDestination(result.status);
    const bool existenceInvalidated = m_resolveExistenceState && mayHaveChanged;
    if (existenceInvalidated)
    {
        std::lock_guard<std::mutex> lock(m_resolveExistenceState->mutex);
        m_resolveExistenceState->cache.erase(request.identifier);
        const auto pending = m_resolveExistenceState->inFlight.find(request.identifier);
        if (pending != m_resolveExistenceState->inFlight.end())
        {
            pending->second->invalidatedByWrite = true;
            // Existing waiters retain the old probe; later lookups must
            // start a fresh one rather than join its pre-write result.
            m_resolveExistenceState->inFlight.erase(pending);
        }
    }
    // After the existence cache, so a scope that stats again cannot take the
    // pre-write entry from it.
    const bool scopeResultDropped = mayHaveChanged && dropStatScopeResults(&request.identifier);
    if (existenceInvalidated)
    {
        emitTrace(
            "resolve_existence_cache.invalidate",
            request.identifier,
            result.status,
            result.status.ok()
                ? "successful write invalidated cached existence metadata"
                : "ambiguous write outcome may have committed; invalidated cached existence metadata");
    }
    if (scopeResultDropped)
    {
        emitTrace(
            "stat_scope.invalidate",
            request.identifier,
            result.status,
            result.status.ok()
                ? "successful write dropped the cache scopes' stat result"
                : "ambiguous write outcome may have committed; dropped the cache scopes' stat result");
    }
    emitTrace(
        "write.end",
        request.identifier,
        result.status,
        result.status.ok() ? std::string() : result.status.message);
    return result;
}

StorageCapabilities ResolverStorage::storageCapabilities() const
{
    BridgeState::BridgeCall call(m_bridgeState.get());
    return call.get() ? call.get()->capabilities() : StorageCapabilities{};
}

bool ResolverStorage::canWriteRoute(std::string_view identifier) const
{
    const auto target = storageWriteTargetIdentifier(identifier);
    if (!target.has_value() ||
        (isRemoteIdentifier(*target) && !supportsRemoteIdentifier(*target)))
    {
        return false;
    }
    BridgeState::BridgeCall call(m_bridgeState.get());
    if (!call.get())
    {
        return false;
    }
    recordAskedAddress(*target);
    return call.get()->canWriteRoute(*target);
}

StorageRangeReadMode ResolverStorage::rangeReadModeForRoute(std::string_view identifier) const
{
    if (isRemoteIdentifier(identifier) && !supportsRemoteIdentifier(identifier))
    {
        return StorageRangeReadMode::Unavailable;
    }
    BridgeState::BridgeCall call(m_bridgeState.get());
    if (!call.get())
    {
        return StorageRangeReadMode::Unavailable;
    }
    recordAskedAddress(identifier);
    return call.get()->rangeReadModeForRoute(identifier);
}

bool ResolverStorage::supportsRemoteIdentifier(std::string_view identifier) const
{
    return isRemoteIdentifier(identifier) &&
        supportsRemoteScheme(m_options, uriScheme(identifier));
}

bool ResolverStorage::routesIdentifier(std::string_view identifier) const
{
    // Only a URI scheme can name a route, and it is read from the provider
    // object: SDF arguments make `sub.usda:SDF_FORMAT_ARGS:...` look like a
    // `sub.usda:` scheme. A scheme-less path and a drive letter (`C:/x`,
    // `c:\x`, which `hasUriScheme` never calls a scheme) are not asked. A
    // core remote scheme must also be enabled here. The live route alone
    // decides other schemes.
    const std::string provider = storageProviderIdentifier(identifier);
    if (!hasUriScheme(provider) || (isRemoteIdentifier(provider) && !supportsRemoteIdentifier(provider)))
    {
        return false;
    }
    BridgeState::BridgeCall call(m_bridgeState.get());
    if (!call.get())
    {
        return false;
    }
    // Recorded whatever the route answers: a root added later can claim an
    // identifier no route claims now (#409).
    recordAskedAddress(provider);
    return call.get()->routesIdentifier(provider);
}

bool ResolverStorage::canWriteIfMatchRoute(std::string_view identifier) const
{
    const auto target = storageWriteTargetIdentifier(identifier);
    if (!target.has_value() ||
        (isRemoteIdentifier(*target) && !supportsRemoteIdentifier(*target)))
    {
        return false;
    }
    BridgeState::BridgeCall call(m_bridgeState.get());
    if (!call.get())
    {
        return false;
    }
    recordAskedAddress(*target);
    return call.get()->canWriteIfMatchRoute(*target);
}

StorageWriteAccessResult ResolverStorage::checkWriteAccess(std::string_view identifier)
{
    const auto target = storageWriteTargetIdentifier(identifier);
    if (!target.has_value())
    {
        return StorageWriteAccessResult::error(StorageStatus::error(
            StorageErrorCode::InvalidArgument,
            "package-inner identifiers are not writable storage objects"));
    }
    if (isRemoteIdentifier(*target) && !supportsRemoteIdentifier(*target))
    {
        return StorageWriteAccessResult::error(StorageStatus::error(
            StorageErrorCode::Unsupported,
            "identifier scheme is disabled for this resolver storage"));
    }

    emitTrace("write_access.begin", *target, StorageStatus::success());
    StorageWriteAccessResult result;
    {
        BridgeState::BridgeCall call(m_bridgeState.get());
        if (!call.get())
        {
            result = StorageWriteAccessResult::error(StorageStatus::error(
                StorageErrorCode::Unavailable, std::string(kStorageClosedMessage)));
        }
        else
        {
            recordAskedAddress(*target);
            result = call.get()->checkWriteAccess(*target);
        }
    }
    std::string message(toString(result.outcome));
    if (result.outcome == StorageWriteAccessOutcome::Denied)
    {
        message += "; denied at " + result.address + ": " + result.reason;
    }
    emitTrace(
        "write_access.end", *target,
        result.outcome == StorageWriteAccessOutcome::Error ? result.status : StorageStatus::success(),
        std::move(message));
    return result;
}

bool ResolverStorage::canWriteNoOverwriteRoute(std::string_view identifier) const
{
    const auto target = storageWriteTargetIdentifier(identifier);
    if (!target.has_value() ||
        (isRemoteIdentifier(*target) && !supportsRemoteIdentifier(*target)))
    {
        return false;
    }
    BridgeState::BridgeCall call(m_bridgeState.get());
    if (!call.get())
    {
        return false;
    }
    recordAskedAddress(*target);
    return call.get()->canWriteNoOverwriteRoute(*target);
}

StorageAddressRootsResult ResolverStorage::listAddressRoots(bool waitCovered) const
{
    BridgeState::BridgeCall call(m_bridgeState.get(), waitCovered);
    if (!call.get())
    {
        return { StorageStatus::error(StorageErrorCode::Unavailable, std::string(kStorageClosedMessage)), {} };
    }
    return call.get()->listAddressRoots();
}

void ResolverStorage::recordAskedAddress(std::string_view identifier) const
{
    if (m_addressRootsState)
    {
        m_addressRootsState->asked.record(storageProviderIdentifier(identifier));
    }
}

void ResolverStorage::dropResolveExistenceCache()
{
    if (!m_resolveExistenceState)
    {
        return;
    }
    auto& state = *m_resolveExistenceState;
    std::lock_guard<std::mutex> lock(state.mutex);
    state.cache.clear();
    // As after a write: waiters keep their probe's result, but it cannot
    // repopulate the cache and later lookups start a fresh probe.
    for (auto& pending : state.inFlight)
    {
        pending.second->invalidatedByWrite = true;
    }
    state.inFlight.clear();
}

bool ResolverStorage::dropStatScopeResults(const std::string* cacheKey)
{
    if (!m_statScopeState)
    {
        return false;
    }
    // Walks the list in place, so it allocates nothing: it runs after a
    // write has committed and must not be skipped by an allocation failure.
    // Each scope's lock is taken inside the list's; statInScope never holds
    // a scope's lock while it takes the list's.
    const std::shared_ptr<const void> owner = m_statScopeState;
    bool dropped = false;
    std::lock_guard<std::mutex> listLock(m_statScopeState->mutex);
    auto& scopes = m_statScopeState->scopes;
    for (auto listed = scopes.begin(); listed != scopes.end();)
    {
        const std::shared_ptr<StatScope> scope = listed->lock();
        if (!scope)
        {
            listed = scopes.erase(listed);
            continue;
        }
        ++listed;
        // An entry still in flight is detached, as an existence probe is:
        // its waiters keep its result, and later calls stat again.
        std::lock_guard<std::mutex> lock(scope->mutex);
        const auto results = scope->storages.find(owner);
        if (results == scope->storages.end())
        {
            continue;
        }
        for (StatScope::Entries* entries : { &results->second.existence, &results->second.metadata })
        {
            if (cacheKey != nullptr)
            {
                dropped = entries->erase(*cacheKey) != 0 || dropped;
            }
            else
            {
                dropped = dropped || !entries->empty();
                entries->clear();
            }
        }
    }
    return dropped;
}

AddressRootsRefreshResult ResolverStorage::refreshAddressRoots()
{
    AddressRootsRefreshResult result;
    if (!m_addressRootsState)
    {
        result.status = StorageStatus::error(StorageErrorCode::Unavailable, std::string(kStorageClosedMessage));
        return result;
    }
    {
        // Another refresh may hold `mutex` across its bridge listing (#315),
        // so the scope encloses the lock and skips only this internal call's
        // hook while leaving nested waits from host bridge callbacks uncovered.
        const BlockingWaitScope wait;
        auto& state = *m_addressRootsState;
        std::lock_guard<std::mutex> lock(state.mutex);
        auto listed = listAddressRoots(/* waitCovered = */ true);
        if (!listed.status.ok())
        {
            state.roots.reset();
            result.status = std::move(listed.status);
        }
        else
        {
            auto roots = sortedUniqueRoots(std::move(listed.roots));
            result.comparedWithPrevious = state.roots.has_value();
            if (!state.roots)
            {
                result.added = roots;
                result.changed = true;
            }
            else
            {
                std::set_difference(roots.begin(), roots.end(), state.roots->begin(), state.roots->end(),
                    std::back_inserter(result.added));
                std::set_difference(state.roots->begin(), state.roots->end(), roots.begin(), roots.end(),
                    std::back_inserter(result.removed));
                result.changed = !result.added.empty() || !result.removed.empty();
            }
            if (result.changed)
            {
                result.coversAskedAddress = state.asked.coveredByAny(result.added, result.removed);
                // The existence cache first, as after a write, so a scope
                // that stats again cannot take an old entry from it.
                dropResolveExistenceCache();
                dropStatScopeResults(nullptr);
            }
            state.roots = std::move(roots);
        }
    }
    std::string message;
    if (!result.status.ok())
    {
        message = result.status.message;
    }
    else if (result.changed)
    {
        message = std::to_string(result.added.size()) + " root(s) added, " + std::to_string(result.removed.size())
            + " removed";
    }
    else
    {
        message = "address roots unchanged";
    }
    emitTrace("address_roots.refresh", std::string(), result.status, std::move(message));
    return result;
}

void setBlockingWaitHook(const BlockingWaitHook& hook)
{
    auto& installed = installedBlockingWaitHook();
    std::lock_guard<std::mutex> lock(installed.mutex);
    const bool complete = hook.enter != nullptr && hook.leave != nullptr;
    installed.hook = complete ? hook : BlockingWaitHook{};
    installed.installed.store(complete, std::memory_order_release);
}

bool ResolverStorageCreateResult::ok() const
{
    return status.ok();
}

ResolverStorageCreateResult createResolverStorage(ResolverOptions options)
{
    auto status = validateResolverOptions(options);
    if (!status.ok())
    {
        return { status, {} };
    }

    return { StorageStatus::success(), std::make_shared<ResolverStorage>(std::move(options)) };
}

} // namespace ovstorage::usd_resolver
