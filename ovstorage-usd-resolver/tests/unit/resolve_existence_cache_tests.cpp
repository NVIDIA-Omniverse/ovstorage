// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Unit coverage for the Resolve-existence cache's entries in
// `src/resolve_existence_cache.hpp` (#414): the bound, least-recently-used
// eviction and expiry, and the probe start time each entry carries for
// cache scopes (#415). Those cases pass their own time points, so none
// depends on the wall clock, and they run every time. The last case measures
// that insert cost does not grow with the number of entries; it reads the
// wall clock, so it runs only when
// OVS_USD_RESOLVER_RUN_EXISTENCE_CACHE_BENCHMARK is set to exactly `1`.
// `storage_tests.cpp` covers the same cache through
// `ResolverStorage::resolveExistence`.

#include "resolve_existence_cache.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <vector>

namespace
{

using ovstorage::usd_resolver::StorageErrorCode;
using ovstorage::usd_resolver::StorageObjectMetadata;
using ovstorage::usd_resolver::StorageStatResult;
using ovstorage::usd_resolver::StorageStatus;
using ovstorage::usd_resolver::detail::ResolveExistenceCache;
using Clock = ResolveExistenceCache::Clock;
using std::chrono::milliseconds;

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

template <typename T>
void requireEq(const T& actual, const T& expected, const std::string& message)
{
    if (!(actual == expected))
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << "\n  expected: " << expected << "\n  actual:   " << actual << '\n';
    }
}

constexpr milliseconds kPositiveTtl{ 5000 };
constexpr milliseconds kNegativeTtl{ 1000 };

// The documented limit on expired entries reclaimed by one insert, held here
// rather than read from the cache, so a change to the cache's constant fails
// these tests.
constexpr std::size_t kExpectedReclaimsPerInsert = 2;

// A time point `ms` milliseconds into a test's own timeline.
Clock::time_point at(std::int64_t ms)
{
    return Clock::time_point(std::chrono::hours(1) + milliseconds(ms));
}

// A successful stat result carrying `token`, to tell results apart.
StorageStatResult present(std::uint64_t token = 0)
{
    StorageObjectMetadata metadata;
    metadata.size = token;
    return { StorageStatus::success(), metadata };
}

// An authoritative NotFound result carrying `token`.
StorageStatResult absent(std::uint64_t token = 0)
{
    return { StorageStatus::error(StorageErrorCode::NotFound, std::to_string(token)), std::nullopt };
}

std::uint64_t tokenOf(const StorageStatResult& result)
{
    return result.metadata ? result.metadata->size.value_or(0) : std::stoull(result.status.message);
}

std::string key(std::size_t index)
{
    return "s3://bucket/assets/scene-" + std::to_string(index) + ".usd";
}

void testEvictsTheLeastRecentlyUsedEntryPastTheBound()
{
    ResolveExistenceCache cache(3, kPositiveTtl, kNegativeTtl);
    cache.insert("a", present(1), at(0));
    cache.insert("b", present(2), at(1));
    cache.insert("c", present(3), at(2));
    requireEq(cache.size(), std::size_t(3), "a cache at its bound holds every entry");

    // Use, not insertion order, decides: "a" is the oldest entry but the
    // most recently used one, so "b" is the least recently used.
    require(cache.lookup("a", at(3)) != nullptr, "an entry within its TTL is a hit");
    cache.insert("d", present(4), at(4));
    requireEq(cache.size(), std::size_t(3), "an insert past the bound evicts one entry");
    require(cache.lookup("b", at(5)) == nullptr, "the least recently used entry is the one evicted");
    const auto* a = cache.lookup("a", at(5));
    const auto* c = cache.lookup("c", at(5));
    const auto* d = cache.lookup("d", at(5));
    require(a && tokenOf(*a) == 1, "the recently used entry survives the eviction");
    require(c && tokenOf(*c) == 3, "an entry used after the evicted one survives");
    require(d && tokenOf(*d) == 4, "the inserted entry is cached");

    // The lookups above left the order of use a, c, d, least recent first.
    cache.insert("e", absent(5), at(6));
    require(cache.lookup("a", at(7)) == nullptr, "a negative result evicts the least recently used entry too");
    cache.insert("f", present(6), at(8));
    require(cache.lookup("c", at(9)) == nullptr, "eviction follows the order of use across result classes");
    require(cache.lookup("d", at(9)) && cache.lookup("e", at(9)) && cache.lookup("f", at(9)),
        "the three most recently used entries remain");
    requireEq(cache.size(), std::size_t(3), "the cache stays at its bound");
}

void testSizeNeverExceedsTheBound()
{
    constexpr std::size_t kBound = 64;
    ResolveExistenceCache cache(kBound, kPositiveTtl, kNegativeTtl);
    std::size_t largest = 0;
    bool exceeded = false;
    for (std::size_t index = 0; index < 20 * kBound; ++index)
    {
        // Time stands still, so nothing expires and only eviction can keep
        // the bound.
        cache.insert(key(index), index % 3 == 0 ? absent(index) : present(index), at(0));
        cache.lookup(key(index / 2), at(0));
        largest = std::max(largest, cache.size());
        exceeded = exceeded || cache.size() > kBound;
    }
    require(!exceeded, "the size never exceeds the bound while inserting past it");
    requireEq(largest, kBound, "the cache fills to its bound");
    requireEq(cache.size(), kBound, "a full cache with no expired entry stays full");

    ResolveExistenceCache single(1, kPositiveTtl, kNegativeTtl);
    single.insert("a", present(1), at(0));
    single.insert("b", present(2), at(0));
    requireEq(single.size(), std::size_t(1), "a bound of one keeps one entry");
    require(single.lookup("a", at(0)) == nullptr && single.lookup("b", at(0)) != nullptr,
        "a bound of one keeps the newest entry");
}

void testExpiredEntriesAreNeverReturned()
{
    ResolveExistenceCache cache(8, kPositiveTtl, kNegativeTtl);
    cache.insert("present", present(1), at(0));
    cache.insert("absent", absent(2), at(0));

    const auto* positive = cache.lookup("present", at(999));
    const auto* negative = cache.lookup("absent", at(999));
    require(positive && positive->status.ok() && tokenOf(*positive) == 1,
        "a positive entry is returned within its TTL");
    require(negative && negative->status.code == StorageErrorCode::NotFound && tokenOf(*negative) == 2,
        "a negative entry is returned within its TTL");

    require(cache.lookup("absent", at(1000)) == nullptr, "a negative entry is not returned once its TTL has passed");
    requireEq(cache.size(), std::size_t(1), "looking up an expired entry drops it");
    require(cache.lookup("absent", at(1001)) == nullptr, "a dropped entry stays absent");

    // A hit does not extend an entry's life.
    require(cache.lookup("present", at(4999)) != nullptr, "a positive entry outlives the negative TTL");
    require(cache.lookup("present", at(5000)) == nullptr, "a positive entry is not returned once its TTL has passed");
    requireEq(cache.size(), std::size_t(0), "every expired entry looked up is dropped");

    // An expired entry that no lookup and no insert has reclaimed yet is
    // still held, and still never returned.
    cache.insert("late", present(3), at(6000));
    cache.insert("later", absent(4), at(6000));
    requireEq(cache.size(), std::size_t(2), "entries wait in the cache until reclaimed");
    require(cache.lookup("later", at(60000)) == nullptr && cache.lookup("late", at(60000)) == nullptr,
        "entries long past their TTL are not returned");
}

void testAnExpiredEntryIsReclaimedBeforeALiveOneIsEvicted()
{
    ResolveExistenceCache cache(3, kPositiveTtl, kNegativeTtl);
    cache.insert("a", present(1), at(0));
    cache.insert("b", present(2), at(0));
    cache.insert("gone", absent(3), at(0));
    // "gone" is the most recently used entry and "a" the least when it
    // expires.
    require(cache.lookup("gone", at(500)) != nullptr, "the negative entry is live before its TTL");

    cache.insert("c", present(4), at(2000));
    requireEq(cache.size(), std::size_t(3), "the insert leaves the cache at its bound");
    require(cache.lookup("a", at(2001)) && cache.lookup("b", at(2001)) && cache.lookup("c", at(2001)),
        "the expired entry makes room, so no live entry is evicted");
    require(cache.lookup("gone", at(2001)) == nullptr, "the expired entry is gone");
}

void testExpiredEntriesDrainAsInsertsContinue()
{
    constexpr std::size_t kBound = 1000;
    constexpr std::size_t kStale = 100;
    ResolveExistenceCache cache(kBound, kPositiveTtl, kNegativeTtl);
    for (std::size_t index = 0; index < kStale; ++index)
    {
        cache.insert(key(index), index % 2 == 0 ? present(index) : absent(index), at(0));
    }
    requireEq(cache.size(), kStale, "entries below the bound are all held");

    // Far below the bound nothing has to make room, yet each insert reclaims
    // exactly two expired entries while that many remain: more than the one
    // entry it adds, so the cache shrinks, and no more, so its work is
    // bounded.
    bool reclaimsTheLimit = true;
    std::size_t stale = kStale;
    for (std::size_t index = 0; index < kStale; ++index)
    {
        const std::size_t before = cache.size();
        cache.insert(key(kStale + index), present(index), at(10000));
        const std::size_t reclaimed = before + 1 - cache.size();
        reclaimsTheLimit = reclaimsTheLimit && reclaimed == std::min(kExpectedReclaimsPerInsert, stale);
        stale -= std::min(reclaimed, stale);
    }
    require(reclaimsTheLimit, "each insert reclaims exactly two expired entries while two remain");
    requireEq(stale, std::size_t(0), "continued inserts reclaim every expired entry");
    requireEq(cache.size(), kStale, "only the live entries remain");
    bool allLive = true;
    for (std::size_t index = 0; index < kStale; ++index)
    {
        allLive = allLive && cache.lookup(key(kStale + index), at(10001)) != nullptr;
    }
    require(allLive, "reclaiming expired entries drops no live entry");
}

void testReplacingAnEntryUsesTheNewResultAndItsTtl()
{
    ResolveExistenceCache cache(2, kPositiveTtl, kNegativeTtl);
    cache.insert("a", absent(1), at(0));
    cache.insert("b", present(2), at(0));
    cache.insert("a", present(3), at(100));
    requireEq(cache.size(), std::size_t(2), "replacing an entry adds none");
    const auto* replaced = cache.lookup("a", at(2000));
    require(replaced && replaced->status.ok() && tokenOf(*replaced) == 3,
        "a replaced entry returns the new result past the old result's TTL");
    require(cache.lookup("a", at(5099)) != nullptr && cache.lookup("a", at(5100)) == nullptr,
        "a replaced entry expires by the new result's TTL from its replacement");

    // Replacing the least recently used entry makes it the most recent.
    ResolveExistenceCache order(2, kPositiveTtl, kNegativeTtl);
    order.insert("a", present(1), at(0));
    order.insert("b", present(2), at(0));
    order.insert("a", absent(4), at(0));
    order.insert("c", present(5), at(0));
    require(order.lookup("b", at(1)) == nullptr, "a replaced entry counts as used");
    const auto* negative = order.lookup("a", at(1));
    require(negative && negative->status.code == StorageErrorCode::NotFound && tokenOf(*negative) == 4,
        "a positive entry can be replaced by a negative one");
    require(order.lookup("a", at(1000)) == nullptr, "the replacement expires by the negative TTL");
}

void testLookupReportsWhenTheResultsProbeStarted()
{
    // The cache only carries the time for the caller (#415): a cache scope
    // accepts a result only when its probe started after the scope began.
    ResolveExistenceCache cache(4, kPositiveTtl, kNegativeTtl);
    cache.insert(key(0), present(1), at(10), at(7));
    Clock::time_point startedAt = at(0);
    require(cache.lookup(key(0), at(11), &startedAt) != nullptr, "an entry with a probe start is cached");
    require(startedAt == at(7), "lookup reports when the entry's probe started, not when it was inserted");

    // Replacing the entry replaces the time with it.
    cache.insert(key(0), absent(2), at(20), at(15));
    require(cache.lookup(key(0), at(21), &startedAt) != nullptr, "the replacement is cached");
    require(startedAt == at(15), "a replaced entry reports the replacement's probe start");

    // A caller that does not say when the probe started gets the clock's
    // first time point, which is after no moment a caller can name.
    cache.insert(key(1), present(3), at(30));
    require(cache.lookup(key(1), at(31), &startedAt) != nullptr, "an entry without a probe start is cached");
    require(startedAt == Clock::time_point::min(),
        "an entry inserted without a probe start reports the clock's first time point");

    // Nothing is reported without a result, and the time plays no part in
    // expiry: retention runs from the insertion at 20, not from the probe's
    // start at 15, so the entry is still held a full TTL after that start.
    startedAt = at(99);
    require(cache.lookup(key(2), at(31), &startedAt) == nullptr, "an absent key has no result");
    require(cache.lookup(key(0), at(15) + kNegativeTtl) != nullptr,
        "an entry is not expired a TTL after its probe started: retention is not shortened by the probe's duration");
    require(cache.lookup(key(0), at(20) + kNegativeTtl, &startedAt) == nullptr,
        "an entry expires by its insertion time whatever its probe start");
    require(startedAt == at(99), "lookup leaves the time alone when it returns no result");
}

void testEraseAndClearDropEntries()
{
    ResolveExistenceCache cache(3, kPositiveTtl, kNegativeTtl);
    cache.insert("a", present(1), at(0));
    cache.insert("b", absent(2), at(0));
    cache.insert("c", present(3), at(0));
    cache.erase("b");
    cache.erase("never-cached");
    requireEq(cache.size(), std::size_t(2), "erase drops exactly the named entry");
    require(cache.lookup("b", at(1)) == nullptr, "an erased entry is not returned");

    // The lists stay consistent after erasing from the middle: "a" is the
    // least recently used entry of the three that fill the cache again.
    cache.insert("d", present(4), at(2));
    cache.insert("e", absent(5), at(3));
    require(cache.lookup("a", at(4)) == nullptr, "eviction after an erase still takes the least recently used entry");
    require(cache.lookup("c", at(4)) && cache.lookup("d", at(4)) && cache.lookup("e", at(4)),
        "the other entries survive");

    cache.clear();
    requireEq(cache.size(), std::size_t(0), "clear drops every entry");
    require(cache.lookup("c", at(5)) == nullptr, "a cleared entry is not returned");
    cache.insert("f", present(6), at(6));
    cache.insert("g", absent(7), at(7));
    cache.insert("h", present(8), at(8));
    cache.insert("i", present(9), at(9));
    requireEq(cache.size(), std::size_t(3), "a cleared cache fills to its bound again");
    require(cache.lookup("f", at(10)) == nullptr && cache.lookup("i", at(10)) != nullptr,
        "a cleared cache evicts in order of use again");
}

void testZeroTtlKeepsNoResultOfThatClass()
{
    ResolveExistenceCache noPositive(4, milliseconds(0), kNegativeTtl);
    noPositive.insert("a", present(1), at(0));
    noPositive.insert("b", absent(2), at(0));
    requireEq(noPositive.size(), std::size_t(1), "a zero positive TTL keeps no positive result");
    require(noPositive.lookup("a", at(0)) == nullptr && noPositive.lookup("b", at(0)) != nullptr,
        "a zero positive TTL still keeps negative results");
    // A result that is not kept leaves the key's existing entry alone.
    noPositive.insert("b", present(3), at(1));
    const auto* kept = noPositive.lookup("b", at(1));
    require(kept && tokenOf(*kept) == 2, "an unkept result does not replace a cached one");

    ResolveExistenceCache noNegative(4, kPositiveTtl, milliseconds(0));
    noNegative.insert("a", present(1), at(0));
    noNegative.insert("b", absent(2), at(0));
    require(noNegative.lookup("a", at(0)) != nullptr && noNegative.lookup("b", at(0)) == nullptr,
        "a zero negative TTL keeps only positive results");
}

void testATtlPastTheClocksRangeIsKeptUntilTheClocksLastTimePoint()
{
    ResolveExistenceCache cache(4, milliseconds::max(), std::chrono::duration_cast<milliseconds>(Clock::duration::max()));
    cache.insert("a", present(1), at(0));
    cache.insert("b", absent(2), at(1));
    require(cache.lookup("a", at(2)) != nullptr && cache.lookup("b", at(2)) != nullptr,
        "an entry with an unrepresentable expiry is cached");
    const auto farFuture = Clock::time_point::max() - std::chrono::hours(1);
    require(cache.lookup("a", farFuture) != nullptr && cache.lookup("b", farFuture) != nullptr,
        "an entry with an unrepresentable expiry is still live far in the future");
    // Its deadline is the last time point, and a deadline reached is expired.
    require(cache.lookup("a", Clock::time_point::max()) == nullptr &&
            cache.lookup("b", Clock::time_point::max()) == nullptr,
        "an entry with an unrepresentable expiry expires at the clock's last time point");
}

void testATtlThatFitsBeforeTheClocksEndIsKeptExactly()
{
    // 1.5 ms before the clock's last time point a 1 ms TTL still fits, and a
    // 2 ms TTL does not.
    const auto nearEnd = Clock::time_point::max() - std::chrono::microseconds(1500);
    ResolveExistenceCache cache(4, milliseconds(1), milliseconds(2));
    cache.insert("fits", present(1), nearEnd);
    cache.insert("cut", absent(2), nearEnd);
    require(cache.lookup("fits", nearEnd + std::chrono::microseconds(999)) != nullptr,
        "a TTL that fits before the clock's end is live until its deadline");
    require(cache.lookup("fits", nearEnd + milliseconds(1)) == nullptr,
        "a TTL that fits before the clock's end expires at its deadline, not later");
    require(cache.lookup("cut", Clock::time_point::max() - Clock::duration(1)) != nullptr,
        "a TTL that does not fit is live up to the clock's end");
}

// A steady clock does not report a time before its epoch, but the cache must
// not overflow if it is given one.
void testATimeBeforeTheClocksEpochKeepsItsTtl()
{
    for (const auto start : { Clock::time_point(-std::chrono::hours(1)), Clock::time_point::min() })
    {
        ResolveExistenceCache cache(4, milliseconds(1000), milliseconds::max());
        cache.insert("fits", present(1), start);
        cache.insert("cut", absent(2), start);
        require(cache.lookup("fits", start + milliseconds(999)) != nullptr,
            "a TTL counted from before the epoch is live until its deadline");
        require(cache.lookup("fits", start + milliseconds(1000)) == nullptr,
            "a TTL counted from before the epoch expires at its deadline");
        require(cache.lookup("cut", Clock::time_point::max() - Clock::duration(1)) != nullptr,
            "a TTL longer than the clock's range, counted from before the epoch, is live up to the clock's end");
    }

    // A TTL one millisecond longer than the clock's whole positive range does
    // not convert to the clock's duration, yet counted from the clock's first
    // time point it ends at a time point the clock has: 224,192 ns after the
    // epoch on a signed 64-bit nanosecond clock. It must expire there.
    const auto range = std::chrono::duration_cast<milliseconds>(Clock::time_point::max() - Clock::time_point{});
    const auto deadline = Clock::time_point::min() + range + milliseconds(1);
    require(deadline > Clock::time_point{} && deadline < at(0),
        "the deadline of the longer-than-range TTL is a time point just after the epoch");
    ResolveExistenceCache cache(4, range + milliseconds(1), kNegativeTtl);
    cache.insert("spans", present(3), Clock::time_point::min());
    require(cache.lookup("spans", deadline - Clock::duration(1)) != nullptr,
        "a TTL longer than the clock's range that still ends within it is live until its deadline");
    require(cache.lookup("spans", deadline) == nullptr,
        "a TTL longer than the clock's range that still ends within it expires at its deadline");
}

// The cache's policy written the obvious way, with a walk for every
// decision: what `ResolveExistenceCache` must match without walking.
class ReferenceCache
{
public:
    ReferenceCache(std::size_t maxEntries, milliseconds positiveTtl, milliseconds negativeTtl)
        : m_maxEntries(maxEntries), m_positiveTtl(positiveTtl), m_negativeTtl(negativeTtl)
    {
    }

    std::size_t size() const
    {
        return m_entries.size();
    }

    std::optional<std::uint64_t> lookup(const std::string& name, Clock::time_point now)
    {
        const auto entry = find(name);
        if (entry == m_entries.end())
        {
            return std::nullopt;
        }
        if (entry->expiresAt <= now)
        {
            m_entries.erase(entry);
            return std::nullopt;
        }
        entry->lastUse = ++m_sequence;
        return entry->token;
    }

    void insert(const std::string& name, bool positive, std::uint64_t token, Clock::time_point now)
    {
        const auto ttl = positive ? m_positiveTtl : m_negativeTtl;
        if (ttl.count() <= 0)
        {
            return;
        }
        erase(name);
        const auto sequence = ++m_sequence;
        m_entries.push_back({ name, token, positive, now + ttl, sequence, sequence });
        for (std::size_t reclaimed = 0; reclaimed < kExpectedReclaimsPerInsert; ++reclaimed)
        {
            if (!reclaimEarliestExpired(true, now) && !reclaimEarliestExpired(false, now))
            {
                break;
            }
        }
        if (m_entries.size() > m_maxEntries)
        {
            m_entries.erase(std::min_element(m_entries.begin(), m_entries.end(),
                [](const Entry& left, const Entry& right) { return left.lastUse < right.lastUse; }));
        }
    }

    void erase(const std::string& name)
    {
        const auto entry = find(name);
        if (entry != m_entries.end())
        {
            m_entries.erase(entry);
        }
    }

    void clear()
    {
        m_entries.clear();
    }

private:
    struct Entry
    {
        std::string name;
        std::uint64_t token;
        bool positive;
        Clock::time_point expiresAt;
        std::uint64_t inserted;
        std::uint64_t lastUse;
    };

    std::vector<Entry>::iterator find(const std::string& name)
    {
        return std::find_if(m_entries.begin(), m_entries.end(),
            [&name](const Entry& entry) { return entry.name == name; });
    }

    // Drops the entry of one result class that expires first, if it has
    // expired at `now`.
    bool reclaimEarliestExpired(bool positive, Clock::time_point now)
    {
        auto earliest = m_entries.end();
        for (auto entry = m_entries.begin(); entry != m_entries.end(); ++entry)
        {
            if (entry->positive == positive &&
                (earliest == m_entries.end() ||
                    std::make_pair(entry->expiresAt, entry->inserted) <
                        std::make_pair(earliest->expiresAt, earliest->inserted)))
            {
                earliest = entry;
            }
        }
        if (earliest == m_entries.end() || earliest->expiresAt > now)
        {
            return false;
        }
        m_entries.erase(earliest);
        return true;
    }

    std::size_t m_maxEntries;
    milliseconds m_positiveTtl;
    milliseconds m_negativeTtl;
    std::vector<Entry> m_entries;
    std::uint64_t m_sequence = 0;
};

void testMatchesAWalkingReferenceOverRandomOperations()
{
    constexpr std::size_t kBound = 16;
    constexpr std::size_t kKeys = 48;
    constexpr std::size_t kOperations = 200000;
    ResolveExistenceCache cache(kBound, kPositiveTtl, kNegativeTtl);
    ReferenceCache reference(kBound, kPositiveTtl, kNegativeTtl);

    // A fixed seed: the same operations on every run.
    std::mt19937 random(414);
    std::int64_t now = 0;
    std::size_t mismatches = 0;
    std::size_t hits = 0;
    std::size_t largest = 0;
    bool exceeded = false;
    const auto compareLookup = [&](const std::string& name) {
        const auto* actual = cache.lookup(name, at(now));
        const auto expected = reference.lookup(name, at(now));
        if (static_cast<bool>(actual) != expected.has_value() || (actual && tokenOf(*actual) != *expected))
        {
            ++mismatches;
        }
        hits += actual ? 1 : 0;
    };
    for (std::size_t operation = 0; operation < kOperations; ++operation)
    {
        // Mostly small steps, so entries are used many times within a TTL,
        // with a jump now and then that expires everything.
        const auto step = random() % 100;
        now += step < 60 ? 0 : step < 99 ? static_cast<std::int64_t>(random() % 200) : 6000;
        const std::string name = key(random() % kKeys);
        const auto choice = random() % 100;
        if (choice < 50)
        {
            compareLookup(name);
        }
        else if (choice < 92)
        {
            const bool positive = random() % 3 != 0;
            cache.insert(name, positive ? present(operation) : absent(operation), at(now));
            reference.insert(name, positive, operation, at(now));
        }
        else if (choice < 99)
        {
            cache.erase(name);
            reference.erase(name);
        }
        else if (random() % 20 == 0)
        {
            cache.clear();
            reference.clear();
        }
        if (cache.size() != reference.size())
        {
            ++mismatches;
        }
        largest = std::max(largest, cache.size());
        exceeded = exceeded || cache.size() > kBound;
    }
    for (std::size_t index = 0; index < kKeys; ++index)
    {
        compareLookup(key(index));
    }
    requireEq(mismatches, std::size_t(0), "every lookup and size matches the walking reference");
    require(!exceeded, "the size never exceeds the bound over random operations");
    requireEq(largest, kBound, "the random operations fill the cache to its bound");
    require(hits > kOperations / 20, "the random operations hit live entries");
}

// The steady-state cost of an insert into a full cache of `entries` entries:
// every insert adds a key the cache does not hold and evicts the least
// recently used one.
class FullCacheInserts
{
public:
    explicit FullCacheInserts(std::size_t entries)
        : m_cache(entries, std::chrono::hours(24), std::chrono::hours(24))
    {
        // Enough distinct keys that one comes round again only after the
        // cache has evicted it.
        m_keys.reserve(entries + kBatch);
        for (std::size_t index = 0; index < entries + kBatch; ++index)
        {
            m_keys.push_back(key(index));
        }
        for (std::size_t index = 0; index < entries; ++index)
        {
            insertNext();
        }
    }

    // Nanoseconds per insert over one batch.
    double measureBatch()
    {
        const auto begin = Clock::now();
        for (std::size_t index = 0; index < kBatch; ++index)
        {
            insertNext();
        }
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin);
        return static_cast<double>(elapsed.count()) / static_cast<double>(kBatch);
    }

    std::size_t size() const
    {
        return m_cache.size();
    }

private:
    // A batch takes tens of microseconds, far less than a scheduler time
    // slice, so even on an oversubscribed machine some batches of each size
    // run without being preempted.
    static constexpr std::size_t kBatch = 250;

    void insertNext()
    {
        // The cache's clock is the insert count, so no entry expires and the
        // timed loop makes no clock call.
        m_cache.insert(m_keys[m_next % m_keys.size()], m_result, at(0) + std::chrono::nanoseconds(m_next));
        ++m_next;
    }

    ResolveExistenceCache m_cache;
    std::vector<std::string> m_keys;
    StorageStatResult m_result = present(1);
    std::size_t m_next = 0;
};

constexpr char kBenchmarkVariable[] = "OVS_USD_RESOLVER_RUN_EXISTENCE_CACHE_BENCHMARK";

// Exactly `1`: any other value, such as `0`, `OFF` or `false`, leaves the
// default deterministic run.
bool benchmarkEnabledByEnvironment()
{
    const char* value = std::getenv(kBenchmarkVariable);
    return value != nullptr && std::string_view(value) == "1";
}

// The one case that reads the wall clock, so it is a micro-benchmark run on
// request and not part of the default run, which must be deterministic. An
// insert that walked the entries would cost at least 64 times more at 64,000
// entries than at 1,000, so the limit sits well away from both that and the
// measured ratio, which is the memory hierarchy's and stays in single digits.
// Each size's cost is its fastest batch of many short ones, with the two
// sizes' batches interleaved, so a busy machine has to slow every large batch
// and no small one to push the ratio up.
void benchmarkInsertCostDoesNotGrowWithTheNumberOfEntries()
{
    if (!benchmarkEnabledByEnvironment())
    {
        std::cout << "SKIP: insert-cost benchmark; set " << kBenchmarkVariable << "=1 to run it\n";
        return;
    }

    constexpr std::size_t kFew = 1000;
    constexpr std::size_t kMany = 64000;
    constexpr double kLimit = 16.0;
    constexpr int kRounds = 100;
    constexpr int kAttempts = 3;

    FullCacheInserts few(kFew);
    FullCacheInserts many(kMany);
    double ratio = 0.0;
    for (int attempt = 0; attempt < kAttempts; ++attempt)
    {
        double fewCost = few.measureBatch();
        double manyCost = many.measureBatch();
        for (int round = 1; round < kRounds; ++round)
        {
            fewCost = std::min(fewCost, few.measureBatch());
            manyCost = std::min(manyCost, many.measureBatch());
        }
        // A clock too coarse to time a batch must not divide by zero.
        ratio = manyCost / std::max(fewCost, 1e-3);
        std::cout << "insert cost: " << fewCost << " ns at " << kFew << " entries, " << manyCost << " ns at "
                  << kMany << " entries, ratio " << ratio << '\n';
        if (ratio <= kLimit)
        {
            break;
        }
    }
    require(ratio <= kLimit, "an insert into 64,000 entries costs within a small constant factor of one into 1,000");
    requireEq(few.size(), kFew, "the small cache stayed full while measured");
    requireEq(many.size(), kMany, "the large cache stayed full while measured");
}

} // namespace

int main()
{
    testEvictsTheLeastRecentlyUsedEntryPastTheBound();
    testSizeNeverExceedsTheBound();
    testExpiredEntriesAreNeverReturned();
    testAnExpiredEntryIsReclaimedBeforeALiveOneIsEvicted();
    testExpiredEntriesDrainAsInsertsContinue();
    testReplacingAnEntryUsesTheNewResultAndItsTtl();
    testLookupReportsWhenTheResultsProbeStarted();
    testEraseAndClearDropEntries();
    testZeroTtlKeepsNoResultOfThatClass();
    testATtlPastTheClocksRangeIsKeptUntilTheClocksLastTimePoint();
    testATtlThatFitsBeforeTheClocksEndIsKeptExactly();
    testATimeBeforeTheClocksEpochKeepsItsTtl();
    testMatchesAWalkingReferenceOverRandomOperations();
    benchmarkInsertCostDoesNotGrowWithTheNumberOfEntries();
    if (g_failures != 0)
    {
        std::cerr << g_failures << " resolve_existence_cache test failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "resolve_existence_cache tests passed\n";
    return EXIT_SUCCESS;
}
