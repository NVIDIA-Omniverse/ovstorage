// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// The Resolve-existence cache's entries: a bounded map from a provider
// identifier to its stat result, with a retention period per result class
// and least-recently-used eviction. `ResolverStorage` owns one per storage
// and calls it under its existence lock; the class itself does no locking.
//
// A lookup, an insert, an eviction and the erase of one key each do an
// amortized constant amount of work whatever the number of entries (#414):
// none walks the map, though an insert that grows it can make it rehash.
// Only clear() is linear, since it destroys every entry. Each entry is linked
// into two lists: one in order of use, and one per result class in order of
// expiry.
// All entries of one class share a retention period, so their insertion
// order is their expiry order as long as the caller's `now` never goes
// backwards, which a steady clock guarantees. Were it to, an expired entry
// could wait behind a live one of its class and be reclaimed later than it
// might be; it would still never be returned, and the bound would still hold.
//
// Header-only + `inline` so `storage.cpp` and the unit tests share the
// implementation without an extra export.

#pragma once

#include "ovstorage_usd_resolver/storage_bridge.hpp"

#include <chrono>
#include <cstddef>
#include <initializer_list>
#include <ratio>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace ovstorage::usd_resolver::detail
{

class ResolveExistenceCache
{
public:
    using Clock = std::chrono::steady_clock;

    // `maxEntries` is the hard bound on size(). A successful result is kept
    // for `positiveTtl` and any other for `negativeTtl`; a period of zero or
    // less keeps no result of that class, and one too long for the clock to
    // represent keeps it until the clock's last time point, where it expires.
    ResolveExistenceCache(
        std::size_t maxEntries,
        std::chrono::milliseconds positiveTtl,
        std::chrono::milliseconds negativeTtl)
        : m_maxEntries(maxEntries), m_positiveTtl(positiveTtl), m_negativeTtl(negativeTtl)
    {
    }

    // The lists point into the map's nodes.
    ResolveExistenceCache(const ResolveExistenceCache&) = delete;
    ResolveExistenceCache& operator=(const ResolveExistenceCache&) = delete;

    // Entries held, expired ones not yet reclaimed included.
    std::size_t size() const noexcept
    {
        return m_entries.size();
    }

    // The result cached for `key` when it has not expired at `now`, which
    // also makes the entry the most recently used; null otherwise. An expired
    // entry is never returned: looking one up drops it. The pointer is valid
    // until the next non-const call. With a result, `startedAt`, when given,
    // is set to the time insert() was told the result's probe started (#415).
    const StorageStatResult* lookup(
        const std::string& key,
        Clock::time_point now,
        Clock::time_point* startedAt = nullptr)
    {
        const auto position = m_entries.find(key);
        if (position == m_entries.end())
        {
            return nullptr;
        }
        Node& node = *position;
        if (expired(node, now))
        {
            unlink(node);
            m_entries.erase(position);
            return nullptr;
        }
        m_recency.unlink(node);
        m_recency.pushFront(node);
        if (startedAt != nullptr)
        {
            *startedAt = node.second.startedAt;
        }
        return &node.second.result;
    }

    // Caches `result` for `key` from `now`, as the most recently used entry,
    // replacing any entry the key had. Then reclaims at most
    // `kExpiredReclaimsPerInsert` expired entries, and evicts the least
    // recently used entry if the cache is still over its bound. Since the
    // reclaim comes first, a live entry is evicted only when no entry of
    // either class has expired.
    //
    // `startedAt` is when the probe that produced `result` started; lookup()
    // reports it, and it plays no part in expiry or eviction. A caller that
    // does not say gets the clock's first time point, so a result of unknown
    // age never passes for one that started after some later moment (#415).
    //
    // Only copying the result and allocating its entry can throw, and a throw
    // leaves the cache as it was.
    void insert(
        const std::string& key,
        const StorageStatResult& result,
        Clock::time_point now,
        Clock::time_point startedAt = Clock::time_point::min())
    {
        const bool positive = result.status.ok();
        const auto ttl = positive ? m_positiveTtl : m_negativeTtl;
        if (ttl.count() <= 0)
        {
            return;
        }

        // Everything that can throw comes before the first change to an
        // existing entry or a list.
        Entry fresh{ result, expiryTime(now, ttl), positive, startedAt, {}, {} };
        const auto [position, inserted] = m_entries.try_emplace(key, std::move(fresh));
        Node& node = *position;
        if (!inserted)
        {
            // try_emplace left `fresh` alone.
            static_assert(std::is_nothrow_move_assignable_v<StorageStatResult>);
            unlink(node);
            node.second.result = std::move(fresh.result);
            node.second.expiresAt = fresh.expiresAt;
            node.second.positive = fresh.positive;
            node.second.startedAt = fresh.startedAt;
        }
        m_recency.pushFront(node);
        expiryQueue(positive).pushBack(node);

        for (std::size_t reclaimed = 0; reclaimed < kExpiredReclaimsPerInsert; ++reclaimed)
        {
            if (!reclaimOneExpired(now))
            {
                break;
            }
        }
        // The bound held before this call and the call added at most one
        // entry, so one eviction restores it.
        if (m_entries.size() > m_maxEntries)
        {
            drop(*m_recency.back());
        }
    }

    // Drops the entry for `key`, if any.
    void erase(const std::string& key)
    {
        const auto position = m_entries.find(key);
        if (position != m_entries.end())
        {
            unlink(*position);
            m_entries.erase(position);
        }
    }

    // Drops every entry: linear in size(), unlike every other call.
    void clear() noexcept
    {
        m_entries.clear();
        m_recency.clear();
        m_positiveExpiry.clear();
        m_negativeExpiry.clear();
    }

    // Two per insert, so that while expired entries remain the cache shrinks
    // by one for each new entry instead of holding them up to the bound.
    static constexpr std::size_t kExpiredReclaimsPerInsert = 2;

private:
    struct Entry;
    using Node = std::pair<const std::string, Entry>;

    struct Links
    {
        Node* previous = nullptr;
        Node* next = nullptr;
    };

    struct Entry
    {
        StorageStatResult result;
        Clock::time_point expiresAt;
        bool positive = false;
        // When the probe behind `result` started, as insert() was told.
        Clock::time_point startedAt;
        Links recency;
        Links expiry;
    };

    // A doubly linked list threaded through the map's nodes by one of an
    // entry's two `Links` members. The map owns the nodes, and an
    // `unordered_map` never moves them, so linking allocates nothing and
    // cannot fail.
    class List
    {
    public:
        explicit List(Links Entry::* links) noexcept : m_links(links)
        {
        }

        Node* front() const noexcept
        {
            return m_front;
        }

        Node* back() const noexcept
        {
            return m_back;
        }

        void pushFront(Node& node) noexcept
        {
            linksOf(node) = Links{ nullptr, m_front };
            if (m_front)
            {
                linksOf(*m_front).previous = &node;
            }
            else
            {
                m_back = &node;
            }
            m_front = &node;
        }

        void pushBack(Node& node) noexcept
        {
            linksOf(node) = Links{ m_back, nullptr };
            if (m_back)
            {
                linksOf(*m_back).next = &node;
            }
            else
            {
                m_front = &node;
            }
            m_back = &node;
        }

        // `node` must be in this list.
        void unlink(Node& node) noexcept
        {
            const Links links = linksOf(node);
            if (links.previous)
            {
                linksOf(*links.previous).next = links.next;
            }
            else
            {
                m_front = links.next;
            }
            if (links.next)
            {
                linksOf(*links.next).previous = links.previous;
            }
            else
            {
                m_back = links.previous;
            }
            linksOf(node) = Links{};
        }

        void clear() noexcept
        {
            m_front = nullptr;
            m_back = nullptr;
        }

    private:
        Links& linksOf(Node& node) const noexcept
        {
            return node.second.*m_links;
        }

        Links Entry::* m_links;
        Node* m_front = nullptr;
        Node* m_back = nullptr;
    };

    static bool expired(const Node& node, Clock::time_point now) noexcept
    {
        return node.second.expiresAt <= now;
    }

    // `now + ttl` for a positive `ttl`, or the clock's last time point
    // exactly when the sum is past it. No `now` makes it overflow.
    static Clock::time_point expiryTime(Clock::time_point now, std::chrono::milliseconds ttl) noexcept
    {
        using std::chrono::milliseconds;
        // The clock counts in milliseconds or finer, so its range from the
        // epoch holds whole milliseconds and the loop below advances.
        static_assert(std::ratio_less_equal<Clock::period, std::milli>::value);
        const auto epoch = Clock::time_point{};
        const auto last = Clock::time_point::max();
        // The whole milliseconds between the epoch and `last`: the longest
        // TTL that converts to the clock's duration.
        const auto range = std::chrono::duration_cast<milliseconds>(last - epoch);

        // A steady clock's `now` is not before its epoch, but were one passed,
        // `last - now` would overflow and a TTL longer than `range` could
        // still end at a time point the clock has. So before the epoch a
        // longer TTL is added a `range` at a time: each step stays below
        // `last`, and two reach the epoch from the clock's first time point.
        while (now < epoch && ttl > range)
        {
            now += range;
            ttl -= range;
        }
        if (now < epoch)
        {
            // The TTL fits the clock's range and starts below the epoch.
            return now + ttl;
        }
        // The time left is rounded down to whole milliseconds and a TTL is
        // whole milliseconds, so the TTL exceeds the rounded value exactly
        // when `now + ttl` is past `last`.
        if (ttl > std::chrono::duration_cast<milliseconds>(last - now))
        {
            return last;
        }
        return now + ttl;
    }

    List& expiryQueue(bool positive) noexcept
    {
        return positive ? m_positiveExpiry : m_negativeExpiry;
    }

    void unlink(Node& node) noexcept
    {
        m_recency.unlink(node);
        expiryQueue(node.second.positive).unlink(node);
    }

    void drop(Node& node)
    {
        unlink(node);
        // By iterator, since the key belongs to the node being erased.
        m_entries.erase(m_entries.find(node.first));
    }

    // Each queue's front is its class's earliest expiry, so an expired entry
    // exists only if one of the two fronts has expired.
    bool reclaimOneExpired(Clock::time_point now)
    {
        for (List* queue : { &m_positiveExpiry, &m_negativeExpiry })
        {
            Node* const earliest = queue->front();
            if (earliest && expired(*earliest, now))
            {
                drop(*earliest);
                return true;
            }
        }
        return false;
    }

    std::size_t m_maxEntries;
    std::chrono::milliseconds m_positiveTtl;
    std::chrono::milliseconds m_negativeTtl;
    std::unordered_map<std::string, Entry> m_entries;
    // Front: most recently used.
    List m_recency{ &Entry::recency };
    // Front: earliest expiry.
    List m_positiveExpiry{ &Entry::expiry };
    List m_negativeExpiry{ &Entry::expiry };
};

} // namespace ovstorage::usd_resolver::detail
