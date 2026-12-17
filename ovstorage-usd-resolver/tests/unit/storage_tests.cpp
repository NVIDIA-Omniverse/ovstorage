// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "../support/fake_lease.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace
{
// Constant initialization is essential: operator new can run before main.
thread_local std::size_t g_allocationFailureThreshold = 0;
std::atomic<std::size_t> g_injectedAllocationFailures{ 0 };
} // namespace

void* operator new(std::size_t size)
{
    if (g_allocationFailureThreshold != 0 && size >= g_allocationFailureThreshold)
    {
        g_allocationFailureThreshold = 0;
        g_injectedAllocationFailures.fetch_add(1, std::memory_order_relaxed);
        throw std::bad_alloc();
    }
    if (void* allocation = std::malloc(size == 0 ? 1 : size))
    {
        return allocation;
    }
    throw std::bad_alloc();
}

void* operator new[](std::size_t size)
{
    return ::operator new(size);
}

void operator delete(void* allocation) noexcept
{
    std::free(allocation);
}

void operator delete[](void* allocation) noexcept
{
    std::free(allocation);
}

void operator delete(void* allocation, std::size_t) noexcept
{
    std::free(allocation);
}

void operator delete[](void* allocation, std::size_t) noexcept
{
    std::free(allocation);
}

namespace
{

constexpr std::size_t kAllocationFailureThreshold = 1024 * 1024;

void armAllocationFailureAtLeast(std::size_t threshold)
{
    g_allocationFailureThreshold = threshold;
}

void disarmAllocationFailure()
{
    g_allocationFailureThreshold = 0;
}

std::size_t injectedAllocationFailureCount()
{
    return g_injectedAllocationFailures.load(std::memory_order_relaxed);
}

bool allocationFailureInjectionReachesCoreLibrary()
{
    const std::string identifier(kAllocationFailureThreshold + 1, 'x');
    bool fired = false;
    armAllocationFailureAtLeast(kAllocationFailureThreshold);
    try
    {
        (void)ovstorage::usd_resolver::storageProviderIdentifier(identifier);
    }
    catch (const std::bad_alloc&)
    {
        fired = true;
    }
    disarmAllocationFailure();
    return fired;
}

using ovstorage::usd_resolver::test_support::FakeLocalLease;
using ovstorage::usd_resolver::test_support::createFakeLeaseFile;
using ovstorage::usd_resolver::test_support::fakeLeasePathString;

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
        std::cerr << "FAIL: " << message << '\n';
    }
}

void testAllocationFailureInjection()
{
    const auto before = injectedAllocationFailureCount();
    bool otherThreadAllocated = false;
    bool fired = false;
    armAllocationFailureAtLeast(kAllocationFailureThreshold);
    std::thread other([&]() {
        try
        {
            ::operator delete(::operator new(kAllocationFailureThreshold));
            otherThreadAllocated = true;
        }
        catch (...)
        {
        }
        disarmAllocationFailure();
    });
    other.join();
    // Explicit allocation-function calls cannot be elided like new-expressions.
    ::operator delete(::operator new(kAllocationFailureThreshold - 1));
    try
    {
        ::operator delete[](::operator new[](kAllocationFailureThreshold));
    }
    catch (const std::bad_alloc&)
    {
        fired = true;
    }
    ::operator delete(::operator new(kAllocationFailureThreshold));
    disarmAllocationFailure();
    require(otherThreadAllocated, "allocation injection is local to the armed thread");
    require(fired, "allocation at the threshold fails after smaller allocations succeed");
    requireEq(injectedAllocationFailureCount(), before + 1,
        "one-shot allocation injection counts exactly one failure");

    armAllocationFailureAtLeast(kAllocationFailureThreshold);
    disarmAllocationFailure();
    ::operator delete[](::operator new[](kAllocationFailureThreshold));
    requireEq(injectedAllocationFailureCount(), before + 1,
        "explicitly disarmed injection allows allocations");

    const bool reachesCore = allocationFailureInjectionReachesCoreLibrary();
    requireEq(injectedAllocationFailureCount(), before + 1 + (reachesCore ? 1 : 0),
        "core canary reports whether an injected allocation failure fired");
#if defined(__linux__) && defined(__x86_64__)
    require(reachesCore, "allocation injection reaches the shared core library on Linux x86_64");
#else
    if (!reachesCore)
    {
        std::cout << "SKIP: core allocation injection unavailable across this shared-library boundary\n";
    }
#endif
}

std::vector<std::uint8_t> bytes(std::string text)
{
    return { text.begin(), text.end() };
}

std::string readText(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>() };
}

class FakeStorageBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    explicit FakeStorageBridge(
        std::map<std::string, std::vector<std::uint8_t>> objects,
        std::string missingMessage = "fake object not found",
        bool canReadRange = false,
        std::shared_ptr<std::atomic<int>> destroyed = {})
        : m_objects(std::move(objects)),
          m_missingMessage(std::move(missingMessage)),
          m_canReadRange(canReadRange),
          m_destroyed(std::move(destroyed))
    {
    }

    ~FakeStorageBridge() override
    {
        if (m_destroyed)
        {
            ++*m_destroyed;
        }
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canStat = true;
        caps.canRead = true;
        caps.canReadRange = m_canReadRange;
        caps.canMaterialize = true;
        return caps;
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view identifier) override
    {
        const auto item = m_objects.find(std::string(identifier));
        if (item == m_objects.end())
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::NotFound,
                    m_missingMessage),
                std::nullopt
            };
        }

        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = item->second.size();
        return { ovstorage::usd_resolver::StorageStatus::success(), metadata };
    }

    ovstorage::usd_resolver::StorageReadResult read(
        const ovstorage::usd_resolver::StorageReadRequest& request) override
    {
        ++m_readCount;
        const auto item = m_objects.find(request.identifier);
        if (item == m_objects.end())
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::NotFound,
                    m_missingMessage),
                {},
                std::nullopt
            };
        }

        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = item->second.size();
        return { ovstorage::usd_resolver::StorageStatus::success(), item->second, metadata };
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(
        std::string_view identifier) override
    {
        ++m_readCount;
        const auto item = m_objects.find(std::string(identifier));
        if (item == m_objects.end())
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::NotFound,
                    m_missingMessage),
                {},
                nullptr,
                std::nullopt
            };
        }

        std::error_code error;
        auto file = createFakeLeaseFile(identifier, item->second, error);
        if (!file)
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::BackendError,
                    "fake bridge could not create temp lease file: " + error.message()),
                {},
                nullptr,
                std::nullopt
            };
        }

        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = item->second.size();
        return {
            ovstorage::usd_resolver::StorageStatus::success(),
            fakeLeasePathString(*file),
            std::make_unique<FakeLocalLease>(std::move(file)),
            std::move(metadata)
        };
    }

    ovstorage::usd_resolver::StorageWriteResult write(
        const ovstorage::usd_resolver::StorageWriteRequest& request) override
    {
        m_lastWriteIdentifier = request.identifier;
        m_lastWriteMessage = request.message;
        if (m_writeFailStatus.has_value())
        {
            auto status = *m_writeFailStatus;
            m_writeFailStatus.reset();
            return { std::move(status), std::nullopt };
        }
        // This fake stands in for a bridge whose backend cannot
        // enforce MatchEtag. It returns Unsupported so we can
        // exercise the storage's status-propagation path when a
        // user-supplied bridge declines the precondition. The
        // concrete ovstorage bridge does enforce MatchEtag via
        // ovstorage's `WriteOptions::if_match_etag`.
        if (request.precondition.kind
            == ovstorage::usd_resolver::StorageWritePrecondition::Kind::MatchEtag)
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "this fake bridge does not enforce MatchEtag"),
                std::nullopt
            };
        }
        m_objects[request.identifier] = request.bytes;
        ++m_writeCount;
        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = request.bytes.size();
        return { ovstorage::usd_resolver::StorageStatus::success(), metadata };
    }

    void queueWriteFailure(ovstorage::usd_resolver::StorageStatus status)
    {
        m_writeFailStatus = std::move(status);
    }

    int writeCount() const { return m_writeCount; }
    int readCount() const { return m_readCount; }
    const std::string& lastWriteIdentifier() const { return m_lastWriteIdentifier; }
    const std::optional<std::string>& lastWriteMessage() const { return m_lastWriteMessage; }

private:
    std::map<std::string, std::vector<std::uint8_t>> m_objects;
    std::string m_missingMessage;
    bool m_canReadRange = false;
    std::shared_ptr<std::atomic<int>> m_destroyed;
    std::optional<ovstorage::usd_resolver::StorageStatus> m_writeFailStatus;
    std::string m_lastWriteIdentifier;
    std::optional<std::string> m_lastWriteMessage;
    int m_writeCount = 0;
    int m_readCount = 0;
};

struct BridgeCallCounts
{
    void recordCanWriteRoute(std::string_view identifier)
    {
        canWriteRoute.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(identifierMutex);
        lastCanWriteRouteIdentifier = identifier;
    }

    void recordCanWriteIfMatchRoute(std::string_view identifier)
    {
        canWriteIfMatchRoute.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(identifierMutex);
        lastCanWriteIfMatchRouteIdentifier = identifier;
    }

    void recordCheckWriteAccess(std::string_view identifier)
    {
        checkWriteAccess.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(identifierMutex);
        lastCheckWriteAccessIdentifier = identifier;
    }

    void recordCanWriteNoOverwriteRoute(std::string_view identifier)
    {
        canWriteNoOverwriteRoute.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(identifierMutex);
        lastCanWriteNoOverwriteRouteIdentifier = identifier;
    }

    std::string lastCanWriteRoute() const
    {
        std::lock_guard<std::mutex> lock(identifierMutex);
        return lastCanWriteRouteIdentifier;
    }

    std::string lastCanWriteIfMatchRoute() const
    {
        std::lock_guard<std::mutex> lock(identifierMutex);
        return lastCanWriteIfMatchRouteIdentifier;
    }

    std::string lastCheckWriteAccess() const
    {
        std::lock_guard<std::mutex> lock(identifierMutex);
        return lastCheckWriteAccessIdentifier;
    }

    std::string lastCanWriteNoOverwriteRoute() const
    {
        std::lock_guard<std::mutex> lock(identifierMutex);
        return lastCanWriteNoOverwriteRouteIdentifier;
    }

    std::atomic<std::size_t> stat{ 0 };
    std::atomic<std::size_t> materialize{ 0 };
    std::atomic<std::size_t> write{ 0 };
    std::atomic<std::size_t> canWriteRoute{ 0 };
    std::atomic<std::size_t> canWriteIfMatchRoute{ 0 };
    std::atomic<std::size_t> checkWriteAccess{ 0 };
    std::atomic<std::size_t> canWriteNoOverwriteRoute{ 0 };
    std::atomic<std::size_t> rangeReadModeForRoute{ 0 };
    std::string lastRangeReadIdentifier;
    std::atomic<std::size_t> routesIdentifier{ 0 };
    std::string lastRoutesIdentifier;
    mutable std::mutex identifierMutex;
    std::string lastCanWriteRouteIdentifier;
    std::string lastCanWriteIfMatchRouteIdentifier;
    std::string lastCheckWriteAccessIdentifier;
    std::string lastCanWriteNoOverwriteRouteIdentifier;
};

class CountingStorageBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    explicit CountingStorageBridge(
        std::shared_ptr<BridgeCallCounts> calls,
        ovstorage::usd_resolver::StorageWriteAccessResult writeAccessResult =
            ovstorage::usd_resolver::StorageWriteAccessResult::allowed())
        : m_calls(std::move(calls)), m_writeAccessResult(std::move(writeAccessResult))
    {
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canStat = true;
        caps.canRead = true;
        caps.canMaterialize = true;
        caps.canWrite = true;
        caps.canWriteIfMatch = true;
        caps.canWriteNoOverwrite = true;
        return caps;
    }

    bool canWriteRoute(std::string_view identifier) const override
    {
        m_calls->recordCanWriteRoute(identifier);
        return true;
    }

    bool canWriteNoOverwriteRoute(std::string_view identifier) const override
    {
        m_calls->recordCanWriteNoOverwriteRoute(identifier);
        return true;
    }

    ovstorage::usd_resolver::StorageRangeReadMode rangeReadModeForRoute(
        std::string_view identifier) const override
    {
        m_calls->rangeReadModeForRoute.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(m_calls->identifierMutex);
        m_calls->lastRangeReadIdentifier = identifier;
        return ovstorage::usd_resolver::StorageRangeReadMode::Synthesized;
    }

    bool canWriteIfMatchRoute(std::string_view identifier) const override
    {
        m_calls->recordCanWriteIfMatchRoute(identifier);
        return true;
    }

    ovstorage::usd_resolver::StorageWriteAccessResult checkWriteAccess(std::string_view identifier) override
    {
        m_calls->recordCheckWriteAccess(identifier);
        return m_writeAccessResult;
    }

    // Routes every identifier except those naming an `unrouted` host.
    bool routesIdentifier(std::string_view identifier) const override
    {
        m_calls->routesIdentifier.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(m_calls->identifierMutex);
        m_calls->lastRoutesIdentifier = identifier;
        return identifier.find("://unrouted") == std::string_view::npos;
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view) override
    {
        m_calls->stat.fetch_add(1, std::memory_order_relaxed);
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::NotFound,
                "counting bridge stat reached"),
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageReadResult read(
        const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::NotFound,
                "counting bridge read reached"),
            {},
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(
        std::string_view) override
    {
        m_calls->materialize.fetch_add(1, std::memory_order_relaxed);
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::NotFound,
                "counting bridge materialize reached"),
            {},
            nullptr,
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageWriteResult write(
        const ovstorage::usd_resolver::StorageWriteRequest& request) override
    {
        m_calls->write.fetch_add(1, std::memory_order_relaxed);
        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = request.bytes.size();
        return { ovstorage::usd_resolver::StorageStatus::success(), metadata };
    }

private:
    std::shared_ptr<BridgeCallCounts> m_calls;
    ovstorage::usd_resolver::StorageWriteAccessResult m_writeAccessResult;
};

struct ExistenceBridgeState
{
    struct WriteOutcome
    {
        ovstorage::usd_resolver::StorageStatus status;
        bool commits;
    };

    void armWriteOutcome(ovstorage::usd_resolver::StorageStatus status, bool commits)
    {
        std::lock_guard<std::mutex> lock(mutex);
        nextWriteOutcome = WriteOutcome{ std::move(status), commits };
    }

    enum class StatFault
    {
        None,
        LargeMetadata,
        ThrowLargeException,
        // An ordinary exception from the bridge, with no allocation fault.
        Throw,
    };

    void armStatFault(StatFault fault)
    {
        std::lock_guard<std::mutex> lock(mutex);
        nextStatFault = fault;
    }

    void setStatus(std::string identifier, ovstorage::usd_resolver::StorageStatus status)
    {
        std::lock_guard<std::mutex> lock(mutex);
        statuses[std::move(identifier)] = std::move(status);
    }

    void armBlockedStat()
    {
        std::lock_guard<std::mutex> lock(mutex);
        blockNextStat = true;
        blockedStatEntered = false;
        releaseBlockedStat = false;
    }

    bool waitForBlockedStat(std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex);
        return condition.wait_for(lock, timeout, [this]() { return blockedStatEntered; });
    }

    void releaseStat()
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            releaseBlockedStat = true;
        }
        condition.notify_all();
    }

    void setRoots(std::vector<std::string> value)
    {
        std::lock_guard<std::mutex> lock(mutex);
        roots = std::move(value);
    }

    std::mutex mutex;
    std::condition_variable condition;
    std::map<std::string, ovstorage::usd_resolver::StorageStatus> statuses;
    // The address roots the bridge lists.
    std::vector<std::string> roots;
    std::vector<std::string> statIdentifiers;
    std::atomic<std::size_t> statCalls{ 0 };
    std::atomic<std::size_t> writeCalls{ 0 };
    std::atomic<int> destroyed{ 0 };
    std::atomic<bool> destroyedWhileStatInFlight{ false };
    // Protected by mutex: a racing stat must not mark a blocked stat complete.
    std::size_t statsInFlight = 0;
    bool statCompleted = true;
    std::optional<WriteOutcome> nextWriteOutcome;
    StatFault nextStatFault = StatFault::None;
    bool blockNextStat = false;
    bool blockedStatEntered = false;
    bool releaseBlockedStat = false;
};

class ExistenceStorageBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    explicit ExistenceStorageBridge(std::shared_ptr<ExistenceBridgeState> state)
        : m_state(std::move(state))
    {
    }

    ~ExistenceStorageBridge() override
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->destroyedWhileStatInFlight = !m_state->statCompleted;
        ++m_state->destroyed;
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canStat = true;
        caps.canWrite = true;
        return caps;
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view identifier) override
    {
        // Track every exit, including the existing timeout and fault paths.
        struct StatCompletion
        {
            std::shared_ptr<ExistenceBridgeState> state;
            explicit StatCompletion(std::shared_ptr<ExistenceBridgeState> value) : state(std::move(value))
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                ++state->statsInFlight;
                state->statCompleted = false;
            }
            ~StatCompletion()
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                state->statCompleted = --state->statsInFlight == 0;
            }
        } completion(m_state);
        m_state->statCalls.fetch_add(1, std::memory_order_relaxed);
        std::unique_lock<std::mutex> lock(m_state->mutex);
        const std::string key(identifier);
        m_state->statIdentifiers.push_back(key);
        const auto configured = m_state->statuses.find(key);
        auto status = configured == m_state->statuses.end()
            ? ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::NotFound,
                "existence test object not found")
            : configured->second;

        if (m_state->blockNextStat)
        {
            m_state->blockNextStat = false;
            m_state->blockedStatEntered = true;
            m_state->condition.notify_all();
            if (!m_state->condition.wait_for(lock, std::chrono::seconds(5),
                    [this]() { return m_state->releaseBlockedStat; }))
            {
                return {
                    ovstorage::usd_resolver::StorageStatus::error(
                        ovstorage::usd_resolver::StorageErrorCode::Timeout,
                        "blocked existence test stat was not released"),
                    std::nullopt
                };
            }
        }

        const auto fault = std::exchange(m_state->nextStatFault, ExistenceBridgeState::StatFault::None);
        lock.unlock();
        if (fault == ExistenceBridgeState::StatFault::ThrowLargeException)
        {
            const std::runtime_error exception(std::string(kAllocationFailureThreshold + 1, 'x'));
            armAllocationFailureAtLeast(kAllocationFailureThreshold);
            throw exception;
        }
        if (fault == ExistenceBridgeState::StatFault::Throw)
        {
            throw std::runtime_error("existence test stat threw");
        }

        if (!status.ok())
        {
            return { std::move(status), std::nullopt };
        }
        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = 1;
        if (fault == ExistenceBridgeState::StatFault::LargeMetadata)
        {
            metadata.entityTag = std::string(kAllocationFailureThreshold + 1, 'x');
            armAllocationFailureAtLeast(kAllocationFailureThreshold);
        }
        return { std::move(status), std::move(metadata) };
    }

    ovstorage::usd_resolver::StorageReadResult read(
        const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "not used by existence tests"),
            {},
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "not used by existence tests"),
            {},
            nullptr,
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageAddressRootsResult listAddressRoots() const override
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        return { ovstorage::usd_resolver::StorageStatus::success(), m_state->roots };
    }

    ovstorage::usd_resolver::StorageWriteResult write(
        const ovstorage::usd_resolver::StorageWriteRequest& request) override
    {
        m_state->writeCalls.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lock(m_state->mutex);
            if (m_state->nextWriteOutcome)
            {
                auto outcome = std::move(*m_state->nextWriteOutcome);
                m_state->nextWriteOutcome.reset();
                if (outcome.commits)
                {
                    m_state->statuses[request.identifier] =
                        ovstorage::usd_resolver::StorageStatus::success();
                }
                return { std::move(outcome.status), std::nullopt };
            }
            m_state->statuses[request.identifier] =
                ovstorage::usd_resolver::StorageStatus::success();
        }
        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = request.bytes.size();
        return { ovstorage::usd_resolver::StorageStatus::success(), metadata };
    }

private:
    std::shared_ptr<ExistenceBridgeState> m_state;
};

std::string upperCase(std::string value)
{
    for (char& c : value)
    {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return value;
}

ovstorage::usd_resolver::ResolverStorageCreateResult makeCountingStorage(
    std::vector<std::string> schemes,
    const std::shared_ptr<BridgeCallCounts>& calls)
{
    auto options = ovstorage::usd_resolver::defaultResolverOptions();
    options.remoteUriSchemes = std::move(schemes);
    options.storageBridgeFactory = [calls]() {
        return std::make_unique<CountingStorageBridge>(calls);
    };
    return ovstorage::usd_resolver::createResolverStorage(std::move(options));
}

ovstorage::usd_resolver::ResolverOptions makeExistenceOptions(
    const std::shared_ptr<ExistenceBridgeState>& state)
{
    auto options = ovstorage::usd_resolver::defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    options.storageBridgeFactory = [state]() {
        return std::make_unique<ExistenceStorageBridge>(state);
    };
    return options;
}

std::string existenceIdentifier(std::string_view path)
{
    const auto options = ovstorage::usd_resolver::defaultResolverOptions();
    return options.remoteUriSchemes.front() + "://example.com/" + std::string(path);
}

void testExistenceBridgeStatFaultsArmAfterConstruction()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto identifier = existenceIdentifier("fault-hook.usd");
    state->setStatus(identifier, StorageStatus::success());
    ExistenceStorageBridge bridge(state);
    for (const auto fault : { ExistenceBridgeState::StatFault::LargeMetadata,
             ExistenceBridgeState::StatFault::ThrowLargeException })
    {
        state->armStatFault(fault);
        const auto before = injectedAllocationFailureCount();
        bool deliveredFault = false;
        try
        {
            const auto result = bridge.stat(identifier);
            deliveredFault = fault == ExistenceBridgeState::StatFault::LargeMetadata &&
                result.metadata && result.metadata->entityTag &&
                result.metadata->entityTag->size() == kAllocationFailureThreshold + 1;
        }
        catch (const std::runtime_error& error)
        {
            deliveredFault = fault == ExistenceBridgeState::StatFault::ThrowLargeException &&
                std::string_view(error.what()).size() == kAllocationFailureThreshold + 1;
        }
        catch (...)
        {
        }
        const bool noEarlyFailure = injectedAllocationFailureCount() == before;
        bool armedOnReturn = false;
        try
        {
            ::operator delete(::operator new(kAllocationFailureThreshold));
        }
        catch (const std::bad_alloc&)
        {
            armedOnReturn = true;
        }
        disarmAllocationFailure();
        require(deliveredFault, "stat fault delivers its complete large payload");
        require(noEarlyFailure, "stat fault finishes its allocations before arming injection");
        require(armedOnReturn, "stat fault leaves allocation injection armed for its caller");
        requireEq(injectedAllocationFailureCount(), before + 1,
            "stat fault causes exactly one caller-side allocation failure");

        const auto next = bridge.stat(identifier);
        require(next.status.ok() && next.metadata && !next.metadata->entityTag,
            "stat fault is consumed once");
        ::operator delete(::operator new(kAllocationFailureThreshold));
        disarmAllocationFailure();
    }
}

void testResolveExistenceCachesOnlyAuthoritativeResults()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto existing = existenceIdentifier("existing.usd");
    const auto missing = existenceIdentifier("missing.usd");
    state->setStatus(existing, StorageStatus::success());

    std::vector<ResolverTraceEvent> traceEvents;
    auto options = makeExistenceOptions(state);
    options.traceSink = [&traceEvents](const ResolverTraceEvent& event) {
        traceEvents.push_back(event);
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "existence-cache storage creates");
    require(storage.storage->resolveVerifiesExistence(), "existence-cache storage reports mode enabled");
    require(storage.storage->resolveExistence(existing).status.ok(), "existing object probes successfully");
    require(storage.storage->resolveExistence(existing).status.ok(), "existing object uses positive cache");
    requireEq(
        storage.storage->resolveExistence(missing).status.code,
        StorageErrorCode::NotFound,
        "missing object probes as NotFound");
    requireEq(
        storage.storage->resolveExistence(missing).status.code,
        StorageErrorCode::NotFound,
        "missing object uses authoritative negative cache");
    requireEq(
        state->statCalls.load(std::memory_order_relaxed),
        static_cast<std::size_t>(2),
        "positive and negative results each issue one provider stat");
    requireEq(
        static_cast<std::size_t>(std::count_if(
            traceEvents.begin(), traceEvents.end(), [](const ResolverTraceEvent& event) {
                return event.operation == "resolve_existence_cache.miss";
            })),
        static_cast<std::size_t>(2),
        "trace distinguishes the two provider-probe cache misses");
    requireEq(
        static_cast<std::size_t>(std::count_if(
            traceEvents.begin(), traceEvents.end(), [](const ResolverTraceEvent& event) {
                return event.operation == "resolve_existence_cache.hit" && event.status.ok();
            })),
        static_cast<std::size_t>(1),
        "trace identifies a positive cache hit");
    requireEq(
        static_cast<std::size_t>(std::count_if(
            traceEvents.begin(), traceEvents.end(), [](const ResolverTraceEvent& event) {
                return event.operation == "resolve_existence_cache.hit" &&
                    event.status.code == StorageErrorCode::NotFound;
            })),
        static_cast<std::size_t>(1),
        "trace identifies an authoritative negative cache hit");

    const std::vector<StorageErrorCode> unknownCodes{
        StorageErrorCode::Unsupported,
        StorageErrorCode::PermissionDenied,
        StorageErrorCode::Timeout,
        StorageErrorCode::Unavailable,
        StorageErrorCode::BackendError,
    };
    for (std::size_t index = 0; index < unknownCodes.size(); ++index)
    {
        const auto identifier = existenceIdentifier("unknown-" + std::to_string(index) + ".usd");
        state->setStatus(identifier, StorageStatus::error(unknownCodes[index], "simulated unknown result"));
        const auto before = state->statCalls.load(std::memory_order_relaxed);
        requireEq(
            storage.storage->resolveExistence(identifier).status.code,
            unknownCodes[index],
            "first unknown result preserves provider status");
        requireEq(
            storage.storage->resolveExistence(identifier).status.code,
            unknownCodes[index],
            "second unknown result preserves provider status");
        requireEq(
            state->statCalls.load(std::memory_order_relaxed),
            before + 2,
            "unknown result is not cached as absence");
    }
}

void testResolveExistenceTtlAndBoundedEviction()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto a = existenceIdentifier("a.usd");
    const auto b = existenceIdentifier("b.usd");
    const auto c = existenceIdentifier("c.usd");
    state->setStatus(a, StorageStatus::success());
    state->setStatus(b, StorageStatus::success());
    state->setStatus(c, StorageStatus::success());

    auto options = makeExistenceOptions(state);
    options.resolveExistenceCacheMaxEntries = 2;
    auto storage = createResolverStorage(std::move(options));
    storage.storage->resolveExistence(a);
    storage.storage->resolveExistence(b);
    storage.storage->resolveExistence(a);
    storage.storage->resolveExistence(c);
    storage.storage->resolveExistence(b);
    requireEq(
        state->statCalls.load(std::memory_order_relaxed),
        static_cast<std::size_t>(4),
        "bounded cache evicts the least recently used identifier");

    auto ttlState = std::make_shared<ExistenceBridgeState>();
    const auto present = existenceIdentifier("ttl-present.usd");
    const auto absent = existenceIdentifier("ttl-absent.usd");
    ttlState->setStatus(present, StorageStatus::success());
    auto ttlOptions = makeExistenceOptions(ttlState);
    ttlOptions.resolveExistencePositiveTtl = std::chrono::milliseconds(5);
    ttlOptions.resolveExistenceNegativeTtl = std::chrono::milliseconds(5);
    auto ttlStorage = createResolverStorage(std::move(ttlOptions));
    ttlStorage.storage->resolveExistence(present);
    ttlStorage.storage->resolveExistence(absent);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    ttlStorage.storage->resolveExistence(present);
    ttlStorage.storage->resolveExistence(absent);
    requireEq(
        ttlState->statCalls.load(std::memory_order_relaxed),
        static_cast<std::size_t>(4),
        "positive and negative entries are reprobed after TTL expiry");
}

// Fills the cache past `resolveExistenceCacheMaxEntries` through the public
// call (#414). The bridge's stat count is the observer, since a hit issues no
// stat: exactly the bound's worth of identifiers, the most recently used
// ones, must still be cached. `resolve_existence_cache_tests.cpp` checks the
// size directly.
void testResolveExistenceCacheEvictsLeastRecentlyUsedPastItsBound()
{
    using namespace ovstorage::usd_resolver;

    constexpr std::size_t kBound = 8;
    constexpr std::size_t kExtra = 5;
    auto state = std::make_shared<ExistenceBridgeState>();
    std::vector<std::string> identifiers;
    for (std::size_t index = 0; index < kBound + kExtra; ++index)
    {
        identifiers.push_back(existenceIdentifier("bounded-" + std::to_string(index) + ".usd"));
        // Odd identifiers are missing, so both result classes share the bound.
        if (index % 2 == 0)
        {
            state->setStatus(identifiers.back(), StorageStatus::success());
        }
    }
    auto options = makeExistenceOptions(state);
    options.resolveExistenceCacheMaxEntries = kBound;
    // No entry expires during the test, so only the bound removes one.
    options.resolveExistencePositiveTtl = std::chrono::hours(1);
    options.resolveExistenceNegativeTtl = std::chrono::hours(1);
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "bounded existence storage creates");
    if (!storage.ok())
    {
        return;
    }
    const auto stats = [&state]() { return state->statCalls.load(std::memory_order_relaxed); };
    const auto resolvesAsConfigured = [&](std::size_t index) {
        return storage.storage->resolveExistence(identifiers[index]).status.code ==
            (index % 2 == 0 ? StorageErrorCode::Success : StorageErrorCode::NotFound);
    };

    bool results = true;
    for (std::size_t index = 0; index < kBound; ++index)
    {
        results = resolvesAsConfigured(index) && results;
    }
    requireEq(stats(), kBound, "each identifier up to the bound is probed once");
    // The two oldest entries become the two most recently used.
    results = resolvesAsConfigured(0) && results;
    results = resolvesAsConfigured(1) && results;
    requireEq(stats(), kBound, "a cache at its bound still holds every entry");

    for (std::size_t index = kBound; index < kBound + kExtra; ++index)
    {
        results = resolvesAsConfigured(index) && results;
    }
    requireEq(stats(), kBound + kExtra, "each identifier past the bound is probed once");

    // Most recently used first, so that these lookups cannot evict an entry
    // before it is checked: the identifiers past the bound, newest first,
    // then the two used again, then what is left of the first fill.
    std::vector<std::size_t> kept;
    for (std::size_t index = kBound + kExtra; index-- > kBound;)
    {
        kept.push_back(index);
    }
    kept.push_back(1);
    kept.push_back(0);
    for (std::size_t index = kBound; index-- > 2 + kExtra;)
    {
        kept.push_back(index);
    }
    requireEq(kept.size(), kBound, "the test expects exactly the bound's worth of cached identifiers");
    for (const std::size_t index : kept)
    {
        results = resolvesAsConfigured(index) && results;
    }
    requireEq(stats(), kBound + kExtra, "the most recently used identifiers, as many as the bound, are still cached");

    // The evicted identifiers, most recently used first: with a bound one
    // too large the first of them would still be cached, and probing it
    // first finds that hit before another probe's insert can evict it.
    for (std::size_t index = 2 + kExtra; index-- > 2;)
    {
        results = resolvesAsConfigured(index) && results;
    }
    requireEq(stats(), kBound + 2 * kExtra,
        "the least recently used identifiers were evicted, so the cache never held more than its bound");
    require(results, "cached and probed lookups both return the provider's result");
}

void testResolveExistenceCacheReclaimsAnExpiredEntryBeforeEvictingALiveOne()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto kept = existenceIdentifier("reclaim-kept.usd");
    const auto missing = existenceIdentifier("reclaim-missing.usd");
    const auto incoming = existenceIdentifier("reclaim-incoming.usd");
    state->setStatus(kept, StorageStatus::success());
    state->setStatus(incoming, StorageStatus::success());
    auto options = makeExistenceOptions(state);
    options.resolveExistenceCacheMaxEntries = 2;
    // Only the negative entry can expire during the test.
    options.resolveExistencePositiveTtl = std::chrono::hours(1);
    options.resolveExistenceNegativeTtl = std::chrono::milliseconds(1);
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "reclaiming existence storage creates");
    if (!storage.ok())
    {
        return;
    }

    require(storage.storage->resolveExistence(kept).status.ok(), "live entry is probed");
    requireEq(storage.storage->resolveExistence(missing).status.code, StorageErrorCode::NotFound,
        "missing entry is probed");
    // The cache is full, and its least recently used entry is the live one.
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(storage.storage->resolveExistence(incoming).status.ok(), "incoming entry is probed");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(3),
        "three distinct identifiers issue three provider stats");
    require(storage.storage->resolveExistence(kept).status.ok(), "live entry is still usable");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(3),
        "the expired entry made room, so the live least recently used entry was not evicted");
    requireEq(storage.storage->resolveExistence(missing).status.code, StorageErrorCode::NotFound,
        "expired entry is probed again");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(4),
        "the expired entry is not returned");
}

// Keeps the storage available for a later same-key probe. The trace counter is
// shared-owned so its callback remains valid after this helper returns.
std::vector<std::optional<ovstorage::usd_resolver::StorageErrorCode>> runCoalescedResolveExistence(
    const std::shared_ptr<ExistenceBridgeState>& state,
    const std::string& identifier,
    std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
    std::size_t threadCount = 8,
    bool cachePositiveResults = true)
{
    using namespace ovstorage::usd_resolver;

    require(threadCount > 1, "coalesced run needs an owner and at least one waiter");
    if (threadCount <= 1)
    {
        return {};
    }
    state->armBlockedStat();

    auto waitEvents = std::make_shared<std::atomic<std::size_t>>(0);
    auto options = makeExistenceOptions(state);
    if (!cachePositiveResults)
    {
        options.resolveExistencePositiveTtl = std::chrono::milliseconds(0);
    }
    options.traceSink = [waitEvents](const ResolverTraceEvent& event) {
        if (event.operation == "resolve_existence_cache.wait")
        {
            waitEvents->fetch_add(1, std::memory_order_relaxed);
        }
    };
    auto created = createResolverStorage(std::move(options));
    require(created.ok(), "coalesced existence storage creates");
    storage = std::move(created.storage);
    if (!storage)
    {
        return {};
    }

    std::atomic<std::size_t> ready{ 0 };
    std::atomic<std::size_t> finished{ 0 };
    std::atomic<bool> start{ false };
    std::vector<std::optional<StorageErrorCode>> results(threadCount);
    std::vector<std::thread> threads;
    threads.reserve(threadCount);
    for (std::size_t index = 0; index < threadCount; ++index)
    {
        threads.emplace_back([&, index]() {
            ready.fetch_add(1, std::memory_order_release);
            while (!start.load(std::memory_order_acquire))
            {
                std::this_thread::yield();
            }
            try
            {
                results[index] = storage->resolveExistence(identifier).status.code;
            }
            catch (...)
            {
                // nullopt distinguishes an exception from a returned BackendError.
            }
            disarmAllocationFailure();
            finished.fetch_add(1, std::memory_order_release);
        });
    }
    while (ready.load(std::memory_order_acquire) != threadCount)
    {
        std::this_thread::yield();
    }
    start.store(true, std::memory_order_release);
    require(state->waitForBlockedStat(std::chrono::seconds(2)),
        "one concurrent existence probe reaches the bridge");
    const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (waitEvents->load(std::memory_order_relaxed) < threadCount - 1 &&
        std::chrono::steady_clock::now() < waitDeadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const auto observedWaitEvents = waitEvents->load(std::memory_order_relaxed);
    state->releaseStat();
    const auto finishDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (finished.load(std::memory_order_acquire) != threadCount &&
        std::chrono::steady_clock::now() < finishDeadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    if (finished.load(std::memory_order_acquire) != threadCount)
    {
        require(false, "coalesced existence callers did not finish within 10 seconds");
        std::cerr.flush();
        // Joining an orphaned waiter would hang; destroying its thread would
        // terminate before the test diagnostic can be reported reliably.
        std::_Exit(EXIT_FAILURE);
    }
    for (auto& thread : threads)
    {
        thread.join();
    }

    requireEq(
        observedWaitEvents,
        threadCount - 1,
        "all concurrent followers wait on the single in-flight probe");
    return results;
}

void testResolveExistenceCoalescesConcurrentProbes()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto identifier = existenceIdentifier("concurrent.usd");
    state->setStatus(identifier, StorageStatus::success());
    std::shared_ptr<ResolverStorage> storage;
    const auto results = runCoalescedResolveExistence(state, identifier, storage);
    requireEq(
        state->statCalls.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "concurrent same-key probes issue one provider stat");
    for (const auto code : results)
    {
        require(code == StorageErrorCode::Success, "coalesced callers receive the provider result");
    }
}

void testResolveExistenceStorageIsolationAndWriteInvalidation()
{
    using namespace ovstorage::usd_resolver;

    const auto shared = existenceIdentifier("shared.usd");
    auto presentState = std::make_shared<ExistenceBridgeState>();
    auto missingState = std::make_shared<ExistenceBridgeState>();
    presentState->setStatus(shared, StorageStatus::success());
    auto presentStorage = createResolverStorage(makeExistenceOptions(presentState));
    auto missingStorage = createResolverStorage(makeExistenceOptions(missingState));
    require(presentStorage.storage->resolveExistence(shared).status.ok(),
        "first storage sees its configured object");
    requireEq(
        missingStorage.storage->resolveExistence(shared).status.code,
        StorageErrorCode::NotFound,
        "second storage independently sees the same identifier as missing");
    presentStorage.storage->resolveExistence(shared);
    missingStorage.storage->resolveExistence(shared);
    requireEq(presentState->statCalls.load(), static_cast<std::size_t>(1),
        "first storage has its own positive cache");
    requireEq(missingState->statCalls.load(), static_cast<std::size_t>(1),
        "second storage has its own negative cache");

    const auto created = existenceIdentifier("created.usd");
    requireEq(
        missingStorage.storage->resolveExistence(created).status.code,
        StorageErrorCode::NotFound,
        "new destination starts in the negative cache");
    StorageWriteRequest request;
    request.identifier = created + ":SDF_FORMAT_ARGS:target=default";
    request.bytes = bytes("created");
    require(missingStorage.storage->write(std::move(request)).status.ok(),
        "decorated create write succeeds");
    require(missingStorage.storage->resolveExistence(created).status.ok(),
        "successful decorated write invalidates the outer target's negative cache entry");
}

void testAmbiguousWriteOutcomeInvalidatesExistenceCache()
{
    using namespace ovstorage::usd_resolver;

    for (const auto code : { StorageErrorCode::Timeout, StorageErrorCode::BackendError })
    {
        const int failuresBefore = g_failures;
        const std::string testCase =
            "testAmbiguousWriteOutcomeInvalidatesExistenceCache: committed " + std::string(toString(code));
        std::cout << "RUN: " << testCase << '\n';
        const std::string label = std::string(toString(code)) + ": ";
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto identifier = existenceIdentifier("ambiguous-create.usd");
        std::vector<ResolverTraceEvent> traceEvents;
        auto options = makeExistenceOptions(state);
        options.resolveExistenceNegativeTtl = std::chrono::minutes(1);
        options.traceSink = [&traceEvents](const ResolverTraceEvent& event) {
            traceEvents.push_back(event);
        };
        auto storage = createResolverStorage(std::move(options));
        require(storage.ok(), label + "ambiguous-write storage creates");
        if (!storage.ok())
        {
            continue;
        }
        requireEq(storage.storage->resolveExistence(identifier).status.code,
            StorageErrorCode::NotFound, label + "destination starts in the negative cache");
        requireEq(state->statCalls.load(), static_cast<std::size_t>(1),
            label + "priming performs one provider stat");

        state->armWriteOutcome(StorageStatus::error(code, "committed write reported an error"), true);
        StorageWriteRequest request;
        request.identifier = identifier;
        request.bytes = bytes("committed");
        requireEq(storage.storage->write(request).status.code, code,
            label + "write preserves the bridge's ambiguous error");
        require(storage.storage->resolveExistence(identifier).status.ok(),
            label + "committed error invalidates the negative cache");
        requireEq(state->statCalls.load(), static_cast<std::size_t>(2),
            label + "post-write lookup performs exactly one fresh provider stat");
        require(std::any_of(traceEvents.begin(), traceEvents.end(),
                    [&](const ResolverTraceEvent& event) {
                        return event.operation == "resolve_existence_cache.invalidate" &&
                            event.identifier == identifier && event.status.code == code;
                    }),
            label + "invalidation trace identifies the written key and write error");
        if (g_failures == failuresBefore)
        {
            std::cout << "PASS: " << testCase << '\n';
        }
    }
}

void testDefiniteWriteRefusalKeepsExistenceCache()
{
    using namespace ovstorage::usd_resolver;

    for (const auto code : { StorageErrorCode::Conflict, StorageErrorCode::Unsupported,
             StorageErrorCode::InvalidArgument })
    {
        const int failuresBefore = g_failures;
        const std::string testCase =
            "testDefiniteWriteRefusalKeepsExistenceCache: " + std::string(toString(code));
        std::cout << "RUN: " << testCase << '\n';
        const std::string label = std::string(toString(code)) + ": ";
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto identifier = existenceIdentifier("refused-create.usd");
        std::vector<ResolverTraceEvent> traceEvents;
        auto options = makeExistenceOptions(state);
        options.resolveExistenceNegativeTtl = std::chrono::minutes(1);
        options.traceSink = [&traceEvents](const ResolverTraceEvent& event) {
            traceEvents.push_back(event);
        };
        auto storage = createResolverStorage(std::move(options));
        require(storage.ok(), label + "refused-write storage creates");
        if (!storage.ok())
        {
            continue;
        }
        requireEq(storage.storage->resolveExistence(identifier).status.code,
            StorageErrorCode::NotFound, label + "destination starts in the negative cache");
        requireEq(state->statCalls.load(), static_cast<std::size_t>(1),
            label + "priming performs one provider stat");

        state->armWriteOutcome(StorageStatus::error(code, "write refused before commit"), false);
        StorageWriteRequest request;
        request.identifier = identifier;
        request.bytes = bytes("refused");
        requireEq(storage.storage->write(request).status.code, code,
            label + "write preserves the bridge's refusal");
        requireEq(state->writeCalls.load(), static_cast<std::size_t>(1),
            label + "refusal comes from a single bridge write");
        requireEq(storage.storage->resolveExistence(identifier).status.code,
            StorageErrorCode::NotFound, label + "refusal preserves cached absence");
        requireEq(state->statCalls.load(), static_cast<std::size_t>(1),
            label + "refusal does not trigger another provider stat");
        require(std::none_of(traceEvents.begin(), traceEvents.end(),
                    [](const ResolverTraceEvent& event) {
                        return event.operation == "resolve_existence_cache.invalidate";
                    }),
            label + "refusal emits no invalidation trace");
        if (g_failures == failuresBefore)
        {
            std::cout << "PASS: " << testCase << '\n';
        }
    }
}

void testInFlightNegativeProbeCannotRepopulateAfterAmbiguousWrite()
{
    using namespace ovstorage::usd_resolver;

    for (const auto code : { StorageErrorCode::Timeout, StorageErrorCode::BackendError })
    {
        const int failuresBefore = g_failures;
        const std::string testCase =
            "testInFlightNegativeProbeCannotRepopulateAfterAmbiguousWrite: committed " + std::string(toString(code));
        std::cout << "RUN: " << testCase << '\n';
        const std::string label = std::string(toString(code)) + ": ";
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto identifier = existenceIdentifier("in-flight-ambiguous-create.usd");
        auto options = makeExistenceOptions(state);
        options.resolveExistenceNegativeTtl = std::chrono::minutes(1);
        auto storage = createResolverStorage(std::move(options));
        require(storage.ok(), label + "in-flight ambiguous-write storage creates");
        if (!storage.ok())
        {
            continue;
        }
        state->armBlockedStat();
        StorageErrorCode firstResult = StorageErrorCode::BackendError;
        std::thread probe([&]() {
            firstResult = storage.storage->resolveExistence(identifier).status.code;
        });
        const bool blocked = state->waitForBlockedStat(std::chrono::seconds(2));
        require(blocked, label + "original negative stat is in flight before the write");
        if (!blocked)
        {
            state->releaseStat();
            probe.join();
            continue;
        }

        state->armWriteOutcome(StorageStatus::error(code, "committed write reported an error"), true);
        StorageWriteRequest request;
        request.identifier = identifier;
        request.bytes = bytes("committed during stat");
        const auto writeResult = storage.storage->write(request);
        state->releaseStat();
        probe.join();

        requireEq(writeResult.status.code, code,
            label + "in-flight write preserves the bridge's ambiguous error");
        requireEq(firstResult, StorageErrorCode::NotFound,
            label + "already-running stat returns its captured old result");
        require(storage.storage->resolveExistence(identifier).status.ok(),
            label + "old negative probe cannot repopulate the cache after a committed error");
        requireEq(state->statCalls.load(), static_cast<std::size_t>(2),
            label + "post-write lookup performs a fresh provider stat");
        if (g_failures == failuresBefore)
        {
            std::cout << "PASS: " << testCase << '\n';
        }
    }
}

void testPostWriteResolveDoesNotJoinInvalidatedProbe()
{
    using namespace ovstorage::usd_resolver;

    for (const auto code : { StorageErrorCode::Success, StorageErrorCode::Timeout,
             StorageErrorCode::BackendError })
    {
        const int failuresBefore = g_failures;
        const std::string testCase =
            "testPostWriteResolveDoesNotJoinInvalidatedProbe: committed " + std::string(toString(code));
        std::cout << "RUN: " << testCase << '\n';
        const std::string label = std::string(toString(code)) + ": ";
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto identifier = existenceIdentifier("post-write-probe.usd");

        std::mutex traceMutex;
        std::condition_variable traceCondition;
        std::size_t waitEvents = 0;
        bool freshProbeEntered = false;
        bool releaseFreshProbe = false;
        bool freshProbeTimedOut = false;
        auto options = makeExistenceOptions(state);
        options.resolveExistencePositiveTtl = std::chrono::minutes(1);
        options.resolveExistenceNegativeTtl = std::chrono::minutes(1);
        options.traceSink = [&](const ResolverTraceEvent& event) {
            std::unique_lock<std::mutex> lock(traceMutex);
            if (event.operation == "resolve_existence_cache.wait")
            {
                ++waitEvents;
                traceCondition.notify_all();
            }
            else if (event.operation == "stat.end" && event.status.ok())
            {
                // Relies on stat.end in src/storage.cpp:172 preceding the
                // resolveExistence probe's inFlight erase at src/storage.cpp:321.
                // Keep the replacement probe pending while the old one
                // completes, so its removal from the map is observable.
                freshProbeEntered = true;
                traceCondition.notify_all();
                if (!traceCondition.wait_for(lock, std::chrono::seconds(5),
                        [&]() { return releaseFreshProbe; }))
                {
                    freshProbeTimedOut = true;
                }
            }
        };
        auto waitForTrace = [&](auto predicate) {
            std::unique_lock<std::mutex> lock(traceMutex);
            return traceCondition.wait_for(lock, std::chrono::seconds(2), predicate);
        };
        auto storage = createResolverStorage(std::move(options));
        require(storage.ok(), label + "post-write probe storage creates");
        if (!storage.ok())
        {
            continue;
        }

        state->armBlockedStat();
        StorageErrorCode oldResult = StorageErrorCode::BackendError;
        std::thread oldProbe([&]() {
            oldResult = storage.storage->resolveExistence(identifier).status.code;
        });
        const bool oldBlocked = state->waitForBlockedStat(std::chrono::seconds(2));
        require(oldBlocked, label + "old probe captures NotFound before the write");
        if (!oldBlocked)
        {
            state->releaseStat();
            oldProbe.join();
            continue;
        }

        StorageErrorCode oldWaiterResult = StorageErrorCode::BackendError;
        std::thread oldWaiter([&]() {
            oldWaiterResult = storage.storage->resolveExistence(identifier).status.code;
        });
        const bool oldWaiterAttached = waitForTrace([&]() { return waitEvents == 1; });
        require(oldWaiterAttached, label + "pre-write waiter joins the old probe");
        if (!oldWaiterAttached)
        {
            state->releaseStat();
            oldProbe.join();
            oldWaiter.join();
            continue;
        }

        auto writeStatus = code == StorageErrorCode::Success
            ? StorageStatus::success()
            : StorageStatus::error(code, "committed write reported an error");
        state->armWriteOutcome(std::move(writeStatus), true);
        StorageWriteRequest request;
        request.identifier = identifier;
        request.bytes = bytes("committed during old probe");
        requireEq(storage.storage->write(request).status.code, code,
            label + "write preserves its bridge outcome");

        StorageErrorCode freshResult = StorageErrorCode::BackendError;
        std::thread freshProbe([&]() {
            freshResult = storage.storage->resolveExistence(identifier).status.code;
        });
        const bool freshStarted = waitForTrace([&]() { return freshProbeEntered; });
        require(freshStarted, label + "post-write resolve starts a fresh stat before the old probe is released");

        state->releaseStat();
        oldProbe.join();
        oldWaiter.join();

        StorageErrorCode freshWaiterResult = StorageErrorCode::BackendError;
        std::thread freshWaiter([&]() {
            freshWaiterResult = storage.storage->resolveExistence(identifier).status.code;
        });
        const bool freshWaiterAttached = waitForTrace([&]() { return waitEvents >= 2; });
        require(freshWaiterAttached, label + "old completion leaves the replacement probe available for coalescing");
        {
            std::lock_guard<std::mutex> lock(traceMutex);
            releaseFreshProbe = true;
        }
        traceCondition.notify_all();
        freshProbe.join();
        freshWaiter.join();

        require(!freshProbeTimedOut, label + "replacement probe is explicitly released");
        requireEq(oldResult, StorageErrorCode::NotFound, label + "old probe returns its captured result");
        requireEq(oldWaiterResult, StorageErrorCode::NotFound, label + "pre-write waiter is still notified");
        requireEq(freshResult, StorageErrorCode::Success, label + "post-write resolve sees the committed object");
        requireEq(freshWaiterResult, StorageErrorCode::Success, label + "later waiter shares the fresh result");
        require(storage.storage->resolveExistence(identifier).status.ok(),
            label + "old probe cannot replace the fresh cached result");
        requireEq(state->statCalls.load(), static_cast<std::size_t>(2),
            label + "only the old and replacement probes reach storage");
        if (g_failures == failuresBefore)
        {
            std::cout << "PASS: " << testCase << '\n';
        }
    }
}

void testInFlightResolveResultCannotRepopulateAfterWrite()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto identifier = existenceIdentifier("in-flight-create.usd");
    state->armBlockedStat();
    auto storage = createResolverStorage(makeExistenceOptions(state));

    StorageErrorCode firstResult = StorageErrorCode::BackendError;
    std::thread probe([&]() {
        firstResult = storage.storage->resolveExistence(identifier).status.code;
    });
    require(state->waitForBlockedStat(std::chrono::seconds(2)),
        "in-flight invalidation test blocks the original stat");

    StorageWriteRequest request;
    request.identifier = identifier;
    request.bytes = bytes("created during stat");
    require(storage.storage->write(request).status.ok(),
        "write succeeds while the old stat is in flight");
    state->releaseStat();
    probe.join();
    requireEq(firstResult, StorageErrorCode::NotFound,
        "already-running stat may return its captured old result");
    require(storage.storage->resolveExistence(identifier).status.ok(),
        "old in-flight result was not inserted after the successful write");
    requireEq(
        state->statCalls.load(std::memory_order_relaxed),
        static_cast<std::size_t>(2),
        "post-write lookup performs a fresh provider stat");
}

void testResolveExistenceCompletesProbeWhenCacheInsertThrows()
{
    using namespace ovstorage::usd_resolver;

    if (!allocationFailureInjectionReachesCoreLibrary())
    {
        std::cout << "SKIP: cache-insert completion fault: allocation injection does not reach the core library\n";
        return;
    }

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto identifier = existenceIdentifier("cache-insert-fault.usd");
    state->setStatus(identifier, StorageStatus::success());
    state->armStatFault(ExistenceBridgeState::StatFault::LargeMetadata);
    const auto before = injectedAllocationFailureCount();
    constexpr std::size_t threadCount = 8;
    std::shared_ptr<ResolverStorage> storage;
    // The helper blocks stat until all followers have joined the same probe.
    const auto results = runCoalescedResolveExistence(state, identifier, storage, threadCount);

    requireEq(injectedAllocationFailureCount(), before + 1,
        "cache insertion consumes exactly one injected allocation failure");
    requireEq(results.size(), threadCount,
        "all cache-insert fault callers finish within the bounded wait");
    for (const auto code : results)
    {
        require(code == StorageErrorCode::Success,
            "cache-insert failure preserves success for every coalesced caller");
    }
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(1),
        "cache-insert fault callers share one provider stat");
    if (!storage)
    {
        return;
    }

    requireEq(storage->resolveExistence(identifier).status.code, StorageErrorCode::Success,
        "same-key resolve succeeds after cache-insert failure");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(2),
        "cache-insert failure leaves no cached result or in-flight probe for the next resolve");
}

void testResolveExistenceCacheInsertFailurePreservesExistingEntry()
{
    using namespace ovstorage::usd_resolver;

    if (!allocationFailureInjectionReachesCoreLibrary())
    {
        std::cout << "SKIP: cache preservation fault: allocation injection does not reach the core library\n";
        return;
    }

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto cached = existenceIdentifier("preserved-cache-entry.usd");
    const auto incoming = existenceIdentifier("failed-cache-entry.usd");
    state->setStatus(cached, StorageStatus::success());
    state->setStatus(incoming, StorageStatus::success());
    auto options = makeExistenceOptions(state);
    options.resolveExistenceCacheMaxEntries = 1;
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "cache preservation storage creates");
    if (!storage.ok())
    {
        return;
    }

    require(storage.storage->resolveExistence(cached).status.ok(), "initial probe fills the cache");
    state->armStatFault(ExistenceBridgeState::StatFault::LargeMetadata);
    const auto before = injectedAllocationFailureCount();
    require(storage.storage->resolveExistence(incoming).status.ok(),
        "failed cache insertion preserves the incoming probe result");
    requireEq(injectedAllocationFailureCount(), before + 1,
        "full-cache insertion consumes exactly one injected allocation failure");
    require(storage.storage->resolveExistence(cached).status.ok(),
        "existing cached entry remains usable after insertion fails");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(2),
        "failed insertion does not evict the existing cached entry");
    require(storage.storage->resolveExistence(incoming).status.ok(),
        "failed insertion can be retried successfully");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(3),
        "failed insertion leaves the incoming key uncached");
}

void testResolveExistenceCompletesProbeWhenCompletionThrowsBeforePublish()
{
    using namespace ovstorage::usd_resolver;

    if (!allocationFailureInjectionReachesCoreLibrary())
    {
        std::cout << "SKIP: pre-publish completion fault: allocation injection does not reach the core library\n";
        return;
    }

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto identifier = existenceIdentifier("pre-publish-fault.usd");
    state->setStatus(identifier, StorageStatus::success());
    state->armStatFault(ExistenceBridgeState::StatFault::ThrowLargeException);
    const auto before = injectedAllocationFailureCount();
    constexpr std::size_t threadCount = 8;
    std::shared_ptr<ResolverStorage> storage;
    const auto results = runCoalescedResolveExistence(state, identifier, storage, threadCount);

    requireEq(injectedAllocationFailureCount(), before + 1,
        "exception-to-status conversion consumes exactly one injected allocation failure");
    requireEq(results.size(), threadCount,
        "all pre-publish fault callers finish within the bounded wait");
    std::size_t returned = 0;
    std::size_t threw = 0;
    for (const auto code : results)
    {
        if (code)
        {
            ++returned;
            requireEq(*code, StorageErrorCode::BackendError,
                "pre-publish failure publishes BackendError to every returning caller");
        }
        else
        {
            ++threw;
        }
    }
    requireEq(threw, static_cast<std::size_t>(1),
        "exactly the probe owner propagates the pre-publish exception");
    requireEq(returned + threw, threadCount,
        "every pre-publish fault caller either returns or throws");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(1),
        "pre-publish fault callers share one provider stat");
    if (!storage)
    {
        return;
    }

    requireEq(storage->resolveExistence(identifier).status.code, StorageErrorCode::Success,
        "same-key resolve succeeds after pre-publish failure");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(2),
        "pre-publish failure unregisters the probe so the next resolve performs a fresh stat");
}

void testResolveExistenceNotifiesWaitersWhenOwnerCopyThrowsAfterPublish()
{
    using namespace ovstorage::usd_resolver;

    if (!allocationFailureInjectionReachesCoreLibrary())
    {
        std::cout << "SKIP: post-publish copy fault: allocation injection does not reach the core library\n";
        return;
    }

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto identifier = existenceIdentifier("post-publish-copy-fault.usd");
    state->setStatus(identifier, StorageStatus::success());
    state->armStatFault(ExistenceBridgeState::StatFault::LargeMetadata);
    const auto before = injectedAllocationFailureCount();
    constexpr std::size_t threadCount = 8;
    std::shared_ptr<ResolverStorage> storage;
    // Disable positive caching so the first large copy is the owner's return
    // value, after the real result is published and the probe is unregistered.
    const auto results = runCoalescedResolveExistence(state, identifier, storage, threadCount, false);

    requireEq(injectedAllocationFailureCount(), before + 1,
        "post-publish owner copy consumes exactly one injected allocation failure");
    requireEq(results.size(), threadCount,
        "all post-publish fault callers finish within the bounded wait");
    std::size_t returned = 0;
    std::size_t threw = 0;
    for (const auto code : results)
    {
        if (code)
        {
            ++returned;
            requireEq(*code, StorageErrorCode::Success,
                "waiters receive the published success when the owner's return copy fails");
        }
        else
        {
            ++threw;
        }
    }
    requireEq(threw, static_cast<std::size_t>(1),
        "exactly the probe owner propagates the post-publish copy exception");
    requireEq(returned, threadCount - 1,
        "all coalesced waiters return after the post-publish copy exception");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(1),
        "post-publish fault callers share one provider stat");
    if (!storage)
    {
        return;
    }

    requireEq(storage->resolveExistence(identifier).status.code, StorageErrorCode::Success,
        "same-key resolve succeeds after post-publish copy failure");
    requireEq(state->statCalls.load(std::memory_order_relaxed), static_cast<std::size_t>(2),
        "post-publish copy failure leaves no in-flight probe for the next resolve");
}

void testResolveExistenceUsesProviderOuterIdentifier()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto outer = existenceIdentifier("archive.usdz");
    state->setStatus(outer, StorageStatus::success());
    auto storage = createResolverStorage(makeExistenceOptions(state));
    const auto decorated = outer + "[scene/root.usd]:SDF_FORMAT_ARGS:target=default";
    require(storage.storage->resolveExistence(decorated).status.ok(),
        "decorated package identifier probes the outer object");
    std::lock_guard<std::mutex> lock(state->mutex);
    requireEq(state->statIdentifiers.back(), outer,
        "provider receives neither package inner path nor SDF arguments");
}

// Distinguish the bridge stats by their returned sizes: 1 for existence,
// 2 for metadata and 3 for a caller-supplied field mask.
struct StatKindCalls
{
    std::atomic<std::size_t> metadata{ 0 };
    std::atomic<std::size_t> existence{ 0 };

    // Holds the next existence stat in the bridge until released, or for five
    // seconds.
    void blockNextExistenceStat()
    {
        std::lock_guard<std::mutex> lock(mutex);
        blockNext = true;
        entered = false;
        released = false;
    }

    bool waitForBlockedExistenceStat(std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex);
        return condition.wait_for(lock, timeout, [this]() { return entered; });
    }

    void releaseExistenceStat()
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            released = true;
        }
        condition.notify_all();
    }

    // Makes the next existence stat fail with a Timeout instead of
    // answering.
    void failNextExistenceStat()
    {
        std::lock_guard<std::mutex> lock(mutex);
        failNext = true;
    }

    bool takeExistenceStatFailure()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return std::exchange(failNext, false);
    }

    void enterExistenceStat()
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (!blockNext)
        {
            return;
        }
        blockNext = false;
        entered = true;
        condition.notify_all();
        if (!condition.wait_for(lock, std::chrono::seconds(5), [this]() { return released; }))
        {
            timedOut = true;
        }
    }

    // Whether a held existence stat gave up waiting instead of being
    // released: the test that held it did not get as far as releasing it in
    // time.
    bool existenceStatTimedOut()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return timedOut;
    }

    std::mutex mutex;
    std::vector<ovstorage::usd_resolver::StorageStatFields> fieldMasks;
    std::condition_variable condition;
    bool blockNext = false;
    bool entered = false;
    bool released = false;
    bool timedOut = false;
    bool failNext = false;
};

class StatKindStorageBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    StatKindStorageBridge(std::shared_ptr<StatKindCalls> calls, std::string present)
        : m_calls(std::move(calls)), m_present(std::move(present))
    {
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canStat = true;
        return caps;
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view identifier) override
    {
        m_calls->metadata.fetch_add(1, std::memory_order_relaxed);
        return answer(identifier, 2);
    }

    ovstorage::usd_resolver::StorageStatResult statExistence(std::string_view identifier) override
    {
        m_calls->existence.fetch_add(1, std::memory_order_relaxed);
        m_calls->enterExistenceStat();
        if (m_calls->takeExistenceStatFailure())
        {
            return { ovstorage::usd_resolver::StorageStatus::error(
                         ovstorage::usd_resolver::StorageErrorCode::Timeout, "stat-kind test existence stat timed out"),
                std::nullopt };
        }
        return answer(identifier, 1);
    }

    ovstorage::usd_resolver::StorageStatResult statFields(
        std::string_view identifier, ovstorage::usd_resolver::StorageStatFields fields) override
    {
        std::lock_guard<std::mutex> lock(m_calls->mutex);
        m_calls->fieldMasks.push_back(fields);
        return answer(identifier, 3);
    }

    ovstorage::usd_resolver::StorageReadResult read(const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        return { unsupported(), {}, std::nullopt };
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view) override
    {
        return { unsupported(), {}, nullptr, std::nullopt };
    }

    ovstorage::usd_resolver::StorageWriteResult write(const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        return { unsupported(), std::nullopt };
    }

private:
    static ovstorage::usd_resolver::StorageStatus unsupported()
    {
        return ovstorage::usd_resolver::StorageStatus::error(
            ovstorage::usd_resolver::StorageErrorCode::Unsupported, "stat-kind test bridge only stats");
    }

    ovstorage::usd_resolver::StorageStatResult answer(std::string_view identifier, std::uint64_t size) const
    {
        if (identifier != m_present)
        {
            return { ovstorage::usd_resolver::StorageStatus::error(
                         ovstorage::usd_resolver::StorageErrorCode::NotFound, "stat-kind test object not found"),
                std::nullopt };
        }
        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = size;
        return { ovstorage::usd_resolver::StorageStatus::success(), metadata };
    }

    std::shared_ptr<StatKindCalls> m_calls;
    std::string m_present;
};

// Existence probes ask the bridge for existence only, with verification on
// and off, and `stat` stays the metadata stat (#422).
void testExistenceProbesUseTheBridgeExistenceStat()
{
    using namespace ovstorage::usd_resolver;

    const auto present = existenceIdentifier("dir/present.usd");
    const auto missing = existenceIdentifier("dir/OmniPBR.mdl");
    for (const bool verifies : { true, false })
    {
        const std::string mode = verifies ? "verifying storage: " : "non-verifying storage: ";
        auto calls = std::make_shared<StatKindCalls>();
        std::vector<ResolverTraceEvent> events;
        auto options = defaultResolverOptions();
        options.resolveVerifiesExistence = verifies;
        // Kit's setting: no missing answer is kept, so each one is a probe.
        options.resolveExistenceNegativeTtl = std::chrono::milliseconds(0);
        options.storageBridgeFactory = [calls, present]() {
            return std::make_unique<StatKindStorageBridge>(calls, present);
        };
        options.traceSink = [&events](const ResolverTraceEvent& event) {
            events.push_back(event);
        };
        auto storage = createResolverStorage(std::move(options));
        require(storage.ok(), mode + "stat-kind storage creates");

        const auto found = storage.storage->resolveExistence(present + ":SDF_FORMAT_ARGS:target=default");
        require(found.status.ok(), mode + "a present object probes as found");
        require(found.metadata.has_value() && found.metadata->size == static_cast<std::uint64_t>(1),
            mode + "the probe's result is the existence stat's");
        for (int i = 0; i < 3; ++i)
        {
            requireEq(storage.storage->resolveExistence(missing).status.code, StorageErrorCode::NotFound,
                mode + "a missing object probes as NotFound");
        }
        requireEq(calls->existence.load(), static_cast<std::size_t>(4),
            mode + "each uncached probe is one bridge existence stat");
        requireEq(calls->metadata.load(), static_cast<std::size_t>(0),
            mode + "an existence probe never asks the bridge for a metadata stat");
        requireEq(
            static_cast<std::size_t>(std::count_if(events.begin(), events.end(), [](const ResolverTraceEvent& event) {
                return event.operation == "stat.begin";
            })),
            static_cast<std::size_t>(4), mode + "each probe is still traced as a stat");

        const auto metadata = storage.storage->stat(present);
        require(metadata.status.ok() && metadata.metadata.has_value() &&
                metadata.metadata->size == static_cast<std::uint64_t>(2),
            mode + "stat answers from the bridge's metadata stat");
        requireEq(calls->metadata.load(), static_cast<std::size_t>(1), mode + "stat is one bridge metadata stat");
        requireEq(calls->existence.load(), static_cast<std::size_t>(4), mode + "stat is no bridge existence stat");
    }
}

// A cache scope keeps the two kinds of stat apart, with verification on and
// off (#415, #422). An existence question is an existence-only stat, so a
// listing-backed metadata cache in the host's stack can answer it. A
// metadata question is a full stat and is never answered from an
// existence-only result, cached or in flight, whose metadata may lack the
// fields asset info and timestamps read. The stat-kind bridge reports a size
// of 1 from its existence stat and 2 from its metadata stat.
void testScopeKeepsExistenceAndMetadataStatsApart()
{
    using namespace ovstorage::usd_resolver;

    const auto present = existenceIdentifier("scope-kind/present.usd");
    const auto sizeOf = [](const StorageStatResult& result) {
        return result.status.ok() && result.metadata.has_value() ? result.metadata->size : std::nullopt;
    };
    for (const bool verifies : { true, false })
    {
        const std::string mode = verifies ? "verifying storage: " : "non-verifying storage: ";
        auto calls = std::make_shared<StatKindCalls>();
        auto options = defaultResolverOptions();
        options.resolveVerifiesExistence = verifies;
        // Kit's setting: the storage keeps no missing answer, so only the
        // scope can.
        options.resolveExistenceNegativeTtl = std::chrono::milliseconds(0);
        options.resolveExistencePositiveTtl = std::chrono::minutes(10);
        options.storageBridgeFactory = [calls, present]() {
            return std::make_unique<StatKindStorageBridge>(calls, present);
        };
        auto created = createResolverStorage(std::move(options));
        require(created.ok() && static_cast<bool>(created.storage), mode + "stat-kind storage creates");
        if (!created.ok() || !created.storage)
        {
            continue;
        }
        auto& storage = *created.storage;

        // Existence questions: one existence-only stat per object, kept by
        // the scope whatever it found, and no metadata stat. The missing
        // names are the look-here-first probes of one directory.
        const auto scope = createStatScope();
        constexpr std::size_t kMissingNames = 5;
        for (int pass = 0; pass < 2; ++pass)
        {
            requireEq(sizeOf(storage.statInScope(*scope, present, ScopedStat::Existence)),
                std::optional<std::uint64_t>(1), mode + "an existence question is answered by the existence stat");
            for (std::size_t name = 0; name < kMissingNames; ++name)
            {
                requireEq(
                    storage
                        .statInScope(*scope,
                            existenceIdentifier("scope-kind/missing_" + std::to_string(name) + ".mdl"),
                            ScopedStat::Existence)
                        .status.code,
                    StorageErrorCode::NotFound, mode + "a missing name is NotFound");
            }
        }
        requireEq(calls->existence.load(), 1 + kMissingNames,
            mode + "each object costs one existence-only stat per scope, missing ones included");
        requireEq(calls->metadata.load(), std::size_t{ 0 }, mode + "existence questions make no metadata stat");

        // A metadata question is not answered from the scope's existence
        // result: it makes one full stat, which later calls share.
        for (int pass = 0; pass < 2; ++pass)
        {
            requireEq(sizeOf(storage.statInScope(*scope, present, ScopedStat::Metadata)),
                std::optional<std::uint64_t>(2),
                mode + "a metadata question is answered by the metadata stat, not the scope's existence result");
        }
        requireEq(calls->metadata.load(), std::size_t{ 1 }, mode + "one metadata stat per object per scope");
        requireEq(calls->existence.load(), 1 + kMissingNames, mode + "and no further existence stat");

        // A metadata result does answer an existence question: a full stat
        // says whether the object exists.
        const auto metadataFirst = createStatScope();
        requireEq(sizeOf(storage.statInScope(*metadataFirst, present, ScopedStat::Metadata)),
            std::optional<std::uint64_t>(2), mode + "a new scope makes its own metadata stat");
        bool answeredFromScope = false;
        requireEq(sizeOf(storage.statInScope(*metadataFirst, present, ScopedStat::Existence, &answeredFromScope)),
            std::optional<std::uint64_t>(2), mode + "the scope's metadata result answers an existence question");
        require(answeredFromScope, mode + "from the scope, with no stat");
        requireEq(calls->metadata.load(), std::size_t{ 2 }, mode + "the new scope made one metadata stat");
        requireEq(calls->existence.load(), 1 + kMissingNames, mode + "and no existence stat");

        // Resolve's check of a layer (`ExistenceThenMetadata`): with nothing
        // in the scope it makes the full stat, which the metadata calls that
        // follow share, so the layer costs one stat.
        const auto layerScope = createStatScope();
        const auto metadataBefore = calls->metadata.load();
        const auto existenceBefore = calls->existence.load();
        requireEq(sizeOf(storage.statInScope(*layerScope, present, ScopedStat::ExistenceThenMetadata)),
            std::optional<std::uint64_t>(2), mode + "a layer's existence check with nothing kept is the full stat");
        requireEq(sizeOf(storage.statInScope(*layerScope, present, ScopedStat::Metadata)),
            std::optional<std::uint64_t>(2), mode + "the metadata question that follows reads it");
        requireEq(calls->metadata.load() - metadataBefore, std::size_t{ 1 },
            mode + "the check and the metadata question share one full stat");
        requireEq(calls->existence.load(), existenceBefore, mode + "and make no existence stat");

        // When the scope already knows the object exists, as after a
        // search-root probe found it, the check takes that answer and stats
        // nothing; a metadata question still makes its own full stat.
        const auto probedScope = createStatScope();
        requireEq(sizeOf(storage.statInScope(*probedScope, present, ScopedStat::Existence)),
            std::optional<std::uint64_t>(1), mode + "a probe finds the object");
        const auto metadataAfterProbe = calls->metadata.load();
        const auto existenceAfterProbe = calls->existence.load();
        answeredFromScope = false;
        requireEq(
            sizeOf(storage.statInScope(*probedScope, present, ScopedStat::ExistenceThenMetadata, &answeredFromScope)),
            std::optional<std::uint64_t>(1), mode + "a layer's existence check takes the probe's answer");
        require(answeredFromScope && calls->metadata.load() == metadataAfterProbe &&
                calls->existence.load() == existenceAfterProbe,
            mode + "from the scope, with no stat of either kind");
        requireEq(sizeOf(storage.statInScope(*probedScope, present, ScopedStat::Metadata)),
            std::optional<std::uint64_t>(2), mode + "a metadata question after it still makes the full stat");

        // After an existence stat that failed without saying whether the
        // object exists, the check does not retry it: it makes the full
        // stat, the one the metadata question that follows needs, and that
        // question then costs nothing more.
        const auto failedProbeScope = createStatScope();
        calls->failNextExistenceStat();
        requireEq(storage.statInScope(*failedProbeScope, present, ScopedStat::Existence).status.code,
            StorageErrorCode::Timeout, mode + "an existence stat times out");
        const auto metadataAfterFailure = calls->metadata.load();
        const auto existenceAfterFailure = calls->existence.load();
        requireEq(sizeOf(storage.statInScope(*failedProbeScope, present, ScopedStat::ExistenceThenMetadata)),
            std::optional<std::uint64_t>(2),
            mode + "a layer's existence check after a failed existence stat is answered by the full stat");
        requireEq(calls->metadata.load() - metadataAfterFailure, std::size_t{ 1 }, mode + "it makes one full stat");
        requireEq(calls->existence.load(), existenceAfterFailure, mode + "and no further existence stat");
        requireEq(sizeOf(storage.statInScope(*failedProbeScope, present, ScopedStat::Metadata)),
            std::optional<std::uint64_t>(2), mode + "the metadata question that follows reads that full stat");
        require(calls->metadata.load() - metadataAfterFailure == 1 && calls->existence.load() == existenceAfterFailure,
            mode + "with no further stat of either kind");

        // An existence-only result another thread produced after the scope
        // began, as a prefetch worker's Resolve does, is not the scope's
        // metadata answer either, whether it is cached or still in flight.
        // The cached case needs a storage that keeps probes, and one nothing
        // has probed yet, so that the entry is made after the scope begins.
        if (verifies)
        {
            auto seededCalls = std::make_shared<StatKindCalls>();
            auto seededOptions = defaultResolverOptions();
            seededOptions.resolveVerifiesExistence = true;
            seededOptions.resolveExistencePositiveTtl = std::chrono::minutes(10);
            seededOptions.storageBridgeFactory = [seededCalls, present]() {
                return std::make_unique<StatKindStorageBridge>(seededCalls, present);
            };
            auto seeded = createResolverStorage(std::move(seededOptions));
            require(seeded.ok() && static_cast<bool>(seeded.storage), mode + "a fresh verifying storage creates");
            if (seeded.ok() && seeded.storage)
            {
                const auto cachedCase = createStatScope();
                // So the probe's start cannot tie with the scope's on a
                // coarse clock; a tie counts as older.
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                requireEq(sizeOf(seeded.storage->resolveExistence(present)), std::optional<std::uint64_t>(1),
                    mode + "an unscoped Resolve probes for existence only");
                requireEq(seededCalls->existence.load(), std::size_t{ 1 },
                    mode + "that probe is one existence stat, made after the scope began");
                requireEq(sizeOf(seeded.storage->statInScope(*cachedCase, present, ScopedStat::Existence)),
                    std::optional<std::uint64_t>(1),
                    mode + "the scope takes that cached probe for an existence question");
                requireEq(seededCalls->existence.load(), std::size_t{ 1 }, mode + "with no further existence stat");
                requireEq(sizeOf(seeded.storage->statInScope(*cachedCase, present, ScopedStat::Metadata)),
                    std::optional<std::uint64_t>(2),
                    mode + "a metadata question is not answered from a cached existence-only probe");
                requireEq(seededCalls->metadata.load(), std::size_t{ 1 }, mode + "it makes its own full stat");
                requireEq(seededCalls->existence.load(), std::size_t{ 1 }, mode + "and no existence stat");
            }
        }

        const auto inFlightCase = createStatScope();
        const auto racing = existenceIdentifier("scope-kind/racing.usd");
        calls->blockNextExistenceStat();
        auto probing = std::async(std::launch::async, [&storage, &racing]() { return storage.resolveExistence(racing); });
        require(calls->waitForBlockedExistenceStat(std::chrono::seconds(5)),
            mode + "an existence probe is in flight");
        // Returns while the probe is still held: it neither joins nor waits.
        requireEq(storage.statInScope(*inFlightCase, racing, ScopedStat::Metadata).status.code,
            StorageErrorCode::NotFound, mode + "a metadata question does not join an existence probe in flight");
        requireEq(calls->metadata.load(), std::size_t{ 6 }, mode + "it makes its own full stat meanwhile");
        calls->releaseExistenceStat();
        requireEq(probing.get().status.code, StorageErrorCode::NotFound, mode + "the probe ends with its own result");
        // Had the metadata question waited for the probe, the probe would
        // have given up after its five seconds instead of being released.
        require(!calls->existenceStatTimedOut(),
            mode + "the metadata question returned while the probe was held, which was then released");
    }
}

void testExplicitStorageMaterializesThroughFactoryAndTraces()
{
    using namespace ovstorage::usd_resolver;

    std::map<std::string, std::vector<std::uint8_t>> objects;
    objects["https://example.com/root.usd"] = bytes("#usda 1.0\n");

    std::vector<ResolverTraceEvent> events;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [objects]() {
        return std::make_unique<FakeStorageBridge>(objects);
    };
    options.traceSink = [&events](const ResolverTraceEvent& event) {
        events.push_back(event);
    };

    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "explicit storage creation succeeds");
    require(static_cast<bool>(storage.storage), "explicit storage handle is populated");

    std::filesystem::path materializedPath;
    {
        auto result = storage.storage->materialize("https://example.com/root.usd");
        require(result.ok(), "explicit storage materializes asset");
        require(result.asset.valid(), "explicit storage returns lease");
        materializedPath = result.asset.path();
        requireEq(readText(materializedPath), std::string("#usda 1.0\n"), "materialized bytes match source");

        // The lease owns the local file. While the
        // `MaterializedAsset` is alive, the path is readable; when it
        // drops, the bridge's deleter runs and the file goes away.
        require(std::filesystem::exists(materializedPath),
            "materialized file exists while the lease is held");
    }

    require(!std::filesystem::exists(materializedPath),
        "materialized file is removed after the lease drops");
    requireEq(events.size(), static_cast<std::size_t>(2), "storage emits begin and end trace events");
    if (events.size() == 2)
    {
        requireEq(events[0].operation, std::string("open_asset.begin"), "first trace operation");
        requireEq(events[1].operation, std::string("open_asset.end"), "second trace operation");
        require(events[1].status.ok(), "end trace records success");
    }

    storage.storage.reset();
}

void testTraceBoundaryRedactsIdentifiersAndProviderMessages()
{
    using namespace ovstorage::usd_resolver;

    const std::string identifier =
        "https://user:password@example.com/missing.usd"
        "?X-Amz-Signature=0123456789abcdef#private-fragment";
    const std::string providerMessage =
        "backend rejected " + identifier
        + " after redirect to custom://alice:secret@storage/path.usd?token=topsecret";

    std::vector<ResolverTraceEvent> events;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [providerMessage]() {
        return std::make_unique<FakeStorageBridge>(
            std::map<std::string, std::vector<std::uint8_t>>{},
            providerMessage);
    };
    options.traceSink = [&events](const ResolverTraceEvent& event) {
        events.push_back(event);
    };

    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "redaction storage creation succeeds");
    const auto result = storage.storage->materialize(identifier);
    requireEq(result.status.code, StorageErrorCode::NotFound,
        "redaction probe preserves provider status outside diagnostics");
    require(result.status.message.find("0123456789abcdef") != std::string::npos,
        "operation result retains the exact provider message");
    requireEq(events.size(), static_cast<std::size_t>(2),
        "redaction probe emits begin and end events");

    for (const auto& event : events)
    {
        const std::string serialized =
            event.identifier + "\n" + event.status.message + "\n" + event.message;
        require(serialized.find("user") == std::string::npos,
            "trace event removes URI userinfo");
        require(serialized.find("password") == std::string::npos,
            "trace event removes userinfo passwords");
        require(serialized.find("0123456789abcdef") == std::string::npos,
            "trace event removes signed query values");
        require(serialized.find("private-fragment") == std::string::npos,
            "trace event removes fragment values");
        require(serialized.find("topsecret") == std::string::npos,
            "trace event redacts provider-message URI query values");
    }
    require(events.front().identifier.find("https://example.com/missing.usd?<redacted>#<redacted>")
            != std::string::npos,
        "trace retains useful routing structure");
}

void testExplicitStoragesKeepIndependentBridgeState()
{
    using namespace ovstorage::usd_resolver;

    std::map<std::string, std::vector<std::uint8_t>> firstObjects;
    firstObjects["https://example.com/root.usd"] = bytes("first");
    auto firstOptions = defaultResolverOptions();
    firstOptions.storageBridgeFactory = [firstObjects]() {
        return std::make_unique<FakeStorageBridge>(firstObjects);
    };

    std::map<std::string, std::vector<std::uint8_t>> secondObjects;
    secondObjects["https://example.com/root.usd"] = bytes("second");
    auto secondOptions = defaultResolverOptions();
    secondOptions.storageBridgeFactory = [secondObjects]() {
        return std::make_unique<FakeStorageBridge>(secondObjects);
    };

    auto firstStorage = createResolverStorage(std::move(firstOptions));
    auto secondStorage = createResolverStorage(std::move(secondOptions));
    require(firstStorage.ok(), "first explicit storage creates successfully");
    require(secondStorage.ok(), "second explicit storage creates successfully");
    require(static_cast<bool>(firstStorage.storage), "first explicit storage handle is populated");
    require(static_cast<bool>(secondStorage.storage), "second explicit storage handle is populated");

    std::filesystem::path firstPath;
    std::filesystem::path secondPath;
    {
        auto first = firstStorage.storage->materialize("https://example.com/root.usd");
        auto second = secondStorage.storage->materialize("https://example.com/root.usd");
        require(first.ok(), "first explicit storage materializes asset");
        require(second.ok(), "second explicit storage materializes asset");
        firstPath = first.asset.path();
        secondPath = second.asset.path();
        requireEq(readText(firstPath), std::string("first"), "first explicit storage uses first bridge");
        requireEq(readText(secondPath), std::string("second"), "second explicit storage uses second bridge");
    }

    // Each storage's lease deleter unlinks its own temp file on lease
    // drop. The resolver owns no cache directory of its own — the
    // ovstorage runtime (or, here, the fake bridge) picks the on-disk
    // location and GCs it when the lease drops.
    require(!std::filesystem::exists(firstPath), "first storage lease dropped its local file");
    require(!std::filesystem::exists(secondPath), "second storage lease dropped its local file");

    firstStorage.storage.reset();
    secondStorage.storage.reset();
}

void testUnavailableStorageFailsClearly()
{
    using namespace ovstorage::usd_resolver;

    auto storage = createResolverStorage(defaultResolverOptions());
    require(storage.ok(), "unavailable storage still creates explicitly");
    require(static_cast<bool>(storage.storage), "unavailable storage handle is populated");

    auto result = storage.storage->materialize("https://example.com/root.usd");
    require(!result.ok(), "unavailable storage fails before ovstorage bridge is configured");
    requireEq(result.status.code, StorageErrorCode::Unavailable, "unavailable storage error code");
    require(!result.status.message.empty(), "unavailable storage reports unavailable reason");
}

void testWriteDelegatesToBridgeAndTraces()
{
    using namespace ovstorage::usd_resolver;

    FakeStorageBridge* bridge = nullptr;
    std::vector<ResolverTraceEvent> events;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [&bridge]() {
        auto value = std::make_unique<FakeStorageBridge>(
            std::map<std::string, std::vector<std::uint8_t>>{});
        bridge = value.get();
        return value;
    };
    options.traceSink = [&events](const ResolverTraceEvent& event) { events.push_back(event); };

    auto storage = createResolverStorage(std::move(options));
    require(storage.ok() && bridge != nullptr, "write storage creation succeeds");
    if (!storage.ok() || bridge == nullptr)
    {
        return;
    }

    StorageWriteRequest request;
    request.identifier = "https://example.com/root.usd";
    request.bytes = bytes("#usda 1.0\n");
    request.precondition = StorageWritePrecondition::overwrite();

    auto result = storage.storage->write(request);
    require(result.status.ok(), "write succeeds through fake bridge");
    require(result.metadata.has_value(), "write returns metadata");

    // Trace begin/end pair for the write.
    require(events.size() >= 2, "write emits at least begin/end trace events");
    requireEq(events.front().operation, std::string("write.begin"), "first write event is write.begin");
    requireEq(events.front().message, std::string("write message: none"),
        "absent write message traces as none");
    requireEq(events.back().operation, std::string("write.end"), "last write event is write.end");
    requireEq(events.back().identifier, std::string("https://example.com/root.usd"), "trace carries identifier");
    require(events.back().status.ok(), "write.end status reflects success");

    events.clear();
    request.message = std::string();
    require(storage.storage->write(request).status.ok(), "empty write message succeeds");
    require(!events.empty(), "empty write message emits traces");
    requireEq(events.front().message, std::string("write message: none"),
        "empty write message traces as none");

    events.clear();
    // Include multibyte UTF-8 to distinguish byte length from character count.
    request.message = "private checkpoint \xc3\xa9";
    require(storage.storage->write(request).status.ok(), "non-empty write message succeeds");
    requireEq(bridge->lastWriteMessage(), request.message,
        "valid checkpoint text reaches the bridge unchanged");
    require(!events.empty(), "non-empty write message emits traces");
    requireEq(events.front().message, std::string("write message: 21 bytes"),
        "non-empty write message traces only its byte length");
    for (const auto& event : events)
    {
        require(event.operation.find("private checkpoint") == std::string::npos &&
                event.message.find("private checkpoint") == std::string::npos &&
                event.status.message.find("private checkpoint") == std::string::npos &&
                event.identifier.find("private checkpoint") == std::string::npos,
            "write traces never expose checkpoint text");
    }

    const std::vector<std::string> invalidMessages = {
        std::string("private checkpoint") + '\0' + "hidden",
        "private checkpoint \xe9"
    };
    for (const auto& message : invalidMessages)
    {
        events.clear();
        request.message = message;
        require(storage.storage->write(request).status.ok(),
            "invalid checkpoint text does not fail the write");
        requireEq(bridge->lastWriteMessage(), request.message,
            "trace validation preserves the request for host-provided bridges");
        require(events.size() >= 2, "invalid checkpoint text emits write begin/end traces");
        if (!events.empty())
        {
            requireEq(events.front().operation, std::string("write.begin"),
                "invalid checkpoint text is described by write.begin");
            requireEq(events.front().message, std::string("write message: invalid text"),
                "malformed checkpoint text is distinguished from valid text");
        }
        for (const auto& event : events)
        {
            require(event.operation.find("private checkpoint") == std::string::npos &&
                    event.message.find("private checkpoint") == std::string::npos &&
                    event.status.message.find("private checkpoint") == std::string::npos &&
                    event.identifier.find("private checkpoint") == std::string::npos,
                "write traces never expose malformed checkpoint text");
        }
    }
}

void testWriteCanonicalizesProviderTargetAndRejectsPackages()
{
    using namespace ovstorage::usd_resolver;

    FakeStorageBridge* bridge = nullptr;
    std::vector<ResolverTraceEvent> events;
    auto options = defaultResolverOptions();
    const std::string scheme = options.remoteUriSchemes.front();
    options.storageBridgeFactory = [&bridge]() {
        auto value = std::make_unique<FakeStorageBridge>(
            std::map<std::string, std::vector<std::uint8_t>>{});
        bridge = value.get();
        return value;
    };
    options.traceSink = [&events](const ResolverTraceEvent& event) {
        events.push_back(event);
    };

    auto storage = createResolverStorage(std::move(options));
    require(storage.ok() && bridge != nullptr,
        "canonical-write storage and capturing bridge are created");
    if (!storage.ok() || bridge == nullptr)
    {
        return;
    }

    const std::string target = scheme + "://example.com/root.usd";
    StorageWriteRequest decorated;
    decorated.identifier =
        upperCase(scheme) +
        "://EXAMPLE.COM/scene/../root.usd:SDF_FORMAT_ARGS:target=default";
    decorated.bytes = bytes("canonical");
    require(storage.storage->write(std::move(decorated)).status.ok(),
        "SDF-decorated whole-object write succeeds");
    requireEq(bridge->lastWriteIdentifier(), target,
        "bridge receives normalized provider target without SDF arguments");
    requireEq(bridge->writeCount(), 1,
        "canonical whole-object write reaches the bridge exactly once");
    require(events.size() >= 2, "canonical write emits begin/end traces");
    if (events.size() >= 2)
    {
        requireEq(events[events.size() - 2].identifier, target,
            "write.begin traces the canonical provider target");
        requireEq(events.back().identifier, target,
            "write.end traces the canonical provider target");
    }

    StorageWriteRequest packageInner;
    packageInner.identifier =
        target + "[scene/root.usd]:SDF_FORMAT_ARGS:target=default";
    packageInner.bytes = bytes("must not be written");
    const auto rejected = storage.storage->write(std::move(packageInner));
    requireEq(rejected.status.code, StorageErrorCode::Unsupported,
        "package-inner whole-object write is rejected");
    require(rejected.status.message.find("package-inner") != std::string::npos,
        "package-inner rejection is diagnostic");
    requireEq(bridge->writeCount(), 1,
        "package-inner rejection stops before the bridge");
    requireEq(bridge->lastWriteIdentifier(), target,
        "package-inner rejection does not replace the last bridge target");
}

void testSuccessfulWriteObservesFreshBytesOnNextMaterialize()
{
    // The resolver no longer owns a local cache to invalidate.
    // Read-your-writes still works because every materialize call
    // re-asks the bridge, and the ovstorage runtime (or, here, the
    // fake bridge) is the single source of truth for the identifier's
    // current bytes.
    using namespace ovstorage::usd_resolver;

    std::map<std::string, std::vector<std::uint8_t>> seed;
    seed["https://example.com/root.usd"] = bytes("pre-write");

    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [seed]() {
        return std::make_unique<FakeStorageBridge>(seed);
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "write-fresh-bytes storage creation succeeds");

    {
        auto first = storage.storage->materialize("https://example.com/root.usd");
        require(first.ok(), "first materialize returns pre-write bytes");
        requireEq(readText(first.asset.path()), std::string("pre-write"), "first materialize returns pre-write bytes");
    }

    StorageWriteRequest request;
    request.identifier = "https://example.com/root.usd";
    request.bytes = bytes("post-write");
    request.precondition = StorageWritePrecondition::overwrite();
    auto writeResult = storage.storage->write(request);
    require(writeResult.status.ok(), "write succeeds");

    // Second materialize hits the bridge again — no resolver-owned
    // cache to serve stale bytes — and the bridge's now-mutated map
    // returns the post-write payload.
    auto second = storage.storage->materialize("https://example.com/root.usd");
    require(second.ok(), "second materialize succeeds after write");
    requireEq(readText(second.asset.path()), std::string("post-write"), "second materialize returns post-write bytes");
}

void testFailedWritePreservesPreWriteBytes()
{
    // The resolver no longer owns a local cache. After a failed write
    // the storage backend is unchanged, so the next materialize
    // returns the pre-write bytes — not because a cache entry was
    // preserved, but because the fake bridge's map still holds them.
    using namespace ovstorage::usd_resolver;

    std::map<std::string, std::vector<std::uint8_t>> seed;
    seed["https://example.com/root.usd"] = bytes("pre-write");

    FakeStorageBridge* bridgePtr = nullptr;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [seed, &bridgePtr]() {
        auto bridge = std::make_unique<FakeStorageBridge>(seed);
        bridgePtr = bridge.get();
        return bridge;
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "preserve-on-failure storage creation succeeds");
    require(bridgePtr != nullptr, "factory ran and populated bridge pointer");

    {
        auto first = storage.storage->materialize("https://example.com/root.usd");
        require(first.ok(), "first materialize returns pre-write bytes");
        requireEq(readText(first.asset.path()), std::string("pre-write"),
            "first materialize returns pre-write bytes");
    }

    bridgePtr->queueWriteFailure(StorageStatus::error(
        StorageErrorCode::PermissionDenied, "simulated write failure"));

    StorageWriteRequest request;
    request.identifier = "https://example.com/root.usd";
    request.bytes = bytes("would-have-been-post-write");
    request.precondition = StorageWritePrecondition::overwrite();
    auto writeResult = storage.storage->write(request);
    require(!writeResult.status.ok(), "write reports failure");
    requireEq(bridgePtr->writeCount(), 0,
        "failed write did not mutate the bridge's object map");

    auto second = storage.storage->materialize("https://example.com/root.usd");
    require(second.ok(), "materialize after failed write still succeeds");
    requireEq(readText(second.asset.path()), std::string("pre-write"),
        "materialize after failed write returns pre-write bytes");
}

void testMatchEtagPropagatesBridgeUnsupported()
{
    // Contract test: when a user-supplied bridge cannot enforce the
    // MatchEtag precondition, the storage must propagate the
    // bridge's `Unsupported` status verbatim rather than silently
    // downgrading to LWW. The concrete ovstorage bridge does enforce
    // MatchEtag (ovstorage `WriteOptions::if_match_etag`); this
    // exercises the storage path for any bridge/backend that cannot.
    using namespace ovstorage::usd_resolver;

    auto options = defaultResolverOptions();
    options.storageBridgeFactory = []() {
        return std::make_unique<FakeStorageBridge>(std::map<std::string, std::vector<std::uint8_t>>{});
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "matchetag storage creation succeeds");

    StorageWriteRequest request;
    request.identifier = "https://example.com/root.usd";
    request.bytes = bytes("payload");
    request.precondition = StorageWritePrecondition::matchEtag("some-etag");

    auto result = storage.storage->write(request);
    require(!result.status.ok(), "MatchEtag write returns error");
    requireEq(result.status.code, StorageErrorCode::Unsupported,
        "storage propagates the bridge's Unsupported status");
}

// Fake bridge that returns malformed materialization success or an error
// carrying a lease. Successful materialization requires both a non-empty path
// and a non-null lease; every returned lease must be counted until destroyed.
class MalformedMaterializeBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    enum class Shape
    {
        EmptyLocalPath,
        NullLease,
        ErrorWithLease,
    };

    explicit MalformedMaterializeBridge(Shape shape)
        : m_shape(shape)
    {
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canMaterialize = true;
        return caps;
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "not used in this test"),
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageReadResult read(
        const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "not used in this test"),
            {},
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(
        std::string_view) override
    {
        ovstorage::usd_resolver::StorageMaterializeResult result;
        result.status = ovstorage::usd_resolver::StorageStatus::success();
        if (m_shape == Shape::EmptyLocalPath)
        {
            // Bridge claims success but forgot to populate localPath.
            result.localPath.clear();
            result.lease = std::make_unique<FakeLocalLease>(nullptr);
        }
        else if (m_shape == Shape::NullLease)
        {
            // Bridge claims success but forgot to populate the lease.
            result.localPath = "/tmp/does-not-matter";
            result.lease.reset();
        }
        else
        {
            result.status = ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unavailable,
                "materialization failed after acquiring a lease");
            result.localPath = "/tmp/does-not-matter";
            result.lease = std::make_unique<FakeLocalLease>(nullptr);
        }
        return result;
    }

    ovstorage::usd_resolver::StorageWriteResult write(
        const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "not used in this test"),
            std::nullopt
        };
    }

private:
    Shape m_shape;
};

void testMaterializeRejectsSuccessWithEmptyPath()
{
    // Invariant: a bridge that returns `status.ok()` MUST hand back a
    // non-empty local path. If it doesn't, the storage converts the
    // result to BackendError rather than emitting a successful
    // MaterializationResult with an invalid asset.
    using namespace ovstorage::usd_resolver;

    std::vector<ResolverTraceEvent> events;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = []() {
        return std::make_unique<MalformedMaterializeBridge>(
            MalformedMaterializeBridge::Shape::EmptyLocalPath);
    };
    options.traceSink = [&events](const ResolverTraceEvent& event) {
        events.push_back(event);
    };

    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "malformed-empty-path storage creation succeeds");

    auto result = storage.storage->materialize("https://example.com/root.usd");
    require(!result.ok(),
        "materialize does not report ok() when the bridge returns success + empty path");
    requireEq(result.status.code, StorageErrorCode::BackendError,
        "storage converts success + empty path to BackendError");
    require(!result.asset.valid(),
        "materialize leaves the asset invalid when the bridge returned no path");
    require(!result.status.message.empty(),
        "storage reports the contract violation in the status message");

    requireEq(events.size(), static_cast<std::size_t>(2),
        "storage emits begin and end trace events even on contract violation");
    if (events.size() == 2)
    {
        require(!events[1].status.ok(),
            "open_asset.end trace carries the corrected error status");
        requireEq(events[1].status.code, StorageErrorCode::BackendError,
            "open_asset.end trace records the corrected BackendError code");
    }
}

void testMaterializeRejectsSuccessWithNullLease()
{
    // Invariant: a bridge that returns `status.ok()` MUST hand back a
    // non-null `LocalLeaseHandle`. If it doesn't, the storage converts
    // the result to BackendError so callers cannot silently observe a
    // valid path with no lease keeping it alive.
    using namespace ovstorage::usd_resolver;

    std::vector<ResolverTraceEvent> events;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = []() {
        return std::make_unique<MalformedMaterializeBridge>(
            MalformedMaterializeBridge::Shape::NullLease);
    };
    options.traceSink = [&events](const ResolverTraceEvent& event) {
        events.push_back(event);
    };

    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "malformed-null-lease storage creation succeeds");

    auto result = storage.storage->materialize("https://example.com/root.usd");
    require(!result.ok(),
        "materialize does not report ok() when the bridge returns success + null lease");
    requireEq(result.status.code, StorageErrorCode::BackendError,
        "storage converts success + null lease to BackendError");
    require(!result.asset.valid(),
        "materialize leaves the asset invalid when the bridge returned no lease");
    require(!result.status.message.empty(),
        "storage reports the contract violation in the status message");

    requireEq(events.size(), static_cast<std::size_t>(2),
        "storage emits begin and end trace events even on contract violation");
    if (events.size() == 2)
    {
        require(!events[1].status.ok(),
            "open_asset.end trace carries the corrected error status");
        requireEq(events[1].status.code, StorageErrorCode::BackendError,
            "open_asset.end trace records the corrected BackendError code");
    }
}

void testCanWriteRouteDefaultsToGlobalCapability()
{
    // The default StorageBridge::canWriteRoute implementation falls back
    // to capabilities().canWrite — bridges that don't distinguish per-
    // route (like the fake bridge used by unit tests) continue to work
    // without changes.
    using namespace ovstorage::usd_resolver;

    auto options = defaultResolverOptions();
    options.storageBridgeFactory = []() {
        return std::make_unique<FakeStorageBridge>(std::map<std::string, std::vector<std::uint8_t>>{});
    };
    auto storage = createResolverStorage(std::move(options));

    // Fake bridge here does not advertise write; canWriteRoute returns
    // false regardless of scheme.
    require(!storage.storage->canWriteRoute("https://example.com/foo.usd"),
        "canWriteRoute returns false when the bridge advertises no write");
    require(!storage.storage->canWriteRoute("s3://bucket/foo.usd"),
        "canWriteRoute returns false for s3 when the bridge advertises no write");
}

void testCheckWriteAccessDefaultsToUnreported()
{
    using namespace ovstorage::usd_resolver;

    auto options = defaultResolverOptions();
    const auto identifier = options.remoteUriSchemes.front() + "://example.com/scene.usd";
    options.storageBridgeFactory = []() {
        return std::make_unique<FakeStorageBridge>(std::map<std::string, std::vector<std::uint8_t>>{});
    };
    ResolverStorage storage(std::move(options));
    for (const auto& target : { identifier, std::string("file:///scene.usd") })
    {
        const auto result = storage.checkWriteAccess(target);
        requireEq(result.outcome, StorageWriteAccessOutcome::Unreported,
            "bridge without an access override preserves the Unreported default");
        require(result.status.ok(), "Unreported access is not an error");
    }
}

void testCheckWriteAccessForwardsOutcomesAndTraces()
{
    using namespace ovstorage::usd_resolver;

    const std::string parent = "file:///parent/";
    const std::string target = parent + "scene.usd";
    const std::vector<StorageWriteAccessResult> results{
        StorageWriteAccessResult::allowed(),
        StorageWriteAccessResult::denied(parent, "parent is read-only"),
        StorageWriteAccessResult::unreported(),
        StorageWriteAccessResult::error(StorageStatus::error(StorageErrorCode::Timeout, "probe timed out")),
        StorageWriteAccessResult::error(StorageStatus::error(StorageErrorCode::NotFound, "target missing")),
        StorageWriteAccessResult::denied(
            "https://user:password@example.com/parent/?token=secret",
            "denied by https://user:password@example.com/?token=secret")
    };
    for (const auto& expected : results)
    {
        auto calls = std::make_shared<BridgeCallCounts>();
        auto options = defaultResolverOptions();
        options.storageBridgeFactory = [calls, expected]() {
            return std::make_unique<CountingStorageBridge>(calls, expected);
        };
        std::vector<ResolverTraceEvent> events;
        options.traceSink = [&](const ResolverTraceEvent& event) { events.push_back(event); };
        ResolverStorage storage(std::move(options));
        for (std::size_t probe = 1; probe <= 2; ++probe)
        {
            events.clear();
            const auto result = storage.checkWriteAccess(target + ":SDF_FORMAT_ARGS:target=default");
            requireEq(result.outcome, expected.outcome, "storage preserves the bridge access outcome");
            requireEq(result.status.code, expected.status.code, "storage preserves the access status");
            requireEq(result.status.message, expected.status.message, "storage preserves the backend error");
            requireEq(result.address, expected.address, "storage preserves the exact denying address");
            requireEq(result.reason, expected.reason, "storage preserves the exact denial reason");
            requireEq(calls->checkWriteAccess.load(), probe, "each access query probes once without caching");
            requireEq(calls->lastCheckWriteAccess(), target, "non-claimed file target reaches the bridge");
            requireEq(events.size(), std::size_t{ 2 }, "access probe emits one begin/end pair");
            if (events.size() == 2)
            {
                requireEq(events[0].operation, std::string("write_access.begin"), "access probe traces begin");
                requireEq(events[1].operation, std::string("write_access.end"), "access probe traces end");
                require(events[0].status.ok(), "access begin has success status");
                requireEq(events[0].identifier, target, "access begin traces canonical target");
                requireEq(events[1].identifier, target, "access end traces canonical target");
                requireEq(events[1].status.code, expected.status.code, "access trace preserves error status");
                requireEq(events[1].status.message, expected.status.message, "access trace preserves backend error");
                std::string message(toString(expected.outcome));
                if (expected.outcome == StorageWriteAccessOutcome::Denied)
                {
                    message += "; denied at " + expected.address + ": " + expected.reason;
                }
                requireEq(events[1].message, redactDiagnosticMessage(message),
                    "access end traces outcome and redacted denial details");
                require(events[1].message.find("password") == std::string::npos &&
                    events[1].message.find("secret") == std::string::npos,
                    "denial trace hides credentials in address and backend reason");
            }
        }
        requireEq(calls->stat.load(), std::size_t{ 0 }, "storage access query does not add stat probes");
        requireEq(calls->write.load(), std::size_t{ 0 }, "storage access query never writes");
    }
}

void testRangeReadModeDefaultsToGlobalCapability()
{
    using namespace ovstorage::usd_resolver;

    for (const bool canReadRange : { false, true })
    {
        auto options = defaultResolverOptions();
        const auto identifier = options.remoteUriSchemes.front() + "://example.com/scene.usd";
        options.storageBridgeFactory = [canReadRange]() {
            return std::make_unique<FakeStorageBridge>(
                std::map<std::string, std::vector<std::uint8_t>>{},
                "fake object not found", canReadRange);
        };
        auto storage = createResolverStorage(std::move(options));
        require(storage.ok() && static_cast<bool>(storage.storage),
            "range capability storage is created");
        if (!storage.ok() || !storage.storage)
        {
            continue;
        }
        requireEq(storage.storage->rangeReadModeForRoute(identifier),
            canReadRange ? StorageRangeReadMode::Native : StorageRangeReadMode::Unavailable,
            "storage preserves the bridge's default aggregate range capability fallback");
    }
}

void testRangeReadModeForwardsExactIdentifierAndGatesDisabledSchemes()
{
    using namespace ovstorage::usd_resolver;

    auto options = defaultResolverOptions();
    const auto schemes = options.remoteUriSchemes;
    options.remoteUriSchemes = { schemes.front() };
    auto calls = std::make_shared<BridgeCallCounts>();
    options.storageBridgeFactory = [calls]() {
        return std::make_unique<CountingStorageBridge>(calls);
    };
    std::vector<ResolverTraceEvent> events;
    options.traceSink = [&events](const ResolverTraceEvent& event) {
        events.push_back(event);
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok() && static_cast<bool>(storage.storage),
        "range query storage is created");
    if (!storage.ok() || !storage.storage)
    {
        return;
    }
    events.clear();

    if (schemes.size() > 1)
    {
        requireEq(storage.storage->rangeReadModeForRoute(
            upperCase(schemes[1]) + "://example.com/disabled.usd"),
            StorageRangeReadMode::Unavailable,
            "disabled scheme has no range-read mode");
        requireEq(calls->rangeReadModeForRoute.load(), std::size_t{ 0 },
            "disabled scheme makes zero bridge range queries");
    }

    require(!storage.storage->storageCapabilities().canReadRange,
        "counting bridge aggregate does not advertise range reads");
    const std::vector<std::string> identifiers{
        upperCase(schemes.front()) +
            "://EXAMPLE.COM/nested/../scene.usdz[inner.usd]:SDF_FORMAT_ARGS:target=default",
        "file:///scene.usd",
        "local/scene.usd"
    };
    std::size_t expectedCalls = 0;
    for (const auto& identifier : identifiers)
    {
        requireEq(storage.storage->rangeReadModeForRoute(identifier),
            StorageRangeReadMode::Synthesized,
            "storage returns the per-route answer independently of the aggregate");
        requireEq(calls->rangeReadModeForRoute.load(), ++expectedCalls,
            "each allowed query calls the bridge exactly once");
        requireEq(calls->lastRangeReadIdentifier, identifier,
            "range query preserves the exact identifier without write-target normalization");
    }
    require(events.empty(), "range capability queries emit no trace events");
}

// A scheme outside the fixed core remote list, such as a storage-service root's.
std::string unadvertisedScheme()
{
    for (const std::string scheme : { "omniverse", "ovs-unadvertised" })
    {
        if (!ovstorage::usd_resolver::isRemoteIdentifier(scheme + "://example.com/scene.usd"))
        {
            return scheme;
        }
    }
    return {};
}

// Routes identifiers under address prefixes that can change after the storage
// is created, as a storage-service root appears after connect.
class LiveRoutesStorageBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    struct Routes
    {
        std::mutex mutex;
        std::vector<std::string> roots;
        // Set: every listing fails with it.
        std::optional<ovstorage::usd_resolver::StorageStatus> listingFailure;
        std::size_t listings = 0;
    };

    explicit LiveRoutesStorageBridge(std::shared_ptr<Routes> routes)
        : m_routes(std::move(routes))
    {
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canRead = true;
        return caps;
    }

    bool routesIdentifier(std::string_view identifier) const override
    {
        std::lock_guard<std::mutex> lock(m_routes->mutex);
        return std::any_of(m_routes->roots.begin(), m_routes->roots.end(), [identifier](const std::string& root) {
            return identifier.substr(0, root.size()) == root;
        });
    }

    ovstorage::usd_resolver::StorageAddressRootsResult listAddressRoots() const override
    {
        std::lock_guard<std::mutex> lock(m_routes->mutex);
        ++m_routes->listings;
        if (m_routes->listingFailure)
        {
            return { *m_routes->listingFailure, {} };
        }
        return { ovstorage::usd_resolver::StorageStatus::success(), m_routes->roots };
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view) override
    {
        return { unavailable(), std::nullopt };
    }

    ovstorage::usd_resolver::StorageReadResult read(const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        ovstorage::usd_resolver::StorageReadResult result;
        result.status = unavailable();
        return result;
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view) override
    {
        ovstorage::usd_resolver::StorageMaterializeResult result;
        result.status = unavailable();
        return result;
    }

    ovstorage::usd_resolver::StorageWriteResult write(const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        ovstorage::usd_resolver::StorageWriteResult result;
        result.status = unavailable();
        return result;
    }

private:
    static ovstorage::usd_resolver::StorageStatus unavailable()
    {
        return ovstorage::usd_resolver::StorageStatus::error(
            ovstorage::usd_resolver::StorageErrorCode::Unavailable, "live-routes bridge serves no data");
    }

    std::shared_ptr<Routes> m_routes;
};

void testRoutesIdentifierDefaultsToGlobalCapability()
{
    using namespace ovstorage::usd_resolver;

    auto options = defaultResolverOptions();
    const auto identifier = options.remoteUriSchemes.front() + "://example.com/scene.usd";
    options.storageBridgeFactory = []() {
        return std::make_unique<FakeStorageBridge>(std::map<std::string, std::vector<std::uint8_t>>{});
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok() && static_cast<bool>(storage.storage), "route-ownership storage is created");
    if (storage.ok() && storage.storage)
    {
        require(storage.storage->routesIdentifier(identifier),
            "a readable bridge without per-route metadata routes an enabled remote identifier");
        require(!storage.storage->routesIdentifier("local/scene.usd"), "a local path is never routed");
        require(!storage.storage->routesIdentifier("file:///scene.usd"),
            "a bridge without per-route metadata routes no file: URL");
        const std::string unadvertised = unadvertisedScheme();
        require(!unadvertised.empty() &&
                !storage.storage->routesIdentifier(unadvertised + "://example.com/scene.usd"),
            "a bridge without per-route metadata routes only core remote schemes");
    }

    // The default options carry the unavailable bridge: the scheme is
    // enabled, but nothing routes it.
    auto unavailable = createResolverStorage(defaultResolverOptions());
    require(unavailable.ok() && static_cast<bool>(unavailable.storage), "unavailable-bridge storage is created");
    if (unavailable.ok() && unavailable.storage)
    {
        require(unavailable.storage->supportsRemoteIdentifier(identifier),
            "the unavailable-bridge storage enables the scheme");
        require(!unavailable.storage->routesIdentifier(identifier),
            "an enabled scheme with no route is not routed");
    }
}

void testRoutesIdentifierAsksTheBridgeForTheProviderObject()
{
    using namespace ovstorage::usd_resolver;

    auto options = defaultResolverOptions();
    const auto schemes = options.remoteUriSchemes;
    options.remoteUriSchemes = { schemes.front() };
    auto calls = std::make_shared<BridgeCallCounts>();
    options.storageBridgeFactory = [calls]() {
        return std::make_unique<CountingStorageBridge>(calls);
    };
    std::vector<ResolverTraceEvent> events;
    options.traceSink = [&events](const ResolverTraceEvent& event) {
        events.push_back(event);
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok() && static_cast<bool>(storage.storage), "route-ownership query storage is created");
    if (!storage.ok() || !storage.storage)
    {
        return;
    }
    events.clear();

    if (schemes.size() > 1)
    {
        require(!storage.storage->routesIdentifier(schemes[1] + "://example.com/disabled.usd"),
            "a disabled scheme is not routed");
    }
    require(!storage.storage->routesIdentifier("local/scene.usd"), "a local path is not routed");
    // A drive letter is a local form on every platform, never a scheme.
    require(!storage.storage->routesIdentifier("C:/scene.usd") && !storage.storage->routesIdentifier("c:\\scene.usd"),
        "a drive-letter path is not routed");
    require(!storage.storage->routesIdentifier("scene.usd:SDF_FORMAT_ARGS:target=default"),
        "SDF arguments do not make a relative path look like a scheme");
    requireEq(calls->routesIdentifier.load(), std::size_t{ 0 },
        "disabled schemes, local paths, drive letters and SDF arguments make zero bridge route queries");

    const std::string object = schemes.front() + "://example.com/scene.usdz";
    require(storage.storage->routesIdentifier(object + "[inner.usd]:SDF_FORMAT_ARGS:target=default"),
        "an identifier the bridge routes is routed");
    requireEq(calls->routesIdentifier.load(), std::size_t{ 1 }, "an enabled scheme asks the bridge once");
    requireEq(calls->lastRoutesIdentifier, object,
        "the route query names the provider object, without package member or SDF arguments");
    require(!storage.storage->routesIdentifier(schemes.front() + "://unrouted.example/scene.usd"),
        "an identifier no route claims is not routed");

    // The live route alone decides a non-core remote scheme, `file:`, and
    // an ambiguous `name:` with no `//`.
    const std::string unadvertised = unadvertisedScheme();
    require(!unadvertised.empty(), "a non-core scheme is available for this test");
    for (const std::string& identifier :
         { unadvertised + "://example.com/scene.usd", std::string("file:///scene.usd"), std::string("name:scene.usd") })
    {
        const std::size_t before = calls->routesIdentifier.load();
        require(storage.storage->routesIdentifier(identifier), "`" + identifier + "` is routed when the bridge routes it");
        requireEq(calls->routesIdentifier.load(), before + 1, "`" + identifier + "` asks the bridge once");
        requireEq(calls->lastRoutesIdentifier, identifier, "the route query names `" + identifier + "` exactly");
    }
    require(!storage.storage->routesIdentifier(unadvertised + "://unrouted.example/scene.usd"),
        "a non-core scheme with no matching route is not routed");
    require(events.empty(), "route-ownership queries emit no trace events");
}

void testRoutesIdentifierFollowsLiveRoutes()
{
    using namespace ovstorage::usd_resolver;

    const std::string scheme = unadvertisedScheme();
    require(!scheme.empty(), "a non-core scheme is available for this test");
    auto routes = std::make_shared<LiveRoutesStorageBridge::Routes>();
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [routes]() { return std::make_unique<LiveRoutesStorageBridge>(routes); };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok() && static_cast<bool>(storage.storage), "live-routes storage is created");
    if (!storage.ok() || !storage.storage)
    {
        return;
    }

    const std::string root = scheme + "://late.example/";
    const std::string identifier = root + "scene.usd";
    require(!storage.storage->routesIdentifier(identifier), "before its root exists, an identifier is not routed");
    {
        std::lock_guard<std::mutex> lock(routes->mutex);
        routes->roots.push_back(root);
    }
    require(storage.storage->routesIdentifier(identifier),
        "a root added after the storage was created routes at once");
    {
        std::lock_guard<std::mutex> lock(routes->mutex);
        routes->roots.clear();
    }
    require(!storage.storage->routesIdentifier(identifier), "a removed root no longer routes");
}

void testRefreshAddressRootsReportsRootChanges()
{
    using namespace ovstorage::usd_resolver;

    const std::string scheme = unadvertisedScheme();
    require(!scheme.empty(), "a non-core scheme is available for this test");
    const std::string first = scheme + "://first.example/";
    const std::string late = scheme + "://late.example/";
    auto routes = std::make_shared<LiveRoutesStorageBridge::Routes>();
    routes->roots = { first };
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [routes]() { return std::make_unique<LiveRoutesStorageBridge>(routes); };
    std::vector<ResolverTraceEvent> events;
    options.traceSink = [&events](const ResolverTraceEvent& event) {
        events.push_back(event);
    };
    auto created = createResolverStorage(std::move(options));
    require(created.ok() && static_cast<bool>(created.storage), "address-roots storage is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;
    const auto setRoots = [&routes](std::vector<std::string> roots) {
        std::lock_guard<std::mutex> lock(routes->mutex);
        routes->roots = std::move(roots);
    };
    require(events.empty(), "creating the storage lists its roots without a trace event");

    auto result = storage.refreshAddressRoots();
    require(result.status.ok() && !result.changed && result.added.empty() && result.removed.empty(),
        "with nothing changed since the storage was created, a refresh reports no change");
    require(result.comparedWithPrevious && !result.notified,
        "a refresh after a successful creation listing compared with it, and sends nothing itself");

    // A host's `{status, changed, added, removed}` initializer still compiles:
    // the flags added later are declared after the vectors.
    const AddressRootsRefreshResult initialized{ StorageStatus::success(), true, { first }, { late } };
    require(initialized.changed && initialized.added == std::vector<std::string>{ first } &&
            initialized.removed == std::vector<std::string>{ late } && !initialized.comparedWithPrevious &&
            !initialized.coversAskedAddress && !initialized.notified,
        "a four-field initializer fills the original fields and leaves the flags false");

    setRoots({ first, late });
    result = storage.refreshAddressRoots();
    require(result.status.ok() && result.changed, "a root added after the storage was created is a change");
    requireEq(result.added, std::vector<std::string>{ late }, "the added root is reported");
    require(result.removed.empty(), "no root is reported removed when one is added");
    result = storage.refreshAddressRoots();
    require(result.status.ok() && !result.changed, "the same change is reported once");

    // A rotation: the connection is replaced by one serving the same roots,
    // which may be listed in another order.
    setRoots({ late, first, late });
    result = storage.refreshAddressRoots();
    require(result.status.ok() && !result.changed && result.added.empty() && result.removed.empty(),
        "the same roots in another order, or listed twice, are no change");

    setRoots({ late });
    result = storage.refreshAddressRoots();
    require(result.status.ok() && result.changed, "a removed root is a change");
    requireEq(result.removed, std::vector<std::string>{ first }, "the removed root is reported");
    require(result.added.empty(), "no root is reported added when one is removed");

    requireEq(events.size(), std::size_t{ 5 }, "every refresh emits one trace event");
    require(std::all_of(events.begin(), events.end(),
                [](const ResolverTraceEvent& event) { return event.operation == "address_roots.refresh"; }),
        "refreshes trace as address_roots.refresh");
    require(!events.empty() && events.back().message == "0 root(s) added, 1 removed" &&
            events.front().message == "address roots unchanged",
        "the trace message counts the change");

    // A listing error reports no change and forgets the previous listing, so
    // the next successful refresh reports every root, even unchanged ones.
    {
        std::lock_guard<std::mutex> lock(routes->mutex);
        routes->listingFailure = StorageStatus::error(StorageErrorCode::Timeout, "listing timed out");
    }
    result = storage.refreshAddressRoots();
    require(result.status.code == StorageErrorCode::Timeout && !result.changed && result.added.empty(),
        "a listing error is returned with no change");
    require(!result.comparedWithPrevious, "a listing error compared with nothing");
    {
        std::lock_guard<std::mutex> lock(routes->mutex);
        routes->listingFailure.reset();
    }
    result = storage.refreshAddressRoots();
    require(result.status.ok() && result.changed, "after a listing error, the next listing is a change");
    requireEq(result.added, std::vector<std::string>{ late }, "after a listing error, every root is reported added");
    require(!result.comparedWithPrevious,
        "after a listing error, the listing was compared with nothing, so `removed` is incomplete");
    result = storage.refreshAddressRoots();
    require(result.status.ok() && !result.changed, "after that, an unchanged listing is no change again");
    require(result.comparedWithPrevious, "after that, the listing is compared with the previous one again");

    storage.close();
    std::size_t listings = 0;
    {
        std::lock_guard<std::mutex> lock(routes->mutex);
        listings = routes->listings;
    }
    result = storage.refreshAddressRoots();
    require(result.status.code == StorageErrorCode::Unavailable && !result.changed,
        "a closed storage reports Unavailable and no change");
    {
        std::lock_guard<std::mutex> lock(routes->mutex);
        requireEq(routes->listings, listings, "a closed storage does not ask the bridge");
    }
}

void testRefreshAddressRootsBaselineAndUnsupportedBridges()
{
    using namespace ovstorage::usd_resolver;

    // A storage whose first listing failed has nothing to compare with: its
    // first successful refresh reports every root as added.
    const std::string scheme = unadvertisedScheme();
    auto routes = std::make_shared<LiveRoutesStorageBridge::Routes>();
    routes->roots = { scheme + "://first.example/" };
    routes->listingFailure = StorageStatus::error(StorageErrorCode::BackendError, "discovery failed");
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [routes]() { return std::make_unique<LiveRoutesStorageBridge>(routes); };
    auto created = createResolverStorage(std::move(options));
    require(created.ok() && static_cast<bool>(created.storage), "a storage whose first listing fails is created");
    if (created.ok() && created.storage)
    {
        {
            std::lock_guard<std::mutex> lock(routes->mutex);
            routes->listingFailure.reset();
        }
        const auto result = created.storage->refreshAddressRoots();
        require(result.status.ok() && result.changed &&
                result.added == std::vector<std::string>{ scheme + "://first.example/" },
            "after a failed first listing, the first refresh reports every root as added");
    }

    // A bridge without per-route metadata reports no roots: the base default.
    auto fake = defaultResolverOptions();
    fake.storageBridgeFactory = []() {
        return std::make_unique<FakeStorageBridge>(std::map<std::string, std::vector<std::uint8_t>>{});
    };
    auto fakeStorage = createResolverStorage(std::move(fake));
    require(fakeStorage.ok() && static_cast<bool>(fakeStorage.storage), "a bridge without root metadata is adopted");
    if (fakeStorage.ok() && fakeStorage.storage)
    {
        const auto result = fakeStorage.storage->refreshAddressRoots();
        require(result.status.code == StorageErrorCode::Unsupported && !result.changed,
            "a bridge that reports no roots answers Unsupported with no change");
    }
    auto unavailable = createResolverStorage(defaultResolverOptions());
    require(unavailable.ok() && unavailable.storage &&
            unavailable.storage->refreshAddressRoots().status.code == StorageErrorCode::Unsupported,
        "the unavailable bridge reports no roots");
}

// #409: a change covers an asked address when an added or removed root
// covers an address the storage handed its bridge, a lookup no route claimed
// included, in the routed form (no SDF arguments, a package's outer asset).
void testRefreshAddressRootsReportsAskedAddressCoverage()
{
    using namespace ovstorage::usd_resolver;

    const std::string scheme = unadvertisedScheme();
    require(!scheme.empty(), "a non-core scheme is available for this test");
    const std::string first = scheme + "://first.example/";
    const std::string late = scheme + "://late.example/";
    const std::string unrelated = scheme + "://unrelated.example/";
    const std::string packages = scheme + "://packages.example/";
    auto routes = std::make_shared<LiveRoutesStorageBridge::Routes>();
    routes->roots = { first };
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [routes]() { return std::make_unique<LiveRoutesStorageBridge>(routes); };
    auto created = createResolverStorage(std::move(options));
    require(created.ok() && static_cast<bool>(created.storage), "the asked-address storage is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;
    const auto setRoots = [&routes](std::vector<std::string> roots) {
        std::lock_guard<std::mutex> lock(routes->mutex);
        routes->roots = std::move(roots);
    };

    // Asked: one address under a live root, one no root claims yet (a lookup
    // before sign-in), and a package member with SDF arguments.
    require(!storage.routesIdentifier(late + "scene.usd"), "before its root exists, the identifier is not routed");
    storage.stat(first + "a.usd");
    storage.routesIdentifier(packages + "set.usdz[inner.usda]:SDF_FORMAT_ARGS:target=x");

    // A root that covers nothing asked: a change, but none worth a resync.
    setRoots({ first, unrelated });
    auto result = storage.refreshAddressRoots();
    require(result.status.ok() && result.changed && result.comparedWithPrevious && !result.coversAskedAddress,
        "an added root that covers no asked address does not cover one");
    require(!result.notified, "the storage itself never notifies");

    // The root of the lookup that found nothing.
    setRoots({ first, unrelated, late });
    result = storage.refreshAddressRoots();
    require(result.changed && result.coversAskedAddress,
        "an added root covering an address no route claimed when it was asked covers it");

    // A removed root covering a stat'ed address.
    setRoots({ unrelated, late });
    result = storage.refreshAddressRoots();
    require(result.changed && result.coversAskedAddress && result.removed == std::vector<std::string>{ first },
        "a removed root covering an asked address covers it");

    // The package's outer asset, without the SDF arguments, was recorded.
    setRoots({ unrelated, late, packages + "set.usdz" });
    result = storage.refreshAddressRoots();
    require(result.changed && result.coversAskedAddress, "a root equal to a package's outer asset covers it");
    setRoots({ unrelated, late });
    storage.refreshAddressRoots();
    setRoots({ unrelated, late, packages + "set.usdz[" });
    result = storage.refreshAddressRoots();
    require(result.changed && !result.coversAskedAddress,
        "a package member's inner path is not part of the recorded address");

    // Removing an unrelated root covers nothing either.
    setRoots({ late });
    result = storage.refreshAddressRoots();
    require(result.changed && !result.coversAskedAddress, "a removed root that covers nothing asked does not");

    // A scheme fallback root (`scheme:///`) covers an asked address with a
    // host, added or removed: ovstorage routes any authority on the scheme
    // through it when nothing else does.
    storage.routesIdentifier(scheme + "://elsewhere.example/x.usd");
    setRoots({ late, scheme + ":///" });
    result = storage.refreshAddressRoots();
    require(result.changed && result.coversAskedAddress, "an added scheme fallback root covers an asked address with a host");
    setRoots({ late });
    result = storage.refreshAddressRoots();
    require(result.changed && result.coversAskedAddress && result.removed == std::vector<std::string>{ scheme + ":///" },
        "a removed scheme fallback root covers an asked address with a host");

    // Past the limit, the record cannot tell, so every change covers one.
    auto manyRoutes = std::make_shared<LiveRoutesStorageBridge::Routes>();
    auto manyOptions = defaultResolverOptions();
    manyOptions.storageBridgeFactory = [manyRoutes]() {
        return std::make_unique<LiveRoutesStorageBridge>(manyRoutes);
    };
    auto many = createResolverStorage(std::move(manyOptions));
    require(many.ok() && static_cast<bool>(many.storage), "the overflow storage is created");
    if (many.ok() && many.storage)
    {
        for (std::size_t i = 0; i < ResolverStorage::kMaxAskedAddresses; ++i)
        {
            many.storage->routesIdentifier(late + std::to_string(i) + ".usd");
        }
        {
            std::lock_guard<std::mutex> lock(manyRoutes->mutex);
            manyRoutes->roots = { unrelated };
        }
        require(many.storage->refreshAddressRoots().coversAskedAddress == false,
            "at the limit the record still answers exactly");
        many.storage->routesIdentifier(late + "one-more.usd");
        {
            std::lock_guard<std::mutex> lock(manyRoutes->mutex);
            manyRoutes->roots = { unrelated, scheme + "://elsewhere.example/" };
        }
        const auto overflowed = many.storage->refreshAddressRoots();
        require(overflowed.changed && overflowed.coversAskedAddress,
            "past the limit every change covers an asked address");
    }

    // close() drops the record; a closed storage reports no change.
    storage.close();
    require(!storage.refreshAddressRoots().coversAskedAddress, "a closed storage covers nothing");

    // Cover is decided as ovstorage's router decides containment (#409):
    // scheme and host without case, userinfo and port ignored, the path
    // decoded and normalized and compared by whole segments. Queries are
    // ignored and the host of a file: URL too, so any doubt covers.
    struct CoverCase
    {
        std::string root;
        std::string address;
        bool covers;
    };
    const std::string s = scheme;
    std::vector<CoverCase> cases{
        { s + "://srv/", s + "://srv/a/b.usd", true },
        { s + "://srv/a", s + "://srv/a/x.usd", true },
        { s + "://srv/a", s + "://srv/ab/x.usd", false },
        { s + "://srv/a/", s + "://srv/a", true },
        { s + "://srv", s + "://srv/x.usd", true },
        { s + "://SRV/", s + "://srv/x.usd", true },
        { s + "://srv/", s + "://user@SRV:3009/x.usd", true },
        { s + "://srv/r/", s + "://srv/r?versionId=1", true },
        { s + "://srv/r/", s + "://srv/r/../q/x.usd", false },
        { s + "://srv/a/b/", s + "://srv/a//b/./x.usd", true },
        { s + "://srv/a%20b/", s + "://srv/a b/x.usd", true },
        { s + "://srv/Dir/", s + "://srv/dir/x.usd", true },
        { s + "://srv/", s + "://other/x.usd", false },
        { s + "://srv/", "file:///srv/x.usd", false },
        { "file:///", "file:///anything/x.usd", true },
        { "file:///C:/", "file:///c:/x.usd", true },
        { "file:///C:/data/", "file:///C:/data2/x.usd", false },
        { "file:///tmp/", "file://localhost/tmp/x.usd", true },
        { "file:///tmp/", "file:///tmp%2Fx.usd", true },
        // ovstorage's scheme fallback roots answer any authority on their
        // scheme that nothing else routes; the listing carries no marker, so
        // every root of that shape covers its whole scheme.
        { s + ":///", s + "://elsewhere/x.usd", true },
        { s + "://anonymous-fallback.invalid/", s + "://elsewhere/x.usd", true },
        { s + ":///", "file:///elsewhere/x.usd", false },
        { s + ":///a/", s + "://elsewhere/a/x.usd", false },
        // A special scheme's authority follows any run of slashes and
        // backslashes, as the URL parser reads it (`wss` stands for `http(s)`,
        // which a build may not enable).
        { "wss://assets.example/", "wss:/assets.example/scene.usd", true },
        { "wss://assets.example/", "wss:assets.example/scene.usd", true },
        { "wss://assets.example/", "wss:\\\\assets.example\\scene.usd", true },
        { "wss://assets.example/a/", "wss:/assets.example/b/scene.usd", false },
        { "wss://other.example/", "wss:/assets.example/scene.usd", false },
        // A percent-encoded host is decoded; one that cannot be put in the
        // router's form (an escape left over, non-ASCII) covers any root on
        // its scheme.
        { s + "://assets.example/", s + "://assets%2Eexample/x.usd", true },
        { "wss://assets.example/", "wss://assets%2eexample/x.usd", true },
        { s + "://xn--caf-dma.example/", s + "://caf\xC3\xA9.example/x.usd", true },
        { s + "://srv/", s + "://bad%zzhost/x.usd", true },
        // A special scheme's IPv4 host is compared as the URL parser writes
        // it; one it would refuse, an IPv6 address, or a host IDNA may map
        // is not compared. Another scheme's host is opaque to the parser.
        { "wss://127.0.0.1/", "wss://127.1/asset.usd", true },
        { "wss://127.0.0.1/", "wss://0x7f.1/asset.usd", true },
        { "wss://127.0.0.1/", "wss://0X7F.0.0.1/asset.usd", true },
        { "wss://127.0.0.1/", "wss://2130706433/asset.usd", true },
        { "wss://127.0.0.1/", "wss://0177.0.0.1/asset.usd", true },
        { "wss://127.0.0.1/", "wss://127.0.0.1./asset.usd", true },
        { "wss://127.0.0.2/", "wss://127.1/asset.usd", false },
        { "wss://10.0.0.1/", "wss://08.1/asset.usd", true },
        { "wss://10.0.0.1/", "wss://1.2.3.4.5/asset.usd", true },
        { "wss://10.0.0.1/", "wss://[::1]/asset.usd", true },
        { "wss://srv.example/", "wss://srv_x.example/asset.usd", true },
        { "wss://srv.example/", "wss://other.example/asset.usd", false },
        { s + "://127.0.0.1/", s + "://127.1/asset.usd", false },
    };
    // The spelling from review, where this build enables `https` (an
    // `az`-only build does not, so the storage never asks about it).
    if (storage.supportsRemoteIdentifier("https://assets.example/scene.usd"))
    {
        cases.push_back({ "https://assets.example/", "https:/assets.example/scene.usd", true });
        cases.push_back({ "https://assets.example/", "https://assets%2Eexample/scene.usd", true });
        cases.push_back({ "https://127.0.0.1/", "https://127.1/asset.usd", true });
    }
    for (const CoverCase& cover : cases)
    {
        auto caseRoutes = std::make_shared<LiveRoutesStorageBridge::Routes>();
        auto caseOptions = defaultResolverOptions();
        caseOptions.storageBridgeFactory = [caseRoutes]() {
            return std::make_unique<LiveRoutesStorageBridge>(caseRoutes);
        };
        auto caseStorage = createResolverStorage(std::move(caseOptions));
        if (!caseStorage.ok() || !caseStorage.storage)
        {
            require(false, "a cover-case storage is created");
            continue;
        }
        caseStorage.storage->routesIdentifier(cover.address);
        {
            std::lock_guard<std::mutex> lock(caseRoutes->mutex);
            caseRoutes->roots = { cover.root };
        }
        const auto covered = caseStorage.storage->refreshAddressRoots();
        require(covered.changed && covered.coversAskedAddress == cover.covers,
            "root `" + cover.root + "` " + (cover.covers ? "covers" : "does not cover") + " asked `" +
                cover.address + "`");
    }
}

// Recording runs on every bridge call, from any thread, while a host may be
// refreshing: concurrent recording and refreshes must not race (the
// ThreadSanitizer leg runs this), and every address recorded before a
// refresh is seen by it.
void testAskedAddressesRecordConcurrently()
{
    using namespace ovstorage::usd_resolver;

    const std::string scheme = unadvertisedScheme();
    const std::string shared = scheme + "://shared.example/";
    const std::string toggled = scheme + "://toggled.example/";
    auto routes = std::make_shared<LiveRoutesStorageBridge::Routes>();
    routes->roots = { shared };
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [routes]() { return std::make_unique<LiveRoutesStorageBridge>(routes); };
    auto created = createResolverStorage(std::move(options));
    require(created.ok() && static_cast<bool>(created.storage), "the concurrent-recording storage is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;
    // Each thread runs its whole loop, so what it records does not depend on
    // how the scheduler interleaves it with the refreshes below.
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
    {
        threads.emplace_back([&storage, &shared, t]() {
            for (int i = 0; i < 4000; ++i)
            {
                // Repeats of a few addresses and a stream of new ones.
                storage.routesIdentifier(shared + "common/" + std::to_string(i % 16) + ".usd");
                storage.routesIdentifier(shared + "thread" + std::to_string(t) + "/" + std::to_string(i) + ".usd");
            }
        });
    }
    for (int i = 0; i < 40; ++i)
    {
        {
            std::lock_guard<std::mutex> lock(routes->mutex);
            routes->roots = (i % 2 == 0) ? std::vector<std::string>{ shared, toggled } : std::vector<std::string>{ shared };
        }
        const auto result = storage.refreshAddressRoots();
        require(result.status.ok() && result.changed && !result.coversAskedAddress,
            "a root toggled while others record covers nothing asked");
    }
    for (auto& thread : threads)
    {
        thread.join();
    }
    {
        std::lock_guard<std::mutex> lock(routes->mutex);
        routes->roots = { shared, shared + "common/" };
    }
    require(storage.refreshAddressRoots().coversAskedAddress,
        "an address recorded from another thread is seen by the next refresh");
}

void testRefreshAddressRootsDropsExistenceCacheOnlyOnChange()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto present = existenceIdentifier("present.usd");
    const auto absent = existenceIdentifier("absent.usd");
    state->setStatus(present, StorageStatus::success());
    state->setRoots({ existenceIdentifier("") });
    auto created = createResolverStorage(makeExistenceOptions(state));
    require(created.ok() && static_cast<bool>(created.storage), "existence storage with roots is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;
    require(storage.resolveExistence(present).status.ok(), "the present object is cached as present");
    requireEq(storage.resolveExistence(absent).status.code, StorageErrorCode::NotFound,
        "the absent object is cached as absent");
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "each object is probed once");

    require(!storage.refreshAddressRoots().changed, "an unchanged root set is no change");
    storage.resolveExistence(present);
    storage.resolveExistence(absent);
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "an unchanged root set keeps the existence cache");

    state->setRoots({ existenceIdentifier(""), "omniverse://late.example/" });
    require(storage.refreshAddressRoots().changed, "an added root is a change");
    storage.resolveExistence(present);
    storage.resolveExistence(absent);
    requireEq(state->statCalls.load(), std::size_t{ 4 },
        "a root change drops both positive and negative existence entries");

    // A probe in flight across the change cannot repopulate the cache with
    // its pre-change result.
    const auto probed = existenceIdentifier("probed.usd");
    state->armBlockedStat();
    auto inFlight = std::async(std::launch::async, [&storage, &probed]() { return storage.resolveExistence(probed); });
    require(state->waitForBlockedStat(std::chrono::seconds(5)), "the in-flight probe reached the bridge");
    state->setRoots({ existenceIdentifier("") });
    require(storage.refreshAddressRoots().changed, "a removed root is a change");
    state->setStatus(probed, StorageStatus::success());
    state->releaseStat();
    requireEq(inFlight.get().status.code, StorageErrorCode::NotFound, "the in-flight probe keeps its own result");
    require(storage.resolveExistence(probed).status.ok(),
        "after a root change, a probe that was in flight does not repopulate the cache");
}

// Counts trace events by operation, from any thread.
struct TraceCounts
{
    ovstorage::usd_resolver::ResolverTraceSink sink()
    {
        return [this](const ovstorage::usd_resolver::ResolverTraceEvent& event) {
            std::lock_guard<std::mutex> lock(mutex);
            ++operations[event.operation];
        };
    }

    std::size_t count(const std::string& operation)
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto found = operations.find(operation);
        return found == operations.end() ? 0 : found->second;
    }

    bool waitFor(const std::string& operation, std::size_t expected, std::chrono::milliseconds timeout)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (count(operation) < expected)
        {
            if (std::chrono::steady_clock::now() >= deadline)
            {
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return true;
    }

    std::mutex mutex;
    std::map<std::string, std::size_t> operations;
};

void testStatForwardsNamedFields()
{
    using namespace ovstorage::usd_resolver;

    const auto present = existenceIdentifier("dir/present.usd");
    auto calls = std::make_shared<StatKindCalls>();
    TraceCounts traces;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [calls, present]() {
        return std::make_unique<StatKindStorageBridge>(calls, present);
    };
    options.traceSink = traces.sink();
    const auto created = createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "storage for named-field stats creates");
    if (!created.ok() || !created.storage)
    {
        return;
    }

    const auto fields = StorageStatFields::ModificationTime;
    const auto named = created.storage->stat(present, fields);
    require(named.status.ok() && named.metadata && named.metadata->size == 3, "named stat returns the statFields result");
    requireEq(calls->metadata.load(), std::size_t{ 0 }, "named stat makes no bridge metadata stat");
    requireEq(traces.count("stat.begin"), std::size_t{ 1 }, "named stat emits one stat.begin");

    const auto plain = created.storage->stat(present);
    require(plain.status.ok() && plain.metadata && plain.metadata->size == 2, "plain stat returns the metadata result");
    requireEq(calls->metadata.load(), std::size_t{ 1 }, "plain stat makes one bridge metadata stat");
    requireEq(traces.count("stat.begin"), std::size_t{ 2 }, "plain stat emits one stat.begin");

    const auto scoped = created.storage->statInScope(*createStatScope(), present, ScopedStat::Metadata);
    require(scoped.status.ok() && scoped.metadata && scoped.metadata->size == 2, "scope returns the metadata result");
    requireEq(calls->metadata.load(), std::size_t{ 2 }, "scoped metadata stat makes one bridge metadata stat");
    requireEq(traces.count("stat.begin"), std::size_t{ 3 }, "scoped metadata stat emits one stat.begin");
    requireEq(traces.count("stat.end"), std::size_t{ 3 }, "all three stats complete their traces");
    requireEq(calls->existence.load(), std::size_t{ 0 }, "none of the calls probes existence");
    std::lock_guard<std::mutex> lock(calls->mutex);
    requireEq(calls->fieldMasks, std::vector<StorageStatFields>{ fields }, "only the named stat forwards a field mask");
}

// A storage over the existence bridge for the stat-scope tests (#415), with
// Resolve-existence verification on or off. The existence TTLs are far
// longer than a test, so only the scope's own rule decides what it reuses.
ovstorage::usd_resolver::ResolverStorageCreateResult makeStatScopeStorage(
    const std::shared_ptr<ExistenceBridgeState>& state,
    bool verifiesExistence,
    ovstorage::usd_resolver::ResolverTraceSink traceSink = {})
{
    auto options = makeExistenceOptions(state);
    options.resolveVerifiesExistence = verifiesExistence;
    options.resolveExistencePositiveTtl = std::chrono::minutes(10);
    options.resolveExistenceNegativeTtl = std::chrono::minutes(10);
    options.traceSink = std::move(traceSink);
    return ovstorage::usd_resolver::createResolverStorage(std::move(options));
}

std::string verificationLabel(bool verifiesExistence)
{
    return verifiesExistence ? "verifying storage: " : "non-verifying storage: ";
}

// The stat-scope rules that hold for every kind of scoped stat are checked
// for each of the three, with existence verification on and off: an existence stat on a
// verifying storage goes through Resolve's probe, every other one straight
// to the bridge.
struct ScopeCase
{
    bool verifies;
    ovstorage::usd_resolver::ScopedStat kind;
};

constexpr ScopeCase kScopeCases[] = {
    { false, ovstorage::usd_resolver::ScopedStat::Existence },
    { false, ovstorage::usd_resolver::ScopedStat::Metadata },
    { false, ovstorage::usd_resolver::ScopedStat::ExistenceThenMetadata },
    { true, ovstorage::usd_resolver::ScopedStat::Existence },
    { true, ovstorage::usd_resolver::ScopedStat::Metadata },
    { true, ovstorage::usd_resolver::ScopedStat::ExistenceThenMetadata },
};

std::string scopeCaseLabel(const ScopeCase& scopeCase)
{
    using ovstorage::usd_resolver::ScopedStat;
    return verificationLabel(scopeCase.verifies) +
        (scopeCase.kind == ScopedStat::Existence ? "existence stat: "
                : scopeCase.kind == ScopedStat::Metadata ? "metadata stat: "
                                                         : "existence-then-metadata stat: ");
}

// A storage over the existence bridge that keeps missing and found answers
// for a minute, far longer than a test, as Kit keeps missing answers.
ovstorage::usd_resolver::ResolverStorageCreateResult makeMinuteExistenceStorage(
    const std::shared_ptr<ExistenceBridgeState>& state,
    ovstorage::usd_resolver::ResolverTraceSink traceSink)
{
    auto options = makeExistenceOptions(state);
    options.resolveExistencePositiveTtl = std::chrono::minutes(1);
    options.resolveExistenceNegativeTtl = std::chrono::minutes(1);
    options.traceSink = std::move(traceSink);
    return ovstorage::usd_resolver::createResolverStorage(std::move(options));
}

void testCancelledProbeIsNeitherCachedNorReportedMissing()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    TraceCounts traces;
    auto created = makeMinuteExistenceStorage(state, traces.sink());
    require(created.ok() && static_cast<bool>(created.storage), "existence cache storage is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }

    const auto layer = existenceIdentifier("cancelled.usda");
    state->setStatus(layer, StorageStatus::error(StorageErrorCode::Cancelled, "probe cancelled"));
    std::size_t expectedCalls = 0;
    for (const auto absence : { CachedAbsence::Reuse, CachedAbsence::Reprobe, CachedAbsence::Reuse })
    {
        requireEq(created.storage->resolveExistence(layer, absence).status.code, StorageErrorCode::Cancelled,
            "the existence probe reports cancellation");
        requireEq(state->statCalls.load(), ++expectedCalls, "each cancelled probe reaches the bridge");
    }

    state->setStatus(layer, StorageStatus::success());
    require(created.storage->resolveExistence(layer, CachedAbsence::Reuse).status.ok(),
        "the next probe sees the object after cancellation");
    requireEq(state->statCalls.load(), ++expectedCalls, "the successful probe reaches the bridge");
    requireEq(traces.count("resolve_existence_cache.hit"), std::size_t{ 0 }, "no lookup hits a cancelled result");
}

// Resolve's own existence check (`CachedAbsence::Reprobe`) never answers from
// a missing answer the storage keeps; the MDL and search-root probes
// (`CachedAbsence::Reuse`) do. Kit's loader resolves a missing edit layer,
// creates it with the Client Library, which the storage never hears about,
// and then opens it: that open's Resolve must find the layer, while the
// probes keep the missing answers that make up most of a large scene's.
void testResolveReprobesAKeptMissingAnswer()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    TraceCounts traces;
    auto created = makeMinuteExistenceStorage(state, traces.sink());
    require(created.ok() && static_cast<bool>(created.storage), "a storage that keeps missing answers is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;
    const auto stats = [&state]() { return state->statCalls.load(std::memory_order_relaxed); };

    const auto layer = existenceIdentifier("edit/layer_edit.usda");
    requireEq(storage.resolveExistence(layer, CachedAbsence::Reprobe).status.code, StorageErrorCode::NotFound,
        "Resolve finds the layer missing");
    requireEq(stats(), std::size_t{ 1 }, "with one probe");
    requireEq(storage.resolveExistence(layer, CachedAbsence::Reuse).status.code, StorageErrorCode::NotFound,
        "a probe takes the missing answer Resolve's probe left");
    requireEq(storage.resolveExistence(layer).status.code, StorageErrorCode::NotFound,
        "and so does the one-argument call");
    requireEq(stats(), std::size_t{ 1 }, "neither probes again");
    requireEq(storage.resolveExistence(layer, CachedAbsence::Reprobe).status.code, StorageErrorCode::NotFound,
        "Resolve still finds the layer missing");
    requireEq(stats(), std::size_t{ 2 }, "but probes again rather than take the kept missing answer");

    // Another client creates the layer, and nothing tells the storage.
    state->setStatus(layer, StorageStatus::success());
    requireEq(storage.resolveExistence(layer, CachedAbsence::Reuse).status.code, StorageErrorCode::NotFound,
        "a probe keeps the missing answer for the negative TTL");
    requireEq(stats(), std::size_t{ 2 }, "without a probe");
    require(storage.resolveExistence(layer, CachedAbsence::Reprobe).status.ok(),
        "Resolve finds the layer another client created at once");
    requireEq(stats(), std::size_t{ 3 }, "with one probe");
    require(storage.resolveExistence(layer, CachedAbsence::Reprobe).status.ok() &&
            storage.resolveExistence(layer, CachedAbsence::Reuse).status.ok(),
        "the found answer replaces the missing one, for Resolve and the probes alike");
    requireEq(stats(), std::size_t{ 3 }, "and is reused for the positive TTL");
    requireEq(traces.count("resolve_existence_cache.miss"), std::size_t{ 3 }, "each probe is traced as a miss");
    requireEq(traces.count("resolve_existence_cache.hit"), std::size_t{ 5 },
        "each answer the cache gave is traced as a hit");

    // A storage that does not verify existence keeps no answer: each call of
    // either kind is one probe.
    auto unverifiedState = std::make_shared<ExistenceBridgeState>();
    auto options = makeExistenceOptions(unverifiedState);
    options.resolveVerifiesExistence = false;
    auto unverified = createResolverStorage(std::move(options));
    require(unverified.ok() && static_cast<bool>(unverified.storage), "a storage that does not verify is created");
    if (unverified.ok() && unverified.storage)
    {
        for (const auto absence : { CachedAbsence::Reuse, CachedAbsence::Reprobe, CachedAbsence::Reuse })
        {
            requireEq(unverified.storage->resolveExistence(layer, absence).status.code, StorageErrorCode::NotFound,
                "a storage that does not verify existence reports the backend's answer");
        }
        requireEq(unverifiedState->statCalls.load(), std::size_t{ 3 },
            "a storage that does not verify existence probes on every call");
    }
}

// Resolve waits for a probe in flight, as every caller does, but takes its
// missing answer only when the probe started after the Resolve began: an
// earlier one may have read the backend before the object was created. A
// found answer in flight answers Resolve as it answers anyone.
void testResolveTakesOnlyALaterProbesMissingAnswer()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    TraceCounts traces;
    auto created = makeMinuteExistenceStorage(state, traces.sink());
    require(created.ok() && static_cast<bool>(created.storage), "a storage that keeps missing answers is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;

    // A probe reads the layer as missing and is held in the bridge; then
    // another client creates the layer, and Resolve arrives.
    const auto layer = existenceIdentifier("edit/racing_edit.usda");
    state->armBlockedStat();
    auto probe = std::async(
        std::launch::async, [&storage, &layer]() { return storage.resolveExistence(layer, CachedAbsence::Reuse); });
    if (!state->waitForBlockedStat(std::chrono::seconds(5)))
    {
        require(false, "the earlier probe reached the bridge");
        state->releaseStat();
        probe.get();
        return;
    }
    state->setStatus(layer, StorageStatus::success());
    const auto waitsBefore = traces.count("resolve_existence_cache.wait");
    auto resolve = std::async(
        std::launch::async, [&storage, &layer]() { return storage.resolveExistence(layer, CachedAbsence::Reprobe); });
    require(traces.waitFor("resolve_existence_cache.wait", waitsBefore + 1, std::chrono::seconds(5)),
        "Resolve waits for the probe in flight rather than starting a second one beside it");
    state->releaseStat();
    requireEq(probe.get().status.code, StorageErrorCode::NotFound, "the earlier probe keeps what it read");
    require(resolve.get().status.ok(), "Resolve does not take that missing answer: it probes again and finds the layer");
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "with one probe of its own");
    require(storage.resolveExistence(layer, CachedAbsence::Reuse).status.ok(),
        "and its found answer replaces the earlier probe's missing one");
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "which the probes then reuse");

    const auto present = existenceIdentifier("edit/present.usda");
    state->setStatus(present, StorageStatus::success());
    state->armBlockedStat();
    auto found = std::async(
        std::launch::async, [&storage, &present]() { return storage.resolveExistence(present, CachedAbsence::Reuse); });
    if (!state->waitForBlockedStat(std::chrono::seconds(5)))
    {
        require(false, "the probe of the present object reached the bridge");
        state->releaseStat();
        found.get();
        return;
    }
    const auto waitsThen = traces.count("resolve_existence_cache.wait");
    auto joined = std::async(std::launch::async,
        [&storage, &present]() { return storage.resolveExistence(present, CachedAbsence::Reprobe); });
    require(traces.waitFor("resolve_existence_cache.wait", waitsThen + 1, std::chrono::seconds(5)),
        "Resolve waits for the probe of the present object");
    state->releaseStat();
    require(found.get().status.ok() && joined.get().status.ok(), "both find the present object");
    requireEq(state->statCalls.load(), std::size_t{ 3 },
        "Resolve takes a found answer from a probe that started before it, with no probe of its own");
}

// Resolves that wait for a probe that started before them, and find nothing
// there they take, share one probe of their own: it started after each of
// them began, so they all take its missing answer. Concurrent Resolves of one
// missing object cost one probe beyond the one in flight, however many wait.
void testResolvesShareALaterProbesMissingAnswer()
{
    using namespace ovstorage::usd_resolver;

    auto state = std::make_shared<ExistenceBridgeState>();
    TraceCounts traces;
    auto created = makeMinuteExistenceStorage(state, traces.sink());
    require(created.ok() && static_cast<bool>(created.storage), "a storage that keeps missing answers is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;

    // A Resolve probes a layer that stays missing, and its stat is held in
    // the bridge; two more Resolves of the layer arrive and wait for it.
    const auto layer = existenceIdentifier("edit/missing_edit.usda");
    const auto resolveLayer = [&storage, &layer]() { return storage.resolveExistence(layer, CachedAbsence::Reprobe); };
    state->armBlockedStat();
    auto first = std::async(std::launch::async, resolveLayer);
    if (!state->waitForBlockedStat(std::chrono::seconds(5)))
    {
        require(false, "the first Resolve's probe reached the bridge");
        state->releaseStat();
        first.get();
        return;
    }
    const auto waitsBefore = traces.count("resolve_existence_cache.wait");
    auto second = std::async(std::launch::async, resolveLayer);
    auto third = std::async(std::launch::async, resolveLayer);
    require(traces.waitFor("resolve_existence_cache.wait", waitsBefore + 2, std::chrono::seconds(5)),
        "both later Resolves wait for the probe in flight");
    state->releaseStat();
    requireEq(first.get().status.code, StorageErrorCode::NotFound,
        "the first Resolve takes the missing answer of the probe it started");
    requireEq(second.get().status.code, StorageErrorCode::NotFound, "the second Resolve finds the layer missing");
    requireEq(third.get().status.code, StorageErrorCode::NotFound, "and so does the third");
    requireEq(state->statCalls.load(), std::size_t{ 2 },
        "with two stats in all: the first Resolve's, and one the later two share, since neither takes a missing "
        "answer from a probe that started before it");
    requireEq(traces.count("resolve_existence_cache.miss"), std::size_t{ 2 }, "each stat is traced as a probe");
}

// An existence question is answered by whichever of the scope's results
// settles it. A full stat that failed without saying whether the object
// exists must not replace what an existence stat found, or a search that has
// found an asset under one root would skip that root for the rest of the
// scope.
void testScopedExistenceIsAnsweredByAResultThatSettlesIt()
{
    using namespace ovstorage::usd_resolver;

    for (const bool verifies : { false, true })
    {
        const std::string label = verificationLabel(verifies);
        auto state = std::make_shared<ExistenceBridgeState>();
        auto created = makeStatScopeStorage(state, verifies);
        require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
        if (!created.ok() || !created.storage)
        {
            continue;
        }
        auto& storage = *created.storage;
        const auto timeout = StorageStatus::error(StorageErrorCode::Timeout, "metadata stat timed out");

        // Found by an existence stat, then the full stat times out.
        const auto found = existenceIdentifier("scope-settles/found.usd");
        state->setStatus(found, StorageStatus::success());
        const auto scope = createStatScope();
        require(storage.statInScope(*scope, found, ScopedStat::Existence).status.ok(),
            label + "the existence stat finds the object");
        state->setStatus(found, timeout);
        requireEq(storage.statInScope(*scope, found, ScopedStat::Metadata).status.code, StorageErrorCode::Timeout,
            label + "the full stat of the same object times out");
        bool answeredFromScope = false;
        require(storage.statInScope(*scope, found, ScopedStat::Existence, &answeredFromScope).status.ok(),
            label + "a later existence question still reports the object present");
        require(answeredFromScope, label + "from the scope's existence result");
        requireEq(state->statCalls.load(), std::size_t{ 2 }, label + "with no further stat");

        // A failed full stat alone does not answer an existence question.
        const auto unknown = existenceIdentifier("scope-settles/unknown.usd");
        state->setStatus(unknown, timeout);
        requireEq(storage.statInScope(*scope, unknown, ScopedStat::Metadata).status.code, StorageErrorCode::Timeout,
            label + "a full stat times out for an object never asked about");
        state->setStatus(unknown, StorageStatus::success());
        require(storage.statInScope(*scope, unknown, ScopedStat::Existence, &answeredFromScope).status.ok(),
            label + "an existence question is not answered by the failed full stat");
        require(!answeredFromScope, label + "it asks the backend");
        requireEq(state->statCalls.load(), std::size_t{ 4 }, label + "with one existence stat");

        // A layer's existence check is not answered by an existence stat
        // that failed either: it makes the full stat.
        const auto flaky = existenceIdentifier("scope-settles/flaky.usd");
        state->setStatus(flaky, timeout);
        requireEq(storage.statInScope(*scope, flaky, ScopedStat::Existence).status.code, StorageErrorCode::Timeout,
            label + "an existence stat times out");
        state->setStatus(flaky, StorageStatus::success());
        const auto statsBeforeCheck = state->statCalls.load();
        require(storage.statInScope(*scope, flaky, ScopedStat::ExistenceThenMetadata).status.ok(),
            label + "a layer's existence check asks the backend rather than replay that failure");
        requireEq(state->statCalls.load() - statsBeforeCheck, std::size_t{ 1 }, label + "with one stat");
        requireEq(storage.statInScope(*scope, flaky, ScopedStat::Existence).status.code, StorageErrorCode::Success,
            label + "and the full stat's answer then settles a plain existence question too");
        requireEq(state->statCalls.load() - statsBeforeCheck, std::size_t{ 1 }, label + "with no further stat");
        const auto statsBeforeAbsent = state->statCalls.load();

        // A full stat that says NotFound does settle it.
        const auto absent = existenceIdentifier("scope-settles/absent.usd");
        requireEq(storage.statInScope(*scope, absent, ScopedStat::Metadata).status.code, StorageErrorCode::NotFound,
            label + "a full stat reports an object missing");
        requireEq(storage.statInScope(*scope, absent, ScopedStat::Existence, &answeredFromScope).status.code,
            StorageErrorCode::NotFound, label + "an existence question takes that answer");
        require(answeredFromScope, label + "from the scope");
        requireEq(state->statCalls.load() - statsBeforeAbsent, std::size_t{ 1 }, label + "with no further stat");
    }
}

void testStatScopeKeepsOneResultPerProviderObject()
{
    using namespace ovstorage::usd_resolver;

    for (const ScopeCase& scopeCase : kScopeCases)
    {
        const bool verifies = scopeCase.verifies;
        const ScopedStat kind = scopeCase.kind;
        const std::string label = scopeCaseLabel(scopeCase);
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto present = existenceIdentifier("scope/present.usd");
        const auto missing = existenceIdentifier("scope/missing.usd");
        const auto failing = existenceIdentifier("scope/failing.usd");
        const auto package = existenceIdentifier("scope/package.usdz");
        state->setStatus(present, StorageStatus::success());
        state->setStatus(package, StorageStatus::success());
        state->setStatus(failing, StorageStatus::error(StorageErrorCode::Timeout, "scope test timeout"));
        TraceCounts traces;
        auto created = makeStatScopeStorage(state, verifies, traces.sink());
        require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
        if (!created.ok() || !created.storage)
        {
            continue;
        }
        auto& storage = *created.storage;

        const auto scope = createStatScope();
        constexpr std::size_t kPasses = 3;
        constexpr std::size_t kCallsPerPass = 5;
        for (std::size_t pass = 0; pass < kPasses; ++pass)
        {
            const auto found = storage.statInScope(*scope, present, kind);
            require(found.status.ok() && found.metadata.has_value() && found.metadata->size == std::uint64_t{ 1 },
                label + "a scope answers a present object with its metadata");
            requireEq(storage.statInScope(*scope, missing, kind).status.code, StorageErrorCode::NotFound,
                label + "a scope keeps NotFound");
            const auto failed = storage.statInScope(*scope, failing, kind);
            require(failed.status.code == StorageErrorCode::Timeout && failed.status.message == "scope test timeout",
                label + "a scope keeps a failure that is not NotFound, with its message");
            require(storage.statInScope(*scope, present + ":SDF_FORMAT_ARGS:target=usd", kind).status.ok(),
                label + "SDF format arguments name the same provider object");
            require(storage.statInScope(*scope, package + "[inner/layer.usda]", kind).status.ok(),
                label + "a package member names its outer provider object");
        }
        requireEq(state->statCalls.load(), std::size_t{ 4 },
            label + "a scope reaches the bridge once per provider object, success or failure");
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            auto asked = state->statIdentifiers;
            std::sort(asked.begin(), asked.end());
            auto expected = std::vector<std::string>{ present, missing, failing, package };
            std::sort(expected.begin(), expected.end());
            require(asked == expected, label + "the bridge is asked for provider objects only");
        }
        requireEq(traces.count("stat.begin"), std::size_t{ 4 }, label + "stat.begin counts the bridge stats");
        requireEq(traces.count("stat_scope.hit"), kPasses * kCallsPerPass - 4,
            label + "every other call is a stat_scope.hit");

        // A caller can tell a result it just observed from a replayed one.
        const auto reported = createStatScope();
        bool answeredFromScope = true;
        requireEq(storage.statInScope(*reported, failing, kind, &answeredFromScope).status.code, StorageErrorCode::Timeout,
            label + "a new scope observes the failure itself");
        require(!answeredFromScope, label + "the call that stats is not answered from the scope");
        requireEq(storage.statInScope(*reported, failing, kind, &answeredFromScope).status.code, StorageErrorCode::Timeout,
            label + "the scope replays the failure");
        require(answeredFromScope, label + "the replayed call is answered from the scope");
        requireEq(state->statCalls.load(), std::size_t{ 5 }, label + "the replay reaches no bridge");

        const auto next = createStatScope();
        require(storage.statInScope(*next, present, kind).status.ok(), label + "a later scope answers too");
        requireEq(state->statCalls.load(), std::size_t{ 6 },
            label + "a later scope stats the bridge itself, whatever an earlier scope or the existence cache holds");
        require(storage.statInScope(*scope, present, kind).status.ok(), label + "the earlier scope still answers");
        requireEq(state->statCalls.load(), std::size_t{ 6 }, label + "the earlier scope keeps its own result");
    }
}

void testStatScopeTakesOnlyStatsStartedAfterItBegan()
{
    using namespace ovstorage::usd_resolver;

    // Only an existence stat goes through Resolve's probe and its cache; a
    // metadata stat never does (testScopeKeepsExistenceAndMetadataStatsApart).
    const ScopedStat kind = ScopedStat::Existence;
    auto state = std::make_shared<ExistenceBridgeState>();
    TraceCounts traces;
    auto created = makeStatScopeStorage(state, /* verifiesExistence = */ true, traces.sink());
    require(created.ok() && static_cast<bool>(created.storage), "verifying stat-scope storage is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;

    // An existence entry from before the scope began does not count, even
    // unexpired: the object appeared since.
    const auto aged = existenceIdentifier("scope/aged.usd");
    requireEq(storage.resolveExistence(aged).status.code, StorageErrorCode::NotFound, "Resolve caches NotFound");
    requireEq(storage.resolveExistence(aged).status.code, StorageErrorCode::NotFound, "the cached NotFound is reused");
    requireEq(state->statCalls.load(), std::size_t{ 1 }, "Resolve's probe ran once");
    state->setStatus(aged, StorageStatus::success());
    const auto scope = createStatScope();
    require(storage.statInScope(*scope, aged, kind).status.ok(),
        "a scope does not take an existence entry from before it began");
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "the scope stats the bridge instead");
    require(storage.resolveExistence(aged).status.ok(), "the scope's stat replaces the entry Resolve reads");
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "Resolve reuses the scope's stat");

    // An entry from a probe that started after the scope began is taken.
    const auto later = existenceIdentifier("scope/later.usd");
    state->setStatus(later, StorageStatus::success());
    const auto open = createStatScope();
    // So the probe's start cannot tie with the scope's on a coarse clock; a
    // tie counts as older.
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    require(storage.resolveExistence(later).status.ok(), "Resolve probes while the scope is open");
    requireEq(state->statCalls.load(), std::size_t{ 3 }, "that probe reaches the bridge");
    require(storage.statInScope(*open, later, kind).status.ok(), "the open scope answers");
    requireEq(state->statCalls.load(), std::size_t{ 3 },
        "a scope takes an existence entry from a probe that started after it began");

    // A probe already in flight when the scope began is waited for, then
    // discarded: its stat may have read the backend before a change.
    const auto racing = existenceIdentifier("scope/racing.usd");
    state->armBlockedStat();
    auto early = std::async(std::launch::async, [&storage, &racing]() { return storage.resolveExistence(racing); });
    require(state->waitForBlockedStat(std::chrono::seconds(5)), "the early probe reached the bridge");
    const auto fresh = createStatScope();
    const auto waitsBefore = traces.count("resolve_existence_cache.wait");
    auto scoped = std::async(std::launch::async,
        [&storage, &fresh, &racing]() { return storage.statInScope(*fresh, racing, ScopedStat::Existence); });
    require(traces.waitFor("resolve_existence_cache.wait", waitsBefore + 1, std::chrono::seconds(5)),
        "the scope waits for the probe in flight rather than starting a second one beside it");
    state->setStatus(racing, StorageStatus::success());
    state->releaseStat();
    requireEq(early.get().status.code, StorageErrorCode::NotFound, "the early probe keeps what it read");
    require(scoped.get().status.ok(), "the scope stats again and sees the change");
    requireEq(state->statCalls.load(), std::size_t{ 5 },
        "a probe that started before the scope began does not fill it");
}

void testStatScopeCoalescesConcurrentFirstCalls()
{
    using namespace ovstorage::usd_resolver;

    for (const ScopeCase& scopeCase : kScopeCases)
    {
        const bool verifies = scopeCase.verifies;
        const ScopedStat kind = scopeCase.kind;
        const std::string label = scopeCaseLabel(scopeCase);
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto identifier = existenceIdentifier("scope/concurrent.usd");
        state->setStatus(identifier, StorageStatus::success());
        TraceCounts traces;
        auto created = makeStatScopeStorage(state, verifies, traces.sink());
        require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
        if (!created.ok() || !created.storage)
        {
            continue;
        }
        auto& storage = *created.storage;
        const auto scope = createStatScope();

        constexpr std::size_t kThreads = 8;
        state->armBlockedStat();
        std::atomic<std::size_t> answeredFromScope{ 0 };
        std::vector<std::future<StorageStatResult>> calls;
        for (std::size_t index = 0; index < kThreads; ++index)
        {
            calls.push_back(std::async(std::launch::async, [&storage, &scope, &identifier, &answeredFromScope, kind]() {
                bool fromScope = false;
                auto result = storage.statInScope(*scope, identifier, kind, &fromScope);
                if (fromScope)
                {
                    answeredFromScope.fetch_add(1, std::memory_order_relaxed);
                }
                return result;
            }));
        }
        require(state->waitForBlockedStat(std::chrono::seconds(5)), label + "one call reaches the bridge");
        require(traces.waitFor("stat_scope.wait", kThreads - 1, std::chrono::seconds(5)),
            label + "every other call waits for the scope's in-flight stat");
        state->releaseStat();
        for (auto& call : calls)
        {
            require(call.get().status.ok(), label + "every concurrent caller gets the one result");
        }
        requireEq(state->statCalls.load(), std::size_t{ 1 }, label + "concurrent first calls share one bridge stat");
        requireEq(traces.count("stat_scope.coalesced"), kThreads - 1,
            label + "each waiter reports that it reused the in-flight stat");
        requireEq(answeredFromScope.load(), std::size_t{ 0 },
            label + "a stat that ends during the call is an observation, not a replay, for every caller");
    }
}

void testWriteDropsStatScopeResults()
{
    using namespace ovstorage::usd_resolver;

    for (const ScopeCase& scopeCase : kScopeCases)
    {
        const bool verifies = scopeCase.verifies;
        const ScopedStat kind = scopeCase.kind;
        for (const auto code : { StorageErrorCode::Success, StorageErrorCode::Timeout })
        {
            const std::string label =
                scopeCaseLabel(scopeCase) + "write outcome " + std::string(toString(code)) + ": ";
            auto state = std::make_shared<ExistenceBridgeState>();
            const auto target = existenceIdentifier("scope/written.usd");
            const auto other = existenceIdentifier("scope/other.usd");
            TraceCounts traces;
            auto created = makeStatScopeStorage(state, verifies, traces.sink());
            require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
            if (!created.ok() || !created.storage)
            {
                continue;
            }
            auto& storage = *created.storage;

            // Two scopes hold the target, as two threads' scopes would; a
            // third was never asked about it.
            const auto first = createStatScope();
            const auto second = createStatScope();
            const auto idle = createStatScope();
            requireEq(storage.statInScope(*first, target, kind).status.code, StorageErrorCode::NotFound,
                label + "the first scope holds NotFound for the target");
            requireEq(storage.statInScope(*second, target, kind).status.code, StorageErrorCode::NotFound,
                label + "the second scope holds NotFound for the target");
            requireEq(storage.statInScope(*first, other, kind).status.code, StorageErrorCode::NotFound,
                label + "the first scope holds another object too");
            requireEq(storage.statInScope(*idle, other, kind).status.code, StorageErrorCode::NotFound,
                label + "the idle scope holds only the other object");

            // A definite refusal committed nothing: the results stay.
            auto statsBefore = state->statCalls.load();
            state->armWriteOutcome(StorageStatus::error(StorageErrorCode::Conflict, "refused"), false);
            StorageWriteRequest refused;
            refused.identifier = target;
            refused.bytes = bytes("refused");
            requireEq(storage.write(std::move(refused)).status.code, StorageErrorCode::Conflict,
                label + "the refused write reports Conflict");
            requireEq(storage.statInScope(*first, target, kind).status.code, StorageErrorCode::NotFound,
                label + "a definite refusal keeps the scope's result");
            requireEq(state->statCalls.load(), statsBefore, label + "a definite refusal causes no new stat");
            requireEq(traces.count("stat_scope.invalidate"), std::size_t{ 0 },
                label + "a definite refusal reports no scope invalidation");

            // A write that committed, or may have, drops the target from
            // every live scope. SDF format arguments name the same object.
            auto outcome = code == StorageErrorCode::Success
                ? StorageStatus::success()
                : StorageStatus::error(code, "committed write reported an error");
            state->armWriteOutcome(std::move(outcome), true);
            StorageWriteRequest request;
            request.identifier = target + ":SDF_FORMAT_ARGS:target=usd";
            request.bytes = bytes("written");
            requireEq(storage.write(std::move(request)).status.code, code,
                label + "the write keeps its bridge outcome");
            requireEq(traces.count("stat_scope.invalidate"), std::size_t{ 1 },
                label + "the write reports one scope invalidation");

            statsBefore = state->statCalls.load();
            require(storage.statInScope(*first, target, kind).status.ok(),
                label + "the first scope reflects the write");
            require(storage.statInScope(*second, target, kind).status.ok(),
                label + "the second scope reflects the write");
            // The second scope began before the first one's new stat started,
            // so a verifying storage hands it that existence probe's entry. A
            // metadata stat is never shared between scopes.
            requireEq(state->statCalls.load() - statsBefore,
                verifies && kind == ScopedStat::Existence ? std::size_t{ 1 } : std::size_t{ 2 },
                label + "each scope that held the target stats it again, sharing only an existence probe");
            statsBefore = state->statCalls.load();
            requireEq(storage.statInScope(*first, other, kind).status.code, StorageErrorCode::NotFound,
                label + "another object's result stays in the scope");
            requireEq(state->statCalls.load(), statsBefore, label + "another object is not statted again");

            // A write to an object no scope holds reports no invalidation.
            StorageWriteRequest unheld;
            unheld.identifier = existenceIdentifier("scope/unheld.usd");
            unheld.bytes = bytes("unheld");
            require(storage.write(std::move(unheld)).status.ok(), label + "a write to an unheld object succeeds");
            requireEq(traces.count("stat_scope.invalidate"), std::size_t{ 1 },
                label + "a write to an object no scope holds reports no scope invalidation");

            // A scope that holds both kinds of result for an object loses
            // both. The existence question is asked first: a metadata result
            // left behind would answer it, and so would an existence one.
            const auto both = createStatScope();
            const auto twoKinds = existenceIdentifier("scope/two-kinds.usd");
            requireEq(storage.statInScope(*both, twoKinds, ScopedStat::Existence).status.code,
                StorageErrorCode::NotFound, label + "the scope holds an existence result");
            requireEq(storage.statInScope(*both, twoKinds, ScopedStat::Metadata).status.code,
                StorageErrorCode::NotFound, label + "and a metadata result for the same object");
            statsBefore = state->statCalls.load();
            StorageWriteRequest creating;
            creating.identifier = twoKinds;
            creating.bytes = bytes("created");
            require(storage.write(std::move(creating)).status.ok(), label + "the object is written");
            require(storage.statInScope(*both, twoKinds, ScopedStat::Existence).status.ok(),
                label + "the write dropped the scope's existence result and its metadata result");
            requireEq(state->statCalls.load() - statsBefore, std::size_t{ 1 },
                label + "the existence question costs one stat after the write");
            require(storage.statInScope(*both, twoKinds, ScopedStat::Metadata).status.ok(),
                label + "the metadata question is answered afresh after the write");
            requireEq(state->statCalls.load() - statsBefore, std::size_t{ 2 },
                label + "and costs its own full stat, not the existence stat's result");
        }
    }
}

void testWriteDropsStatScopeResultsBeforeTracing()
{
    using namespace ovstorage::usd_resolver;

    // The trace sink is host code. One that throws on the first event a
    // committed write reports must not leave a scope with the pre-write
    // result: the write's caller gets the exception, and nothing would ever
    // invalidate the scope afterwards.
    for (const ScopeCase& scopeCase : kScopeCases)
    {
        const bool verifies = scopeCase.verifies;
        const ScopedStat kind = scopeCase.kind;
        const std::string label = scopeCaseLabel(scopeCase);
        // The first invalidation event each kind of storage emits.
        const std::string throwsOn = verifies ? "resolve_existence_cache.invalidate" : "stat_scope.invalidate";
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto target = existenceIdentifier("scope/traced-write.usd");
        std::atomic<bool> armed{ false };
        auto created = makeStatScopeStorage(state, verifies, [&armed, throwsOn](const ResolverTraceEvent& event) {
            if (armed.load() && event.operation == throwsOn)
            {
                throw std::runtime_error("trace sink failed");
            }
        });
        require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
        if (!created.ok() || !created.storage)
        {
            continue;
        }
        auto& storage = *created.storage;
        const auto scope = createStatScope();
        requireEq(storage.statInScope(*scope, target, kind).status.code, StorageErrorCode::NotFound,
            label + "the scope holds NotFound for the target");

        StorageWriteRequest request;
        request.identifier = target;
        request.bytes = bytes("written");
        armed.store(true);
        bool threw = false;
        try
        {
            (void)storage.write(std::move(request));
        }
        catch (const std::runtime_error&)
        {
            threw = true;
        }
        armed.store(false);
        require(threw, label + "the write propagates the sink's exception from " + throwsOn);
        requireEq(state->writeCalls.load(), std::size_t{ 1 }, label + "the bridge committed the write");

        require(storage.statInScope(*scope, target, kind).status.ok(),
            label + "the scope reflects the write although its invalidation trace threw");
        if (verifies)
        {
            require(storage.resolveExistence(target).status.ok(),
                label + "the existence cache reflects the write too");
        }
    }
}

void testWriteDetachesInFlightScopedStat()
{
    using namespace ovstorage::usd_resolver;

    for (const ScopeCase& scopeCase : kScopeCases)
    {
        const bool verifies = scopeCase.verifies;
        const ScopedStat kind = scopeCase.kind;
        const std::string label = scopeCaseLabel(scopeCase);
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto identifier = existenceIdentifier("scope/in-flight.usd");
        auto created = makeStatScopeStorage(state, verifies);
        require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
        if (!created.ok() || !created.storage)
        {
            continue;
        }
        auto& storage = *created.storage;
        const auto scope = createStatScope();

        // The early stat reads NotFound from the bridge, then blocks.
        state->armBlockedStat();
        auto early = std::async(std::launch::async,
            [&storage, &scope, &identifier, kind]() { return storage.statInScope(*scope, identifier, kind); });
        require(state->waitForBlockedStat(std::chrono::seconds(5)), label + "the early stat reached the bridge");

        StorageWriteRequest request;
        request.identifier = identifier;
        request.bytes = bytes("written during the stat");
        require(storage.write(std::move(request)).status.ok(), label + "the write succeeds during the stat");

        require(storage.statInScope(*scope, identifier, kind).status.ok(),
            label + "a call after the write stats again instead of joining the pre-write stat");
        state->releaseStat();
        requireEq(early.get().status.code, StorageErrorCode::NotFound,
            label + "the call already in flight keeps its pre-write result");
        require(storage.statInScope(*scope, identifier, kind).status.ok(),
            label + "the pre-write stat cannot replace the scope's post-write result");
        requireEq(state->statCalls.load(), std::size_t{ 2 },
            label + "only the pre-write and the post-write stat reach the bridge");
    }
}

void testRefreshAddressRootsDropsStatScopeResults()
{
    using namespace ovstorage::usd_resolver;

    for (const ScopeCase& scopeCase : kScopeCases)
    {
        const bool verifies = scopeCase.verifies;
        const ScopedStat kind = scopeCase.kind;
        const std::string label = scopeCaseLabel(scopeCase);
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto present = existenceIdentifier("scope/present.usd");
        const auto absent = existenceIdentifier("scope/absent.usd");
        state->setStatus(present, StorageStatus::success());
        state->setRoots({ existenceIdentifier("") });
        auto created = makeStatScopeStorage(state, verifies);
        require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
        if (!created.ok() || !created.storage)
        {
            continue;
        }
        auto& storage = *created.storage;
        const auto scope = createStatScope();
        require(storage.statInScope(*scope, present, kind).status.ok(), label + "the scope holds a present object");
        requireEq(storage.statInScope(*scope, absent, kind).status.code, StorageErrorCode::NotFound,
            label + "the scope holds an absent object");
        requireEq(state->statCalls.load(), std::size_t{ 2 }, label + "each object is statted once");

        require(!storage.refreshAddressRoots().changed, label + "an unchanged root set is no change");
        storage.statInScope(*scope, present, kind);
        storage.statInScope(*scope, absent, kind);
        requireEq(state->statCalls.load(), std::size_t{ 2 }, label + "an unchanged root set keeps the scope's results");

        // The new root serves the object that was absent.
        state->setStatus(absent, StorageStatus::success());
        state->setRoots({ existenceIdentifier(""), "omniverse://late.example/" });
        require(storage.refreshAddressRoots().changed, label + "an added root is a change");
        require(storage.statInScope(*scope, present, kind).status.ok(), label + "the present object is still present");
        require(storage.statInScope(*scope, absent, kind).status.ok(),
            label + "after a root change the scope stats again and finds the object");
        requireEq(state->statCalls.load(), std::size_t{ 4 },
            label + "a root change drops every result of the storage from the scope");
    }
}

void statScopeKeepsStoragesApartAndFailsClosed(ovstorage::usd_resolver::ScopedStat kind)
{
    using namespace ovstorage::usd_resolver;

    const auto shared = existenceIdentifier("scope/shared.usd");
    auto presentState = std::make_shared<ExistenceBridgeState>();
    auto missingState = std::make_shared<ExistenceBridgeState>();
    presentState->setStatus(shared, StorageStatus::success());
    auto present = makeStatScopeStorage(presentState, /* verifiesExistence = */ false);
    auto missing = makeStatScopeStorage(missingState, /* verifiesExistence = */ true);
    require(present.ok() && missing.ok(), "two storages are created for one scope");
    if (!present.ok() || !missing.ok())
    {
        return;
    }

    // One scope, as one ArResolverScopedCache spanning two bound contexts.
    const auto scope = createStatScope();
    for (int pass = 0; pass < 2; ++pass)
    {
        require(present.storage->statInScope(*scope, shared, kind).status.ok(),
            "the first storage answers with its own object");
        requireEq(missing.storage->statInScope(*scope, shared, kind).status.code, StorageErrorCode::NotFound,
            "the second storage answers the same identifier with its own result");
    }
    requireEq(presentState->statCalls.load(), std::size_t{ 1 }, "the first storage is statted once in the scope");
    requireEq(missingState->statCalls.load(), std::size_t{ 1 }, "the second storage is statted once in the scope");

    // A storage that goes away while the scope is open leaves the others'
    // results in place.
    {
        auto shortLivedState = std::make_shared<ExistenceBridgeState>();
        shortLivedState->setStatus(shared, StorageStatus::success());
        auto shortLived = makeStatScopeStorage(shortLivedState, /* verifiesExistence = */ false);
        require(shortLived.ok() && shortLived.storage->statInScope(*scope, shared, kind).status.ok(),
            "a third storage uses the scope and is destroyed");
    }
    requireEq(missing.storage->statInScope(*scope, shared, kind).status.code, StorageErrorCode::NotFound,
        "the scope still answers for a surviving storage");
    requireEq(missingState->statCalls.load(), std::size_t{ 1 }, "without a new stat");

    // A closed storage fails closed rather than answering from the scope.
    present.storage->close();
    const auto closed = present.storage->statInScope(*scope, shared, kind);
    require(closed.status.code == StorageErrorCode::Unavailable && closed.status.message == "storage closed",
        "a closed storage answers Unavailable, not the scope's earlier success");
    requireEq(presentState->statCalls.load(), std::size_t{ 1 }, "a closed storage reaches no bridge");
}

void testStatScopeKeepsStoragesApartAndFailsClosed()
{
    statScopeKeepsStoragesApartAndFailsClosed(ovstorage::usd_resolver::ScopedStat::Existence);
    statScopeKeepsStoragesApartAndFailsClosed(ovstorage::usd_resolver::ScopedStat::Metadata);
    statScopeKeepsStoragesApartAndFailsClosed(ovstorage::usd_resolver::ScopedStat::ExistenceThenMetadata);
}

void testStatScopeDoesNotKeepACancelledStat()
{
    using namespace ovstorage::usd_resolver;

    for (const ScopeCase& scopeCase : kScopeCases)
    {
        const auto label = scopeCaseLabel(scopeCase);
        auto state = std::make_shared<ExistenceBridgeState>();
        TraceCounts traces;
        auto created = makeStatScopeStorage(state, scopeCase.verifies, traces.sink());
        require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
        if (!created.ok() || !created.storage)
        {
            continue;
        }

        const auto scope = createStatScope();
        const auto identifier = existenceIdentifier("scope/cancelled.usd");
        const auto stat = [&](bool* fromScope = nullptr) {
            return created.storage->statInScope(*scope, identifier, scopeCase.kind, fromScope);
        };
        state->setStatus(identifier, StorageStatus::error(StorageErrorCode::Cancelled, "stat cancelled"));
        state->armBlockedStat();
        auto first = std::async(std::launch::async, [&]() { return stat(); });
        require(state->waitForBlockedStat(std::chrono::seconds(5)), label + "the first stat reaches the bridge");
        auto waiter = std::async(std::launch::async, [&]() { return stat(); });
        require(traces.waitFor("stat_scope.wait", 1, std::chrono::seconds(5)), label + "the second caller is waiting");
        state->releaseStat();
        requireEq(first.get().status.code, StorageErrorCode::Cancelled, label + "the first stat reports cancellation");
        requireEq(waiter.get().status.code, StorageErrorCode::Cancelled, label + "the waiter receives cancellation");
        requireEq(state->statCalls.load(), std::size_t{ 1 }, label + "the waiter shared the cancelled stat");

        bool answeredFromScope = true;
        requireEq(stat(&answeredFromScope).status.code, StorageErrorCode::Cancelled, label + "the retry is cancelled");
        require(!answeredFromScope, label + "the scope did not keep the cancellation");
        requireEq(state->statCalls.load(), std::size_t{ 2 }, label + "the retry reaches the bridge");

        state->setStatus(identifier, StorageStatus::success());
        require(stat(&answeredFromScope).status.ok() && !answeredFromScope, label + "a fresh stat succeeds");
        require(stat(&answeredFromScope).status.ok() && answeredFromScope, label + "the scope keeps the success");
        requireEq(state->statCalls.load(), std::size_t{ 3 }, label + "the successful result costs one bridge stat");
    }
}

void testStatScopeKeepsABridgeExceptionAsAFailure()
{
    using namespace ovstorage::usd_resolver;

    for (const ScopeCase& scopeCase : kScopeCases)
    {
        const bool verifies = scopeCase.verifies;
        const ScopedStat kind = scopeCase.kind;
        const std::string label = scopeCaseLabel(scopeCase);
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto identifier = existenceIdentifier("scope/throws.usd");
        state->setStatus(identifier, StorageStatus::success());
        auto created = makeStatScopeStorage(state, verifies);
        require(created.ok() && static_cast<bool>(created.storage), label + "stat-scope storage is created");
        if (!created.ok() || !created.storage)
        {
            continue;
        }
        auto& storage = *created.storage;
        const auto scope = createStatScope();

        state->armStatFault(ExistenceBridgeState::StatFault::Throw);
        const auto thrown = storage.statInScope(*scope, identifier, kind);
        require(thrown.status.code == StorageErrorCode::BackendError &&
                thrown.status.message.find("existence test stat threw") != std::string::npos,
            label + "a throwing bridge stat is a BackendError naming the exception: " + thrown.status.message);
        requireEq(storage.statInScope(*scope, identifier, kind).status.code, StorageErrorCode::BackendError,
            label + "the scope keeps that failure like any other");
        requireEq(state->statCalls.load(), std::size_t{ 1 }, label + "the failure is not retried within the scope");
        require(storage.statInScope(*createStatScope(), identifier, kind).status.ok(),
            label + "the next scope stats again and succeeds");
    }
}

void statScopeRetriesAfterAStatThatDidNotComplete(ovstorage::usd_resolver::ScopedStat kind)
{
    using namespace ovstorage::usd_resolver;

    if (!allocationFailureInjectionReachesCoreLibrary())
    {
        std::cout << "SKIP: scoped stat completion fault: allocation injection does not reach the core library\n";
        return;
    }

    auto state = std::make_shared<ExistenceBridgeState>();
    const auto identifier = existenceIdentifier("scope/completion-fault.usd");
    state->setStatus(identifier, StorageStatus::success());
    auto created = makeStatScopeStorage(state, /* verifiesExistence = */ false);
    require(created.ok() && static_cast<bool>(created.storage), "stat-scope storage is created");
    if (!created.ok() || !created.storage)
    {
        return;
    }
    auto& storage = *created.storage;
    const auto scope = createStatScope();

    // The bridge throws, and reporting it fails to allocate: the call ends
    // with that exception instead of a result.
    state->armStatFault(ExistenceBridgeState::StatFault::ThrowLargeException);
    const auto before = injectedAllocationFailureCount();
    bool threw = false;
    try
    {
        (void)storage.statInScope(*scope, identifier, kind);
    }
    catch (const std::bad_alloc&)
    {
        threw = true;
    }
    disarmAllocationFailure();
    require(threw, "a scoped stat that cannot report its failure propagates the exception");
    requireEq(injectedAllocationFailureCount(), before + 1, "the scoped stat consumed the injected allocation failure");

    require(storage.statInScope(*scope, identifier, kind).status.ok(),
        "the scope keeps nothing from a stat that did not complete, so the next call stats again");
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "the retry reaches the bridge");
    require(storage.statInScope(*scope, identifier, kind).status.ok(), "the retry's result is kept");
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "and answers the next call");
}

void testStatScopeRetriesAfterAStatThatDidNotComplete()
{
    // A non-verifying storage, so either kind of stat goes straight to the
    // bridge and its exception reaches the scope.
    statScopeRetriesAfterAStatThatDidNotComplete(ovstorage::usd_resolver::ScopedStat::Existence);
    statScopeRetriesAfterAStatThatDidNotComplete(ovstorage::usd_resolver::ScopedStat::Metadata);
    statScopeRetriesAfterAStatThatDidNotComplete(ovstorage::usd_resolver::ScopedStat::ExistenceThenMetadata);
}

void testStorageSchemeNarrowingStopsBeforeBridge()
{
    using namespace ovstorage::usd_resolver;

    const auto defaults = defaultResolverOptions();
    require(!defaults.remoteUriSchemes.empty(),
        "default storage options enable at least one core remote scheme");
    if (defaults.remoteUriSchemes.empty())
    {
        return;
    }

    const std::string allowedScheme = defaults.remoteUriSchemes.front();
    auto calls = std::make_shared<BridgeCallCounts>();
    auto storage = makeCountingStorage({ upperCase(allowedScheme) }, calls);
    require(storage.ok() && static_cast<bool>(storage.storage),
        "storage accepts a mixed-case narrowing of a core remote scheme");
    if (!storage.ok() || !storage.storage)
    {
        return;
    }

    const std::string allowedIdentifier =
        upperCase(allowedScheme) + "://example.com/allowed.usd";
    require(storage.storage->supportsRemoteIdentifier(allowedIdentifier),
        "supportsRemoteIdentifier is case-insensitive");

    const auto allowedMaterialize = storage.storage->materialize(allowedIdentifier);
    requireEq(allowedMaterialize.status.code, StorageErrorCode::NotFound,
        "enabled-scheme materialize reaches the counting bridge");
    const auto allowedStat = storage.storage->stat(allowedIdentifier);
    requireEq(allowedStat.status.code, StorageErrorCode::NotFound,
        "enabled-scheme stat reaches the counting bridge");
    StorageWriteRequest allowedWrite;
    allowedWrite.identifier = allowedIdentifier;
    allowedWrite.bytes = bytes("allowed");
    require(storage.storage->write(allowedWrite).status.ok(),
        "enabled-scheme write reaches the counting bridge");
    const std::string decoratedAllowedIdentifier =
        upperCase(allowedScheme) +
        "://EXAMPLE.COM/nested/../allowed.usd:SDF_FORMAT_ARGS:target=default";
    const std::string canonicalAllowedIdentifier =
        allowedScheme + "://example.com/allowed.usd";
    require(storage.storage->canWriteRoute(decoratedAllowedIdentifier),
        "enabled-scheme route query reaches the counting bridge");
    require(storage.storage->canWriteIfMatchRoute(decoratedAllowedIdentifier),
        "enabled-scheme If-Match route query reaches the counting bridge");
    requireEq(storage.storage->checkWriteAccess(decoratedAllowedIdentifier).outcome,
        StorageWriteAccessOutcome::Allowed, "enabled-scheme access query reaches the counting bridge");
    requireEq(calls->lastCheckWriteAccess(), canonicalAllowedIdentifier,
        "access query receives the canonical provider target");
    requireEq(calls->checkWriteAccess.load(), std::size_t{ 1 },
        "enabled-scheme access query called the bridge once");
    require(storage.storage->canWriteNoOverwriteRoute(decoratedAllowedIdentifier),
        "enabled-scheme create-only route query reaches the counting bridge");
    requireEq(calls->lastCanWriteRoute(), canonicalAllowedIdentifier,
        "write-route query receives the canonical provider target");
    requireEq(calls->lastCanWriteIfMatchRoute(), canonicalAllowedIdentifier,
        "If-Match route query receives the canonical provider target");
    requireEq(calls->lastCanWriteNoOverwriteRoute(), canonicalAllowedIdentifier,
        "create-only route query receives the canonical provider target");
    requireEq(calls->materialize.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "enabled-scheme materialize called the bridge once");
    requireEq(calls->stat.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "enabled-scheme stat called the bridge once");
    requireEq(calls->write.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "enabled-scheme write called the bridge once");
    requireEq(calls->canWriteRoute.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "enabled-scheme write-route query called the bridge once");
    requireEq(calls->canWriteIfMatchRoute.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "enabled-scheme If-Match query called the bridge once");
    requireEq(calls->canWriteNoOverwriteRoute.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "enabled-scheme create-only query called the bridge once");

    const std::string packageInner =
        canonicalAllowedIdentifier + "[scene/root.usd]";
    require(!storage.storage->canWriteRoute(packageInner),
        "package-inner write-route query is rejected");
    require(!storage.storage->canWriteIfMatchRoute(packageInner),
        "package-inner If-Match route query is rejected");
    const auto packageAccess = storage.storage->checkWriteAccess(packageInner);
    requireEq(packageAccess.outcome, StorageWriteAccessOutcome::Error, "package-inner access query is an error");
    requireEq(packageAccess.status.code, StorageErrorCode::InvalidArgument,
        "package-inner access query is rejected");
    requireEq(packageAccess.status.message, std::string("package-inner identifiers are not writable storage objects"),
        "package-inner access query explains the rejection");
    requireEq(calls->checkWriteAccess.load(), std::size_t{ 1 },
        "package-inner access query stops before the bridge");
    require(!storage.storage->canWriteNoOverwriteRoute(packageInner),
        "package-inner create-only route query is rejected");
    requireEq(calls->canWriteRoute.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "package-inner write-route query stops before the bridge");
    requireEq(calls->canWriteIfMatchRoute.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "package-inner If-Match query stops before the bridge");
    requireEq(calls->canWriteNoOverwriteRoute.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "package-inner create-only query stops before the bridge");

    if (defaults.remoteUriSchemes.size() < 2)
    {
        std::cout << "skipping testStorageSchemeNarrowingStopsBeforeBridge disabled-scheme half; "
                     "default storage options enable fewer than two core remote schemes\n";
        return;
    }

    const std::string disabledScheme = defaults.remoteUriSchemes[1];
    const std::string disabledIdentifier =
        upperCase(disabledScheme) + "://example.com/disabled.usd";
    require(!storage.storage->supportsRemoteIdentifier(disabledIdentifier),
        "storage narrowing excludes another core remote scheme");

    const auto materializeBefore = calls->materialize.load(std::memory_order_relaxed);
    const auto statBefore = calls->stat.load(std::memory_order_relaxed);
    const auto writeBefore = calls->write.load(std::memory_order_relaxed);
    const auto routeBefore = calls->canWriteRoute.load(std::memory_order_relaxed);
    const auto ifMatchBefore = calls->canWriteIfMatchRoute.load(std::memory_order_relaxed);
    const auto accessBefore = calls->checkWriteAccess.load(std::memory_order_relaxed);
    const auto noOverwriteBefore = calls->canWriteNoOverwriteRoute.load(std::memory_order_relaxed);

    const auto disabledMaterialize = storage.storage->materialize(disabledIdentifier);
    requireEq(disabledMaterialize.status.code, StorageErrorCode::Unsupported,
        "disabled-scheme materialize is rejected");
    const auto disabledStat = storage.storage->stat(disabledIdentifier);
    requireEq(disabledStat.status.code, StorageErrorCode::Unsupported,
        "disabled-scheme stat is rejected");
    StorageWriteRequest disabledWrite;
    disabledWrite.identifier = disabledIdentifier;
    disabledWrite.bytes = bytes("disabled");
    requireEq(storage.storage->write(disabledWrite).status.code,
        StorageErrorCode::Unsupported,
        "disabled-scheme write is rejected");
    require(!storage.storage->canWriteRoute(disabledIdentifier),
        "disabled-scheme write-route query is rejected");
    require(!storage.storage->canWriteIfMatchRoute(disabledIdentifier),
        "disabled-scheme If-Match route query is rejected");
    const auto disabledAccess = storage.storage->checkWriteAccess(disabledIdentifier);
    requireEq(disabledAccess.outcome, StorageWriteAccessOutcome::Error, "disabled-scheme access query is an error");
    requireEq(disabledAccess.status.code, StorageErrorCode::Unsupported,
        "disabled-scheme access query is rejected");
    requireEq(disabledAccess.status.message, std::string("identifier scheme is disabled for this resolver storage"),
        "disabled-scheme access query explains the rejection");
    requireEq(calls->checkWriteAccess.load(), accessBefore,
        "disabled-scheme access query stops before the bridge");
    require(!storage.storage->canWriteNoOverwriteRoute(disabledIdentifier),
        "disabled-scheme create-only route query is rejected");

    requireEq(calls->materialize.load(std::memory_order_relaxed), materializeBefore,
        "disabled-scheme materialize stops before the bridge");
    requireEq(calls->stat.load(std::memory_order_relaxed), statBefore,
        "disabled-scheme stat stops before the bridge");
    requireEq(calls->write.load(std::memory_order_relaxed), writeBefore,
        "disabled-scheme write stops before the bridge");
    requireEq(calls->canWriteRoute.load(std::memory_order_relaxed), routeBefore,
        "disabled-scheme route query stops before the bridge");
    requireEq(calls->canWriteIfMatchRoute.load(std::memory_order_relaxed), ifMatchBefore,
        "disabled-scheme If-Match query stops before the bridge");
    requireEq(calls->canWriteNoOverwriteRoute.load(std::memory_order_relaxed), noOverwriteBefore,
        "disabled-scheme create-only query stops before the bridge");
}

void testNarrowedStoragesRemainIsolated()
{
    using namespace ovstorage::usd_resolver;

    const auto defaults = defaultResolverOptions();
    if (defaults.remoteUriSchemes.size() < 2)
    {
        std::cout << "skipping testNarrowedStoragesRemainIsolated; "
                     "default storage options enable fewer than two core remote schemes\n";
        return;
    }

    const std::string schemeA = defaults.remoteUriSchemes[0];
    const std::string schemeB = defaults.remoteUriSchemes[1];
    const std::string identifierA = schemeA + "://example.com/a.usd";
    const std::string identifierB = schemeB + "://example.com/b.usd";
    auto callsA = std::make_shared<BridgeCallCounts>();
    auto callsB = std::make_shared<BridgeCallCounts>();
    auto storageA = makeCountingStorage({ schemeA }, callsA);
    auto storageB = makeCountingStorage({ schemeB }, callsB);
    require(storageA.ok() && storageB.ok(),
        "two differently narrowed storages are created");
    if (!storageA.ok() || !storageB.ok())
    {
        return;
    }

    require(storageA.storage->supportsRemoteIdentifier(identifierA),
        "storage A supports its configured scheme");
    require(!storageA.storage->supportsRemoteIdentifier(identifierB),
        "storage A excludes storage B's scheme");
    require(storageB.storage->supportsRemoteIdentifier(identifierB),
        "storage B supports its configured scheme");
    require(!storageB.storage->supportsRemoteIdentifier(identifierA),
        "storage B excludes storage A's scheme");

    requireEq(storageA.storage->stat(identifierA).status.code,
        StorageErrorCode::NotFound,
        "storage A routes its own scheme to bridge A");
    requireEq(storageA.storage->stat(identifierB).status.code,
        StorageErrorCode::Unsupported,
        "storage A rejects storage B's scheme");
    requireEq(storageB.storage->stat(identifierB).status.code,
        StorageErrorCode::NotFound,
        "storage B routes its own scheme to bridge B");
    requireEq(storageB.storage->stat(identifierA).status.code,
        StorageErrorCode::Unsupported,
        "storage B rejects storage A's scheme");
    requireEq(callsA->stat.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "storage A only called bridge A for its own scheme");
    requireEq(callsB->stat.load(std::memory_order_relaxed),
        static_cast<std::size_t>(1),
        "storage B only called bridge B for its own scheme");
}

void testStorageWideningRemainsInvalid()
{
    using namespace ovstorage::usd_resolver;

    const auto advertised = defaultResolverOptions().remoteUriSchemes;
    // Start with two letters to exercise rejection of a non-core scheme
    // after the Windows drive-letter length check.
    std::string sentinel = "zz";
    while (std::any_of(advertised.begin(), advertised.end(),
        [&](const std::string& scheme) { return scheme == sentinel; }))
    {
        sentinel.push_back('z');
    }

    auto calls = std::make_shared<BridgeCallCounts>();
    auto storage = makeCountingStorage({ sentinel }, calls);
    require(!storage.ok(),
        "storage creation rejects widening beyond the fixed core remote schemes");
    requireEq(storage.status.code, StorageErrorCode::InvalidArgument,
        "storage widening reports InvalidArgument");
}

// A gate for both a bridge call and bridge destruction. Waiting on destruction
// separately proves that concurrent close callers wait for release, not merely
// for the closed flag or for the last provider operation to return.
struct CloseBridgeState
{
    std::mutex mutex;
    std::condition_variable condition;
    bool callEntered = false;
    bool allowCall = true;
    bool destructionEntered = false;
    bool allowDestruction = true;
    bool throwCall = false;
    std::atomic<bool> timedOut{ false };
    std::atomic<std::size_t> calls{ 0 };
    std::atomic<std::size_t> destroyed{ 0 };

    void gate(bool& entered, bool& allowed)
    {
        std::unique_lock<std::mutex> lock(mutex);
        entered = true;
        condition.notify_all();
        if (!condition.wait_for(lock, std::chrono::seconds(5), [&]() { return allowed; }))
        {
            timedOut = true;
        }
    }

    bool waitFor(bool& entered)
    {
        std::unique_lock<std::mutex> lock(mutex);
        return condition.wait_for(lock, std::chrono::seconds(5), [&]() { return entered; });
    }

    void release(bool& allowed)
    {
        std::lock_guard<std::mutex> lock(mutex);
        allowed = true;
        condition.notify_all();
    }

    void call()
    {
        ++calls;
        gate(callEntered, allowCall);
        if (throwCall)
        {
            throw std::runtime_error("close test bridge exception");
        }
    }
};

class CloseStorageBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    explicit CloseStorageBridge(std::shared_ptr<CloseBridgeState> state) : m_state(std::move(state)) {}
    ~CloseStorageBridge() override
    {
        m_state->gate(m_state->destructionEntered, m_state->allowDestruction);
        ++m_state->destroyed;
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        m_state->call();
        return { true, true, true, true, true, true, true };
    }
    ovstorage::usd_resolver::StorageStatResult stat(std::string_view) override
    {
        m_state->call();
        return {};
    }
    ovstorage::usd_resolver::StorageReadResult read(
        const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        m_state->call();
        return {};
    }
    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        m_state->call();
        std::error_code error;
        auto file = createFakeLeaseFile(identifier, bytes("leased bytes"), error);
        if (!file)
        {
            throw std::runtime_error("close test lease creation failed: " + error.message());
        }
        return { ovstorage::usd_resolver::StorageStatus::success(), fakeLeasePathString(*file),
            std::make_unique<FakeLocalLease>(std::move(file)), std::nullopt };
    }
    ovstorage::usd_resolver::StorageWriteResult write(
        const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        m_state->call();
        return {};
    }

private:
    std::shared_ptr<CloseBridgeState> m_state;
};

ovstorage::usd_resolver::ResolverOptions closeTestOptions(const std::shared_ptr<CloseBridgeState>& state)
{
    auto options = ovstorage::usd_resolver::defaultResolverOptions();
    options.storageBridgeFactory = [state]() { return std::make_unique<CloseStorageBridge>(state); };
    return options;
}

void requireClosedStatus(const ovstorage::usd_resolver::StorageStatus& status)
{
    using namespace ovstorage::usd_resolver;
    requireEq(status.code, StorageErrorCode::Unavailable, "closed storage call reports Unavailable");
    requireEq(status.message, std::string("storage closed"), "closed storage call has stable message");
}

void testCloseDropsBridgeWhileOtherOwnersSurvive()
{
    using namespace ovstorage::usd_resolver;
    const auto identifier = existenceIdentifier("surviving-owner.usda");
    auto destroyed = std::make_shared<std::atomic<int>>(0);
    auto options = defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    options.resolveExistencePositiveTtl = std::chrono::minutes(1);
    options.storageBridgeFactory = [identifier, destroyed]() {
        return std::make_unique<FakeStorageBridge>(
            std::map<std::string, std::vector<std::uint8_t>>{ { identifier, bytes("#usda 1.0\n") } },
            "fake object not found", true, destroyed);
    };
    std::vector<ResolverTraceEvent> events;
    options.traceSink = [&](const ResolverTraceEvent& event) { events.push_back(event); };
    auto storage = std::make_shared<ResolverStorage>(std::move(options));
    std::shared_ptr<ResolverStorage> stray = storage;
    require(storage->resolveExistence(identifier).status.ok(), "prime surviving owner's positive cache");
    require(storage->resolveExistence(identifier).status.ok(), "read surviving owner's positive cache");
    require(std::any_of(events.begin(), events.end(), [](const ResolverTraceEvent& event) {
        return event.operation == "resolve_existence_cache.hit";
    }), "surviving-owner test starts with a cached success");
    auto materialized = storage->materialize(identifier);
    require(materialized.ok(), "surviving-owner test holds a materialized asset");
    const auto leasedPath = materialized.asset.path();

    events.clear();
    requireEq(storage->close(), std::size_t{ 1 }, "close reports the surviving asset lease");
    requireEq(destroyed->load(), 1, "close destroys the bridge despite another storage owner");
    require(stray->isClosed(), "surviving storage owner observes closure");
    requireClosedStatus(stray->stat(identifier).status);
    requireClosedStatus(stray->materialize(identifier).status);
    requireClosedStatus(stray->resolveExistence(identifier).status);
    StorageWriteRequest request;
    request.identifier = identifier;
    request.bytes = bytes("replacement");
    requireClosedStatus(stray->write(std::move(request)).status);
    const auto caps = stray->storageCapabilities();
    require(!caps.canStat && !caps.canRead && !caps.canReadRange && !caps.canMaterialize &&
        !caps.canWrite && !caps.canWriteNoOverwrite && !caps.canWriteIfMatch,
        "surviving owner advertises no storage capabilities");
    require(!stray->canWriteRoute(identifier), "surviving owner has no write route");
    require(!stray->routesIdentifier(identifier), "surviving owner routes nothing");
    require(!stray->canWriteIfMatchRoute(identifier), "surviving owner has no If-Match route");
    const auto access = stray->checkWriteAccess(identifier);
    requireEq(access.outcome, StorageWriteAccessOutcome::Error, "closed storage returns an access error");
    requireClosedStatus(access.status);
    require(!stray->canWriteNoOverwriteRoute(identifier), "surviving owner has no create-only route");
    requireEq(stray->rangeReadModeForRoute(identifier), StorageRangeReadMode::Unavailable,
        "surviving owner has no range-read route");
    require(stray->supportsRemoteIdentifier(identifier), "closure preserves remote identifier ownership");
    for (const auto* operation : { "open_asset.end", "stat.end", "write_access.end" })
    {
        require(std::any_of(events.begin(), events.end(), [&](const ResolverTraceEvent& event) {
            return event.operation == operation && event.status.code == StorageErrorCode::Unavailable;
        }), std::string("surviving owner traces Unavailable for ") + operation);
    }
    require(std::none_of(events.begin(), events.end(), [](const ResolverTraceEvent& event) {
        return event.operation.find("resolve_existence_cache.") == 0;
    }), "close and later calls neither access nor invalidate the existence cache");
    require(std::filesystem::exists(leasedPath), "close preserves the surviving asset's file");
    materialized.asset = {};
    require(!std::filesystem::exists(leasedPath), "dropping the surviving lease removes its file");
    requireEq(stray->close(), std::size_t{ 0 }, "repeated close observes the dropped lease");
    requireEq(destroyed->load(), 1, "repeated close does not destroy the bridge twice");
    storage.reset();
    stray.reset();
    requireEq(destroyed->load(), 1, "releasing both storage owners does not destroy the bridge twice");
}

void testCloseReleasesFactoryCapturesBeforeReturning()
{
    using namespace ovstorage::usd_resolver;
    auto bridgeState = std::make_shared<CloseBridgeState>();
    auto captureState = std::make_shared<CloseBridgeState>();
    captureState->allowDestruction = false;
    ResolverStorage* storageForCleanup = nullptr;
    StorageStatus cleanupStatus;
    std::size_t bridgesDestroyedAtCleanup = 0;
    // Model a stack handle owned only by the factory, independently of the
    // returned bridge. Its final release re-enters the storage and then blocks.
    auto stackHandle = std::shared_ptr<int>(new int(0), [&](int* value) {
        delete value;
        bridgesDestroyedAtCleanup = bridgeState->destroyed.load();
        if (storageForCleanup)
        {
            cleanupStatus = storageForCleanup->stat(existenceIdentifier("factory-cleanup.usd")).status;
        }
        captureState->gate(captureState->destructionEntered, captureState->allowDestruction);
        ++captureState->destroyed;
    });
    const std::weak_ptr<int> stackLifetime = stackHandle;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [stackHandle = std::move(stackHandle), bridgeState]() {
        return std::make_unique<CloseStorageBridge>(bridgeState);
    };
    auto storage = std::make_shared<ResolverStorage>(std::move(options));
    auto stray = storage;
    storageForCleanup = storage.get();
    require(!stackLifetime.expired(), "unclosed storage retains its factory's stack handle");

    auto first = std::async(std::launch::async, [&]() {
        storage->close();
        return captureState->destroyed.load();
    });
    require(captureState->waitFor(captureState->destructionEntered),
        "close releases factory captures and permits fail-closed cleanup reentry");
    std::promise<void> secondStarted;
    auto second = std::async(std::launch::async, [&]() {
        secondStarted.set_value();
        stray->close();
        return captureState->destroyed.load();
    });
    require(secondStarted.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready,
        "concurrent closer starts during factory cleanup");
    require(first.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
        "first close waits for factory capture destruction");
    require(second.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
        "concurrent close waits for factory capture destruction");
    captureState->release(captureState->allowDestruction);
    requireEq(first.get(), std::size_t{ 1 }, "first close returns after factory capture release");
    requireEq(second.get(), std::size_t{ 1 }, "concurrent close returns after factory capture release");
    requireEq(bridgesDestroyedAtCleanup, std::size_t{ 1 }, "bridge destruction precedes factory cleanup");
    requireClosedStatus(cleanupStatus);
    requireEq(bridgeState->calls.load(), std::size_t{ 0 }, "factory cleanup cannot call the released bridge");
    require(stackLifetime.expired(), "close drops the factory's stack handle while a stray owner survives");
    requireEq(stray->close(), std::size_t{ 0 }, "repeated close has no live leases");
    requireEq(captureState->destroyed.load(), std::size_t{ 1 }, "factory capture is released exactly once");
    // Also keep cleanup safe if a regression retains the capture until teardown.
    storageForCleanup = nullptr;
    storage.reset();
    stray.reset();
    requireEq(captureState->destroyed.load(), std::size_t{ 1 }, "storage destruction does not repeat factory cleanup");
    require(!captureState->timedOut, "factory cleanup gate was explicitly released");
}

void testCloseWaitsForInFlightBridgeCall()
{
    using namespace ovstorage::usd_resolver;
    auto state = std::make_shared<ExistenceBridgeState>();
    auto storage = std::make_shared<ResolverStorage>(makeExistenceOptions(state));
    const auto identifier = existenceIdentifier("close-race.usd");
    state->armBlockedStat();
    StorageStatResult original;
    std::thread worker([&]() { original = storage->stat(identifier); });
    require(state->waitForBlockedStat(std::chrono::seconds(5)), "stat enters bridge before close race");

    std::atomic<bool> closeReturned{ false };
    std::atomic<bool> invalidResult{ false };
    std::atomic<int> racersStarted{ 0 };
    std::atomic<int> racersObservedClosure{ 0 };
    constexpr int racerCount = 4;
    const auto isClosedStatus = [](const StorageStatus& status) {
        return status.code == StorageErrorCode::Unavailable &&
            status.message.find("storage closed") != std::string::npos;
    };
    std::vector<std::thread> racers;
    for (int i = 0; i < racerCount; ++i)
    {
        racers.emplace_back([&]() {
            bool started = false;
            bool observedClosure = false;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            do
            {
                const auto stat = storage->stat(identifier);
                const auto materialized = storage->materialize(identifier);
                const bool statClosed = isClosedStatus(stat.status);
                const bool materializeClosed = isClosedStatus(materialized.status);
                if ((!statClosed && (stat.status.code != StorageErrorCode::NotFound ||
                        stat.status.message != "existence test object not found")) ||
                    (!materializeClosed && (materialized.status.code != StorageErrorCode::Unsupported ||
                        materialized.status.message != "not used by existence tests")))
                {
                    invalidResult = true;
                }
                if (!started)
                {
                    started = true;
                    ++racersStarted;
                }
                if (statClosed && materializeClosed && !observedClosure)
                {
                    observedClosure = true;
                    ++racersObservedClosure;
                }
                std::this_thread::yield();
            } while (!closeReturned && std::chrono::steady_clock::now() < deadline);
        });
    }
    const auto waitForCount = [](const std::atomic<int>& count, int expected) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (count.load() != expected && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::yield();
        }
        return count.load() == expected;
    };
    require(waitForCount(racersStarted, racerCount), "all racers exercise the open storage");
    std::size_t closeLeases = 1;
    std::thread closer([&]() {
        closeLeases = storage->close();
        closeReturned = true;
    });
    // Require each racer to see the closed gate while the original call is
    // still blocked; this prevents a scheduling-dependent, empty race test.
    require(waitForCount(racersObservedClosure, racerCount), "all racers observe closure while stat is blocked");
    require(storage->isClosed(), "close publishes closure before the blocked stat completes");
    require(!closeReturned, "close cannot return while the original stat is blocked");
    requireEq(state->destroyed.load(), 0, "bridge remains alive until the blocked stat completes");
    state->releaseStat();
    worker.join();
    closer.join();
    for (auto& racer : racers)
    {
        racer.join();
    }
    requireEq(original.status.code, StorageErrorCode::NotFound, "in-flight stat returns its real result");
    requireEq(original.status.message, std::string("existence test object not found"),
        "in-flight stat preserves its provider diagnostic");
    require(closeReturned, "close returns after the blocked stat completes");
    requireEq(closeLeases, std::size_t{ 0 }, "drained close reports no leases");
    requireEq(state->destroyed.load(), 1, "racing close destroys the bridge once");
    require(!state->destroyedWhileStatInFlight, "bridge destruction follows every stat completion");
    require(!invalidResult, "racers see only real provider results or storage-closed failures");
}

struct PendingCallState
{
    std::mutex mutex;
    std::condition_variable condition;
    bool cancelled = false;
    int entered = 0;
    int served = 0;
    int cancellations = 0;
    int destroyed = 0;
    std::function<void()> onCancel;
};

class PendingCallBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    explicit PendingCallBridge(PendingCallState& state) : m_state(state) {}
    ~PendingCallBridge() override { ++m_state.destroyed; }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        return { true, true, false, true, true };
    }
    ovstorage::usd_resolver::StorageStatResult stat(std::string_view) override
    {
        return { waitForCancellation(), std::nullopt };
    }
    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view) override
    {
        return { waitForCancellation(), {}, nullptr, std::nullopt };
    }
    ovstorage::usd_resolver::StorageWriteResult write(const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        return { waitForCancellation(), std::nullopt };
    }
    ovstorage::usd_resolver::StorageReadResult read(const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        return { waitForCancellation(), {}, std::nullopt };
    }
    void cancelPending() override
    {
        {
            std::lock_guard<std::mutex> lock(m_state.mutex);
            ++m_state.cancellations;
            m_state.cancelled = true;
        }
        m_state.condition.notify_all();
        m_state.onCancel();
    }

private:
    ovstorage::usd_resolver::StorageStatus waitForCancellation()
    {
        using namespace ovstorage::usd_resolver;
        std::unique_lock<std::mutex> lock(m_state.mutex);
        ++m_state.entered;
        m_state.condition.notify_all();
        if (m_state.condition.wait_for(lock, std::chrono::seconds(5), [&]() { return m_state.cancelled; }))
        {
            return StorageStatus::error(StorageErrorCode::Cancelled, "operation cancelled");
        }
        ++m_state.served;
        return StorageStatus::error(StorageErrorCode::NotFound, "unblocked without cancellation");
    }

    PendingCallState& m_state;
};

template <typename T>
T getCloseTestResult(std::future<T>& result, const char* operation)
{
    if (result.wait_for(std::chrono::seconds(5)) != std::future_status::ready)
    {
        // Unwinding would join the blocked async task.
        std::cerr << "FAIL: " << operation << " did not finish within five seconds\n";
        std::_Exit(EXIT_FAILURE);
    }
    return result.get();
}

void testCloseCancelsCallsHeldOnTheBridge()
{
    using namespace ovstorage::usd_resolver;
    PendingCallState state;
    TraceCounts traces;
    auto options = defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    options.traceSink = traces.sink();
    options.storageBridgeFactory = [&]() { return std::make_unique<PendingCallBridge>(state); };
    ResolverStorage storage(std::move(options));
    const auto identifier = existenceIdentifier("cancelled.usda");
    bool closedAtCancel = false;
    StorageStatus statusDuringCancel;
    state.onCancel = [&]() {
        closedAtCancel = storage.isClosed();
        // Admission takes the storage mutex, so this also checks that close unlocked it.
        statusDuringCancel = storage.stat(identifier).status;
    };

    auto stat = std::async(std::launch::async, [&]() { return storage.stat(identifier); });
    auto existence = std::async(std::launch::async, [&]() { return storage.resolveExistence(identifier); });
    auto materialize = std::async(std::launch::async, [&]() { return storage.materialize(identifier); });
    {
        std::unique_lock<std::mutex> lock(state.mutex);
        require(state.condition.wait_for(lock, std::chrono::seconds(5), [&]() { return state.entered == 3; }),
            "stat, existence and materialize are all parked before close");
    }
    const auto scope = createStatScope();
    auto scoped = std::async(std::launch::async, [&]() {
        return storage.statInScope(*scope, identifier, ScopedStat::Existence);
    });
    require(traces.waitFor("resolve_existence_cache.wait", 1, std::chrono::seconds(5)),
        "the new scope is waiting on the older existence probe before close");
    auto close = std::async(std::launch::async, [&]() { return storage.close(); });
    requireEq(getCloseTestResult(close, "close"), std::size_t{ 0 }, "cancelling close reports no leases");
    requireEq(getCloseTestResult(stat, "stat").status.code, StorageErrorCode::Cancelled, "held stat is cancelled");
    requireEq(getCloseTestResult(existence, "resolveExistence").status.code, StorageErrorCode::Cancelled,
        "held existence probe is cancelled");
    requireEq(getCloseTestResult(scoped, "statInScope").status.code, StorageErrorCode::Cancelled,
        "the scoped waiter receives the older probe's cancellation");
    const auto materialized = getCloseTestResult(materialize, "materialize");
    requireEq(materialized.status.code, StorageErrorCode::Cancelled, "held materialization is cancelled");
    require(!materialized.asset.valid(), "cancelled materialization returns no asset");
    require(closedAtCancel, "close marks the storage closed before cancelling");
    requireClosedStatus(statusDuringCancel);
    requireEq(state.cancellations, 1, "close cancels pending calls once");
    requireEq(state.served, 0, "no held calls were served");
    requireEq(state.destroyed, 1, "close destroys the cancelled bridge once");
    requireClosedStatus(storage.resolveExistence(identifier).status);
    requireEq(traces.count("resolve_existence_cache.hit"), std::size_t{ 0 }, "cancelled probe produces no cache hit");
}

void testCloseSurvivesAThrowingCancelPending()
{
    using namespace ovstorage::usd_resolver;
    PendingCallState state;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [&]() { return std::make_unique<PendingCallBridge>(state); };
    ResolverStorage storage(std::move(options));
    std::promise<void> cancelEntered, secondStarted, releaseCancel;
    auto entered = cancelEntered.get_future();
    auto started = secondStarted.get_future();
    auto release = releaseCancel.get_future();
    state.onCancel = [&]() {
        cancelEntered.set_value();
        getCloseTestResult(release, "throwing cancelPending release");
        throw std::runtime_error("cancellation failed");
    };
    auto first = std::async(std::launch::async, [&]() { return storage.close(); });
    getCloseTestResult(entered, "cancelPending entry");
    auto second = std::async(std::launch::async, [&]() {
        secondStarted.set_value();
        return storage.close();
    });
    getCloseTestResult(started, "concurrent closer startup");
    require(second.wait_for(std::chrono::milliseconds(50)) == std::future_status::timeout,
        "concurrent close waits while the throwing cancellation hook is held");
    releaseCancel.set_value();
    requireEq(getCloseTestResult(first, "first close"), std::size_t{ 0 }, "close handles a cancellation exception");
    requireEq(getCloseTestResult(second, "concurrent close"), std::size_t{ 0 }, "concurrent close completes");
    requireEq(storage.close(), std::size_t{ 0 }, "subsequent close is a no-op");
    requireEq(state.cancellations, 1, "throwing cancellation is called once");
    requireEq(state.destroyed, 1, "bridge is destroyed once despite cancellation throwing");
}

void testCloseIsIdempotentAndConcurrent()
{
    using namespace ovstorage::usd_resolver;
    auto destroyed = std::make_shared<std::atomic<int>>(0);
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [destroyed]() {
        return std::make_unique<FakeStorageBridge>(
            std::map<std::string, std::vector<std::uint8_t>>{}, "fake object not found", false, destroyed);
    };
    auto storage = std::make_shared<ResolverStorage>(std::move(options));
    std::promise<void> start;
    auto readyToStart = start.get_future().share();
    std::promise<void> firstReady;
    std::promise<void> secondReady;
    auto close = [&](std::promise<void>& ready) {
        ready.set_value();
        readyToStart.wait();
        return storage->close();
    };
    auto first = std::async(std::launch::async, [&]() { return close(firstReady); });
    auto second = std::async(std::launch::async, [&]() { return close(secondReady); });
    require(firstReady.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready,
        "first closer reaches the shared start gate");
    require(secondReady.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready,
        "second closer reaches the shared start gate");
    start.set_value();
    requireEq(first.get(), std::size_t{ 0 }, "first concurrent close returns without leases");
    requireEq(second.get(), std::size_t{ 0 }, "second concurrent close returns without leases");
    require(storage->isClosed(), "concurrent close leaves the storage closed");
    requireEq(destroyed->load(), 1, "concurrent closers destroy the bridge exactly once");
    requireEq(storage->close(), std::size_t{ 0 }, "third sequential close is a no-op");
    storage.reset();
    requireEq(destroyed->load(), 1, "storage destruction after concurrent close is a no-op");
}

void testCloseDrainsEveryBridgeCallAndConcurrentClosers()
{
    using namespace ovstorage::usd_resolver;
    const auto identifier = existenceIdentifier("close.usd");
    const std::vector<std::function<void(ResolverStorage&)>> operations{
        [&](ResolverStorage& storage) { (void)storage.stat(identifier); },
        [&](ResolverStorage& storage) { (void)storage.materialize(identifier); },
        [&](ResolverStorage& storage) {
            StorageWriteRequest request;
            request.identifier = identifier;
            (void)storage.write(std::move(request));
        },
        [](ResolverStorage& storage) { (void)storage.storageCapabilities(); },
        [&](ResolverStorage& storage) { (void)storage.canWriteRoute(identifier); },
        [&](ResolverStorage& storage) { (void)storage.canWriteIfMatchRoute(identifier); },
        [&](ResolverStorage& storage) { (void)storage.canWriteNoOverwriteRoute(identifier); },
        [&](ResolverStorage& storage) { (void)storage.rangeReadModeForRoute(identifier); },
        [&](ResolverStorage& storage) { (void)storage.routesIdentifier(identifier); }
    };
    for (const auto& operation : operations)
    {
        auto state = std::make_shared<CloseBridgeState>();
        state->allowCall = false;
        state->allowDestruction = false;
        ResolverStorage storage(closeTestOptions(state));
        auto worker = std::async(std::launch::async, [&]() { operation(storage); });
        require(state->waitFor(state->callEntered), "bridge call entered before close");
        auto first = std::async(std::launch::async, [&]() {
            storage.close();
            return state->destroyed.load();
        });
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!storage.isClosed() && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::yield();
        }
        require(storage.isClosed(), "close marks the storage closed while the bridge call is blocked");
        auto second = std::async(std::launch::async, [&]() {
            storage.close();
            return state->destroyed.load();
        });
        require(first.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
            "first close waits for the bridge call");
        require(second.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
            "concurrent close waits for the bridge call");
        requireEq(state->destroyed.load(), std::size_t{ 0 }, "in-flight call keeps the bridge alive");
        requireClosedStatus(storage.stat(identifier).status);
        requireEq(state->calls.load(), std::size_t{ 1 }, "closed storage refuses new bridge calls while draining");

        state->release(state->allowCall);
        worker.get();
        require(state->waitFor(state->destructionEntered), "draining starts bridge destruction");
        require(first.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
            "first close waits for bridge destruction");
        require(second.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
            "concurrent close waits for bridge destruction");
        state->release(state->allowDestruction);
        requireEq(first.get(), std::size_t{ 1 }, "first close returns after bridge release");
        requireEq(second.get(), std::size_t{ 1 }, "concurrent close returns after bridge release");
        requireEq(storage.close(), std::size_t{ 0 }, "repeated close has no live leases");
        requireEq(state->destroyed.load(), std::size_t{ 1 }, "repeated close destroys the bridge only once");
        require(!state->timedOut, "bridge gates were explicitly released");

        auto throwingState = std::make_shared<CloseBridgeState>();
        throwingState->throwCall = true;
        ResolverStorage throwing(closeTestOptions(throwingState));
        bool caught = false;
        try
        {
            operation(throwing);
        }
        catch (const std::runtime_error&)
        {
            caught = true;
        }
        require(caught, "bridge exception reaches the caller");
        requireEq(throwing.close(), std::size_t{ 0 }, "exception unwinding releases the in-flight guard");
        requireEq(throwingState->destroyed.load(), std::size_t{ 1 }, "throwing bridge is released once");
    }
}

void testClosedStorageFailsClosedAndBypassesExistenceCache()
{
    using namespace ovstorage::usd_resolver;
    auto state = std::make_shared<ExistenceBridgeState>();
    const auto present = existenceIdentifier("present.usd");
    const auto missing = existenceIdentifier("missing.usd");
    state->setStatus(present, StorageStatus::success());
    auto options = makeExistenceOptions(state);
    options.resolveExistencePositiveTtl = std::chrono::minutes(1);
    options.resolveExistenceNegativeTtl = std::chrono::minutes(1);
    // An empty enabled subset lets us also verify closure takes precedence over
    // disabled-scheme errors.
    options.remoteUriSchemes.clear();
    std::vector<ResolverTraceEvent> events;
    options.traceSink = [&](const ResolverTraceEvent& event) { events.push_back(event); };
    ResolverStorage storage(std::move(options));
    // Non-claimed file identifiers bypass the remote scheme gate.
    const std::string cachedPresent = "file:///present.usd";
    const std::string cachedMissing = "file:///missing.usd";
    state->setStatus(cachedPresent, StorageStatus::success());
    require(storage.resolveExistence(cachedPresent).status.ok(), "prime positive existence cache");
    requireEq(storage.resolveExistence(cachedMissing).status.code, StorageErrorCode::NotFound,
        "prime negative existence cache");
    (void)storage.resolveExistence(cachedPresent);
    (void)storage.resolveExistence(cachedMissing);
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "positive and negative entries are cached");
    require(!storage.isClosed(), "storage starts open");
    requireEq(storage.close(), std::size_t{ 0 }, "close without leases reports zero");
    require(storage.isClosed(), "storage stays closed");

    for (const auto& identifier : { present, missing, cachedPresent, cachedMissing, present + "[inner.usd]" })
    {
        const auto checkTrace = [&](const std::string& operation) {
            requireEq(events.size(), std::size_t{ 2 }, "closed operation emits only begin/end, no cache events");
            if (events.size() == 2)
            {
                requireEq(events[0].operation, operation + ".begin", "closed call emits begin");
                requireEq(events[1].operation, operation + ".end", "closed call emits end");
                requireClosedStatus(events[1].status);
            }
        };
        events.clear();
        auto asset = storage.materialize(identifier);
        requireClosedStatus(asset.status);
        require(!asset.asset.valid() && !asset.metadata, "closed materialize returns no asset or metadata");
        checkTrace("open_asset");
        events.clear();
        auto stat = storage.stat(identifier);
        requireClosedStatus(stat.status);
        require(!stat.metadata, "closed stat returns no metadata");
        checkTrace("stat");
        events.clear();
        requireClosedStatus(storage.resolveExistence(identifier).status);
        checkTrace("stat");
        events.clear();
        StorageWriteRequest request;
        request.identifier = identifier;
        requireClosedStatus(storage.write(std::move(request)).status);
        checkTrace("write");
        require(!storage.canWriteRoute(identifier), "closed storage has no write route");
        require(!storage.routesIdentifier(identifier), "closed storage routes nothing");
        require(!storage.canWriteIfMatchRoute(identifier), "closed storage has no If-Match route");
        require(!storage.canWriteNoOverwriteRoute(identifier), "closed storage has no create-only route");
        requireEq(storage.rangeReadModeForRoute(identifier), StorageRangeReadMode::Unavailable,
            "closed storage has no range-read route");
    }
    const auto caps = storage.storageCapabilities();
    require(!caps.canStat && !caps.canRead && !caps.canReadRange && !caps.canMaterialize &&
        !caps.canWrite && !caps.canWriteNoOverwrite && !caps.canWriteIfMatch,
        "closed storage advertises no storage capabilities");
    requireEq(state->statCalls.load(), std::size_t{ 2 }, "closed stat and Resolve never reach the bridge");
    requireEq(state->writeCalls.load(), std::size_t{ 0 }, "closed write never reaches the bridge");
}

void testCloseDoesNotWaitForCompletionTrace()
{
    using namespace ovstorage::usd_resolver;
    auto state = std::make_shared<CloseBridgeState>();
    auto traceGate = std::make_shared<CloseBridgeState>();
    traceGate->allowCall = false;
    auto options = closeTestOptions(state);
    options.traceSink = [&](const ResolverTraceEvent& event) {
        if (event.operation == "open_asset.end")
        {
            traceGate->gate(traceGate->callEntered, traceGate->allowCall);
        }
    };
    ResolverStorage storage(std::move(options));
    auto worker = std::async(std::launch::async, [&]() {
        return storage.materialize(existenceIdentifier("trace.usd"));
    });
    require(traceGate->waitFor(traceGate->callEntered), "materialization reaches completion trace");
    auto closer = std::async(std::launch::async, [&]() { return storage.close(); });
    const bool closedBeforeTrace = closer.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
    // Release the sink even on failure so the test reports instead of hanging.
    traceGate->release(traceGate->allowCall);
    require(closedBeforeTrace, "close drains bridge calls independently of completion trace callbacks");
    requireEq(closer.get(), std::size_t{ 1 }, "returned lease is counted before completion trace");
    auto result = worker.get();
    require(result.ok(), "in-flight materialization still returns its successful lease");
    requireEq(state->destroyed.load(), std::size_t{ 1 }, "bridge is released while the lease survives");
    result.asset = {};
    requireEq(storage.close(), std::size_t{ 0 }, "last lease drop updates the closed storage count");
    require(!traceGate->timedOut, "completion trace was explicitly released");
}

void testCloseCountsLeasesFromFailedMaterializations()
{
    using namespace ovstorage::usd_resolver;
    using Shape = MalformedMaterializeBridge::Shape;
    for (const auto shape : { Shape::EmptyLocalPath, Shape::ErrorWithLease })
    {
        auto traceGate = std::make_shared<CloseBridgeState>();
        traceGate->allowCall = false;
        auto options = defaultResolverOptions();
        options.storageBridgeFactory = [shape]() {
            return std::make_unique<MalformedMaterializeBridge>(shape);
        };
        options.traceSink = [&](const ResolverTraceEvent& event) {
            if (event.operation == "open_asset.end")
            {
                traceGate->gate(traceGate->callEntered, traceGate->allowCall);
            }
        };
        ResolverStorage storage(std::move(options));
        auto worker = std::async(std::launch::async, [&]() {
            return storage.materialize(existenceIdentifier("failed-lease.usd"));
        });
        require(traceGate->waitFor(traceGate->callEntered), "failed materialization reaches completion trace");
        auto closer = std::async(std::launch::async, [&]() { return storage.close(); });
        const bool closedBeforeTrace = closer.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
        // Capture the count while the failed result still owns its lease, but
        // always release the trace gate so a regression cannot hang the test.
        const auto leases = closedBeforeTrace ? closer.get() : std::size_t{ 0 };
        traceGate->release(traceGate->allowCall);
        require(closedBeforeTrace, "close does not wait for a failed materialization's completion trace");
        requireEq(leases, std::size_t{ 1 }, "close counts the lease held by a failed materialization");
        auto result = worker.get();
        if (!closedBeforeTrace)
        {
            closer.get();
        }
        require(!result.ok() && !result.asset.valid(), "failed materialization does not hand out an asset");
        requireEq(result.status.code,
            shape == Shape::EmptyLocalPath ? StorageErrorCode::BackendError : StorageErrorCode::Unavailable,
            "lease counting preserves materialization error handling");
        requireEq(storage.close(), std::size_t{ 0 }, "discarding the failed result drops its counted lease");
        require(!traceGate->timedOut, "failed materialization's completion trace was explicitly released");
    }
}

void testCloseBypassesInFlightExistenceProbe()
{
    using namespace ovstorage::usd_resolver;
    auto state = std::make_shared<ExistenceBridgeState>();
    state->armBlockedStat();
    ResolverStorage storage(makeExistenceOptions(state));
    const auto identifier = existenceIdentifier("pending.usd");
    auto worker = std::async(std::launch::async, [&]() { return storage.resolveExistence(identifier); });
    require(state->waitForBlockedStat(std::chrono::seconds(5)), "existence probe blocks in the bridge");
    auto closer = std::async(std::launch::async, [&]() { return storage.close(); });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!storage.isClosed() && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::yield();
    }
    require(storage.isClosed(), "closing storage publishes closure before probe completion");
    auto later = std::async(std::launch::async, [&]() { return storage.resolveExistence(identifier); });
    const bool bypassed = later.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
    state->releaseStat();
    require(bypassed, "closed Resolve bypasses an existing in-flight probe");
    requireClosedStatus(later.get().status);
    requireEq(worker.get().status.code, StorageErrorCode::NotFound, "original probe completes normally");
    requireEq(closer.get(), std::size_t{ 0 }, "close drains the original probe");
    requireClosedStatus(storage.resolveExistence(identifier).status);
    requireEq(state->statCalls.load(), std::size_t{ 1 }, "closed Resolve never starts another probe");
}

void testCloseCountsLeasesAcrossMovesAndStorageDestruction()
{
    using namespace ovstorage::usd_resolver;
    static_assert(std::is_nothrow_move_constructible_v<ResolverStorage>);
    static_assert(std::is_nothrow_move_assignable_v<ResolverStorage>);
    auto state = std::make_shared<CloseBridgeState>();
    MaterializedAsset survivor;
    std::filesystem::path survivorPath;
    {
        ResolverStorage original(closeTestOptions(state));
        auto first = original.materialize(existenceIdentifier("one.usd"));
        auto second = original.materialize(existenceIdentifier("two.usd"));
        require(first.ok() && second.ok(), "two independent leases materialize");
        ResolverStorage moved(std::move(original));
        require(original.isClosed(), "moved-from storage reports closed");
        requireEq(original.close(), std::size_t{ 0 }, "moved-from close is harmless");
        ResolverStorage assigned(defaultResolverOptions());
        assigned = std::move(moved);
        require(moved.isClosed() && !assigned.isClosed(), "move assignment transfers the open bridge slot");
        requireEq(assigned.close(), std::size_t{ 2 }, "close reports two leases without waiting");
        requireEq(state->destroyed.load(), std::size_t{ 1 }, "leases do not retain the bridge");
        require(std::filesystem::exists(first.asset.path()) && std::filesystem::exists(second.asset.path()),
            "close leaves leased files alive");
        const auto firstPath = first.asset.path();
        first.asset = {};
        require(!std::filesystem::exists(firstPath), "dropping a lease still removes its file");
        requireEq(assigned.close(), std::size_t{ 1 }, "repeated close observes the current live lease count");
        survivorPath = second.asset.path();
        survivor = std::move(second.asset);
        requireEq(assigned.close(), std::size_t{ 1 }, "moving an asset does not change its lease count");
    }
    requireEq(state->destroyed.load(), std::size_t{ 1 }, "storage destruction does not release bridge twice");
    require(std::filesystem::exists(survivorPath), "lease outlives the closed storage");
    survivor = {};
    require(!std::filesystem::exists(survivorPath), "lease safely drops after storage destruction");
}


// A stand-in for the Python GIL (#315): the hook gives it up around the
// resolver's blocking waits, and a bridge worker must take it, as an
// ovstorage worker thread running a Python callback must.
std::timed_mutex g_testGil;
thread_local bool t_holdsTestGil = false;
thread_local std::function<void()> t_beforeTestGilRestore;
int g_testGilToken = 0;

class HeldTestGil
{
public:
    HeldTestGil()
    {
        g_testGil.lock();
        t_holdsTestGil = true;
    }
    HeldTestGil(const HeldTestGil&) = delete;
    HeldTestGil& operator=(const HeldTestGil&) = delete;
    ~HeldTestGil()
    {
        t_holdsTestGil = false;
        g_testGil.unlock();
    }
};

struct TestGilHookCounts
{
    std::atomic<std::size_t> enters{ 0 };
    std::atomic<std::size_t> leaves{ 0 };
    std::atomic<std::size_t> released{ 0 };
    std::atomic<std::size_t> badTokens{ 0 };
};

void* releaseTestGil(void* data)
{
    auto& counts = *static_cast<TestGilHookCounts*>(data);
    counts.enters.fetch_add(1);
    // As the Python hook does, a thread that does not hold it gives up nothing.
    if (!t_holdsTestGil)
    {
        return nullptr;
    }
    counts.released.fetch_add(1);
    t_holdsTestGil = false;
    g_testGil.unlock();
    return &g_testGilToken;
}

void restoreTestGil(void* data, void* token)
{
    auto& counts = *static_cast<TestGilHookCounts*>(data);
    counts.leaves.fetch_add(1);
    if (token == nullptr)
    {
        return;
    }
    if (token != &g_testGilToken)
    {
        counts.badTokens.fetch_add(1);
        return;
    }
    if (t_beforeTestGilRestore) t_beforeTestGilRestore();
    g_testGil.lock();
    t_holdsTestGil = true;
}

ovstorage::usd_resolver::BlockingWaitHook testGilHook(TestGilHookCounts& counts)
{
    ovstorage::usd_resolver::BlockingWaitHook hook;
    hook.enter = releaseTestGil;
    hook.leave = restoreTestGil;
    hook.userData = &counts;
    return hook;
}

struct GilNeedingBridgeState
{
    std::chrono::milliseconds patience{ 5000 };
    std::atomic<std::size_t> served{ 0 };
    std::atomic<std::size_t> starved{ 0 };
};

// One blocking wait that needs the test GIL on another thread: a worker tries
// to take it within the state's patience and the caller records whether it
// did. Construction-time work the bridge factory owns (building a Stack,
// listing its address roots) uses it as well as the bridge's own calls.
bool waitForTestGilOnWorker(const std::shared_ptr<GilNeedingBridgeState>& state)
{
    bool taken = false;
    const auto patience = state->patience;
    std::thread worker([&taken, patience]() {
        if (g_testGil.try_lock_for(patience))
        {
            taken = true;
            g_testGil.unlock();
        }
    });
    worker.join();
    (taken ? state->served : state->starved).fetch_add(1);
    return taken;
}

// Every call needs the test GIL on another thread before it answers, as a
// layer the ovstorage Python package owns does. A worker that cannot take
// it within the state's patience reports starvation instead of hanging.
class GilNeedingBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    explicit GilNeedingBridge(std::shared_ptr<GilNeedingBridgeState> state) : m_state(std::move(state)) {}

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        needGil();
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canStat = true;
        caps.canMaterialize = true;
        caps.canWrite = true;
        return caps;
    }

    bool canWriteRoute(std::string_view) const override { return needGil(); }
    bool canWriteIfMatchRoute(std::string_view) const override { return needGil(); }
    bool canWriteNoOverwriteRoute(std::string_view) const override { return needGil(); }
    bool routesIdentifier(std::string_view) const override { return needGil(); }

    ovstorage::usd_resolver::StorageRangeReadMode rangeReadModeForRoute(std::string_view) const override
    {
        return needGil() ? ovstorage::usd_resolver::StorageRangeReadMode::Synthesized
                         : ovstorage::usd_resolver::StorageRangeReadMode::Unavailable;
    }

    ovstorage::usd_resolver::StorageWriteAccessResult checkWriteAccess(std::string_view) override
    {
        needGil();
        return ovstorage::usd_resolver::StorageWriteAccessResult::allowed();
    }

    ovstorage::usd_resolver::StorageAddressRootsResult listAddressRoots() const override
    {
        needGil();
        return { ovstorage::usd_resolver::StorageStatus::success(), { "https://example.com/" } };
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view) override
    {
        if (!needGil())
        {
            return { ovstorage::usd_resolver::StorageStatus::error(
                         ovstorage::usd_resolver::StorageErrorCode::Timeout, "the bridge worker starved"),
                std::nullopt };
        }
        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = 1;
        return { ovstorage::usd_resolver::StorageStatus::success(), metadata };
    }

    ovstorage::usd_resolver::StorageReadResult read(const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        return { ovstorage::usd_resolver::StorageStatus::error(
                     ovstorage::usd_resolver::StorageErrorCode::Unsupported, "not used by GIL tests"),
            {}, std::nullopt };
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view) override
    {
        needGil();
        return { ovstorage::usd_resolver::StorageStatus::error(
                     ovstorage::usd_resolver::StorageErrorCode::NotFound, "GIL test object not found"),
            {}, nullptr, std::nullopt };
    }

    ovstorage::usd_resolver::StorageWriteResult write(const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        needGil();
        return { ovstorage::usd_resolver::StorageStatus::success(), std::nullopt };
    }

private:
    bool needGil() const { return waitForTestGilOnWorker(m_state); }

    std::shared_ptr<GilNeedingBridgeState> m_state;
};

std::shared_ptr<ovstorage::usd_resolver::ResolverStorage> makeGilNeedingStorage(
    const std::shared_ptr<GilNeedingBridgeState>& state, bool verifyExistence)
{
    auto options = ovstorage::usd_resolver::defaultResolverOptions();
    options.resolveVerifiesExistence = verifyExistence;
    options.storageBridgeFactory = [state]() { return std::make_unique<GilNeedingBridge>(state); };
    auto created = ovstorage::usd_resolver::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "GIL-needing storage creates");
    return created.storage;
}

// #315: a thread holding the GIL calls the resolver, whose bridge needs the
// GIL on a worker thread. Without a hook the worker starves (in a real
// process the two deadlock); with the hook each bridge call gives it up.
void testBlockingWaitHookReleasesAroundEveryBridgeCall()
{
    using namespace ovstorage::usd_resolver;
    const auto identifier = existenceIdentifier("gil/scene.usd");

    {
        // Control: the test bridge does detect a held GIL.
        auto state = std::make_shared<GilNeedingBridgeState>();
        state->patience = std::chrono::milliseconds(50);
        HeldTestGil gil;
        auto storage = makeGilNeedingStorage(state, false);
        if (storage)
        {
            requireEq(storage->stat(identifier).status.code, StorageErrorCode::Timeout,
                "without a hook the bridge worker cannot take the held GIL");
        }
        require(state->starved.load() >= 2, "without a hook the listing and the stat both starve");
    }

    TestGilHookCounts counts;
    setBlockingWaitHook(testGilHook(counts));
    auto state = std::make_shared<GilNeedingBridgeState>();
    {
        HeldTestGil gil;
        auto storage = makeGilNeedingStorage(state, true);
        if (storage)
        {
            const auto calls = [&](const std::string& label, const std::function<void()>& call) {
                const auto served = state->served.load();
                const auto enters = counts.enters.load();
                call();
                require(t_holdsTestGil, label + " returns with the GIL held again");
                require(state->served.load() > served, label + " reaches the bridge");
                requireEq(counts.enters.load() - enters, std::size_t{ 1 }, label + " calls the hook once");
            };
            calls("stat", [&]() { require(storage->stat(identifier).status.ok(), "stat succeeds"); });
            calls("stat with fields", [&]() {
                require(storage->stat(identifier, StorageStatFields::Size).status.ok(), "stat with fields succeeds");
            });
            calls("resolveExistence", [&]() {
                require(storage->resolveExistence(identifier).status.ok(), "resolveExistence succeeds");
            });
            calls("materialize", [&]() { (void)storage->materialize(identifier); });
            calls("write", [&]() {
                StorageWriteRequest request;
                request.identifier = identifier;
                request.bytes = { 'x' };
                require(storage->write(std::move(request)).status.ok(), "write succeeds");
            });
            calls("checkWriteAccess", [&]() {
                require(storage->checkWriteAccess(identifier).outcome == StorageWriteAccessOutcome::Allowed,
                    "checkWriteAccess is allowed");
            });
            calls("canWriteRoute", [&]() { require(storage->canWriteRoute(identifier), "canWriteRoute"); });
            calls("canWriteIfMatchRoute", [&]() {
                require(storage->canWriteIfMatchRoute(identifier), "canWriteIfMatchRoute");
            });
            calls("canWriteNoOverwriteRoute", [&]() {
                require(storage->canWriteNoOverwriteRoute(identifier), "canWriteNoOverwriteRoute");
            });
            calls("rangeReadModeForRoute", [&]() {
                require(storage->rangeReadModeForRoute(identifier) == StorageRangeReadMode::Synthesized,
                    "rangeReadModeForRoute");
            });
            calls("routesIdentifier", [&]() { require(storage->routesIdentifier(identifier), "routesIdentifier"); });
            calls("storageCapabilities", [&]() {
                require(storage->storageCapabilities().canStat, "storageCapabilities");
            });
            // The refresh's scope covers its lock and its listing; the
            // listing's own bridge call adds none under the lock.
            calls("refreshAddressRoots", [&]() {
                require(storage->refreshAddressRoots().status.ok(), "refreshAddressRoots succeeds");
            });
            const auto scope = createStatScope();
            const auto scoped = existenceIdentifier("gil/scoped.usd");
            calls("statInScope", [&]() {
                require(storage->statInScope(*scope, scoped, ScopedStat::Metadata).status.ok(),
                    "statInScope succeeds");
            });
            const auto enters = counts.enters.load();
            require(storage->statInScope(*scope, scoped, ScopedStat::Metadata).status.ok(), "a scope hit succeeds");
            requireEq(counts.enters.load(), enters, "a result the scope already holds does not wait");
        }
    }
    requireEq(state->starved.load(), std::size_t{ 0 }, "with the hook no bridge worker starves");
    requireEq(counts.enters.load(), counts.leaves.load(), "every scope that entered left");
    requireEq(counts.badTokens.load(), std::size_t{ 0 }, "leave gets the token enter returned");

    {
        // A thread that does not hold the GIL gives up nothing.
        auto storage = makeGilNeedingStorage(state, false);
        const auto released = counts.released.load();
        if (storage)
        {
            require(storage->stat(identifier).status.ok(), "stat without the GIL succeeds");
        }
        requireEq(counts.released.load(), released, "the hook releases nothing a thread does not hold");
    }

    // A default hook and one without `leave` both clear it.
    for (const bool partial : { false, true })
    {
        setBlockingWaitHook(testGilHook(counts));
        BlockingWaitHook cleared;
        if (partial)
        {
            cleared.enter = releaseTestGil;
            cleared.userData = &counts;
        }
        setBlockingWaitHook(cleared);
        auto storage = makeGilNeedingStorage(state, false);
        const auto enters = counts.enters.load();
        if (storage)
        {
            (void)storage->stat(identifier);
        }
        requireEq(counts.enters.load(), enters,
            partial ? "a hook without leave clears the hook" : "a default hook clears the hook");
    }
    setBlockingWaitHook({});
}

// #315: a thread holding the GIL that waits for another thread's bridge call
// (a coalesced existence probe, a cache scope's stat in flight, or close()
// draining) gives the GIL up while it waits, and takes it back only after
// releasing the resolver lock it waited under.
void testBlockingWaitHookReleasesWhileWaitingForAnotherThread()
{
    using namespace ovstorage::usd_resolver;
    enum class Wait
    {
        ExistenceProbe,
        ScopeStat,
        Close
    };
    for (const auto wait : { Wait::ExistenceProbe, Wait::ScopeStat, Wait::Close })
    {
        const std::string mode = wait == Wait::ExistenceProbe ? "existence probe: "
            : wait == Wait::ScopeStat                         ? "scope stat: "
                                                              : "close: ";
        TestGilHookCounts counts;
        setBlockingWaitHook(testGilHook(counts));
        auto state = std::make_shared<ExistenceBridgeState>();
        const auto identifier = existenceIdentifier("gil/coalesced.usd");
        state->setStatus(identifier, StorageStatus::success());
        auto created = createResolverStorage(makeExistenceOptions(state));
        require(created.ok() && created.storage, mode + "storage creates");
        if (!created.ok() || !created.storage)
        {
            setBlockingWaitHook({});
            continue;
        }
        auto storage = created.storage;
        const auto scope = createStatScope();
        const auto ask = [&]() {
            return wait == Wait::ScopeStat ? storage->statInScope(*scope, identifier, ScopedStat::Metadata)
                                           : storage->resolveExistence(identifier);
        };

        state->armBlockedStat();
        std::promise<StorageErrorCode> ownerResult;
        std::thread owner([&]() {
            HeldTestGil gil;
            ownerResult.set_value(ask().status.code);
        });
        require(state->waitForBlockedStat(std::chrono::seconds(5)), mode + "the first caller's stat is in flight");

        std::promise<void> waiterHoldsGil;
        std::promise<StorageErrorCode> waiterResult;
        std::thread waiter([&]() {
            HeldTestGil gil;
            waiterHoldsGil.set_value();
            if (wait == Wait::Close)
            {
                (void)storage->close();
                waiterResult.set_value(StorageErrorCode::Success);
            }
            else
            {
                waiterResult.set_value(ask().status.code);
            }
        });
        require(waiterHoldsGil.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready,
            mode + "the waiter holds the GIL");
        // The waiter can give the GIL up only by waiting: the stat it waits
        // for is still blocked.
        const bool taken = g_testGil.try_lock_for(std::chrono::seconds(5));
        require(taken, mode + "the waiting thread gives up the GIL while it waits");
        if (taken)
        {
            g_testGil.unlock();
        }
        state->releaseStat();
        owner.join();
        waiter.join();
        const auto ownerCode = ownerResult.get_future().get();
        const auto waiterCode = waiterResult.get_future().get();
        require(ownerCode == StorageErrorCode::Success, mode + "the first caller's stat succeeds");
        require(waiterCode == StorageErrorCode::Success, mode + "the waiter succeeds");
        if (wait != Wait::Close)
        {
            requireEq(state->statCalls.load(), std::size_t{ 1 }, mode + "the waiter shares the first stat");
        }
        requireEq(counts.enters.load(), counts.leaves.load(), mode + "every scope that entered left");
        requireEq(counts.badTokens.load(), std::size_t{ 0 }, mode + "leave gets the token enter returned");
        setBlockingWaitHook({});
    }
}

// A bridge factory whose own construction-time work needs the GIL, as the
// concrete ovstorage factory does when it builds a Stack and snapshots its
// address roots (`snapshotAddressRoots`) before it returns a bridge.
ovstorage::usd_resolver::StorageBridgeFactory gilNeedingBridgeFactory(
    const std::shared_ptr<GilNeedingBridgeState>& factoryState,
    const std::shared_ptr<GilNeedingBridgeState>& bridgeState)
{
    return [factoryState, bridgeState]() -> std::unique_ptr<ovstorage::usd_resolver::StorageBridge> {
        waitForTestGilOnWorker(factoryState);
        return std::make_unique<GilNeedingBridge>(bridgeState);
    };
}

// #315: the storage runs its bridge factory during construction, before any
// BridgeCall exists, and the concrete ovstorage factory blocks there. That
// wait is inside a blocking-wait scope of its own, so the creating thread
// gives the GIL up for the factory too, with no resolver lock held.
void testBlockingWaitHookReleasesAroundTheBridgeFactory()
{
    using namespace ovstorage::usd_resolver;
    setBlockingWaitHook({});
    const auto identifier = existenceIdentifier("gil/factory.usd");
    const auto makeOptions = [](const std::shared_ptr<GilNeedingBridgeState>& factoryState,
                                const std::shared_ptr<GilNeedingBridgeState>& bridgeState) {
        auto options = defaultResolverOptions();
        options.storageBridgeFactory = gilNeedingBridgeFactory(factoryState, bridgeState);
        return options;
    };

    {
        // Control: without a hook the factory's wait starves while the
        // creating thread holds the GIL, and so does the constructor's own
        // first address-roots listing.
        auto factoryState = std::make_shared<GilNeedingBridgeState>();
        factoryState->patience = std::chrono::milliseconds(50);
        auto bridgeState = std::make_shared<GilNeedingBridgeState>();
        bridgeState->patience = std::chrono::milliseconds(50);
        HeldTestGil gil;
        auto created = createResolverStorage(makeOptions(factoryState, bridgeState));
        require(created.ok() && created.storage, "storage creates without a hook");
        requireEq(factoryState->starved.load(), std::size_t{ 1 },
            "without a hook the factory's wait cannot take the held GIL");
        requireEq(factoryState->served.load(), std::size_t{ 0 }, "the factory's wait starved");
        requireEq(bridgeState->starved.load(), std::size_t{ 1 },
            "without a hook the constructor's first listing starves too");
    }

    TestGilHookCounts counts;
    setBlockingWaitHook(testGilHook(counts));
    auto factoryState = std::make_shared<GilNeedingBridgeState>();
    factoryState->patience = std::chrono::milliseconds(1000);
    auto bridgeState = std::make_shared<GilNeedingBridgeState>();
    {
        HeldTestGil gil;
        auto created = createResolverStorage(makeOptions(factoryState, bridgeState));
        // An outer scope spans the factory and first listing so shutdown
        // cannot split them; the unlocked factory also checks the hook again.
        requireEq(counts.enters.load(), std::size_t{ 2 },
            "storage creation permits the factory's nested hook");
        requireEq(counts.released.load(), std::size_t{ 1 },
            "one GIL release spans the factory and first listing");
        require(t_holdsTestGil, "storage creation returns with the GIL held again");
        requireEq(factoryState->served.load(), std::size_t{ 1 },
            "with the hook the factory's wait takes the GIL");
        requireEq(factoryState->starved.load(), std::size_t{ 0 },
            "with the hook the factory's wait does not starve");
        requireEq(bridgeState->served.load(), std::size_t{ 1 },
            "the constructor's first listing takes the GIL as well");
        require(created.ok() && created.storage, "storage creates with the hook");
        if (created.ok() && created.storage)
        {
            const auto before = counts.enters.load();
            require(created.storage->stat(identifier).status.ok(), "stat after creation succeeds");
            requireEq(counts.enters.load() - before, std::size_t{ 1 },
                "a later bridge call keeps its own single scope");
        }
        // Calling createStorageBridge directly still releases around the factory.
        auto directFactoryState = std::make_shared<GilNeedingBridgeState>();
        auto directBridgeState = std::make_shared<GilNeedingBridgeState>();
        const auto beforeDirect = counts.enters.load();
        auto bridge = createStorageBridge(makeOptions(directFactoryState, directBridgeState));
        require(static_cast<bool>(bridge), "direct createStorageBridge succeeds");
        requireEq(counts.enters.load() - beforeDirect, std::size_t{ 1 },
            "direct createStorageBridge enters the hook once");
        requireEq(directFactoryState->served.load(), std::size_t{ 1 },
            "direct createStorageBridge lets the factory wait take the GIL");
    }
    requireEq(counts.enters.load(), counts.leaves.load(), "every scope that entered left");
    requireEq(counts.badTokens.load(), std::size_t{ 0 }, "leave gets the token enter returned");

    // A factory that returns nothing is still replaced by the unavailable
    // bridge, and the scope around the factory does not leak.
    {
        auto options = defaultResolverOptions();
        auto emptyFactoryState = std::make_shared<GilNeedingBridgeState>();
        const auto enters = counts.enters.load();
        options.storageBridgeFactory = [emptyFactoryState]() -> std::unique_ptr<StorageBridge> {
            waitForTestGilOnWorker(emptyFactoryState);
            return nullptr;
        };
        auto created = createResolverStorage(std::move(options));
        require(created.ok() && created.storage, "an empty factory result still creates a storage");
        requireEq(counts.enters.load() - enters, std::size_t{ 2 },
            "an empty factory still checks the hook inside the construction scope");
        requireEq(emptyFactoryState->served.load(), std::size_t{ 1 },
            "the empty factory's wait took the GIL");
        requireEq(counts.enters.load(), counts.leaves.load(), "every scope that entered left");
    }
    setBlockingWaitHook({});
}

// A Python host factory takes the GIL back on callback entry. Calling another
// storage from it must check the hook again, not inherit thread-wide suppression
// from the storage being constructed.
void testBlockingWaitHookReentersFromTheBridgeFactory()
{
    using namespace ovstorage::usd_resolver;
    TestGilHookCounts counts;
    setBlockingWaitHook(testGilHook(counts));
    auto secondState = std::make_shared<GilNeedingBridgeState>();
    secondState->patience = std::chrono::milliseconds(1000);
    auto second = makeGilNeedingStorage(secondState, false);
    const auto identifier = existenceIdentifier("gil/factory_callback.usd");
    auto bridgeState = std::make_shared<GilNeedingBridgeState>();
    auto options = defaultResolverOptions();
    bool called = false;
    options.storageBridgeFactory = [&]() -> std::unique_ptr<StorageBridge> {
        require(!t_holdsTestGil, "the outer construction releases the GIL before the factory");
        HeldTestGil callbackGil;
        called = true;
        const auto enters = counts.enters.load();
        require(second->stat(identifier).status.ok(), "the factory's second storage can run its worker");
        requireEq(counts.enters.load() - enters, std::size_t{ 1 },
            "a factory that reacquires the GIL calls the hook again for a second storage");
        require(t_holdsTestGil, "the factory callback gets its GIL back after the nested wait");
        return std::make_unique<GilNeedingBridge>(bridgeState);
    };
    {
        HeldTestGil gil;
        auto created = createResolverStorage(std::move(options));
        require(created.ok() && called, "storage construction invokes the reentrant host factory");
        require(t_holdsTestGil, "storage construction restores the original caller's GIL");
    }
    requireEq(secondState->starved.load(), std::size_t{ 0 }, "the factory's nested bridge never starves");
    requireEq(bridgeState->starved.load(), std::size_t{ 0 }, "the initial listing still releases the GIL");
    requireEq(counts.enters.load(), counts.leaves.load(), "factory callback hooks are balanced");
    requireEq(counts.badTokens.load(), std::size_t{ 0 }, "factory callback restores its own token");
    setBlockingWaitHook({});
}

// refreshAddressRoots() holds its refresh mutex under an outer wait scope,
// covering only its own bridge listing via waitCovered rather than thread-wide
// suppression. A host bridge whose listAddressRoots() takes the GIL back and
// calls another storage must enter the hook again instead of deadlocking.
void testBlockingWaitHookReentersFromRefreshAddressRoots()
{
    using namespace ovstorage::usd_resolver;
    TestGilHookCounts counts;
    setBlockingWaitHook(testGilHook(counts));
    auto secondState = std::make_shared<GilNeedingBridgeState>();
    secondState->patience = std::chrono::milliseconds(1000);
    auto second = makeGilNeedingStorage(secondState, false);
    const auto identifier = existenceIdentifier("gil/refresh_callback.usd");
    auto bridgeState = std::make_shared<GilNeedingBridgeState>();
    bool armed = false;
    bool called = false;
    struct ReentrantRootsBridge final : StorageBridge
    {
        ReentrantRootsBridge(std::shared_ptr<GilNeedingBridgeState> state, std::function<void()> onList)
            : m_inner(std::move(state)), m_onList(std::move(onList))
        {
        }
        StorageCapabilities capabilities() const override { return m_inner.capabilities(); }
        StorageAddressRootsResult listAddressRoots() const override
        {
            m_onList();
            return m_inner.listAddressRoots();
        }
        StorageStatResult stat(std::string_view id) override { return m_inner.stat(id); }
        StorageReadResult read(const StorageReadRequest& req) override { return m_inner.read(req); }
        StorageMaterializeResult materialize(std::string_view id) override { return m_inner.materialize(id); }
        StorageWriteResult write(const StorageWriteRequest& req) override { return m_inner.write(req); }
        GilNeedingBridge m_inner;
        std::function<void()> m_onList;
    };
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [&]() -> std::unique_ptr<StorageBridge> {
        return std::make_unique<ReentrantRootsBridge>(bridgeState, [&]() {
            if (!armed) return;
            require(!t_holdsTestGil, "refreshAddressRoots releases the GIL before listing roots");
            HeldTestGil callbackGil;
            called = true;
            const auto enters = counts.enters.load();
            require(second->stat(identifier).status.ok(), "refresh's nested second storage can run its worker");
            requireEq(counts.enters.load() - enters, std::size_t{ 1 },
                "listAddressRoots reacquiring the GIL calls the hook again for a second storage");
            require(t_holdsTestGil, "listAddressRoots callback gets its GIL back after the nested wait");
        });
    };
    auto created = createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "reentrant-roots storage creates");

    // Control: a plain refresh with no reentry still uses a single hook entry.
    {
        HeldTestGil gil;
        const auto enters = counts.enters.load();
        require(created.storage->refreshAddressRoots().status.ok(), "plain refresh succeeds");
        requireEq(counts.enters.load() - enters, std::size_t{ 1 },
            "refreshAddressRoots covers its own listAddressRoots without a redundant hook entry");
        require(t_holdsTestGil, "plain refresh restores the caller's GIL");
    }

    armed = true;
    {
        HeldTestGil gil;
        const auto enters = counts.enters.load();
        require(created.storage->refreshAddressRoots().status.ok() && called,
            "refreshAddressRoots invokes the reentrant listAddressRoots callback");
        requireEq(counts.enters.load() - enters, std::size_t{ 2 },
            "refresh enters once for itself and once for the callback's second storage");
        require(t_holdsTestGil, "reentrant refresh restores the original caller's GIL");
    }
    requireEq(secondState->starved.load(), std::size_t{ 0 }, "refresh's nested bridge never starves");
    requireEq(bridgeState->starved.load(), std::size_t{ 0 }, "refresh's own bridge never starves");
    requireEq(counts.enters.load(), counts.leaves.load(), "refresh callback hooks are balanced");
    requireEq(counts.badTokens.load(), std::size_t{ 0 }, "refresh callback restores its own token");
    setBlockingWaitHook({});
}

// Trace sinks, like ctypes callbacks, can take the GIL back even inside an
// outer wait scope. Exercise both owners and coalesced waiters, including the
// existence probe nested inside a scoped stat. The second storage's worker is
// bounded so leaked suppression fails instead of hanging this test process.
void testBlockingWaitHookReentersFromSlowPathTraceCallbacks()
{
    using namespace ovstorage::usd_resolver;
    enum class Request { ScopeMetadata, ScopeExistence, Existence };
    for (const auto request : { Request::ScopeMetadata, Request::ScopeExistence, Request::Existence })
    {
        const std::string mode = request == Request::ScopeMetadata ? "scoped metadata: "
            : request == Request::ScopeExistence ? "scoped existence: " : "existence: ";
        std::vector<std::string> operations{ "stat.begin", "stat.end",
            request == Request::Existence ? "resolve_existence_cache.wait" : "stat_scope.wait" };
        if (request != Request::ScopeMetadata)
        {
            operations.emplace_back("resolve_existence_cache.miss");
        }
        for (const auto& operation : operations)
        {
            const auto label = mode + operation + ": ";
            const bool coalesced = operation.find(".wait") != std::string::npos;
            TestGilHookCounts counts;
            setBlockingWaitHook(testGilHook(counts));
            auto secondState = std::make_shared<GilNeedingBridgeState>();
            secondState->patience = std::chrono::milliseconds(1000);
            auto second = makeGilNeedingStorage(secondState, false);
            auto state = std::make_shared<ExistenceBridgeState>();
            const auto identifier = existenceIdentifier("gil/trace_callback.usd");
            state->setStatus(identifier, StorageStatus::success());
            std::promise<void> callbackCompleted;
            auto callbackDone = callbackCompleted.get_future();
            std::atomic<int> calls{ 0 };
            auto options = makeExistenceOptions(state);
            options.traceSink = [&](const ResolverTraceEvent& event) {
                if (event.operation != operation) return;
                require(!t_holdsTestGil, label + "the callback is inside the outer logical wait");
                HeldTestGil callbackGil;
                const auto enters = counts.enters.load();
                require(second->stat(identifier).status.ok(), label + "the second storage's worker runs");
                requireEq(counts.enters.load() - enters, std::size_t{ 1 },
                    label + "the callback's nested storage calls the hook again");
                require(t_holdsTestGil, label + "the callback's GIL is restored after its nested wait");
                if (calls.fetch_add(1) == 0) callbackCompleted.set_value();
            };
            auto created = createResolverStorage(std::move(options));
            require(created.ok() && created.storage, label + "the traced storage creates");
            const auto scope = createStatScope();
            const auto ask = [&]() {
                return request == Request::Existence ? created.storage->resolveExistence(identifier)
                    : created.storage->statInScope(*scope, identifier,
                        request == Request::ScopeMetadata ? ScopedStat::Metadata : ScopedStat::Existence);
            };
            if (coalesced)
            {
                state->armBlockedStat();
                auto owner = std::async(std::launch::async, ask);
                require(state->waitForBlockedStat(std::chrono::seconds(5)), label + "the first stat is in flight");
                auto waiter = std::async(std::launch::async, [&]() {
                    HeldTestGil gil;
                    auto result = ask();
                    require(t_holdsTestGil, label + "the waiter gets its GIL back");
                    return result;
                });
                require(callbackDone.wait_for(std::chrono::seconds(5)) == std::future_status::ready,
                    label + "the wait trace calls the second storage before the owner completes");
                state->releaseStat();
                require(owner.get().status.ok() && waiter.get().status.ok(), label + "coalesced calls succeed");
            }
            else
            {
                HeldTestGil gil;
                require(ask().status.ok(), label + "the stat succeeds");
                require(t_holdsTestGil, label + "the outer caller gets its GIL back");
            }
            requireEq(calls.load(), 1, label + "the target trace callback ran once");
            requireEq(secondState->starved.load(), std::size_t{ 0 }, label + "the nested bridge never starves");
            requireEq(counts.enters.load(), counts.leaves.load(), label + "hooks are balanced");
            requireEq(counts.badTokens.load(), std::size_t{ 0 }, label + "hooks restore their own tokens");
            setBlockingWaitHook({});
        }
    }
}

// #315: a Reprobe continuation that wakes from an older NotFound and joins a
// second in-flight probe stays inside one blocking-wait scope, and the probe
// owner publishes completion before restoring the GIL.
void testBlockingWaitHookSpansReprobeContinuationAndPublication()
{
    using namespace ovstorage::usd_resolver;

    struct TwoStatBridgeState
    {
        std::mutex mutex;
        std::condition_variable cv;
        int entered = 0;
        bool releaseFirst = false;
        bool releaseSecond = false;
    };

    class TwoStatBridge final : public StorageBridge
    {
    public:
        explicit TwoStatBridge(std::shared_ptr<TwoStatBridgeState> state) : m_state(std::move(state)) {}

        StorageCapabilities capabilities() const override
        {
            StorageCapabilities caps;
            caps.canStat = true;
            caps.canWrite = true;
            return caps;
        }

        StorageStatResult stat(std::string_view) override
        {
            std::unique_lock<std::mutex> lock(m_state->mutex);
            const int slot = ++m_state->entered;
            m_state->cv.notify_all();
            StorageStatResult result;
            if (slot == 1)
            {
                m_state->cv.wait(lock, [this]() { return m_state->releaseFirst; });
                result.status = StorageStatus::error(StorageErrorCode::NotFound, "missing");
                return result;
            }
            m_state->cv.wait(lock, [this]() { return m_state->releaseSecond; });
            result.status = StorageStatus::success();
            return result;
        }

        StorageReadResult read(const StorageReadRequest&) override
        {
            StorageReadResult result;
            result.status = StorageStatus::error(StorageErrorCode::Unsupported, "unused");
            return result;
        }

        StorageMaterializeResult materialize(std::string_view) override
        {
            StorageMaterializeResult result;
            result.status = StorageStatus::error(StorageErrorCode::Unsupported, "unused");
            return result;
        }

        StorageWriteResult write(const StorageWriteRequest&) override
        {
            StorageWriteResult result;
            result.status = StorageStatus::success();
            return result;
        }

    private:
        std::shared_ptr<TwoStatBridgeState> m_state;
    };

    TestGilHookCounts counts;
    setBlockingWaitHook(testGilHook(counts));
    auto bridgeState = std::make_shared<TwoStatBridgeState>();
    TraceCounts traces;
    auto options = defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    options.resolveExistencePositiveTtl = std::chrono::seconds(60);
    options.resolveExistenceNegativeTtl = std::chrono::seconds(60);
    options.traceSink = traces.sink();
    options.storageBridgeFactory = [bridgeState]() -> std::unique_ptr<StorageBridge> {
        return std::make_unique<TwoStatBridge>(bridgeState);
    };
    auto created = createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "reprobe storage creates");
    if (!created.ok() || !created.storage)
    {
        setBlockingWaitHook({});
        return;
    }
    auto storage = created.storage;
    const auto layer = existenceIdentifier("gil/reprobe_continuation.usd");
    const auto entersBeforeProbes = counts.enters.load();

    std::promise<StorageErrorCode> p1Result;
    std::thread p1([&]() { p1Result.set_value(storage->resolveExistence(layer, CachedAbsence::Reuse).status.code); });
    {
        std::unique_lock<std::mutex> lock(bridgeState->mutex);
        require(bridgeState->cv.wait_for(lock, std::chrono::seconds(5), [&]() { return bridgeState->entered >= 1; }),
            "first probe reached the bridge");
    }

    std::promise<StorageErrorCode> reproberResult;
    auto reproberDone = reproberResult.get_future();
    std::thread reprober([&]() {
        HeldTestGil gil;
        reproberResult.set_value(storage->resolveExistence(layer, CachedAbsence::Reprobe).status.code);
    });
    require(traces.waitFor("resolve_existence_cache.wait", 1, std::chrono::seconds(5)),
        "reprober waits on the first probe");

    // Invalidate P1's in-flight slot so P2 can start concurrently while P1 is still blocked.
    StorageWriteRequest writeReq;
    writeReq.identifier = layer;
    writeReq.bytes = { 'v', '2' };
    require(storage->write(std::move(writeReq)).status.ok(), "write detaches the first probe");

    std::promise<StorageErrorCode> p2Result;
    auto p2Done = p2Result.get_future();
    std::promise<void> ownerRestoring, releaseOwnerRestore;
    auto restoring = ownerRestoring.get_future();
    auto restoreReleased = releaseOwnerRestore.get_future();
    std::thread p2([&]() {
        HeldTestGil gil;
        t_beforeTestGilRestore = [&]() {
            ownerRestoring.set_value();
            if (restoreReleased.wait_for(std::chrono::seconds(10)) != std::future_status::ready)
                std::abort();
        };
        p2Result.set_value(storage->resolveExistence(layer, CachedAbsence::Reuse).status.code);
        t_beforeTestGilRestore = {};
    });
    {
        std::unique_lock<std::mutex> lock(bridgeState->mutex);
        require(bridgeState->cv.wait_for(lock, std::chrono::seconds(5), [&]() { return bridgeState->entered >= 2; }),
            "second probe reached the bridge");
    }
    const auto entersBeforeReprobeLoop = counts.enters.load();

    {
        std::lock_guard<std::mutex> lock(bridgeState->mutex);
        bridgeState->releaseFirst = true;
    }
    bridgeState->cv.notify_all();
    require(traces.waitFor("resolve_existence_cache.wait", 2, std::chrono::seconds(5)),
        "reprober rejects the stale NotFound and joins the second probe");
    requireEq(counts.enters.load(), entersBeforeReprobeLoop,
        "reprober stays in its original blocking-wait scope across the Reprobe loop");

    const bool gilAvailable = g_testGil.try_lock_for(std::chrono::seconds(5));
    require(gilAvailable, "both the reprober and the second probe hold the GIL released while waiting");
    if (gilAvailable)
    {
        g_testGil.unlock();
    }

    {
        std::lock_guard<std::mutex> lock(bridgeState->mutex);
        bridgeState->releaseSecond = true;
    }
    bridgeState->cv.notify_all();

    require(restoring.wait_for(std::chrono::seconds(5)) == std::future_status::ready,
        "the second probe owner blocks inside its GIL restore");
    require(reproberDone.wait_for(std::chrono::seconds(5)) == std::future_status::ready,
        "the coalesced reprober receives completion before the owner's GIL restore finishes");
    require(p2Done.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
        "the owner is still blocked in restore after the reprober receives its result");
    releaseOwnerRestore.set_value();
    p1.join();
    p2.join();
    reprober.join();
    requireEq(p1Result.get_future().get(), StorageErrorCode::NotFound, "first probe returns NotFound");
    requireEq(p2Done.get(), StorageErrorCode::Success, "second probe returns Success");
    requireEq(reproberDone.get(), StorageErrorCode::Success, "reprober receives the second probe");
    // P1 + reprober + write + P2 = 4 hook enters total (reprober entered only once).
    requireEq(counts.enters.load() - entersBeforeProbes, std::size_t{ 4 },
        "reprober entered the blocking-wait hook once across both coalesced waits");
    requireEq(counts.enters.load(), counts.leaves.load(), "every scope that entered left");
    requireEq(counts.badTokens.load(), std::size_t{ 0 }, "leave gets the token enter returned");
    setBlockingWaitHook({});
}

} // namespace

int main()
{
    testCloseReleasesFactoryCapturesBeforeReturning();
    testCloseDrainsEveryBridgeCallAndConcurrentClosers();
    testClosedStorageFailsClosedAndBypassesExistenceCache();
    testCloseCountsLeasesAcrossMovesAndStorageDestruction();
    testCloseDoesNotWaitForCompletionTrace();
    testCloseCountsLeasesFromFailedMaterializations();
    testCloseBypassesInFlightExistenceProbe();
    testAllocationFailureInjection();
    testExistenceBridgeStatFaultsArmAfterConstruction();
    testResolveExistenceCachesOnlyAuthoritativeResults();
    testCancelledProbeIsNeitherCachedNorReportedMissing();
    testResolveExistenceTtlAndBoundedEviction();
    testResolveExistenceCacheEvictsLeastRecentlyUsedPastItsBound();
    testResolveExistenceCacheReclaimsAnExpiredEntryBeforeEvictingALiveOne();
    testResolveExistenceCoalescesConcurrentProbes();
    testResolveExistenceStorageIsolationAndWriteInvalidation();
    testAmbiguousWriteOutcomeInvalidatesExistenceCache();
    testDefiniteWriteRefusalKeepsExistenceCache();
    testInFlightNegativeProbeCannotRepopulateAfterAmbiguousWrite();
    testPostWriteResolveDoesNotJoinInvalidatedProbe();
    testInFlightResolveResultCannotRepopulateAfterWrite();
    testResolveExistenceCompletesProbeWhenCacheInsertThrows();
    testResolveExistenceCacheInsertFailurePreservesExistingEntry();
    testResolveExistenceCompletesProbeWhenCompletionThrowsBeforePublish();
    testResolveExistenceNotifiesWaitersWhenOwnerCopyThrowsAfterPublish();
    testResolveExistenceUsesProviderOuterIdentifier();
    testExistenceProbesUseTheBridgeExistenceStat();
    testStatForwardsNamedFields();
    testScopeKeepsExistenceAndMetadataStatsApart();
    testExplicitStorageMaterializesThroughFactoryAndTraces();
    testTraceBoundaryRedactsIdentifiersAndProviderMessages();
    testExplicitStoragesKeepIndependentBridgeState();
    testUnavailableStorageFailsClearly();
    testWriteDelegatesToBridgeAndTraces();
    testWriteCanonicalizesProviderTargetAndRejectsPackages();
    testSuccessfulWriteObservesFreshBytesOnNextMaterialize();
    testFailedWritePreservesPreWriteBytes();
    testMatchEtagPropagatesBridgeUnsupported();
    testMaterializeRejectsSuccessWithEmptyPath();
    testMaterializeRejectsSuccessWithNullLease();
    testCanWriteRouteDefaultsToGlobalCapability();
    testCheckWriteAccessDefaultsToUnreported();
    testCheckWriteAccessForwardsOutcomesAndTraces();
    testRangeReadModeDefaultsToGlobalCapability();
    testRangeReadModeForwardsExactIdentifierAndGatesDisabledSchemes();
    testRoutesIdentifierDefaultsToGlobalCapability();
    testRoutesIdentifierAsksTheBridgeForTheProviderObject();
    testRoutesIdentifierFollowsLiveRoutes();
    testRefreshAddressRootsReportsRootChanges();
    testRefreshAddressRootsBaselineAndUnsupportedBridges();
    testRefreshAddressRootsReportsAskedAddressCoverage();
    testAskedAddressesRecordConcurrently();
    testRefreshAddressRootsDropsExistenceCacheOnlyOnChange();
    testResolveReprobesAKeptMissingAnswer();
    testResolveTakesOnlyALaterProbesMissingAnswer();
    testResolvesShareALaterProbesMissingAnswer();
    testScopedExistenceIsAnsweredByAResultThatSettlesIt();
    testStatScopeKeepsOneResultPerProviderObject();
    testStatScopeTakesOnlyStatsStartedAfterItBegan();
    testStatScopeCoalescesConcurrentFirstCalls();
    testWriteDropsStatScopeResults();
    testWriteDropsStatScopeResultsBeforeTracing();
    testWriteDetachesInFlightScopedStat();
    testRefreshAddressRootsDropsStatScopeResults();
    testStatScopeKeepsStoragesApartAndFailsClosed();
    testStatScopeKeepsABridgeExceptionAsAFailure();
    testStatScopeDoesNotKeepACancelledStat();
    testStatScopeRetriesAfterAStatThatDidNotComplete();
    testStorageSchemeNarrowingStopsBeforeBridge();
    testNarrowedStoragesRemainIsolated();
    testStorageWideningRemainsInvalid();
    testCloseDropsBridgeWhileOtherOwnersSurvive();
    testCloseWaitsForInFlightBridgeCall();
    testCloseCancelsCallsHeldOnTheBridge();
    testCloseSurvivesAThrowingCancelPending();
    testCloseIsIdempotentAndConcurrent();
    testBlockingWaitHookReleasesAroundEveryBridgeCall();
    testBlockingWaitHookReleasesWhileWaitingForAnotherThread();
    testBlockingWaitHookReleasesAroundTheBridgeFactory();
    testBlockingWaitHookReentersFromTheBridgeFactory();
    testBlockingWaitHookReentersFromRefreshAddressRoots();
    testBlockingWaitHookReentersFromSlowPathTraceCallbacks();
    testBlockingWaitHookSpansReprobeContinuationAndPublication();

    if (g_failures != 0)
    {
        std::cerr << g_failures << " storage test failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "storage tests passed\n";
    return EXIT_SUCCESS;
}
