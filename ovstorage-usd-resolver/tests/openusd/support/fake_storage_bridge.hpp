// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <pxr/pxr.h>
#include <pxr/usd/ar/asset.h>

#include "ovstorage_usd_resolver/storage.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "../../support/fake_lease.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver::test_support
{

using ObjectMap = std::map<std::string, std::vector<std::uint8_t>>;

inline std::vector<std::uint8_t> bytes(std::string text)
{
    return { text.begin(), text.end() };
}

class FakeStorageBridge final : public StorageBridge
{
public:
    explicit FakeStorageBridge(std::shared_ptr<ObjectMap> objects)
        : m_objects(std::move(objects))
    {
    }

    // Content-hashed etag so writes with different bytes produce
    // different etags — realistic enough for the MatchEtag /
    // concurrent-update regression path. The concrete ovstorage
    // bridge does not synthesize etags: backends return theirs
    // verbatim. The fake needs to synthesize so tests can round-trip
    // through the MatchEtag flow without a real backend.
    static std::string fakeEtag(const std::vector<std::uint8_t>& bytes)
    {
        const std::string_view view(
            reinterpret_cast<const char*>(bytes.data()), bytes.size());
        return "fake-etag:" + std::to_string(std::hash<std::string_view>{}(view));
    }

    // Force the next `write` call to return this status instead of
    // succeeding. Useful for tests that need to assert the resolver's
    // failure-path behavior (Close() returns false, cache not
    // invalidated, etc.). Reset by calling with `nullopt`.
    void queueWriteFailure(std::optional<StorageStatus> status)
    {
        m_queuedWriteFailure = std::move(status);
    }

    // Simulate a competing writer immediately after the next coherent
    // materialization of `identifier`. The caller still receives the bytes and
    // ETag from before the replacement, so a subsequent MatchEtag write must
    // fail closed. This gives producer-level tests a deterministic T0-read,
    // T1-external-write, T2-close sequence without threads or timing.
    void queueReplacementAfterNextMaterialize(
        std::string identifier,
        std::vector<std::uint8_t> replacement)
    {
        m_replacementAfterMaterialize = PendingReplacement{
            std::move(identifier), std::move(replacement)
        };
    }

    void clearWriteRequests()
    {
        m_writeRequests.clear();
    }

    const std::vector<StorageWriteRequest>& writeRequests() const
    {
        return m_writeRequests;
    }

    bool routesIdentifier(std::string_view identifier) const override
    {
        m_routesIdentifierCalls.fetch_add(1, std::memory_order_relaxed);
        return StorageBridge::routesIdentifier(identifier);
    }

    StorageCapabilities capabilities() const override
    {
        StorageCapabilities caps;
        caps.canStat = true;
        caps.canRead = m_canRead;
        caps.canMaterialize = m_canRead;
        caps.canWrite = m_canWrite;
        caps.canWriteNoOverwrite = m_canWrite;
        caps.canWriteIfMatch = m_canWrite;
        return caps;
    }

    void setCanRead(bool enabled)
    {
        m_canRead = enabled;
    }

    bool canWriteIfMatchRoute(std::string_view /* identifier */) const override
    {
        return m_canWrite && m_routeCanWriteIfMatch;
    }

    // Keep aggregate capabilities unchanged to prove the selected route wins.
    void setRouteCanWriteIfMatch(bool enabled)
    {
        m_routeCanWriteIfMatch = enabled;
    }

    // How the fake route treats a create-only (`Fail`) precondition.
    // `Enforce` advertises the per-route capability and refuses an existing
    // destination with `Conflict`. `Refuse` and `Ignore` both withdraw the
    // per-route capability while the aggregate `canWriteNoOverwrite` bit stays
    // advertised, to prove the selected route wins: `Refuse` answers a `Fail`
    // precondition with `Unsupported`, the way a backend that cannot enforce
    // it does; `Ignore` models a backend that silently drops the flag and
    // overwrites whatever is there.
    enum class NoOverwriteBehavior
    {
        Enforce,
        Refuse,
        Ignore,
    };

    bool canWriteNoOverwriteRoute(std::string_view /* identifier */) const override
    {
        return m_canWrite && m_noOverwriteBehavior == NoOverwriteBehavior::Enforce;
    }

    void setRouteNoOverwriteBehavior(NoOverwriteBehavior behavior)
    {
        m_noOverwriteBehavior = behavior;
    }

    // Toggle the advertised write capability. Off by default when
    // callers construct the bridge without an explicit setter call;
    // most existing smokes are read-only.
    void setCanWrite(bool enabled)
    {
        m_canWrite = enabled;
    }

    void denyWriteAccess(std::string address, std::string reason)
    {
        m_deniedWriteAccess[std::move(address)] = std::move(reason);
    }

    void allowWriteAccess(std::string address)
    {
        m_allowedWriteAccess.insert(std::move(address));
    }

    void setWriteAccessStatusOverride(std::optional<StorageStatus> status)
    {
        m_writeAccessStatusOverride = std::move(status);
    }

    const std::vector<std::string>& writeAccessChecks() const
    {
        return m_writeAccessChecks;
    }

    void clearWriteAccessChecks()
    {
        m_writeAccessChecks.clear();
    }

    StorageWriteAccessResult checkWriteAccess(std::string_view identifier) override
    {
        std::string address(identifier);
        m_writeAccessChecks.push_back(address);
        if (m_writeAccessStatusOverride)
        {
            return StorageWriteAccessResult::error(*m_writeAccessStatusOverride);
        }
        const auto answer = [this](const std::string& candidate) {
            const auto denied = m_deniedWriteAccess.find(candidate);
            if (denied != m_deniedWriteAccess.end())
            {
                return StorageWriteAccessResult::denied(candidate, denied->second);
            }
            return m_allowedWriteAccess.count(candidate)
                ? StorageWriteAccessResult::allowed()
                : StorageWriteAccessResult::unreported();
        };
        auto result = answer(address);
        if (result.outcome != StorageWriteAccessOutcome::Unreported ||
            m_objects->count(address))
        {
            return result;
        }

        // The concrete bridge performs the same nearest-first parent walk,
        // bounded at eight parents; this fake only models the answers.
        // Query and fragment slashes do not delimit provider path prefixes.
        const auto suffix = address.find_first_of("?#");
        if (suffix != std::string::npos)
        {
            address.resize(suffix);
        }
        const auto scheme = address.find("://");
        const auto rootSlash = scheme == std::string::npos
            ? std::string::npos : address.find('/', scheme + 3);
        if (rootSlash == std::string::npos)
        {
            return StorageWriteAccessResult::unreported();
        }
        const auto rootSize = rootSlash + 1;
        for (std::size_t level = 0; level < 8 && address.size() > rootSize; ++level)
        {
            if (address.back() == '/')
            {
                address.pop_back();
            }
            address.resize(address.rfind('/') + 1);
            m_writeAccessChecks.push_back(address);
            result = answer(address);
            if (result.outcome != StorageWriteAccessOutcome::Unreported)
            {
                return result;
            }
        }
        return StorageWriteAccessResult::unreported();
    }

    std::size_t routesIdentifierCallCount() const
    {
        return m_routesIdentifierCalls.load(std::memory_order_relaxed);
    }

    std::size_t statCallCount() const
    {
        return m_statCalls.load(std::memory_order_relaxed);
    }

    std::size_t materializeCallCount() const
    {
        return m_materializeCalls.load(std::memory_order_relaxed);
    }

    std::size_t writeCallCount() const
    {
        return m_writeCalls.load(std::memory_order_relaxed);
    }

    // Simulate a backend/materialization path that returns bytes without a
    // coherent validator while stat would still return one.
    void setMaterializeEntityTagEnabled(bool enabled)
    {
        m_materializeEntityTagEnabled = enabled;
    }

    void setMaterializeEntityTagOverride(std::optional<std::string> value)
    {
        m_materializeEntityTagOverride = std::move(value);
    }

    void setStatStatusOverride(std::optional<StorageStatus> status)
    {
        m_statStatusOverride = std::move(status);
    }

    void setMaterializeStatusOverride(std::optional<StorageStatus> status)
    {
        m_materializeStatusOverride = std::move(status);
    }

    // Opt-in modification times. Off by default: `stat` reports no
    // `mtimeUnixNanos`, which existing smokes rely on (D-0012's invalid
    // `ArTimestamp`). Once called, every successful `write` stamps the
    // written object with `unixNanos` until the next call, so a test
    // chooses each mtime explicitly instead of reading a clock.
    void stampWritesWithMtime(std::uint64_t unixNanos)
    {
        m_writeMtimeUnixNanos = unixNanos;
    }

    StorageStatResult stat(std::string_view identifier) override
    {
        m_statCalls.fetch_add(1, std::memory_order_relaxed);
        if (m_statStatusOverride.has_value())
        {
            return { *m_statStatusOverride, std::nullopt };
        }
        const auto item = m_objects->find(std::string(identifier));
        if (item == m_objects->end())
        {
            return {
                StorageStatus::error(StorageErrorCode::NotFound, "fake object not found"),
                std::nullopt
            };
        }

        StorageObjectMetadata metadata;
        metadata.size = item->second.size();
        metadata.entityTag = fakeEtag(item->second);
        if (const auto mtime = m_mtimes.find(item->first); mtime != m_mtimes.end())
        {
            metadata.mtimeUnixNanos = mtime->second;
        }
        return { StorageStatus::success(), metadata };
    }

    StorageReadResult read(const StorageReadRequest& request) override
    {
        if (!m_canRead)
        {
            return { StorageStatus::error(StorageErrorCode::Unsupported, "fake bridge cannot read"), {}, std::nullopt };
        }
        const auto item = m_objects->find(request.identifier);
        if (item == m_objects->end())
        {
            return {
                StorageStatus::error(StorageErrorCode::NotFound, "fake object not found"),
                {},
                std::nullopt
            };
        }

        StorageObjectMetadata metadata;
        metadata.size = item->second.size();
        metadata.entityTag = fakeEtag(item->second);
        return { StorageStatus::success(), item->second, metadata };
    }

    StorageMaterializeResult materialize(std::string_view identifier) override
    {
        m_materializeCalls.fetch_add(1, std::memory_order_relaxed);
        if (!m_canRead)
        {
            return { StorageStatus::error(StorageErrorCode::Unsupported, "fake bridge cannot read"),
                {}, nullptr, std::nullopt };
        }
        if (m_materializeStatusOverride.has_value())
        {
            return { *m_materializeStatusOverride, {}, nullptr, std::nullopt };
        }
        const auto item = m_objects->find(std::string(identifier));
        if (item == m_objects->end())
        {
            return {
                StorageStatus::error(StorageErrorCode::NotFound, "fake object not found"),
                {},
                nullptr,
                std::nullopt
            };
        }

        // Write the object bytes to a lease created exclusively per process
        // and hand the caller a `FakeLocalLease` that unlinks the file on drop.
        // This matches the concrete ovstorage bridge's contract: the
        // bridge (not the resolver) owns the on-disk file; the
        // resolver holds a lease over it.
        std::error_code error;
        auto file = createFakeLeaseFile(identifier, item->second, error);
        if (!file)
        {
            return {
                StorageStatus::error(
                    StorageErrorCode::BackendError,
                    "fake bridge could not create temp lease file: " + error.message()),
                {},
                nullptr,
                std::nullopt
            };
        }

        StorageObjectMetadata metadata;
        metadata.size = item->second.size();
        if (m_materializeEntityTagEnabled)
        {
            metadata.entityTag = m_materializeEntityTagOverride.value_or(fakeEtag(item->second));
        }

        const std::string identifierString(identifier);
        if (m_replacementAfterMaterialize.has_value() &&
            m_replacementAfterMaterialize->identifier == identifierString)
        {
            (*m_objects)[identifierString] =
                std::move(m_replacementAfterMaterialize->bytes);
            m_replacementAfterMaterialize.reset();
        }

        return {
            StorageStatus::success(),
            fakeLeasePathString(*file),
            std::make_unique<FakeLocalLease>(std::move(file)),
            std::move(metadata)
        };
    }

    StorageWriteResult write(const StorageWriteRequest& request) override
    {
        m_writeCalls.fetch_add(1, std::memory_order_relaxed);
        m_writeRequests.push_back(request);
        if (m_queuedWriteFailure.has_value())
        {
            auto status = *m_queuedWriteFailure;
            m_queuedWriteFailure.reset();
            return { std::move(status), std::nullopt };
        }
        if (!m_canWrite)
        {
            return {
                StorageStatus::error(
                    StorageErrorCode::Unsupported,
                    "fake bridge write capability not enabled"),
                std::nullopt
            };
        }
        // Honor MatchEtag by comparing the request etag against the
        // current object's synthesized etag. This lets the
        // concurrent-update regression test drive the T0-open,
        // T1-external-write, T2-conflict-on-close flow through the
        // fake bridge.
        if (request.precondition.kind == StorageWritePrecondition::Kind::MatchEtag)
        {
            if (!m_routeCanWriteIfMatch)
            {
                return { StorageStatus::error(StorageErrorCode::Unsupported,
                    "fake route does not support If-Match"), std::nullopt };
            }
            const auto existing = m_objects->find(request.identifier);
            if (existing == m_objects->end())
            {
                // MatchEtag on a non-existent object is a precondition
                // failure — the etag we expect can't match "no object".
                return {
                    StorageStatus::error(
                        StorageErrorCode::Conflict,
                        "fake bridge if_match_etag: object does not exist"),
                    std::nullopt
                };
            }
            const std::string currentEtag = fakeEtag(existing->second);
            if (currentEtag != request.precondition.etag)
            {
                return {
                    StorageStatus::error(
                        StorageErrorCode::Conflict,
                        "fake bridge if_match_etag mismatch (expected " +
                        request.precondition.etag + ", got " + currentEtag + ")"),
                    std::nullopt
                };
            }
        }
        if (request.precondition.kind == StorageWritePrecondition::Kind::Fail)
        {
            if (m_noOverwriteBehavior == NoOverwriteBehavior::Refuse)
            {
                return { StorageStatus::error(StorageErrorCode::Unsupported,
                    "fake route does not support create-only"), std::nullopt };
            }
            // `Ignore` falls through to the unconditional store below.
            const auto existing = m_objects->find(request.identifier);
            if (m_noOverwriteBehavior == NoOverwriteBehavior::Enforce &&
                existing != m_objects->end())
            {
                return {
                    StorageStatus::error(
                        StorageErrorCode::Conflict,
                        "fake bridge no-overwrite refused: object exists"),
                    std::nullopt
                };
            }
        }

        (*m_objects)[request.identifier] = request.bytes;
        if (m_writeMtimeUnixNanos.has_value())
        {
            m_mtimes[request.identifier] = *m_writeMtimeUnixNanos;
        }
        StorageObjectMetadata metadata;
        metadata.size = request.bytes.size();
        metadata.entityTag = fakeEtag(request.bytes);
        return { StorageStatus::success(), metadata };
    }

private:
    struct PendingReplacement
    {
        std::string identifier;
        std::vector<std::uint8_t> bytes;
    };

    std::shared_ptr<ObjectMap> m_objects;
    bool m_canRead = true;
    bool m_canWrite = false;
    bool m_routeCanWriteIfMatch = true;
    NoOverwriteBehavior m_noOverwriteBehavior = NoOverwriteBehavior::Enforce;
    std::optional<std::string> m_materializeEntityTagOverride;
    mutable std::atomic<std::size_t> m_routesIdentifierCalls{ 0 };
    std::atomic<std::size_t> m_statCalls{ 0 };
    std::atomic<std::size_t> m_materializeCalls{ 0 };
    std::atomic<std::size_t> m_writeCalls{ 0 };
    bool m_materializeEntityTagEnabled = true;
    std::optional<StorageStatus> m_statStatusOverride;
    std::optional<StorageStatus> m_materializeStatusOverride;
    std::optional<StorageStatus> m_queuedWriteFailure;
    std::optional<PendingReplacement> m_replacementAfterMaterialize;
    std::vector<StorageWriteRequest> m_writeRequests;
    std::optional<std::uint64_t> m_writeMtimeUnixNanos;
    std::map<std::string, std::uint64_t> m_mtimes;
    std::map<std::string, std::string> m_deniedWriteAccess;
    std::set<std::string> m_allowedWriteAccess;
    std::optional<StorageStatus> m_writeAccessStatusOverride;
    std::vector<std::string> m_writeAccessChecks;
};

inline ResolverStorageCreateResult makeStorage(
    std::shared_ptr<ObjectMap> objects,
    bool writable = false)
{
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [objects = std::move(objects), writable]() {
        auto bridge = std::make_unique<FakeStorageBridge>(objects);
        bridge->setCanWrite(writable);
        return bridge;
    };
    return createResolverStorage(std::move(options));
}

// Variant that captures the FakeStorageBridge pointer the storage's
// factory produced. Necessary for tests that need to reach the shared
// bridge after construction — e.g. to queue a write failure via
// `queueWriteFailure` and prove the OpenUSD-level failure path.
//
// The storage owns the bridge; the raw pointer is valid for the
// lifetime of the returned storage. Safe to null-check if the factory
// somehow doesn't run before use.
struct StorageWithBridge
{
    ResolverStorageCreateResult result;
    FakeStorageBridge* bridge = nullptr;

    bool ok() const { return result.ok() && bridge != nullptr; }
};

inline StorageWithBridge makeStorageCapturingBridge(
    std::shared_ptr<ObjectMap> objects,
    bool writable = false,
    ResolverTraceSink traceSink = {})
{
    StorageWithBridge out;
    auto options = defaultResolverOptions();
    if (traceSink)
    {
        options.traceSink = std::move(traceSink);
    }
    options.storageBridgeFactory =
        [objects = std::move(objects), writable, capture = &out.bridge]() {
            auto bridge = std::make_unique<FakeStorageBridge>(objects);
            bridge->setCanWrite(writable);
            *capture = bridge.get();
            return bridge;
        };
    out.result = createResolverStorage(std::move(options));
    return out;
}

template <typename Require>
std::string readAssetText(
    const std::shared_ptr<PXR_NS::ArAsset>& asset,
    const std::string& description,
    Require&& require)
{
    std::vector<char> buffer(asset->GetSize());
    const size_t bytesRead = asset->Read(buffer.data(), buffer.size(), 0);
    require(bytesRead == buffer.size(), description + " returns full byte count");
    return std::string(buffer.begin(), buffer.end());
}

} // namespace ovstorage::usd_resolver::test_support
