// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Layer opens overlap: no bridge stat runs while OpenUSD holds its
// layer-registry lock (#483).
//
// `SdfLayer::FindOrOpen` resolves a layer, takes Sdf's layer-registry lock,
// constructs the layer under it, which asks the resolver for asset info, and
// only then releases the lock and reads the bytes. A stat made for that asset
// info keeps every other thread's layer open waiting, so a stage's layers
// open one stat at a time. `Resolve` makes the stat instead, before the lock.
//
// The fake bridge here delays every stat by a fixed time, as a remote backend
// does, and checks during each one that the registry lock is free: a second
// thread takes it (`SdfLayer::GetLoadedLayers`) and must get it while the
// stat is still in flight. That check does not depend on timing: a stat made
// under the lock keeps the second thread out until the stat gives up waiting
// for it, far longer than any wait on a free lock.
//
// Every case runs with `resolveVerifiesExistence` off and on, and with two
// schemes: a core scheme and a custom scheme, both routed by the chained primary.
//
//   1. A stage whose root references many remote layers, opened as a host
//      opens it. Prim indexing opens the referenced layers on its worker
//      threads, which carry the stage's cache scope, so each costs one stat.
//      No stat runs under the registry lock, and with two or more threads
//      stats of different layers are in flight together. Every layer's asset
//      info has the entity tag as its version and the object's size.
//   2. Many layers opened one at a time from as many threads with no cache
//      scope open, as Pcp prefetches sublayers and as a host's own loader
//      opens layers. The threads only wait, so they overlap whatever the
//      core count: stats of different layers are in flight together, no
//      stat runs under the registry lock, and each open's asset info is
//      answered from the stat its `Resolve` made.
//   3. A layer another writer changed is still detected: `Resolve` then
//      `GetAssetInfo` reports the new entity tag and size,
//      `GetModificationTimestamp` the new time, and `SdfLayer::Reload` reads
//      the new content and records the new version.
//   4. What `Resolve` keeps for asset info is used once, by the same thread,
//      for the same object and storage: a second `GetAssetInfo` asks the
//      storage, so does one on another thread, one after a `Resolve` of a
//      different layer, one after the write flow began (`OpenAssetForWrite`),
//      one after a write the thread committed through the resolver since
//      (a write made with `ResolverStorage::write` itself is the documented
//      exception), one after a `Resolve` of a local path, one after another
//      `GetAssetInfo` that reported nothing, one through another storage
//      (even one the same object owns), one after the storage closed, and
//      one made after `kKeptAssetInfoStatMaxAge`. A resolver call a trace
//      sink makes inside `GetAssetInfo` does not replace it. A texture's
//      `Resolve` makes no stat for asset info.
//   5. A bridge whose stat throws does not make `Resolve` throw: the layer
//      still resolves, and the `GetAssetInfo` that follows reports nothing
//      without asking again.
//   6. A native path a route claims, which the primary type resolves through
//      its `file:` URL to a native path: on Windows the caller's `c:` path
//      resolves to `C:` where the route claims both spellings, and asset
//      info is asked for under that spelling. The open makes no stat under
//      the registry lock, with no scope open and inside one. On POSIX a
//      path spelled with a `.` segment stands in for the drive case.
//
// Cases 1 and 2 report total open time for diagnostics only (#499). To check
// overlap, `CompanionGate` holds early stats until a different layer's stat
// is in flight. A 10-second timeout releases the worker; later overlaps still
// count toward the eight required matches. Unscoped opens exclude existence
// probes from this check so those probes cannot mask serial metadata stats.

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/token.h>
#include <pxr/base/vt/dictionary.h>
#include <pxr/base/vt/value.h>
#include <pxr/base/work/threadLimits.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/resolverScopedCache.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/attributeSpec.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/attribute.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include "../support/platform.hpp"

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "support/fake_storage_bridge.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace ovsr = ovstorage::usd_resolver;

namespace
{

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (condition)
    {
        std::cout << "PASS: " << message << '\n';
    }
    else
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

template <typename T>
void requireEq(const T& actual, const T& expected, const std::string& message)
{
    require(actual == expected,
        message + " (got " + std::to_string(actual) + ", expected " + std::to_string(expected) + ")");
}

using Clock = std::chrono::steady_clock;

// How long the fake backend takes to answer one stat.
constexpr std::chrono::milliseconds kStatDelay{ 50 };
// How long a stat waits for the registry lock to be seen free before it
// reports that it was not: far longer than taking a free lock ever takes.
constexpr std::chrono::seconds kRegistryLockWait{ 10 };
// Bound the wait for a companion so even serial opens can finish.
constexpr std::chrono::seconds kCompanionWait{ 10 };
// How many stats must each find another layer's stat in flight with them.
constexpr std::size_t kCompanionsWanted = 8;
// How long the test waits to outlast what `Resolve` kept for asset info:
// `detail::kKeptAssetInfoStatMaxAge` (src/openusd/default_storage.hpp) is 5 s.
constexpr std::chrono::milliseconds kKeptStatOutlasted{ 5500 };

constexpr std::uint64_t kSecond = 1'000'000'000ULL;
constexpr std::uint64_t kMtimeA = 1'700'000'000ULL * kSecond;
constexpr std::uint64_t kMtimeB = kMtimeA + kSecond;

ArTimestamp timestampOf(std::uint64_t unixNanos)
{
    return ArTimestamp(static_cast<double>(unixNanos) / 1e9);
}

// Checks that Sdf's layer-registry lock is free, from a thread of its own:
// `SdfLayer::GetLoadedLayers` takes that lock, so it returns only once no
// thread holds it for writing, which is how `SdfLayer::FindOrOpen` holds it
// while it constructs a layer.
class RegistryLockProbe
{
public:
    RegistryLockProbe()
        : m_thread([this]() { run(); })
    {
    }

    ~RegistryLockProbe()
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_stop = true;
        }
        m_changed.notify_all();
        m_thread.join();
    }

    // Called by a thread that is inside a bridge stat. Returns whether the
    // probe thread took the registry lock, in a check that began after this
    // call, within `kRegistryLockWait`. After the first failure it stops
    // checking, so a build that stats under the lock fails once, not once
    // per layer.
    bool lockIsFree()
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        if (m_failed)
        {
            return false;
        }
        const std::uint64_t wanted = ++m_requested;
        m_changed.notify_all();
        if (!m_changed.wait_for(lock, kRegistryLockWait, [&]() { return m_completed >= wanted; }))
        {
            m_failed = true;
            return false;
        }
        return true;
    }

private:
    void run()
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        while (true)
        {
            m_changed.wait(lock, [this]() { return m_stop || m_completed < m_requested; });
            if (m_stop)
            {
                return;
            }
            // Every request made so far is answered by a check that begins now.
            const std::uint64_t answering = m_requested;
            lock.unlock();
            SdfLayer::GetLoadedLayers();
            lock.lock();
            m_completed = answering;
            m_changed.notify_all();
        }
    }

    std::mutex m_mutex;
    std::condition_variable m_changed;
    std::uint64_t m_requested = 0;
    std::uint64_t m_completed = 0;
    bool m_failed = false;
    bool m_stop = false;
    std::thread m_thread;
};

// Shows that stats of different layers are in flight together without timing
// them. While armed, a stat of a layer whose identifier contains the marker
// waits, for up to `kCompanionWait`, until a stat of another such layer is in
// flight with it. A build that makes bridge stats one at a time never lets a
// second layer's stat begin while the first waits, so the first gives up.
// After a timeout or `wanted` matches, the gate records overlap without waiting.
class CompanionGate
{
public:
    struct Entry
    {
        std::string identifier;
        bool met = false;
    };
    using Ticket = std::optional<std::list<Entry>::iterator>;

    void arm(std::string marker, std::size_t wanted)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_marker = std::move(marker);
        m_wanted = wanted;
    }

    // Called by a thread inside a bridge stat. Pass the result to `leave`
    // when the stat ends.
    Ticket enter(std::string_view identifier)
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        if (m_marker.empty() || identifier.find(m_marker) == std::string_view::npos)
        {
            return std::nullopt;
        }
        const auto self = m_inFlight.insert(m_inFlight.end(), Entry{ std::string(identifier) });
        for (Entry& other : m_inFlight)
        {
            if (other.identifier != self->identifier)
            {
                meet(other);
                meet(*self);
            }
        }
        m_changed.notify_all();
        if (holding() && !m_changed.wait_for(lock, kCompanionWait, [&]() { return self->met || !holding(); }))
        {
            m_gaveUp = true;
            m_lonely = self->identifier;
            m_changed.notify_all();
        }
        return self;
    }

    void leave(const Ticket& ticket)
    {
        if (ticket)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_inFlight.erase(*ticket);
        }
    }

    // How many stats found another layer's stat in flight with them.
    std::size_t met() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_met;
    }

    // The stat that gave up waiting for another, or empty if none did.
    std::string lonely() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_lonely;
    }

private:
    bool holding() const { return m_met < m_wanted && !m_gaveUp; }

    void meet(Entry& entry)
    {
        if (!entry.met)
        {
            entry.met = true;
            ++m_met;
        }
    }

    mutable std::mutex m_mutex;
    std::condition_variable m_changed;
    std::list<Entry> m_inFlight;
    std::string m_marker;
    std::size_t m_wanted = 0;
    std::size_t m_met = 0;
    bool m_gaveUp = false;
    std::string m_lonely;
};

// What the bridge's stats did.
struct StatRecord
{
    std::atomic<std::size_t> stats{ 0 };
    std::atomic<std::size_t> statsUnderRegistryLock{ 0 };
    std::atomic<std::size_t> inFlight{ 0 };
    std::atomic<std::size_t> mostInFlight{ 0 };
    // Off while the test itself holds or expects the registry lock: Sdf
    // re-resolves a reloaded layer under it (`SdfLayer::UpdateAssetInfo`).
    std::atomic<bool> checkRegistryLock{ true };
    // False for the cases that count stats rather than time them.
    std::atomic<bool> delayStats{ true };
    // Every stat throws, as a host bridge may.
    std::atomic<bool> throwStats{ false };
    // Set before starting workers. Unscoped opens check metadata overlap only.
    bool gateExistenceStats = true;
    // Unarmed unless a case arms it.
    CompanionGate companions;
};

// The fake bridge with every stat, of any kind, counted, delayed by
// `kStatDelay` and checked against the registry lock. It also routes a
// custom scheme and the `file:` roots it is given.
class DelayedStatBridge final : public ovsr::StorageBridge
{
public:
    DelayedStatBridge(
        std::shared_ptr<ovsr::test_support::ObjectMap> objects,
        std::shared_ptr<StatRecord> record,
        std::shared_ptr<RegistryLockProbe> probe,
        std::string routedScheme,
        std::vector<std::string> routedRoots)
        : m_inner(std::move(objects)),
          m_record(std::move(record)),
          m_probe(std::move(probe)),
          m_routedPrefix(std::move(routedScheme) + "://"),
          m_routedRoots(std::move(routedRoots))
    {
        m_inner.setCanWrite(true);
    }

    ovsr::test_support::FakeStorageBridge& inner() { return m_inner; }
    static inline thread_local std::function<void()> onNextRoute;

    ovsr::StorageCapabilities capabilities() const override { return m_inner.capabilities(); }
    bool canWriteRoute(std::string_view identifier) const override { return m_inner.canWriteRoute(identifier); }
    bool canWriteIfMatchRoute(std::string_view identifier) const override
    {
        return m_inner.canWriteIfMatchRoute(identifier);
    }
    bool canWriteNoOverwriteRoute(std::string_view identifier) const override
    {
        return m_inner.canWriteNoOverwriteRoute(identifier);
    }
    ovsr::StorageWriteAccessResult checkWriteAccess(std::string_view identifier) override
    {
        return m_inner.checkWriteAccess(identifier);
    }
    bool routesIdentifier(std::string_view identifier) const override
    {
        if (auto callback = std::exchange(onNextRoute, nullptr))
        {
            callback();
        }
        return identifier.substr(0, m_routedPrefix.size()) == m_routedPrefix ||
            std::any_of(m_routedRoots.begin(), m_routedRoots.end(),
                [identifier](const std::string& root) { return identifier.substr(0, root.size()) == root; }) ||
            m_inner.routesIdentifier(identifier);
    }
    ovsr::StorageStatResult stat(std::string_view identifier) override { return delayedStat(identifier); }
    ovsr::StorageStatResult statFields(std::string_view identifier, ovsr::StorageStatFields) override
    {
        return delayedStat(identifier);
    }
    ovsr::StorageStatResult statExistence(std::string_view identifier) override
    {
        return delayedStat(identifier, m_record->gateExistenceStats);
    }
    ovsr::StorageReadResult read(const ovsr::StorageReadRequest& request) override { return m_inner.read(request); }
    ovsr::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        return m_inner.materialize(identifier);
    }
    ovsr::StorageWriteResult write(const ovsr::StorageWriteRequest& request) override
    {
        return m_inner.write(request);
    }

private:
    ovsr::StorageStatResult delayedStat(std::string_view identifier, bool checkOverlap = true)
    {
        const auto answerAt = Clock::now() + kStatDelay;
        m_record->stats.fetch_add(1);
        if (m_record->throwStats.load())
        {
            throw std::runtime_error("the bridge's stat failed");
        }
        const std::size_t inFlight = m_record->inFlight.fetch_add(1) + 1;
        std::size_t most = m_record->mostInFlight.load();
        while (inFlight > most && !m_record->mostInFlight.compare_exchange_weak(most, inFlight))
        {
        }
        bool underRegistryLock = false;
        if (m_record->checkRegistryLock.load() && !m_probe->lockIsFree())
        {
            m_record->statsUnderRegistryLock.fetch_add(1);
            underRegistryLock = true;
        }
        // A stat under the registry lock keeps other layers' opens out, so
        // no stat could join it; it already fails the case.
        const auto companion =
            checkOverlap && !underRegistryLock ? m_record->companions.enter(identifier) : CompanionGate::Ticket();
        if (m_record->delayStats.load())
        {
            std::this_thread::sleep_until(answerAt);
        }
        m_record->companions.leave(companion);
        m_record->inFlight.fetch_sub(1);
        return m_inner.stat(identifier);
    }

    ovsr::test_support::FakeStorageBridge m_inner;
    std::shared_ptr<StatRecord> m_record;
    std::shared_ptr<RegistryLockProbe> m_probe;
    std::string m_routedPrefix;
    std::vector<std::string> m_routedRoots;
};

// One storage over one delayed bridge.
struct Fixture
{
    std::shared_ptr<ovsr::test_support::ObjectMap> objects = std::make_shared<ovsr::test_support::ObjectMap>();
    std::shared_ptr<StatRecord> record = std::make_shared<StatRecord>();
    std::shared_ptr<RegistryLockProbe> probe = std::make_shared<RegistryLockProbe>();
    // `asset_info.from_resolve` trace events: asset info answered from the
    // stat `Resolve` made on the same thread, with no storage request.
    std::shared_ptr<std::atomic<std::size_t>> fromResolve = std::make_shared<std::atomic<std::size_t>>(0);
    // Called for every trace event when set. Set and cleared only by a case
    // that runs on one thread.
    std::shared_ptr<std::function<void(const ovsr::ResolverTraceEvent&)>> onTrace =
        std::make_shared<std::function<void(const ovsr::ResolverTraceEvent&)>>();
    // `file:` root URLs the bridge routes, set before `makeFixture`.
    std::vector<std::string> routedRoots;
    DelayedStatBridge* bridge = nullptr;
    std::shared_ptr<ovsr::ResolverStorage> storage;
};

bool makeFixture(
    Fixture& fixture,
    bool verifiesExistence,
    const std::string& routedScheme,
    const std::string& label,
    bool delayStats = true)
{
    fixture.record->delayStats = delayStats;
    auto options = ovsr::defaultResolverOptions();
    options.resolveVerifiesExistence = verifiesExistence;
    options.traceSink = [fromResolve = fixture.fromResolve, onTrace = fixture.onTrace](
                            const ovsr::ResolverTraceEvent& event) {
        if (event.operation == "asset_info.from_resolve")
        {
            fromResolve->fetch_add(1);
        }
        if (*onTrace)
        {
            (*onTrace)(event);
        }
    };
    options.storageBridgeFactory = [objects = fixture.objects, record = fixture.record, probe = fixture.probe,
                                       routedScheme, routedRoots = fixture.routedRoots, capture = &fixture.bridge]() {
        auto bridge = std::make_unique<DelayedStatBridge>(objects, record, probe, routedScheme, routedRoots);
        *capture = bridge.get();
        return bridge;
    };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && fixture.bridge != nullptr, label + "storage is created: " + created.status.message);
    fixture.storage = std::move(created.storage);
    return created.ok() && fixture.bridge != nullptr;
}

// Another writer: the bytes go to the bridge, not through the resolver.
void writeOnBackend(Fixture& fixture, const std::string& url, const std::string& content, std::uint64_t mtime)
{
    fixture.bridge->inner().stampWritesWithMtime(mtime);
    ovsr::StorageWriteRequest request;
    request.identifier = url;
    request.bytes = ovsr::test_support::bytes(content);
    const auto written = fixture.bridge->inner().write(request);
    require(written.status.ok(), "backend write of " + url + " succeeds: " + written.status.message);
}

std::string modelLayer(int marker)
{
    return "#usda 1.0\n\ndef \"Model\"\n{\n    custom double marker = " + std::to_string(marker) + "\n}\n";
}

std::string layerName(std::size_t index)
{
    return "model_" + std::to_string(index) + ".usda";
}

// A root whose prims each reference one layer next to it.
std::string referencingRoot(std::size_t references)
{
    std::string text = "#usda 1.0\n\ndef \"World\"\n{\n";
    for (std::size_t index = 0; index < references; ++index)
    {
        text += "    def \"Ref_" + std::to_string(index) + "\" (\n        references = @./" + layerName(index) +
            "@</Model>\n    )\n    {\n    }\n";
    }
    return text + "}\n";
}

// Whether asset info reports `content`'s entity tag, as the version and as
// `etag`, its size, and a URL.
bool reflectsContent(const ArAssetInfo& info, const std::string& content)
{
    if (info.version != ovsr::test_support::FakeStorageBridge::fakeEtag(ovsr::test_support::bytes(content)) ||
        !info.resolverInfo.IsHolding<VtDictionary>())
    {
        return false;
    }
    const VtDictionary& dictionary = info.resolverInfo.UncheckedGet<VtDictionary>();
    const auto size = dictionary.find("size");
    const auto etag = dictionary.find("etag");
    const auto url = dictionary.find("url");
    return size != dictionary.end() && size->second.IsHolding<std::int64_t>() &&
        size->second.UncheckedGet<std::int64_t>() == static_cast<std::int64_t>(content.size()) &&
        etag != dictionary.end() && etag->second.IsHolding<std::string>() &&
        etag->second.UncheckedGet<std::string>() == info.version &&
        url != dictionary.end() && url->second.IsHolding<std::string>() &&
        !url->second.UncheckedGet<std::string>().empty();
}

// Whether an open layer holds asset info for `content`: Sdf keeps what the
// resolver answered while it constructed the layer.
bool layerReflectsContent(const SdfLayerHandle& layer, const std::string& content)
{
    return layer && layer->GetAssetInfo().IsHolding<VtDictionary>() &&
        layer->GetVersion() == ovsr::test_support::FakeStorageBridge::fakeEtag(ovsr::test_support::bytes(content));
}

std::optional<double> layerMarker(const SdfLayerHandle& layer)
{
    const auto attribute = layer ? layer->GetAttributeAtPath(SdfPath("/Model.marker")) : SdfAttributeSpecHandle();
    return attribute && attribute->GetDefaultValue().IsHolding<double>()
        ? std::optional<double>(attribute->GetDefaultValue().UncheckedGet<double>())
        : std::nullopt;
}

std::string milliseconds(Clock::duration duration)
{
    return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(duration).count()) + " ms";
}

// Check observed overlap, including matches after a timeout. The waiting
// layer and the total open time are diagnostics, not pass/fail criteria.
void requireCompanions(const StatRecord& record, Clock::duration took, std::size_t layers, const std::string& message)
{
    const std::size_t met = record.companions.met();
    const std::string lonely = record.companions.lonely();
    require(met >= kCompanionsWanted,
        message + " (" + std::to_string(met) + " stats met another layer's stat, " +
            std::to_string(kCompanionsWanted) + " wanted, " + std::to_string(record.mostInFlight.load()) +
            " in flight at most" +
            (lonely.empty() ? std::string() : ", " + lonely + "'s stat waited " +
                    std::to_string(kCompanionWait.count()) + " s and none came") +
            "; took " + milliseconds(took) + ", layer count x stat delay " + milliseconds(kStatDelay * layers) + ")");
}

// Case 1: a stage that references many remote layers.
void stageOpenOverlaps(bool verifiesExistence, const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label))
    {
        return;
    }
    constexpr std::size_t kReferences = 48;
    const std::string base = scheme + "://layer-open-overlap.example.com/stage/";
    const std::string root = base + "root.usda";
    const std::string rootText = referencingRoot(kReferences);
    writeOnBackend(fixture, root, rootText, kMtimeA);
    for (std::size_t index = 0; index < kReferences; ++index)
    {
        writeOnBackend(fixture, base + layerName(index), modelLayer(static_cast<int>(index)), kMtimeA);
    }
    const std::size_t layers = kReferences + 1;

    // The root layer opens alone, so only the referenced layers' stats wait
    // for one another.
    const std::size_t threads = WorkGetConcurrencyLimit();
    if (threads >= 2)
    {
        fixture.record->companions.arm("/stage/model_", kCompanionsWanted);
    }
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "layer-open-overlap-stage"));
    const auto begun = Clock::now();
    const UsdStageRefPtr stage = UsdStage::Open(root);
    const auto took = Clock::now() - begun;
    require(static_cast<bool>(stage), label + "the stage opens");
    if (!stage)
    {
        return;
    }

    requireEq(fixture.record->statsUnderRegistryLock.load(), std::size_t{ 0 },
        label + "no bridge stat runs while OpenUSD holds its layer-registry lock during the stage open");
    require(fixture.record->stats.load() >= layers,
        label + "the stage open makes at least one bridge stat per layer (" +
            std::to_string(fixture.record->stats.load()) + " for " + std::to_string(layers) + " layers)");
    // The root layer is opened before the stage's cache scope begins, so its
    // asset info comes from the stat its Resolve kept.
    require(fixture.fromResolve->load() >= 1,
        label + "the root layer's asset info is answered from the stat its Resolve made");

    if (threads >= 2)
    {
        requireCompanions(*fixture.record, took, layers,
            label + "with " + std::to_string(threads) + " threads the stage's referenced layers are statted together");
    }
    else
    {
        std::cout << "PASS: " << label << "OpenUSD has one thread here, so the stage open cannot overlap (took "
                  << milliseconds(took) << ")\n";
    }

    // The stage's own handles: `SdfLayer::Find` would resolve each layer again.
    std::map<std::string, SdfLayerHandle> usedLayers;
    for (const SdfLayerHandle& layer : stage->GetUsedLayers())
    {
        usedLayers.emplace(layer->GetIdentifier(), layer);
    }
    bool composed = true;
    bool infoMatches = layerReflectsContent(stage->GetRootLayer(), rootText);
    for (std::size_t index = 0; index < kReferences; ++index)
    {
        const UsdPrim prim = stage->GetPrimAtPath(SdfPath("/World/Ref_" + std::to_string(index)));
        double marker = -1.0;
        composed = composed && prim && prim.GetAttribute(TfToken("marker")).Get(&marker) &&
            marker == static_cast<double>(index);
        infoMatches = infoMatches &&
            layerReflectsContent(usedLayers[base + layerName(index)], modelLayer(static_cast<int>(index)));
    }
    require(composed, label + "every reference composes its own layer");
    require(infoMatches, label + "every opened layer has its entity tag as its version");
}

// Case 2: many layers opened from as many threads with no cache scope open.
void unscopedOpensOverlap(bool verifiesExistence, const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label))
    {
        return;
    }
    constexpr std::size_t kLayers = 16;
    const std::string base = scheme + "://layer-open-overlap.example.com/unscoped/";
    for (std::size_t index = 0; index < kLayers; ++index)
    {
        writeOnBackend(fixture, base + layerName(index), modelLayer(static_cast<int>(index)), kMtimeA);
    }

    fixture.record->gateExistenceStats = false;
    fixture.record->companions.arm("/unscoped/model_", kCompanionsWanted);
    const ArResolverContext context = ovsr::makeOpenUsdResolverContext(fixture.storage, "layer-open-overlap-unscoped");
    std::vector<SdfLayerRefPtr> opened(kLayers);
    std::vector<std::thread> threads;
    std::mutex startMutex;
    std::condition_variable startChanged;
    bool start = false;
    for (std::size_t index = 0; index < kLayers; ++index)
    {
        threads.emplace_back([&, index]() {
            ArResolverContextBinder binder(context);
            {
                std::unique_lock<std::mutex> lock(startMutex);
                startChanged.wait(lock, [&]() { return start; });
            }
            opened[index] = SdfLayer::FindOrOpen(base + layerName(index));
        });
    }
    const auto begun = Clock::now();
    {
        std::lock_guard<std::mutex> lock(startMutex);
        start = true;
    }
    startChanged.notify_all();
    for (std::thread& thread : threads)
    {
        thread.join();
    }
    const auto took = Clock::now() - begun;

    bool allOpened = true;
    bool infoMatches = true;
    for (std::size_t index = 0; index < kLayers; ++index)
    {
        allOpened = allOpened && layerMarker(opened[index]) == static_cast<double>(index);
        infoMatches = infoMatches && layerReflectsContent(opened[index], modelLayer(static_cast<int>(index)));
    }
    require(allOpened, label + "every layer opens from its own thread with no cache scope open");
    require(infoMatches, label + "every layer opened with no scope has its entity tag as its version");
    requireEq(fixture.record->statsUnderRegistryLock.load(), std::size_t{ 0 },
        label + "no bridge stat runs while OpenUSD holds its layer-registry lock during unscoped opens");
    requireEq(fixture.fromResolve->load(), kLayers,
        label + "each unscoped open's asset info is answered from the stat its Resolve made");
    // Resolve's existence probe when the storage verifies existence, the
    // stat Resolve makes for asset info, and the timestamp's.
    requireEq(fixture.record->stats.load(), kLayers * (verifiesExistence ? 3 : 2),
        label + "an unscoped open costs as many bridge stats as before");
    requireCompanions(*fixture.record, took, kLayers,
        label + std::to_string(kLayers) + " layers opened from " + std::to_string(kLayers) +
            " threads are statted together");
}

// Case 3: a layer another writer changed is still detected.
void changeIsDetected(bool verifiesExistence, const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label, /* delayStats = */ false))
    {
        return;
    }
    const std::string url = scheme + "://layer-open-overlap.example.com/changed/layer.usda";
    const std::string contentA = modelLayer(1);
    const std::string contentB = modelLayer(22);
    writeOnBackend(fixture, url, contentA, kMtimeA);

    ArResolver& resolver = ArGetResolver();
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "layer-open-overlap-changed"));
    const SdfLayerRefPtr layer = SdfLayer::FindOrOpen(url);
    require(layerMarker(layer) == 1.0 && layerReflectsContent(layer, contentA),
        label + "the layer opens with A's content and A's entity tag as its version");
    if (!layer)
    {
        return;
    }
    // Sdf re-resolves a reloaded layer under its registry lock.
    fixture.record->checkRegistryLock = false;
    require(!layer->Reload() && layerMarker(layer) == 1.0, label + "an unchanged layer's Reload() is skipped");

    writeOnBackend(fixture, url, contentB, kMtimeB);
    const ArResolvedPath resolved = resolver.Resolve(url);
    require(static_cast<bool>(resolved), label + "the changed layer resolves");
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB),
        label + "GetAssetInfo reports the changed object's entity tag and size");
    require(resolver.GetModificationTimestamp(url, resolved) == timestampOf(kMtimeB),
        label + "GetModificationTimestamp reports the changed object's modification time");
    require(layer->Reload() && layerMarker(layer) == 22.0, label + "SdfLayer::Reload() reads the changed content");
    require(layerReflectsContent(layer, contentB), label + "and the reloaded layer has B's entity tag as its version");
}

// Case 4: what Resolve keeps for asset info is used once, and only by the
// call it was made for. With `waitsOutKeptStat` the case also waits until
// what Resolve kept is too old to use, which takes seconds.
void keptStatIsUsedOnce(
    bool verifiesExistence,
    const std::string& scheme,
    const std::string& label,
    bool waitsOutKeptStat)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label, /* delayStats = */ false))
    {
        return;
    }
    const std::string base = scheme + "://layer-open-overlap.example.com/kept/";
    const std::string url = base + "layer.usda";
    const std::string other = base + "other.usda";
    const std::string texture = base + "albedo.png";
    // Resolved only by the trace sink below, so no earlier answer is kept for it.
    const std::string sinkLayer = base + "sink.usda";
    const std::string contentA = modelLayer(1);
    const std::string contentB = modelLayer(22);
    writeOnBackend(fixture, url, contentA, kMtimeA);
    writeOnBackend(fixture, other, contentA, kMtimeA);
    writeOnBackend(fixture, sinkLayer, contentA, kMtimeA);
    writeOnBackend(fixture, texture, "png", kMtimeA);

    ArResolver& resolver = ArGetResolver();
    const ArResolverContext context = ovsr::makeOpenUsdResolverContext(fixture.storage, "layer-open-overlap-kept");
    ArResolverContextBinder binder(context);
    const std::size_t existenceStats = verifiesExistence ? 1 : 0;
    // Bridge stats and `asset_info.from_resolve` events since the last call.
    std::size_t statsSeen = fixture.record->stats.load();
    std::size_t fromResolveSeen = fixture.fromResolve->load();
    const auto newStats = [&]() {
        const std::size_t now = fixture.record->stats.load();
        return now - std::exchange(statsSeen, now);
    };
    const auto newFromResolve = [&]() {
        const std::size_t now = fixture.fromResolve->load();
        return now - std::exchange(fromResolveSeen, now);
    };

    // The next GetAssetInfo on this thread takes what Resolve kept; the one
    // after it asks the storage, and sees a change made in between.
    ArResolvedPath resolved = resolver.Resolve(url);
    requireEq(newStats(), existenceStats + 1,
        label + "Resolve of a layer makes the asset info stat, after its existence probe when it verifies existence");
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentA),
        label + "the GetAssetInfo that follows Resolve reports what Resolve found");
    require(newStats() == 0 && newFromResolve() == 1,
        label + "and makes no bridge stat: it is answered from the stat Resolve made");
    writeOnBackend(fixture, url, contentB, kMtimeB);
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB),
        label + "a second GetAssetInfo reports the object as it is now");
    require(newStats() == 1 && newFromResolve() == 0, label + "and asks the storage with one stat");

    // Another thread's GetAssetInfo does not take it, and this thread's still does.
    resolved = resolver.Resolve(url);
    newStats();
    std::thread([&]() {
        ArResolverContextBinder threadBinder(context);
        require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB),
            label + "another thread's GetAssetInfo reports the object");
    }).join();
    require(newStats() == 1 && newFromResolve() == 0,
        label + "another thread's GetAssetInfo asks the storage: what Resolve kept stays with its thread");
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB) && newStats() == 0 &&
            newFromResolve() == 1,
        label + "and the resolving thread's GetAssetInfo is still answered from it");

    // A Resolve of another layer replaces it.
    resolved = resolver.Resolve(url);
    require(static_cast<bool>(resolver.Resolve(other)), label + "another layer resolves");
    newStats();
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB) && newStats() == 1 &&
            newFromResolve() == 0,
        label + "after a Resolve of another layer, GetAssetInfo of the first asks the storage");

    // So does a Resolve the storage never sees: a local path no route claims.
    resolved = resolver.Resolve(url);
    newStats();
    const auto localPath = ovsr::test_support::pathToUtf8(
        std::filesystem::temp_directory_path() / "ovstorage-usd-resolver-layer-open-overlap-no-such-layer.usda");
    resolver.Resolve(localPath);
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB) && newStats() == 1 &&
            newFromResolve() == 0,
        label + "after a Resolve of a local path, GetAssetInfo of the layer asks the storage");

    // The start of a write drops it: asset info then describes what the
    // write left, not what Resolve saw before it.
    resolved = resolver.Resolve(url);
    newStats();
    fixture.bridge->inner().stampWritesWithMtime(kMtimeA);
    const auto asset = resolver.OpenAssetForWrite(resolved, ArResolver::WriteMode::Replace);
    require(asset && asset->Write(contentA.data(), contentA.size(), 0) == contentA.size() && asset->Close(),
        label + "a resolver write of the layer succeeds");
    newStats();
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentA) && newStats() == 1 &&
            newFromResolve() == 0,
        label + "after a resolver write, GetAssetInfo asks the storage and reports the written object");

    // So does a write the thread commits after the Resolve: a writer opened
    // first, a Resolve that keeps what the object was, then the Close.
    {
        const auto writer = resolver.OpenAssetForWrite(resolved, ArResolver::WriteMode::Replace);
        resolved = resolver.Resolve(url);
        fixture.bridge->inner().stampWritesWithMtime(kMtimeB);
        require(writer && writer->Write(contentB.data(), contentB.size(), 0) == contentB.size() && writer->Close(),
            label + "a write opened before a Resolve of the layer commits after it");
        newStats();
        newFromResolve();
        require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB) && newStats() == 1 &&
                newFromResolve() == 0,
            label + "after a write committed since the Resolve, GetAssetInfo asks the storage and reports the "
                    "written object");
    }

    // A GetAssetInfo that reports nothing uses it up as well.
    resolved = resolver.Resolve(url);
    newStats();
    require(resolver.GetAssetInfo(url, ArResolvedPath()).version.empty() && newStats() == 0 &&
            newFromResolve() == 0,
        label + "GetAssetInfo with no resolved path reports nothing and makes no stat");
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB) && newStats() == 1 &&
            newFromResolve() == 0,
        label + "and the GetAssetInfo after it asks the storage: what Resolve kept was used up");

    // Route classification can reenter Resolve before GetAssetInfo reaches the engine.
    {
        resolved = resolver.Resolve(url);
        newStats();
        bool reentered = false;
        DelayedStatBridge::onNextRoute = [&] {
            reentered = true;
            resolver.Resolve(localPath);
        };
        const auto info = resolver.GetAssetInfo(url, resolved);
        DelayedStatBridge::onNextRoute = nullptr;
        require(reentered && reflectsContent(info, contentB) && newStats() == 0 && newFromResolve() == 1,
            label + "a local Resolve during route classification preserves the outer stat without another request");
    }

    // A resolver call the trace sink makes inside GetAssetInfo does not
    // replace it: the layer's asset info is still answered from its Resolve.
    {
        resolved = resolver.Resolve(url);
        newStats();
        bool reentered = false;
        *fixture.onTrace = [&](const ovsr::ResolverTraceEvent& event) {
            if (event.operation == "asset_info.raw_input" && !std::exchange(reentered, true))
            {
                resolver.Resolve(sinkLayer);
            }
        };
        const ArAssetInfo info = resolver.GetAssetInfo(url, resolved);
        *fixture.onTrace = nullptr;
        require(reentered && reflectsContent(info, contentB) && newFromResolve() == 1,
            label + "a Resolve the trace sink makes inside GetAssetInfo does not replace what the layer's Resolve "
                    "kept");
        // The sink's Resolve of its layer made that Resolve's stats.
        requireEq(newStats(), existenceStats + 1, label + "and the GetAssetInfo itself makes no stat");
    }

    // Another storage's GetAssetInfo does not take it, even a storage the
    // same object owns: the two pointers below share one owner.
    {
        Fixture second;
        if (!makeFixture(second, verifiesExistence, scheme, label, /* delayStats = */ false))
        {
            return;
        }
        writeOnBackend(second, url, contentA, kMtimeA);
        struct Owner
        {
            std::shared_ptr<ovsr::ResolverStorage> first;
            std::shared_ptr<ovsr::ResolverStorage> second;
        };
        const auto owner = std::make_shared<Owner>(Owner{ fixture.storage, second.storage });
        const std::shared_ptr<ovsr::ResolverStorage> firstStorage(owner, owner->first.get());
        const std::shared_ptr<ovsr::ResolverStorage> secondStorage(owner, owner->second.get());
        const ArResolverContext firstContext =
            ovsr::makeOpenUsdResolverContext(firstStorage, "layer-open-overlap-kept-first");
        const ArResolverContext secondContext =
            ovsr::makeOpenUsdResolverContext(secondStorage, "layer-open-overlap-kept-second");
        ArAssetInfo info;
        {
            ArResolverContextBinder firstBinder(firstContext);
            resolved = resolver.Resolve(url);
            newStats();
            newFromResolve();
            ArResolverContextBinder secondBinder(secondContext);
            info = resolver.GetAssetInfo(url, resolved);
        }
        require(reflectsContent(info, contentA) && second.record->stats.load() == 1 && newStats() == 0 &&
                newFromResolve() == 0 && second.fromResolve->load() == 0,
            label + "GetAssetInfo through another storage asks that storage, not what Resolve kept from the first");

        // A storage closed since the Resolve reports nothing.
        ArResolverContextBinder secondBinder(secondContext);
        const ArResolvedPath secondResolved = resolver.Resolve(url);
        require(static_cast<bool>(secondResolved), label + "the layer resolves through the second storage");
        second.storage->close();
        require(resolver.GetAssetInfo(url, secondResolved).version.empty() && second.fromResolve->load() == 0,
            label + "GetAssetInfo through a storage closed since the Resolve reports nothing");
    }

    // The documented limit: a write the host makes with ResolverStorage::write
    // itself, not through the resolver, is not seen by the one GetAssetInfo
    // that follows a Resolve made before it. The call after that sees it.
    {
        resolved = resolver.Resolve(url);
        fixture.bridge->inner().stampWritesWithMtime(kMtimeA);
        ovsr::StorageWriteRequest request;
        request.identifier = url;
        request.bytes = ovsr::test_support::bytes(contentA);
        require(fixture.storage->write(std::move(request)).status.ok(),
            label + "a write made with ResolverStorage::write succeeds");
        newStats();
        newFromResolve();
        require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB) && newStats() == 0 &&
                newFromResolve() == 1,
            label + "the GetAssetInfo after a Resolve reports what that Resolve found, also after a write made "
                    "with ResolverStorage::write");
        require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentA) && newStats() == 1 &&
                newFromResolve() == 0,
            label + "and the next GetAssetInfo reports the written object");
        writeOnBackend(fixture, url, contentB, kMtimeB);
    }

    // A texture's Resolve makes no stat for asset info, and its asset info
    // asks the storage as before.
    const ArResolvedPath resolvedTexture = resolver.Resolve(texture);
    requireEq(newStats(), existenceStats,
        label + "Resolve of a texture makes no stat beyond its existence probe");
    require(!resolver.GetAssetInfo(texture, resolvedTexture).version.empty() && newStats() == 1 &&
            newFromResolve() == 0,
        label + "and a texture's GetAssetInfo asks the storage with one stat");

    if (!waitsOutKeptStat)
    {
        return;
    }
    // What Resolve kept is not used once it is older than its limit. The
    // layer holds B's content here, so A's shows the answer is a new one.
    resolved = resolver.Resolve(url);
    newStats();
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB) && newFromResolve() == 1,
        label + "the layer holds B's content before the wait");
    resolved = resolver.Resolve(url);
    newStats();
    std::this_thread::sleep_for(kKeptStatOutlasted);
    writeOnBackend(fixture, url, contentA, kMtimeA);
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentA) && newStats() == 1 &&
            newFromResolve() == 0,
        label + "a GetAssetInfo made long after Resolve asks the storage and reports the object as it is now");
}

// Case 5: a bridge whose stat throws does not make Resolve throw.
void throwingStatStaysInResolve(bool verifiesExistence, const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label, /* delayStats = */ false))
    {
        return;
    }
    const std::string url = scheme + "://layer-open-overlap.example.com/throwing/layer.usda";
    const std::string content = modelLayer(5);
    writeOnBackend(fixture, url, content, kMtimeA);

    ArResolver& resolver = ArGetResolver();
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "layer-open-overlap-throwing"));
    fixture.record->throwStats = true;
    ArResolvedPath resolved;
    bool threw = false;
    try
    {
        resolved = resolver.Resolve(url);
    }
    catch (...)
    {
        threw = true;
    }
    require(!threw && resolved.GetPathString() == url,
        label + "Resolve of a layer returns its identifier when the bridge's stat throws");
    const std::size_t statsBefore = fixture.record->stats.load();
    ArAssetInfo info;
    try
    {
        info = resolver.GetAssetInfo(url, ArResolvedPath(url));
    }
    catch (...)
    {
        threw = true;
    }
    require(!threw && info.version.empty() && fixture.record->stats.load() == statsBefore &&
            fixture.fromResolve->load() == 1,
        label + "and the GetAssetInfo that follows reports nothing, from the failure Resolve kept, without "
                "asking the bridge again");
    fixture.record->throwStats = false;
    require(reflectsContent(resolver.GetAssetInfo(url, ArResolvedPath(url)), content) &&
            fixture.record->stats.load() == statsBefore + 1,
        label + "a later GetAssetInfo asks the storage and reports the object");
}

// `path` with its drive letter, when it has one, in upper or lower case.
std::string withDrive(std::string path, bool upper)
{
    if (path.size() >= 2 && path[1] == ':')
    {
        path[0] = static_cast<char>(upper ? std::toupper(static_cast<unsigned char>(path[0]))
                                          : std::tolower(static_cast<unsigned char>(path[0])));
    }
    return path;
}

// Case 6: a native path a route claims. The caller's spelling has a
// lower-case drive on Windows, where the route claims both spellings and the
// path therefore resolves with an upper-case one.
void routedNativeOpens(bool verifiesExistence, const std::filesystem::path& scratch, const std::string& label)
{
    const auto directory = scratch / (verifiesExistence ? "routed-native-on" : "routed-native-off");
    std::filesystem::create_directories(directory);
    Fixture fixture;
    // `file:///<drive>:/...` with each drive case, or the one POSIX spelling.
    const std::string root = ovsr::test_support::fileRootUrl(directory).substr(8);
    for (const bool upper : { false, true })
    {
        fixture.routedRoots.push_back("file:///" + withDrive(root, upper));
    }
    if (!makeFixture(fixture, verifiesExistence, "unused-scheme", label, /* delayStats = */ false))
    {
        return;
    }
    const std::string unscopedContent = modelLayer(7);
    const std::string scopedContent = modelLayer(8);
    for (const bool upper : { false, true })
    {
        const std::string rootUrl = "file:///" + withDrive(root, upper);
        writeOnBackend(fixture, rootUrl + "unscoped.usda", unscopedContent, kMtimeA);
        writeOnBackend(fixture, rootUrl + "scoped.usda", scopedContent, kMtimeA);
#if !defined(_WIN32)
        // The fake backend keys objects by exact URL; a real one serves the
        // `.` spelling of the same object, which the existence check asks for.
        writeOnBackend(fixture, rootUrl + "./unscoped.usda", unscopedContent, kMtimeA);
#endif
    }
    fixture.record->stats = 0;

    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "layer-open-overlap-native"));
    const std::string unscopedPath =
        withDrive(ovsr::test_support::pathToUtf8(directory / "unscoped.usda"), /* upper = */ false);
    const SdfLayerRefPtr unscoped = SdfLayer::FindOrOpen(unscopedPath);
    require(layerMarker(unscoped) == 7.0 && layerReflectsContent(unscoped, unscopedContent),
        label + "a routed native path opens with the storage's content and entity tag: " + unscopedPath);
    requireEq(fixture.record->statsUnderRegistryLock.load(), std::size_t{ 0 },
        label + "no bridge stat runs under the layer-registry lock when a routed native path opens with no scope");
    requireEq(fixture.fromResolve->load(), std::size_t{ 1 },
        label + "the routed native layer's asset info is answered from the stat its Resolve made");
    requireEq(fixture.record->stats.load(), std::size_t{ verifiesExistence ? 3u : 2u },
        label + "an unscoped open of a routed native path costs as many bridge stats as before");

#if !defined(_WIN32)
    // Where no drive letter differs, a spelling the resolved path does not
    // keep: a `.` segment. Asset info is asked for under the resolved path's
    // URL, and is still answered from the stat Resolve made.
    {
        ArResolver& resolver = ArGetResolver();
        const std::string dotted = ovsr::test_support::pathToUtf8(directory / "." / "unscoped.usda");
        const ArResolvedPath resolved = resolver.Resolve(dotted);
        const std::size_t statsBefore = fixture.record->stats.load();
        const std::size_t fromResolveBefore = fixture.fromResolve->load();
        require(resolved && resolved.GetPathString() != dotted &&
                reflectsContent(resolver.GetAssetInfo(dotted, resolved), unscopedContent),
            label + "a routed native path spelled with a `.` segment resolves to another spelling and has asset "
                    "info: " + dotted + " -> " + resolved.GetPathString());
        require(fixture.record->stats.load() == statsBefore &&
                fixture.fromResolve->load() == fromResolveBefore + 1,
            label + "and its asset info, asked for under the resolved spelling, is answered from the stat "
                    "Resolve made");
    }
#endif

    const std::string scopedPath =
        withDrive(ovsr::test_support::pathToUtf8(directory / "scoped.usda"), /* upper = */ false);
    SdfLayerRefPtr scoped;
    {
        ArResolverScopedCache scope;
        scoped = SdfLayer::FindOrOpen(scopedPath);
    }
    require(layerMarker(scoped) == 8.0 && layerReflectsContent(scoped, scopedContent),
        label + "a routed native path opens inside a cache scope: " + scopedPath);
    requireEq(fixture.record->statsUnderRegistryLock.load(), std::size_t{ 0 },
        label + "no bridge stat runs under the layer-registry lock when a routed native path opens in a scope");
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }
    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    // Before the first ArGetResolver(): case 6 opens native paths through a route.
    require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route).ok(),
        "the host routes local forms a route claims");

    const std::string coreScheme = ovsr::defaultResolverOptions().remoteUriSchemes.front();
    const std::string customScheme = "omniverse";
    require(!ovsr::isRemoteIdentifier(customScheme + "://host/x.usda"),
        "the custom routed scheme is outside the core set");

    for (const bool verifies : { false, true })
    {
        for (const std::string& scheme : { coreScheme, customScheme })
        {
            const std::string label = std::string("[resolveVerifiesExistence ") + (verifies ? "on" : "off") + ", " +
                (scheme == coreScheme ? "core scheme" : "custom routed scheme") + "] ";
            stageOpenOverlaps(verifies, scheme, label);
            unscopedOpensOverlap(verifies, scheme, label);
            changeIsDetected(verifies, scheme, label);
            // One run waits out what Resolve kept: the limit is the same
            // thread-local check for every storage and scheme.
            keptStatIsUsedOnce(verifies, scheme, label, /* waitsOutKeptStat = */ !verifies && scheme == coreScheme);
            throwingStatStaysInResolve(verifies, scheme, label);
        }
    }

    const auto scratch = std::filesystem::temp_directory_path() /
        ("ovstorage-usd-resolver-layer-open-overlap-" + std::to_string(ovsr::test_support::processId()));
    std::filesystem::remove_all(scratch);
    std::filesystem::create_directories(scratch);
    // Canonical, so the routed roots claim the paths the resolver forms.
    const auto root = std::filesystem::canonical(scratch);
    for (const bool verifies : { false, true })
    {
        routedNativeOpens(verifies, root,
            std::string("[resolveVerifiesExistence ") + (verifies ? "on" : "off") + ", routed native path] ");
    }
    std::error_code ignored;
    std::filesystem::remove_all(scratch, ignored);

    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
