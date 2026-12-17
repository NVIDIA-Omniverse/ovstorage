// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// How many bridge stats OpenUSD's layer opens and reloads cost, and of which
// kind (#415, #422, #449, #483), with a fake bridge that logs each method and its
// requested fields. Its existence-only stat reports just the size. Its
// metadata results carry both an ETag and a distinct backend version ID so
// an asset info check can distinguish them.
//
// Inside a cache scope (`ArResolverScopedCache`), Resolve's check, asset
// info and the timestamp share one `stat` for size, ETag and modification
// time per layer. The MDL and search-root probes can also keep an existence
// result in the scope. Outside a scope, Resolve's check uses the storage's
// existence probe. Each metadata call uses `statFields` for the fields it
// reads: size and ETag for asset info, modification time for the timestamp.
// `Resolve` of a layer makes asset info's stat itself, and the `GetAssetInfo`
// that follows it on the same thread is answered from it (#483): OpenUSD
// asks for a new layer's asset info under its layer-registry lock.
//
// Every case runs with `resolveVerifiesExistence` on and off, and with two
// schemes: one the build advertises, which OpenUSD sends straight to the URI
// type, and one it does not, which the chained primary type serves through a
// route, as it serves a storage-service root's `omniverse://`.
//
//   1. A root with a sublayer, a reference and a payload, opened inside one
//      scope as Kit opens a stage: each layer open costs one shared metadata
//      stat, whether or not the storage verifies existence.
//   2. A resolver write: `GetModificationTimestamp` and `GetAssetInfo`
//      reflect it, inside the scope that held the earlier result and with no
//      scope open.
//   3. A root with two sublayers, a reference and a payload, opened inside
//      one scope and reloaded with `UsdStage::Reload` in the same scope, as
//      Kit does. A layer opened on a thread that carries the scope costs
//      nothing in the reload, and no layer is re-read. Pcp opens two or more
//      sublayers on worker threads that bind the context and open no scope,
//      so a sublayer opened there misses the scope: its counts are asserted
//      at today's values, so a change to that residual shows here. A
//      verifying storage runs this twice: with the prefetch's existence entry
//      still cached at the reload, and with a short positive TTL that runs
//      out between the open and the reload while the scope stays open, as in
//      Kit's reload minutes after the open. The counts are the same.
//   4. Layers changed on the backend right after that open are re-read by
//      `UsdStage::Reload` in a new scope, with no waiting period: the new
//      scope never takes an earlier scope's result or an existence entry
//      from before it began. Only the changed layers are re-read.
//   5. With no scope open `Resolve` of a layer makes asset info's stat, for
//      size and entity tag, and the first `GetAssetInfo` after it on the
//      thread makes none. Every other `GetAssetInfo` call, and each
//      `GetModificationTimestamp` call, is one field-specific stat and no
//      existence stat, and `SdfLayer::Reload` picks up a change made right
//      after a `Resolve`.
//   6. The look-here-first check for MDL module names (`CreateIdentifier`
//      under a routed anchor, verifying storage only), inside one scope and
//      with no existence answer kept by the storage, found or missing:
//      each distinct name, missing or present, costs one existence stat and
//      no metadata stat, and asking again in the scope costs nothing.
//      Resolving the module the check found costs nothing either; a
//      `Resolve` of an object the scope knows nothing about costs one shared metadata stat.
//   7. The missing answers a verifying storage keeps for its negative TTL,
//      with no scope open, as Kit keeps them for a minute. `Resolve`'s check
//      of the identifier its caller named never takes one, so a layer another
//      client creates right after a `Resolve` found it missing opens at once,
//      as Kit's loader opens a new edit layer. The look-here-first check and
//      the remote search-root walk do take one: asking again costs nothing,
//      and they find an object another client created only once its missing
//      answer expires or a `Resolve` of its identifier has found it. Inside a
//      cache scope nothing changes: `Resolve`'s check takes the scope's
//      missing answer from a probe made in the scope. Run for the verifying
//      storage only, after the other cases, since it sets the default search
//      path.
//
// Every mtime is an explicit constant, as in `reload_smoke.cpp`, and the
// existence TTLs are far longer than the test, so no count depends on a
// clock. There are two exceptions. The run whose positive TTL must run out
// waits three times that TTL before the reload. Case 6 sets both TTLs to
// zero, so the storage keeps no existence answer at all and only the scope
// can answer a repeat; nothing there depends on a clock either.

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
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/attribute.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "support/fake_storage_bridge.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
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

// Explicit, strictly increasing mtimes, one second apart.
constexpr std::uint64_t kSecond = 1'000'000'000ULL;
constexpr std::uint64_t kMtimeA = 1'700'000'000ULL * kSecond;
constexpr std::uint64_t kMtimeB = kMtimeA + kSecond;
constexpr std::uint64_t kMtimeC = kMtimeB + kSecond;

ArTimestamp timestampOf(std::uint64_t unixNanos)
{
    return ArTimestamp(static_cast<double>(unixNanos) / 1e9);
}

// The existence TTLs of every run but one: far longer than the test.
constexpr std::chrono::milliseconds kLongExistenceTtl = std::chrono::minutes(10);
// The positive TTL of the run where it must run out before the reload, and
// how long that run waits after the open.
constexpr std::chrono::milliseconds kShortExistenceTtl{ 100 };
constexpr std::chrono::milliseconds kShortExistenceTtlWait = 3 * kShortExistenceTtl;

// What something costs the bridge: existence-only stats and metadata stats.
struct Cost
{
    std::size_t existence = 0;
    std::size_t metadata = 0;
};

// Opening a layer on a thread that carries a cache scope: one metadata stat,
// which `Resolve`'s existence check (when the storage verifies existence),
// asset info and the timestamp share.
constexpr Cost kScopedOpenCost{ 0, 1 };

// Opening a layer with no cache scope open and nothing cached: `Resolve`'s
// existence probe when the storage verifies existence, then one field-specific stat
// for asset info, which `Resolve` makes too (#483), and another for the timestamp.
Cost unscopedOpenCost(bool verifiesExistence)
{
    return { verifiesExistence ? std::size_t{ 1 } : std::size_t{ 0 }, 2 };
}

// Reloading, in the scope that opened the stage, a sublayer Pcp prefetched
// outside it. The scope has no result for it, so the reload costs one shared
// metadata stat, as a scoped open does, whatever the storage's existence cache holds.
constexpr Cost kPrefetchedReloadCost{ 0, 1 };

// Where Pcp's sublayer prefetch runs. Pcp hands each sublayer of a layer with
// two or more to a task, and the opening thread may run a task itself while
// it waits. Which thread runs which is the scheduler's choice, so the trace
// sink decides it: it holds the scope thread's first `Resolve` of a watched
// sublayer until another thread has begun resolving a different one. At
// least one sublayer is then opened on a worker thread, which carries no
// scope. The hold is at `resolve.begin`, the first thing `SdfLayer::FindOrOpen`
// asks, because OpenUSD calls it before taking its layer-registry lock; a
// thread held at a bridge stat may hold that lock and stop every other open.
// With `holdScopeThread` false it only records which thread opened what: a
// process with one thread has no worker to wait for.
class PrefetchGate
{
public:
    void watch(std::thread::id scopeThread, std::set<std::string> sublayers, bool holdScopeThread)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_scopeThread = scopeThread;
        m_sublayers = std::move(sublayers);
        m_holdScopeThread = holdScopeThread;
        m_openingThread.clear();
        m_timedOut = false;
    }

    void stopWatching()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_sublayers.clear();
    }

    void onTrace(const ovsr::ResolverTraceEvent& event)
    {
        if (event.operation != "resolve.begin")
        {
            return;
        }
        std::unique_lock<std::mutex> lock(m_mutex);
        if (m_sublayers.count(event.identifier) == 0)
        {
            return;
        }
        const std::thread::id self = std::this_thread::get_id();
        const bool first = m_openingThread.emplace(event.identifier, self).second;
        m_changed.notify_all();
        if (!first || self != m_scopeThread || !m_holdScopeThread)
        {
            return;
        }
        const auto otherThreadTookASublayer = [this]() {
            return std::any_of(m_openingThread.begin(), m_openingThread.end(),
                [this](const auto& entry) { return entry.second != m_scopeThread; });
        };
        if (!m_changed.wait_for(lock, std::chrono::seconds(60), otherThreadTookASublayer))
        {
            m_timedOut = true;
        }
    }

    // The thread that first resolved `identifier` while it was watched: the
    // one that opened it.
    std::optional<std::thread::id> openingThread(const std::string& identifier)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto found = m_openingThread.find(identifier);
        return found == m_openingThread.end() ? std::nullopt : std::optional<std::thread::id>(found->second);
    }

    bool timedOut()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_timedOut;
    }

private:
    std::mutex m_mutex;
    std::condition_variable m_changed;
    std::thread::id m_scopeThread;
    std::set<std::string> m_sublayers;
    std::map<std::string, std::thread::id> m_openingThread;
    bool m_holdScopeThread = false;
    bool m_timedOut = false;
};

enum class StatMethod { Stat, StatExistence, StatFields };

// Every stat the bridge was asked for, in order, with its method and fields.
class StatLog
{
public:
    void record(std::string_view identifier, StatMethod method, ovsr::StorageStatFields fields)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stats.push_back({ std::string(identifier), method, fields });
    }

    // The number of stats so far: a position to count from.
    std::size_t mark()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_stats.size();
    }

    // Stats of `identifier` in positions [from, to).
    Cost cost(const std::string& identifier, std::size_t from, std::size_t to)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        Cost counted;
        for (std::size_t position = from; position < to && position < m_stats.size(); ++position)
        {
            if (m_stats[position].identifier == identifier)
            {
                ++(m_stats[position].fields == ovsr::StorageStatFields::None ? counted.existence : counted.metadata);
            }
        }
        return counted;
    }

    // Whether the marked interval [from, to) contains this bridge request.
    bool contains(std::size_t from, std::size_t to, const std::string& identifier,
        StatMethod method, ovsr::StorageStatFields fields)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return std::any_of(m_stats.begin() + from, m_stats.begin() + to, [&](const Entry& entry) {
            return entry.identifier == identifier && entry.method == method && entry.fields == fields;
        });
    }

    // Stats of any identifier in positions [from, to).
    std::size_t total(std::size_t from, std::size_t to)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        to = (std::min)(to, m_stats.size());
        return from >= to ? 0 : to - from;
    }

private:
    std::mutex m_mutex;
    struct Entry
    {
        std::string identifier;
        StatMethod method;
        ovsr::StorageStatFields fields;
    };
    std::vector<Entry> m_stats;
};

// The fake bridge, routing one more scheme than the build advertises and
// logging each stat request. Its existence stat reports the size only.
class CountingBridge final : public ovsr::StorageBridge
{
public:
    CountingBridge(
        std::shared_ptr<ovsr::test_support::ObjectMap> objects,
        std::shared_ptr<StatLog> stats,
        std::string routedScheme)
        : m_inner(std::move(objects)),
          m_stats(std::move(stats)),
          m_routedPrefix(std::move(routedScheme) + "://")
    {
        m_inner.setCanWrite(true);
    }

    ovsr::test_support::FakeStorageBridge& inner() { return m_inner; }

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
        return identifier.substr(0, m_routedPrefix.size()) == m_routedPrefix || m_inner.routesIdentifier(identifier);
    }
    ovsr::StorageStatResult stat(std::string_view identifier) override
    {
        m_stats->record(identifier, StatMethod::Stat, ovsr::StorageStatFields::Metadata);
        return statWithBackendVersion(identifier);
    }
    ovsr::StorageStatResult statFields(std::string_view identifier, ovsr::StorageStatFields fields) override
    {
        m_stats->record(identifier, StatMethod::StatFields, fields);
        return statWithBackendVersion(identifier);
    }
    // As a stat a directory listing answers: whether the object is there and
    // how large it is, without the ETag, version or modification time.
    ovsr::StorageStatResult statExistence(std::string_view identifier) override
    {
        m_stats->record(identifier, StatMethod::StatExistence, ovsr::StorageStatFields::None);
        auto result = m_inner.stat(identifier);
        if (result.metadata)
        {
            result.metadata->entityTag.reset();
            result.metadata->version.reset();
            result.metadata->mtimeUnixNanos.reset();
        }
        return result;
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
    ovsr::StorageStatResult statWithBackendVersion(std::string_view identifier)
    {
        auto result = m_inner.stat(identifier);
        if (result.metadata)
        {
            result.metadata->version = "backend-version-id";
        }
        return result;
    }

    ovsr::test_support::FakeStorageBridge m_inner;
    std::shared_ptr<StatLog> m_stats;
    std::string m_routedPrefix;
};

// One storage over one counting bridge.
struct Fixture
{
    std::shared_ptr<ovsr::test_support::ObjectMap> objects = std::make_shared<ovsr::test_support::ObjectMap>();
    std::shared_ptr<PrefetchGate> gate = std::make_shared<PrefetchGate>();
    std::shared_ptr<StatLog> stats = std::make_shared<StatLog>();
    // `stat.begin` trace events: one per bridge stat of either kind.
    std::shared_ptr<std::atomic<std::size_t>> statBegins = std::make_shared<std::atomic<std::size_t>>(0);
    CountingBridge* bridge = nullptr;
    std::shared_ptr<ovsr::ResolverStorage> storage;
};

bool makeFixture(
    Fixture& fixture,
    bool verifiesExistence,
    const std::string& routedScheme,
    const std::string& label,
    std::chrono::milliseconds positiveExistenceTtl = kLongExistenceTtl,
    std::chrono::milliseconds negativeExistenceTtl = kLongExistenceTtl)
{
    auto options = ovsr::defaultResolverOptions();
    options.resolveVerifiesExistence = verifiesExistence;
    options.resolveExistencePositiveTtl = positiveExistenceTtl;
    options.resolveExistenceNegativeTtl = negativeExistenceTtl;
    options.traceSink = [statBegins = fixture.statBegins, gate = fixture.gate](const ovsr::ResolverTraceEvent& event) {
        if (event.operation == "stat.begin")
        {
            statBegins->fetch_add(1, std::memory_order_relaxed);
        }
        gate->onTrace(event);
    };
    options.storageBridgeFactory = [objects = fixture.objects, stats = fixture.stats, routedScheme,
                                       capture = &fixture.bridge]() {
        auto bridge = std::make_unique<CountingBridge>(objects, stats, routedScheme);
        *capture = bridge.get();
        return bridge;
    };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && fixture.bridge != nullptr, label + "storage is created: " + created.status.message);
    fixture.storage = std::move(created.storage);
    return created.ok() && fixture.bridge != nullptr;
}

// Requires `identifier`'s stats in positions [from, to) to be exactly
// `expected`, by kind.
void requireCost(
    Fixture& fixture,
    const std::string& identifier,
    std::size_t from,
    std::size_t to,
    const Cost& expected,
    const std::string& message)
{
    const Cost got = fixture.stats->cost(identifier, from, to);
    require(got.existence == expected.existence && got.metadata == expected.metadata,
        message + " (got " + std::to_string(got.existence) + " existence and " + std::to_string(got.metadata) +
            " metadata stats, expected " + std::to_string(expected.existence) + " and " +
            std::to_string(expected.metadata) + ")");
}

// Requires every bridge stat so far to have been traced as one `stat.begin`.
void requireEveryStatTraced(Fixture& fixture, const std::string& label)
{
    requireEq(fixture.statBegins->load(), fixture.stats->mark(),
        label + "stat.begin counts every bridge stat, of either kind");
}

// Another writer: the bytes go to the bridge, not through the resolver, so
// the resolver is told nothing.
void writeOnBackend(Fixture& fixture, const std::string& url, const std::string& content, std::uint64_t mtime)
{
    fixture.bridge->inner().stampWritesWithMtime(mtime);
    ovsr::StorageWriteRequest request;
    request.identifier = url;
    request.bytes = ovsr::test_support::bytes(content);
    const auto written = fixture.bridge->inner().write(request);
    require(written.status.ok(), "backend write of " + url + " succeeds: " + written.status.message);
}

// A write through the resolver, stamped with `mtime`.
bool writeThroughResolver(
    Fixture& fixture,
    const ArResolvedPath& resolved,
    const std::string& content,
    std::uint64_t mtime)
{
    fixture.bridge->inner().stampWritesWithMtime(mtime);
    const auto asset = ArGetResolver().OpenAssetForWrite(resolved, ArResolver::WriteMode::Replace);
    if (!asset)
    {
        return false;
    }
    return asset->Write(content.data(), content.size(), 0) == content.size() && asset->Close();
}

std::string modelLayer(int marker)
{
    return "#usda 1.0\n\ndef \"Model\"\n{\n    custom double marker = " + std::to_string(marker) + "\n}\n";
}

std::string worldOverLayer(const std::string& attribute, int value)
{
    return "#usda 1.0\n\nover \"World\"\n{\n    custom double " + attribute + " = " + std::to_string(value) + "\n}\n";
}

std::string rootLayer(const std::vector<std::string>& sublayers)
{
    std::string text = "#usda 1.0\n(\n    subLayers = [\n";
    for (std::size_t index = 0; index < sublayers.size(); ++index)
    {
        text += "        @./" + sublayers[index] + "@" + (index + 1 < sublayers.size() ? ",\n" : "\n");
    }
    text +=
        "    ]\n)\n\n"
        "def \"World\"\n"
        "{\n"
        "    def \"Referenced\" (\n"
        "        references = @./ref.usda@</Model>\n"
        "    )\n"
        "    {\n"
        "    }\n\n"
        "    def \"Payloaded\" (\n"
        "        payload = @./pay.usda@</Model>\n"
        "    )\n"
        "    {\n"
        "    }\n"
        "}\n";
    return text;
}

std::optional<double> doubleAt(const UsdStageRefPtr& stage, const char* primPath, const char* attribute)
{
    const UsdPrim prim = stage->GetPrimAtPath(SdfPath(primPath));
    double value = 0.0;
    if (!prim || !prim.GetAttribute(TfToken(attribute)).Get(&value))
    {
        return std::nullopt;
    }
    return value;
}

// The scene's URLs under `base`.
struct Scene
{
    explicit Scene(const std::string& base)
        : root(base + "root.usda"),
          subA(base + "sub_a.usda"),
          subB(base + "sub_b.usda"),
          ref(base + "ref.usda"),
          pay(base + "pay.usda")
    {
    }

    std::string root;
    std::string subA;
    std::string subB;
    std::string ref;
    std::string pay;
};

// Whether asset info reports the ETag as the version and the size of `content`.
// An existence-only stat's result has no ETag.
bool reflectsContent(const ArAssetInfo& info, const std::string& content)
{
    if (info.version != ovsr::test_support::FakeStorageBridge::fakeEtag(ovsr::test_support::bytes(content)) ||
        !info.resolverInfo.IsHolding<VtDictionary>())
    {
        return false;
    }
    const VtDictionary& dictionary = info.resolverInfo.UncheckedGet<VtDictionary>();
    const auto size = dictionary.find("size");
    return size != dictionary.end() && size->second.IsHolding<std::int64_t>() &&
        size->second.UncheckedGet<std::int64_t>() == static_cast<std::int64_t>(content.size());
}

// Case 1: a root, one sublayer, a reference and a payload inside one scope.
void layerOpenInScope(bool verifiesExistence, const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label))
    {
        return;
    }
    const Scene scene(scheme + "://stat-scope-open.example.com/scene/");
    const std::string rootText = rootLayer({ "sub_a.usda" });
    const std::string subText = worldOverLayer("fromA", 1);
    const std::string modelText = modelLayer(1);
    writeOnBackend(fixture, scene.root, rootText, kMtimeA);
    writeOnBackend(fixture, scene.subA, subText, kMtimeA);
    writeOnBackend(fixture, scene.ref, modelText, kMtimeA);
    writeOnBackend(fixture, scene.pay, modelText, kMtimeA);
    const std::vector<std::pair<std::string, std::string>> layers{
        { scene.root, rootText }, { scene.subA, subText }, { scene.ref, modelText }, { scene.pay, modelText }
    };

    ArResolver& resolver = ArGetResolver();
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "stat-scope-open"));
    const std::size_t begin = fixture.stats->mark();
    std::size_t opened = begin;
    UsdStageRefPtr stage;
    {
        ArResolverScopedCache scope;
        stage = UsdStage::Open(scene.root);
        opened = fixture.stats->mark();
        require(static_cast<bool>(stage), label + "the stage opens inside one cache scope");
        if (!stage)
        {
            return;
        }
        for (const auto& [layer, text] : layers)
        {
            require(resolver.GetModificationTimestamp(layer, ArResolvedPath(layer)) == timestampOf(kMtimeA),
                label + "inside the scope " + layer + " has the backend's modification time");
            require(reflectsContent(resolver.GetAssetInfo(layer, ArResolvedPath(layer)), text),
                label + "inside the scope " + layer + " has the entity tag as its version and the expected size");
        }
        requireEq(fixture.stats->mark(), opened, label + "and the scope answers those calls with no further stat");
    }
    require(doubleAt(stage, "/World", "fromA") == 1.0 && doubleAt(stage, "/World/Referenced", "marker") == 1.0 &&
            doubleAt(stage, "/World/Payloaded", "marker") == 1.0,
        label + "the sublayer, the reference and the payload compose");
    for (const auto& [layer, text] : layers)
    {
        requireCost(fixture, layer, begin, opened, kScopedOpenCost,
            label + "opening " + layer + " inside a cache scope costs one metadata stat");
        require(fixture.stats->contains(begin, opened, layer, StatMethod::Stat, ovsr::StorageStatFields::Metadata),
            label + "the shared stat for " + layer + " requests size, entity tag and modification time");
    }
    requireEq(fixture.stats->total(begin, opened), layers.size(),
        label + "the stage open costs one bridge stat per layer and no other");
    requireEveryStatTraced(fixture, label);
}

// Case 2: a resolver write is reflected by the timestamp and the asset info.
void resolverWriteIsReflected(bool verifiesExistence, const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label))
    {
        return;
    }
    const std::string contentA = modelLayer(1);
    const std::string contentB = modelLayer(22);
    const std::string contentC = modelLayer(333);
    // With no scope open, Resolve's check is an existence stat.
    const Cost unscopedResolveCost{ verifiesExistence ? std::size_t{ 1 } : std::size_t{ 0 }, 0 };

    ArResolver& resolver = ArGetResolver();
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "stat-scope-write"));

    // Inside the scope that holds the pre-write result.
    {
        const std::string url = scheme + "://stat-scope-write.example.com/scene/scoped.usda";
        writeOnBackend(fixture, url, contentA, kMtimeA);
        ArResolverScopedCache scope;
        const std::size_t begin = fixture.stats->mark();
        const ArResolvedPath resolved = resolver.Resolve(url);
        require(static_cast<bool>(resolved), label + "the layer resolves inside the scope");
        require(resolver.GetModificationTimestamp(url, resolved) == timestampOf(kMtimeA) &&
                reflectsContent(resolver.GetAssetInfo(url, resolved), contentA),
            label + "before the write the scope answers with A's timestamp and asset info");
        requireCost(fixture, url, begin, fixture.stats->mark(), { 0, 1 },
            label + "inside the scope Resolve, the timestamp and the asset info share one bridge stat");

        require(writeThroughResolver(fixture, resolved, contentB, kMtimeB), label + "the resolver write succeeds");
        require(resolver.GetModificationTimestamp(url, resolved) == timestampOf(kMtimeB),
            label + "inside the same scope the timestamp reflects the resolver write");
        require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentB),
            label + "inside the same scope the asset info reflects the resolver write");
        requireCost(fixture, url, begin, fixture.stats->mark(), { 0, 2 },
            label + "the write costs the scope one more stat, shared by both calls");
    }

    // With no scope open: each metadata call requests its own fields.
    // Resolve makes asset info's stat, so the first GetAssetInfo makes none.
    {
        const std::string url = scheme + "://stat-scope-write.example.com/scene/unscoped.usda";
        writeOnBackend(fixture, url, contentA, kMtimeA);
        const std::size_t begin = fixture.stats->mark();
        const ArResolvedPath resolved = resolver.Resolve(url);
        require(static_cast<bool>(resolved), label + "the layer resolves with no scope open");
        require(resolver.GetModificationTimestamp(url, resolved) == timestampOf(kMtimeA) &&
                reflectsContent(resolver.GetAssetInfo(url, resolved), contentA),
            label + "before the write the timestamp and asset info are A's");

        require(writeThroughResolver(fixture, resolved, contentC, kMtimeC),
            label + "the resolver write succeeds with no scope open");
        require(resolver.GetModificationTimestamp(url, resolved) == timestampOf(kMtimeC),
            label + "with no scope open the timestamp reflects the resolver write");
        require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentC),
            label + "with no scope open the asset info reflects the resolver write");
        requireCost(fixture, url, begin, fixture.stats->mark(), { unscopedResolveCost.existence, 4 },
            label + "with no scope open Resolve's stat answers the asset info that follows it, and each of the "
                    "other three calls is one metadata stat");
    }
    requireEveryStatTraced(fixture, label);
}

// Cases 3 and 4: open and reload in one scope, then change layers on the
// backend and reload in a new scope. With `existenceExpiresBeforeReload` the
// storage's positive existence TTL is short and runs out between the open
// and the reload, inside the scope.
void reloadInScope(
    bool verifiesExistence,
    const std::string& scheme,
    const std::string& label,
    bool existenceExpiresBeforeReload)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label,
            existenceExpiresBeforeReload ? kShortExistenceTtl : kLongExistenceTtl))
    {
        return;
    }
    const Scene scene(scheme + (existenceExpiresBeforeReload
                                       ? "://stat-scope-reload-expired.example.com/scene/"
                                       : "://stat-scope-reload.example.com/scene/"));
    writeOnBackend(fixture, scene.root, rootLayer({ "sub_a.usda", "sub_b.usda" }), kMtimeA);
    writeOnBackend(fixture, scene.subA, worldOverLayer("fromA", 1), kMtimeA);
    writeOnBackend(fixture, scene.subB, worldOverLayer("fromB", 1), kMtimeA);
    writeOnBackend(fixture, scene.ref, modelLayer(1), kMtimeA);
    writeOnBackend(fixture, scene.pay, modelLayer(1), kMtimeA);
    const std::vector<std::string> sublayers{ scene.subA, scene.subB };
    const std::vector<std::string> scopedLayers{ scene.root, scene.ref, scene.pay };
    const std::vector<std::string> allLayers{ scene.root, scene.subA, scene.subB, scene.ref, scene.pay };

    const std::thread::id scopeThread = std::this_thread::get_id();
    // Whether OpenUSD has a worker thread to prefetch on.
    const bool hasWorkerThreads = WorkGetConcurrencyLimit() > 1;
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "stat-scope-reload"));

    UsdStageRefPtr stage;
    const std::size_t begin = fixture.stats->mark();
    std::size_t opened = begin;
    std::size_t reloaded = begin;
    std::size_t readsAfterOpen = 0;
    {
        // One scope around the open and the reload, as Kit holds it.
        ArResolverScopedCache scope;
        fixture.gate->watch(scopeThread, { scene.subA, scene.subB }, hasWorkerThreads);
        stage = UsdStage::Open(scene.root);
        fixture.gate->stopWatching();
        opened = fixture.stats->mark();
        readsAfterOpen = fixture.bridge->inner().materializeCallCount();
        require(static_cast<bool>(stage), label + "the stage opens inside one cache scope");
        if (!stage)
        {
            return;
        }
        require(doubleAt(stage, "/World", "fromA") == 1.0 && doubleAt(stage, "/World", "fromB") == 1.0 &&
                doubleAt(stage, "/World/Referenced", "marker") == 1.0 &&
                doubleAt(stage, "/World/Payloaded", "marker") == 1.0,
            label + "both sublayers, the reference and the payload compose");
        if (existenceExpiresBeforeReload)
        {
            // Every existence entry the open left is now past its TTL; the
            // scope is still open.
            std::this_thread::sleep_for(kShortExistenceTtlWait);
        }
        stage->Reload();
        reloaded = fixture.stats->mark();
    }
    require(!fixture.gate->timedOut(),
        label + "a worker thread took a sublayer prefetch while the scope thread's was held");
    // A layer whose timestamp came from an existence-only stat would have no
    // valid timestamp, and OpenUSD re-reads such a layer on every reload.
    requireEq(fixture.bridge->inner().materializeCallCount(), readsAfterOpen,
        label + "the reload in the same scope re-reads no layer");

    for (const std::string& layer : scopedLayers)
    {
        requireCost(fixture, layer, begin, opened, kScopedOpenCost,
            label + "opening " + layer + " on a thread that carries the scope costs one bridge stat");
        requireCost(fixture, layer, opened, reloaded, {},
            label + "reloading " + layer + " in the same scope costs no stat");
    }

    std::size_t prefetched = 0;
    for (const std::string& layer : sublayers)
    {
        const auto openingThread = fixture.gate->openingThread(layer);
        require(openingThread.has_value(), label + "the open resolves " + layer);
        if (openingThread == scopeThread)
        {
            requireCost(fixture, layer, begin, opened, kScopedOpenCost,
                label + "opening " + layer + " on the scope thread costs one bridge stat");
            requireCost(fixture, layer, opened, reloaded, {},
                label + "reloading " + layer + " in the same scope costs no stat");
            continue;
        }
        // The residual: a prefetch worker binds the context but opens no
        // scope, so this layer's open cost what an unscoped open costs, and
        // the scope first hears of it in the reload.
        ++prefetched;
        requireCost(fixture, layer, begin, opened, unscopedOpenCost(verifiesExistence),
            label + "prefetching " + layer + " on a worker thread, outside the scope, costs an unscoped open");
        requireCost(fixture, layer, opened, reloaded, kPrefetchedReloadCost,
            label + "reloading prefetched " + layer + " in the scope costs today's residual, one full stat");
    }
    if (hasWorkerThreads)
    {
        require(prefetched >= 1,
            label + "Pcp prefetched a sublayer on a worker thread, so the residual above was measured");
    }
    else
    {
        // Every prefetch task ran on the scope thread, so each sublayer was
        // held to the scoped count above and there is no residual to measure.
        requireEq(prefetched, std::size_t{ 0 },
            label + "with one thread OpenUSD prefetches every sublayer on the scope thread");
    }

    // Case 4: another writer changes a layer opened on a scope thread and a
    // sublayer, right after the open. A reload in a new scope re-reads both
    // at once, although the storage still holds unexpired existence entries
    // for them from before the change.
    writeOnBackend(fixture, scene.ref, modelLayer(2), kMtimeB);
    writeOnBackend(fixture, scene.subA, worldOverLayer("fromA", 2), kMtimeB);
    const std::size_t changed = fixture.stats->mark();
    const std::size_t readsBeforeChange = fixture.bridge->inner().materializeCallCount();
    {
        ArResolverScopedCache scope;
        stage->Reload();
    }
    require(doubleAt(stage, "/World/Referenced", "marker") == 2.0,
        label + "a reload in a new scope re-reads the changed reference with no waiting period");
    require(doubleAt(stage, "/World", "fromA") == 2.0,
        label + "a reload in a new scope re-reads the changed sublayer with no waiting period");
    require(doubleAt(stage, "/World", "fromB") == 1.0 && doubleAt(stage, "/World/Payloaded", "marker") == 1.0,
        label + "the unchanged layers keep their content");
    requireEq(fixture.bridge->inner().materializeCallCount() - readsBeforeChange, std::size_t{ 2 },
        label + "the new scope re-reads the two changed layers and no other");
    for (const std::string& layer : allLayers)
    {
        requireCost(fixture, layer, changed, fixture.stats->mark(), kScopedOpenCost,
            label + "the new scope asks about " + layer + " afresh, with one bridge stat");
    }
    requireEveryStatTraced(fixture, label);
}

// Case 5: with no scope open.
void unscopedCallsStatEveryTime(bool verifiesExistence, const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    if (!makeFixture(fixture, verifiesExistence, scheme, label))
    {
        return;
    }
    const std::string url = scheme + "://stat-scope-unscoped.example.com/scene/layer.usda";
    const std::string contentA = modelLayer(1);
    writeOnBackend(fixture, url, contentA, kMtimeA);

    ArResolver& resolver = ArGetResolver();
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "stat-scope-unscoped"));

    std::size_t begin = fixture.stats->mark();
    const ArResolvedPath resolved = resolver.Resolve(url);
    require(static_cast<bool>(resolved), label + "the layer resolves with no scope open");
    requireCost(fixture, url, begin, fixture.stats->mark(),
        { verifiesExistence ? std::size_t{ 1 } : std::size_t{ 0 }, 1 },
        label + "Resolve of a layer makes one existence stat when the storage verifies existence, and the stat "
                "asset info reads");
    require(fixture.stats->contains(begin, fixture.stats->mark(), url, StatMethod::StatFields,
                ovsr::StorageStatFields::Size | ovsr::StorageStatFields::EntityTag),
        label + "Resolve's stat for asset info requests only size and entity tag");

    begin = fixture.stats->mark();
    constexpr std::size_t kTimestampCalls = 3;
    for (std::size_t call = 0; call < kTimestampCalls; ++call)
    {
        const auto beforeCall = fixture.stats->mark();
        require(resolver.GetModificationTimestamp(url, resolved) == timestampOf(kMtimeA),
            label + "the timestamp is the backend's");
        require(fixture.stats->contains(beforeCall, fixture.stats->mark(), url, StatMethod::StatFields,
                    ovsr::StorageStatFields::ModificationTime),
            label + "GetModificationTimestamp requests only modification time");
    }
    requireCost(fixture, url, begin, fixture.stats->mark(), { 0, kTimestampCalls },
        label + "with no scope open each GetModificationTimestamp call makes one metadata stat");

    // The first GetAssetInfo after that Resolve on this thread, as Sdf makes
    // it while it constructs the layer: no stat, whatever ran in between.
    begin = fixture.stats->mark();
    require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentA),
        label + "the GetAssetInfo that follows Resolve has the entity tag as its version and the expected size");
    requireCost(fixture, url, begin, fixture.stats->mark(), {},
        label + "and is answered from the stat Resolve made, with no stat of its own");

    begin = fixture.stats->mark();
    constexpr std::size_t kAssetInfoCalls = 2;
    for (std::size_t call = 0; call < kAssetInfoCalls; ++call)
    {
        const auto beforeCall = fixture.stats->mark();
        require(reflectsContent(resolver.GetAssetInfo(url, resolved), contentA),
            label + "the asset info has the entity tag as its version and the expected size");
        require(fixture.stats->contains(beforeCall, fixture.stats->mark(), url, StatMethod::StatFields,
                    ovsr::StorageStatFields::Size | ovsr::StorageStatFields::EntityTag),
            label + "GetAssetInfo requests only size and entity tag");
    }
    requireCost(fixture, url, begin, fixture.stats->mark(), { 0, kAssetInfoCalls },
        label + "with no scope open each later GetAssetInfo call makes one metadata stat and no existence stat");

    // A layer opened with no scope, and a change made right after a Resolve.
    begin = fixture.stats->mark();
    const SdfLayerRefPtr layer = SdfLayer::FindOrOpen(url);
    require(static_cast<bool>(layer), label + "the layer opens with no scope open");
    if (!layer)
    {
        return;
    }
    // A verifying storage still holds Resolve's unexpired probe, so the open
    // adds no existence stat here.
    requireCost(fixture, url, begin, fixture.stats->mark(), { 0, unscopedOpenCost(verifiesExistence).metadata },
        label + "opening the layer with no scope open costs asset info's metadata stat, which Resolve makes, and "
                "the timestamp's");
    const auto marker = [&layer]() -> std::optional<double> {
        const auto attribute = layer->GetAttributeAtPath(SdfPath("/Model.marker"));
        return attribute && attribute->GetDefaultValue().IsHolding<double>()
            ? std::optional<double>(attribute->GetDefaultValue().UncheckedGet<double>())
            : std::nullopt;
    };
    require(marker() == 1.0, label + "the opened layer has A's content");
    require(!layer->Reload() && marker() == 1.0, label + "an unchanged layer's Reload() is skipped");

    require(static_cast<bool>(resolver.Resolve(url)), label + "the layer resolves again");
    writeOnBackend(fixture, url, modelLayer(2), kMtimeB);
    require(layer->Reload(), label + "SdfLayer::Reload() succeeds right after the change");
    require(marker() == 2.0, label + "SdfLayer::Reload() picks up a change made right after a Resolve");

    // Asset info of an object that does not exist is one metadata stat per call
    // and reports nothing.
    const std::string missing = scheme + "://stat-scope-unscoped.example.com/scene/missing.usda";
    for (const char* when : { "the first time", "the second time" })
    {
        begin = fixture.stats->mark();
        const ArAssetInfo info = resolver.GetAssetInfo(missing, ArResolvedPath(missing));
        require(info.version.empty() && info.resolverInfo.IsEmpty(),
            label + "with no scope open a missing object has no asset info, neither version nor resolver info, " +
                when);
        requireCost(fixture, missing, begin, fixture.stats->mark(), { 0, 1 },
            label + std::string("and asking costs one metadata stat, ") + when);
    }

    // A verifying storage caches this NotFound for its negative TTL, which
    // outlasts the test; another writer then creates the object. Asset info
    // does not read that cache.
    const std::string late = scheme + "://stat-scope-unscoped.example.com/scene/late.usda";
    require(static_cast<bool>(resolver.Resolve(late)) == !verifiesExistence,
        label + "an object that does not exist yet resolves only when existence is not verified");
    writeOnBackend(fixture, late, contentA, kMtimeA);
    if (!verifiesExistence)
    {
        // That Resolve returned the layer, so it made asset info's stat,
        // which found nothing. The GetAssetInfo that follows it on this
        // thread reports what that Resolve found.
        begin = fixture.stats->mark();
        const ArAssetInfo info = resolver.GetAssetInfo(late, ArResolvedPath(late));
        require(info.version.empty() && info.resolverInfo.IsEmpty(),
            label + "the GetAssetInfo that follows a Resolve reports the object as that Resolve found it: missing");
        requireCost(fixture, late, begin, fixture.stats->mark(), {}, label + "with no stat of its own");
    }
    begin = fixture.stats->mark();
    require(reflectsContent(resolver.GetAssetInfo(late, ArResolvedPath(late)), contentA),
        label + "with no scope open GetAssetInfo is not answered from a cached NotFound");
    requireCost(fixture, late, begin, fixture.stats->mark(), { 0, 1 }, label + "it makes one metadata stat instead");
    requireEveryStatTraced(fixture, label);
}

// Case 6: look-here-first MDL probes inside one scope.
void mdlProbesInScopeAreExistenceOnly(const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    // Resolve verifies existence and the storage keeps no missing answer, as
    // Kit configures it. It keeps no found answer here either, so that only
    // the scope can answer a repeat: with a positive TTL the storage's own
    // existence cache would answer the Resolve below, whether or not the
    // scope did.
    if (!makeFixture(fixture, /* verifiesExistence = */ true, scheme, label, std::chrono::milliseconds(0),
            std::chrono::milliseconds(0)))
    {
        return;
    }
    const std::string directory = scheme + "://stat-scope-mdl.example.com/materials/";
    const std::string anchor = directory + "layer.usda";
    writeOnBackend(fixture, anchor, modelLayer(1), kMtimeA);
    writeOnBackend(fixture, directory + "Present.mdl", "mdl 1.8;\n", kMtimeA);
    constexpr std::size_t kMissingNames = 6;
    const auto missingName = [](std::size_t index) { return "Missing_" + std::to_string(index) + ".mdl"; };

    ArResolver& resolver = ArGetResolver();
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "stat-scope-mdl"));
    const ArResolvedPath anchorPath(anchor);
    {
        ArResolverScopedCache scope;
        for (const char* pass : { "first", "repeated" })
        {
            const std::size_t begin = fixture.stats->mark();
            bool bare = true;
            for (std::size_t index = 0; index < kMissingNames; ++index)
            {
                bare = bare && resolver.CreateIdentifier(missingName(index), anchorPath) == missingName(index);
            }
            require(bare, label + std::string("a module missing next to the layer keeps its bare name, ") + pass +
                              " pass");
            require(resolver.CreateIdentifier("Present.mdl", anchorPath) == directory + "Present.mdl",
                label + std::string("a module next to the layer is anchored to it, ") + pass + " pass");
            const std::size_t end = fixture.stats->mark();
            const bool first = std::string(pass) == "first";
            for (std::size_t index = 0; index < kMissingNames; ++index)
            {
                requireCost(fixture, directory + missingName(index), begin, end,
                    { first ? std::size_t{ 1 } : std::size_t{ 0 }, 0 },
                    label + "inside a scope the " + pass + " check of missing " + missingName(index) +
                        (first ? " costs one existence stat and no metadata stat" : " costs nothing"));
            }
            requireCost(fixture, directory + "Present.mdl", begin, end,
                { first ? std::size_t{ 1 } : std::size_t{ 0 }, 0 },
                label + std::string("inside a scope the ") + pass + " check of the present module" +
                    (first ? " costs one existence stat and no metadata stat" : " costs nothing"));
            requireEq(fixture.stats->total(begin, end), first ? kMissingNames + 1 : std::size_t{ 0 },
                label + std::string("and the ") + pass + " pass makes no other stat");
        }

        // The scope already knows the present module exists, from the
        // look-here-first check, so resolving it stats nothing.
        const std::size_t beforeResolve = fixture.stats->mark();
        require(static_cast<bool>(resolver.Resolve(directory + "Present.mdl")),
            label + "the module the check found resolves inside the scope");
        requireEq(fixture.stats->total(beforeResolve, fixture.stats->mark()), std::size_t{ 0 },
            label + "and Resolve's check takes the scope's existence answer, with no stat");

        // With nothing in the scope about an object, Resolve's check is the
        // full stat, so that a layer's asset info and timestamp can share
        // it. That is the price for an asset nothing asks about again: its
        // Resolve is not a stat a directory listing can answer.
        const std::string texture = directory + "albedo.png";
        writeOnBackend(fixture, texture, "png", kMtimeA);
        const std::size_t begin = fixture.stats->mark();
        require(static_cast<bool>(resolver.Resolve(texture)), label + "an asset resolves inside the scope");
        requireCost(fixture, texture, begin, fixture.stats->mark(), { 0, 1 },
            label + "inside a scope Resolve's check costs one full stat and no existence stat");
        require(static_cast<bool>(resolver.Resolve(texture)) &&
                resolver.GetModificationTimestamp(texture, ArResolvedPath(texture)) == timestampOf(kMtimeA),
            label + "and the scope answers a repeat and the timestamp from it");
        requireEq(fixture.stats->total(begin, fixture.stats->mark()), std::size_t{ 1 },
            label + "with no further stat");
    }
    requireEveryStatTraced(fixture, label);
}

// The `marker` value of a layer `modelLayer` wrote, when it has one.
std::optional<double> layerMarker(const SdfLayerRefPtr& layer)
{
    const auto attribute = layer ? layer->GetAttributeAtPath(SdfPath("/Model.marker")) : SdfAttributeSpecHandle();
    return attribute && attribute->GetDefaultValue().IsHolding<double>()
        ? std::optional<double>(attribute->GetDefaultValue().UncheckedGet<double>())
        : std::nullopt;
}

// Case 7: the missing answers a verifying storage keeps, with no scope open.
void keptMissingAnswers(const std::string& scheme, const std::string& label)
{
    Fixture fixture;
    if (!makeFixture(fixture, /* verifiesExistence = */ true, scheme, label))
    {
        return;
    }
    const std::string directory = scheme + "://stat-scope-missing.example.com/scene/";
    const std::string anchor = directory + "root.usda";
    const ArResolvedPath anchorPath(anchor);
    writeOnBackend(fixture, anchor, modelLayer(1), kMtimeA);

    ArResolver& resolver = ArGetResolver();
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(fixture.storage, "stat-scope-missing"));

    // Kit's loader: Resolve finds a new edit layer missing, another client
    // creates it, and the open that follows resolves it again.
    const std::string edit = directory + "root_edit.usda";
    std::size_t begin = fixture.stats->mark();
    require(!ovsr::resolveForExistenceCheck(edit), label + "a layer that does not exist yet does not resolve");
    requireCost(fixture, edit, begin, fixture.stats->mark(), { 1, 0 },
        label + "Resolve's check of it is one existence stat");
    writeOnBackend(fixture, edit, modelLayer(2), kMtimeB);
    begin = fixture.stats->mark();
    const SdfLayerRefPtr layer = SdfLayer::FindOrOpen(edit);
    require(layerMarker(layer) == 2.0,
        label + "the layer another client created opens at once, though the storage keeps its missing answer for "
                "ten minutes");
    requireCost(fixture, edit, begin, fixture.stats->mark(), unscopedOpenCost(true),
        label + "the open's Resolve probes again rather than take the kept missing answer, and asset info and the "
                "timestamp cost one field-specific stat each");

    // The look-here-first check of an MDL module takes the missing answer the
    // storage keeps: asking again costs nothing.
    const std::string module = "Missing.mdl";
    begin = fixture.stats->mark();
    for (const char* when : { "the first time", "again" })
    {
        require(resolver.CreateIdentifier(module, anchorPath) == module,
            label + "a module missing next to the layer keeps its bare name, " + when);
    }
    requireCost(fixture, directory + module, begin, fixture.stats->mark(), { 1, 0 },
        label + "the look-here-first check probes once and then reuses the kept missing answer");

    // Another client creates the module. The check keeps its missing answer
    // until it expires; Resolve's check of the module's identifier finds it
    // at once, and its found answer then replaces the missing one.
    writeOnBackend(fixture, directory + module, "mdl 1.8;\n", kMtimeA);
    begin = fixture.stats->mark();
    require(resolver.CreateIdentifier(module, anchorPath) == module,
        label + "the look-here-first check still takes the kept missing answer");
    requireCost(fixture, directory + module, begin, fixture.stats->mark(), { 0, 0 }, label + "with no stat");
    require(static_cast<bool>(resolver.Resolve(directory + module)),
        label + "Resolve's check of the module's identifier finds it");
    require(resolver.CreateIdentifier(module, anchorPath) == directory + module,
        label + "and the look-here-first check then takes the found answer Resolve's probe left");
    requireCost(fixture, directory + module, begin, fixture.stats->mark(), { 1, 0 },
        label + "Resolve's probe is the only stat");

    // The remote search-root walk takes the kept missing answer too.
    const std::string root = scheme + "://stat-scope-missing.example.com/mdl/";
    const std::string searched = "Searched.mdl";
    const auto status = ovsr::setDefaultSearchPath({ root });
    require(status.ok(), label + "a remote search root is set: " + status.message);
    begin = fixture.stats->mark();
    for (const char* when : { "the first time", "again" })
    {
        require(!resolver.Resolve(searched), label + "a name missing under the remote root does not resolve, " + when);
    }
    requireCost(fixture, root + searched, begin, fixture.stats->mark(), { 1, 0 },
        label + "the walk probes the root once and then reuses the kept missing answer");
    writeOnBackend(fixture, root + searched, "mdl 1.8;\n", kMtimeA);
    begin = fixture.stats->mark();
    require(!resolver.Resolve(searched), label + "the walk still takes the kept missing answer");
    requireCost(fixture, root + searched, begin, fixture.stats->mark(), { 0, 0 }, label + "with no stat");
    require(static_cast<bool>(resolver.Resolve(root + searched)),
        label + "Resolve's check of the routed identifier finds the name another client created");
    require(resolver.Resolve(searched).GetPathString() == root + searched,
        label + "and the walk then takes the found answer Resolve's probe left");
    requireCost(fixture, root + searched, begin, fixture.stats->mark(), { 1, 0 },
        label + "Resolve's probe is the only stat");
    require(ovsr::setDefaultSearchPath({}).ok(), label + "the search path is cleared");

    // Inside a cache scope nothing changes: the scope keeps the first answer
    // it gets about an object, missing included, for as long as it is open,
    // and Resolve's check takes an answer the scope holds.
    const std::string scoped = "Scoped.mdl";
    begin = fixture.stats->mark();
    {
        ArResolverScopedCache scope;
        require(resolver.CreateIdentifier(scoped, anchorPath) == scoped,
            label + "inside a scope a module missing next to the layer keeps its bare name");
        writeOnBackend(fixture, directory + scoped, "mdl 1.8;\n", kMtimeA);
        require(!resolver.Resolve(directory + scoped),
            label + "and Resolve's check in that scope takes the scope's missing answer, though another client has "
                    "created the module since");
    }
    requireCost(fixture, directory + scoped, begin, fixture.stats->mark(), { 1, 0 },
        label + "the scope's existence stat is the only stat inside it");
    begin = fixture.stats->mark();
    require(static_cast<bool>(resolver.Resolve(directory + scoped)),
        label + "once the scope has ended, Resolve finds the module");
    requireCost(fixture, directory + scoped, begin, fixture.stats->mark(), { 1, 0 },
        label + "with one existence stat rather than the missing answer the storage kept from the scope's probe");
    requireEveryStatTraced(fixture, label);
}

// A scheme this build does not advertise, so Ar sends it to the primary type.
std::string unadvertisedScheme()
{
    for (const std::string scheme : { "omniverse", "ovs-unadvertised" })
    {
        if (!ovsr::isRemoteIdentifier(scheme + "://host/x.usda"))
        {
            return scheme;
        }
    }
    return {};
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

    const std::string advertised = ovsr::defaultResolverOptions().remoteUriSchemes.front();
    const std::string routed = unadvertisedScheme();
    require(!routed.empty(), "a scheme the build does not advertise is available");
    if (routed.empty())
    {
        return EXIT_FAILURE;
    }

    for (const bool verifies : { true, false })
    {
        for (const std::string& scheme : { advertised, routed })
        {
            const std::string label = std::string("[resolveVerifiesExistence ") + (verifies ? "on" : "off") + ", " +
                (scheme == advertised ? "advertised scheme" : "routed scheme") + "] ";
            layerOpenInScope(verifies, scheme, label);
            resolverWriteIsReflected(verifies, scheme, label);
            reloadInScope(verifies, scheme, label, /* existenceExpiresBeforeReload = */ false);
            if (verifies)
            {
                reloadInScope(verifies, scheme,
                    label.substr(0, label.size() - 2) + ", existence TTL runs out before the reload] ",
                    /* existenceExpiresBeforeReload = */ true);
            }
            unscopedCallsStatEveryTime(verifies, scheme, label);
            if (verifies)
            {
                mdlProbesInScopeAreExistenceOnly(scheme, label);
            }
        }
    }
    // Last, since it sets the process's default search path.
    for (const std::string& scheme : { advertised, routed })
    {
        keptMissingAnswers(scheme,
            std::string("[kept missing answers, ") + (scheme == advertised ? "advertised scheme" : "routed scheme") +
                "] ");
    }

    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
