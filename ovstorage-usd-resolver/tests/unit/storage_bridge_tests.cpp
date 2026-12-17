// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/storage_bridge.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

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

std::vector<std::uint8_t> bytes(std::string text)
{
    return { text.begin(), text.end() };
}

std::string text(const std::vector<std::uint8_t>& value)
{
    return { value.begin(), value.end() };
}

class FakeStorageBridge : public ovstorage::usd_resolver::StorageBridge
{
public:
    explicit FakeStorageBridge(bool rangeReads)
        : m_rangeReads(rangeReads)
    {
    }

    void add(std::string identifier, std::string value)
    {
        m_objects[std::move(identifier)] = bytes(std::move(value));
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        return { true, true, m_rangeReads, true };
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view identifier) override
    {
        const auto item = m_objects.find(std::string(identifier));
        if (item == m_objects.end())
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::NotFound,
                    "object was not present in fake storage"),
                std::nullopt
            };
        }

        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = item->second.size();
        metadata.rangeReadMode = rangeReadModeForRoute(identifier);
        metadata.supportsRangeRead =
            metadata.rangeReadMode != ovstorage::usd_resolver::StorageRangeReadMode::Unavailable;
        return { ovstorage::usd_resolver::StorageStatus::success(), metadata };
    }

    ovstorage::usd_resolver::StorageReadResult read(const ovstorage::usd_resolver::StorageReadRequest& request) override
    {
        const auto item = m_objects.find(request.identifier);
        if (item == m_objects.end())
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::NotFound,
                    "object was not present in fake storage"),
                {},
                std::nullopt
            };
        }

        if (request.isRange())
        {
            if (!m_rangeReads)
            {
                return {
                    ovstorage::usd_resolver::StorageStatus::error(
                        ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                        "fake storage does not support range reads"),
                    {},
                    std::nullopt
                };
            }

            const auto begin = std::min<std::uint64_t>(request.offset, item->second.size());
            const auto requestedEnd = request.offset + *request.length;
            const auto end = std::min<std::uint64_t>(requestedEnd, item->second.size());
            return {
                ovstorage::usd_resolver::StorageStatus::success(),
                { item->second.begin() + static_cast<std::ptrdiff_t>(begin),
                  item->second.begin() + static_cast<std::ptrdiff_t>(end) },
                std::nullopt
            };
        }

        return { ovstorage::usd_resolver::StorageStatus::success(), item->second, std::nullopt };
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(
        std::string_view /* identifier */) override
    {
        // No test in this suite exercises materialize — only capabilities,
        // stat, read, and error mapping. Return `Unsupported` rather than
        // fabricating a Success + nullptr lease: a caller who did try to
        // consume the result would trip on the missing lease as an
        // architectural error, not a fake-bridge quirk.
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "storage_bridge_tests fake does not materialize"),
            {},
            nullptr,
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageWriteResult write(
        const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "storage_bridge_tests fake does not support write"),
            std::nullopt
        };
    }

private:
    bool m_rangeReads = false;
    std::map<std::string, std::vector<std::uint8_t>> m_objects;
};

struct FakeRangeRoot
{
    std::string prefix;
    ovstorage::usd_resolver::StorageRangeReadMode mode;
};

// Stand-in for a stack whose roots report different range-read strategies.
// An identifier's route is the root whose prefix it starts with; the
// aggregate and per-route answers are derived from the roots alone, the way
// the concrete bridge derives them from ovstorage's per-root metadata.
class HeterogeneousRangeFakeBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    explicit HeterogeneousRangeFakeBridge(std::vector<FakeRangeRoot> roots)
        : m_roots(std::move(roots))
    {
    }

    void add(std::string identifier, std::string value)
    {
        m_objects[std::move(identifier)] = bytes(std::move(value));
    }

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canStat = !m_roots.empty();
        caps.canRead = !m_roots.empty();
        caps.canMaterialize = !m_roots.empty();
        caps.canReadRange = std::any_of(m_roots.begin(), m_roots.end(), [](const FakeRangeRoot& root) {
            return root.mode != ovstorage::usd_resolver::StorageRangeReadMode::Unavailable;
        });
        return caps;
    }

    ovstorage::usd_resolver::StorageRangeReadMode rangeReadModeForRoute(std::string_view identifier) const override
    {
        for (const auto& root : m_roots)
        {
            if (identifier.substr(0, root.prefix.size()) == root.prefix)
            {
                return root.mode;
            }
        }
        return ovstorage::usd_resolver::StorageRangeReadMode::Unavailable;
    }

    ovstorage::usd_resolver::StorageStatResult stat(std::string_view identifier) override
    {
        const auto item = m_objects.find(std::string(identifier));
        if (item == m_objects.end())
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::NotFound,
                    "object was not present in fake storage"),
                std::nullopt
            };
        }
        return { ovstorage::usd_resolver::StorageStatus::success(), routeMetadata(identifier, item->second.size()) };
    }

    ovstorage::usd_resolver::StorageReadResult read(const ovstorage::usd_resolver::StorageReadRequest& request) override
    {
        const auto item = m_objects.find(request.identifier);
        if (item == m_objects.end())
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::NotFound,
                    "object was not present in fake storage"),
                {},
                std::nullopt
            };
        }

        auto metadata = routeMetadata(request.identifier, item->second.size());
        if (!request.isRange())
        {
            return { ovstorage::usd_resolver::StorageStatus::success(), item->second, metadata };
        }

        if (!metadata.supportsRangeRead)
        {
            return {
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "route does not serve range reads"),
                {},
                std::nullopt
            };
        }

        const auto begin = std::min<std::uint64_t>(request.offset, item->second.size());
        const auto end = std::min<std::uint64_t>(request.offset + *request.length, item->second.size());
        return {
            ovstorage::usd_resolver::StorageStatus::success(),
            { item->second.begin() + static_cast<std::ptrdiff_t>(begin),
              item->second.begin() + static_cast<std::ptrdiff_t>(end) },
            metadata
        };
    }

    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "storage_bridge_tests range fake does not materialize"),
            {},
            nullptr,
            std::nullopt
        };
    }

    ovstorage::usd_resolver::StorageWriteResult write(const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        return {
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "storage_bridge_tests range fake does not support write"),
            std::nullopt
        };
    }

private:
    ovstorage::usd_resolver::StorageObjectMetadata routeMetadata(std::string_view identifier, std::uint64_t size) const
    {
        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = size;
        metadata.rangeReadMode = rangeReadModeForRoute(identifier);
        metadata.supportsRangeRead =
            metadata.rangeReadMode != ovstorage::usd_resolver::StorageRangeReadMode::Unavailable;
        return metadata;
    }

    std::vector<FakeRangeRoot> m_roots;
    std::map<std::string, std::vector<std::uint8_t>> m_objects;
};

constexpr std::string_view kNativeRoot = "https://native.example.com/";
constexpr std::string_view kSynthesizedRoot = "https://synthesized.example.com/";
constexpr std::string_view kUnavailableRoot = "https://unavailable.example.com/";


void testErrorNames()
{
    using namespace ovstorage::usd_resolver;
    requireEq(toString(StorageErrorCode::Success), std::string_view("success"), "success error name");
    requireEq(toString(StorageErrorCode::NotFound), std::string_view("not_found"), "not found error name");
    requireEq(toString(StorageErrorCode::AbiMismatch), std::string_view("abi_mismatch"), "ABI mismatch error name");
    requireEq(toString(StorageErrorCode::Cancelled), std::string_view("cancelled"), "cancelled error name");
}

void testRangeReadModeNames()
{
    using namespace ovstorage::usd_resolver;
    requireEq(toString(StorageRangeReadMode::Unavailable), std::string_view("unavailable"), "unavailable range mode name");
    requireEq(toString(StorageRangeReadMode::Native), std::string_view("native"), "native range mode name");
    requireEq(toString(StorageRangeReadMode::Synthesized), std::string_view("synthesized"), "synthesized range mode name");
}

void testWriteAccessOutcomeNames()
{
    using namespace ovstorage::usd_resolver;
    requireEq(toString(StorageWriteAccessOutcome::Allowed), std::string_view("allowed"), "allowed access name");
    requireEq(toString(StorageWriteAccessOutcome::Denied), std::string_view("denied"), "denied access name");
    requireEq(toString(StorageWriteAccessOutcome::Unreported), std::string_view("unreported"), "unreported access name");
    requireEq(toString(StorageWriteAccessOutcome::Error), std::string_view("error"), "error access name");
    requireEq(toString(static_cast<StorageWriteAccessOutcome>(-1)), std::string_view("unknown"), "unknown access name");
}

void testWriteAccessResults()
{
    using namespace ovstorage::usd_resolver;
    const StorageWriteAccessResult defaultResult;
    const auto unreported = StorageWriteAccessResult::unreported();
    const auto allowed = StorageWriteAccessResult::allowed();
    requireEq(defaultResult.outcome, StorageWriteAccessOutcome::Unreported, "default access is unreported");
    requireEq(unreported.outcome, StorageWriteAccessOutcome::Unreported, "unreported factory outcome");
    requireEq(allowed.outcome, StorageWriteAccessOutcome::Allowed, "allowed factory outcome");
    for (const auto& result : { defaultResult, unreported, allowed })
    {
        require(result.address.empty() && result.reason.empty(), "non-denial has no denial details");
        require(result.status.ok() && result.status.message.empty(), "non-error has no error status");
    }

    const auto denied = StorageWriteAccessResult::denied("https://example.com/parent/", "write permission denied");
    requireEq(denied.outcome, StorageWriteAccessOutcome::Denied, "denied factory outcome");
    requireEq(denied.address, std::string("https://example.com/parent/"), "denial preserves the denying address");
    requireEq(denied.reason, std::string("write permission denied"), "denial preserves backend reason");
    require(denied.status.ok() && denied.status.message.empty(), "denial is a decision, not a probe error");

    const auto error = StorageWriteAccessResult::error(StorageStatus::error(StorageErrorCode::Timeout, "probe timed out"));
    requireEq(error.outcome, StorageWriteAccessOutcome::Error, "error factory outcome");
    requireEq(error.status.code, StorageErrorCode::Timeout, "probe error preserves status code");
    requireEq(error.status.message, std::string("probe timed out"), "probe error preserves status message");
    require(error.address.empty() && error.reason.empty(), "probe error does not report a denial");
}

void testCheckWriteAccessDefaultsToUnreported()
{
    using namespace ovstorage::usd_resolver;
    FakeStorageBridge fake(true);
    UnavailableStorageBridge unavailable("ovstorage shared library was not found");
    for (StorageBridge* bridge : { static_cast<StorageBridge*>(&fake), static_cast<StorageBridge*>(&unavailable) })
    {
        const auto result = bridge->checkWriteAccess("https://example.com/root.usd");
        requireEq(result.outcome, StorageWriteAccessOutcome::Unreported, "default bridge probe is unreported");
        require(result.address.empty(), "default bridge probe has no denying address");
        require(result.reason.empty(), "default bridge probe has no denial reason");
        require(result.status.ok() && result.status.message.empty(), "default bridge probe has no error status");
    }
}

void testUnavailableBridgeFailsClearly()
{
    using namespace ovstorage::usd_resolver;
    UnavailableStorageBridge bridge("ovstorage shared library was not found");

    const auto capabilities = bridge.capabilities();
    require(!capabilities.canStat, "unavailable bridge cannot stat");
    require(!capabilities.canRead, "unavailable bridge cannot read");
    require(!capabilities.canReadRange, "unavailable bridge cannot range read");
    require(!capabilities.canMaterialize, "unavailable bridge cannot materialize");
    requireEq(bridge.rangeReadModeForRoute("https://example.com/root.usd"), StorageRangeReadMode::Unavailable,
        "unavailable bridge reports no range-read route");

    const auto statResult = bridge.stat("https://example.com/root.usd");
    require(!statResult.status.ok(), "unavailable stat fails");
    requireEq(statResult.status.code, StorageErrorCode::Unavailable, "unavailable stat error code");
    requireEq(statResult.status.message, std::string("ovstorage shared library was not found"), "unavailable reason");

    const auto readResult = bridge.read(StorageReadRequest::all("https://example.com/root.usd"));
    require(!readResult.status.ok(), "unavailable read fails");
    requireEq(readResult.status.code, StorageErrorCode::Unavailable, "unavailable read error code");
}

void testUnavailableBridgeCancelPendingIsNoOp()
{
    using namespace ovstorage::usd_resolver;
    const std::string reason = "ovstorage shared library was not found";
    UnavailableStorageBridge bridge(reason);
    bridge.cancelPending();

    const auto result = bridge.stat("https://example.com/root.usd");
    requireEq(result.status.code, StorageErrorCode::Unavailable, "stat stays unavailable after cancelPending");
    requireEq(result.status.message, reason, "stat keeps the unavailable reason after cancelPending");
}

void testFakeBridgeReadsAndStats()
{
    using namespace ovstorage::usd_resolver;
    FakeStorageBridge bridge(true);
    bridge.add("https://example.com/root.usd", "#usda 1.0\n");

    const auto capabilities = bridge.capabilities();
    require(capabilities.canStat, "fake bridge can stat");
    require(capabilities.canRead, "fake bridge can read");
    require(capabilities.canReadRange, "fake bridge can range read");

    const auto statResult = bridge.stat("https://example.com/root.usd");
    require(statResult.status.ok(), "fake stat succeeds");
    require(statResult.metadata.has_value(), "fake stat has metadata");
    requireEq(*statResult.metadata->size, static_cast<std::uint64_t>(10), "fake stat size");
    require(statResult.metadata->supportsRangeRead, "fake stat reports range support");
    requireEq(statResult.metadata->rangeReadMode, StorageRangeReadMode::Native, "fake stat reports native ranges");

    const auto fullRead = bridge.read(StorageReadRequest::all("https://example.com/root.usd"));
    require(fullRead.status.ok(), "fake full read succeeds");
    requireEq(text(fullRead.bytes), std::string("#usda 1.0\n"), "fake full read bytes");

    const auto rangeRead = bridge.read(StorageReadRequest::range("https://example.com/root.usd", 1, 4));
    require(rangeRead.status.ok(), "fake range read succeeds");
    requireEq(text(rangeRead.bytes), std::string("usda"), "fake range read bytes");
}

void testRangeReadsAreExplicitCapability()
{
    using namespace ovstorage::usd_resolver;
    FakeStorageBridge bridge(false);
    bridge.add("https://example.com/root.usd", "#usda 1.0\n");

    const auto rangeRead = bridge.read(StorageReadRequest::range("https://example.com/root.usd", 1, 4));
    require(!rangeRead.status.ok(), "range read fails without capability");
    requireEq(rangeRead.status.code, StorageErrorCode::Unsupported, "range read unsupported error code");
}

void testBridgeWithoutRouteMetadataReportsItsAdvertisedRangeSupport()
{
    using namespace ovstorage::usd_resolver;
    FakeStorageBridge ranged(true);
    FakeStorageBridge unranged(false);
    ranged.add("https://example.com/root.usd", "#usda 1.0\n");
    unranged.add("https://example.com/root.usd", "#usda 1.0\n");

    const StorageBridge& rangedBase = ranged;
    const StorageBridge& unrangedBase = unranged;
    requireEq(rangedBase.rangeReadModeForRoute("https://example.com/root.usd"), StorageRangeReadMode::Native,
        "bridge advertising range reads serves them natively by default");
    requireEq(unrangedBase.rangeReadModeForRoute("https://example.com/root.usd"), StorageRangeReadMode::Unavailable,
        "bridge not advertising range reads refuses them by default");

    const auto statResult = unranged.stat("https://example.com/root.usd");
    require(statResult.status.ok() && statResult.metadata.has_value(), "unranged fake stat succeeds");
    require(!statResult.metadata->supportsRangeRead, "unranged fake stat reports no range support");
    requireEq(statResult.metadata->rangeReadMode, StorageRangeReadMode::Unavailable,
        "unranged fake stat reports unavailable ranges");
}

void testHeterogeneousStackReportsRangeSupportPerRoute()
{
    using namespace ovstorage::usd_resolver;
    HeterogeneousRangeFakeBridge bridge({
        { std::string(kNativeRoot), StorageRangeReadMode::Native },
        { std::string(kSynthesizedRoot), StorageRangeReadMode::Synthesized },
        { std::string(kUnavailableRoot), StorageRangeReadMode::Unavailable },
    });
    for (const auto root : { kNativeRoot, kSynthesizedRoot, kUnavailableRoot })
    {
        bridge.add(std::string(root) + "root.usd", "#usda 1.0\n");
    }
    const std::string nativeAsset = std::string(kNativeRoot) + "root.usd";
    const std::string synthesizedAsset = std::string(kSynthesizedRoot) + "root.usd";
    const std::string unavailableAsset = std::string(kUnavailableRoot) + "root.usd";

    require(bridge.capabilities().canReadRange, "mixed stack advertises range reads because some root serves them");
    requireEq(bridge.rangeReadModeForRoute(nativeAsset), StorageRangeReadMode::Native, "native root route");
    requireEq(bridge.rangeReadModeForRoute(synthesizedAsset), StorageRangeReadMode::Synthesized,
        "synthesized root route");
    requireEq(bridge.rangeReadModeForRoute(unavailableAsset), StorageRangeReadMode::Unavailable,
        "aggregate range support does not make the unsupported root's route range-capable");
    requireEq(bridge.rangeReadModeForRoute("https://unrouted.example.com/root.usd"), StorageRangeReadMode::Unavailable,
        "identifier no root claims has no range-read route");

    const auto nativeRange = bridge.read(StorageReadRequest::range(nativeAsset, 1, 4));
    require(nativeRange.status.ok(), "native root range read succeeds");
    requireEq(text(nativeRange.bytes), std::string("usda"), "native root range read bytes");
    require(nativeRange.metadata.has_value() && nativeRange.metadata->supportsRangeRead,
        "native root range read reports range support");
    require(nativeRange.metadata.has_value() && nativeRange.metadata->rangeReadMode == StorageRangeReadMode::Native,
        "native root range read reports native mode");

    const auto synthesizedFull = bridge.read(StorageReadRequest::all(synthesizedAsset));
    require(synthesizedFull.status.ok(), "synthesized root full read succeeds");
    require(synthesizedFull.metadata.has_value() && synthesizedFull.metadata->supportsRangeRead,
        "synthesized root full read reports its route's range support");
    require(synthesizedFull.metadata.has_value()
            && synthesizedFull.metadata->rangeReadMode == StorageRangeReadMode::Synthesized,
        "synthesized root full read reports synthesized mode");

    const auto synthesizedRange = bridge.read(StorageReadRequest::range(synthesizedAsset, 1, 4));
    require(synthesizedRange.status.ok(), "synthesized root range read succeeds");
    requireEq(text(synthesizedRange.bytes), std::string("usda"), "synthesized root range read bytes");

    const auto unavailableFull = bridge.read(StorageReadRequest::all(unavailableAsset));
    require(unavailableFull.status.ok(), "unsupported-range root still serves whole-object reads");
    require(unavailableFull.metadata.has_value() && !unavailableFull.metadata->supportsRangeRead,
        "successful full read on unsupported-range root does not report range support");
    require(unavailableFull.metadata.has_value()
            && unavailableFull.metadata->rangeReadMode == StorageRangeReadMode::Unavailable,
        "full read on unsupported-range root reports unavailable mode");

    const auto unavailableRange = bridge.read(StorageReadRequest::range(unavailableAsset, 1, 4));
    require(!unavailableRange.status.ok(), "range read on unsupported-range root fails");
    requireEq(unavailableRange.status.code, StorageErrorCode::Unsupported,
        "range read on unsupported-range root is unsupported");

    const auto unavailableStat = bridge.stat(unavailableAsset);
    require(unavailableStat.status.ok() && unavailableStat.metadata.has_value(), "unsupported-range root stat succeeds");
    require(!unavailableStat.metadata->supportsRangeRead, "unsupported-range root stat reports no range support");
}

void testStackWhoseRootsAllRefuseRangesDoesNotAdvertiseRangeReads()
{
    using namespace ovstorage::usd_resolver;
    HeterogeneousRangeFakeBridge bridge({
        { std::string(kUnavailableRoot), StorageRangeReadMode::Unavailable },
        { "https://also-unavailable.example.com/", StorageRangeReadMode::Unavailable },
    });
    bridge.add(std::string(kUnavailableRoot) + "root.usd", "#usda 1.0\n");

    const auto capabilities = bridge.capabilities();
    require(capabilities.canRead, "nonempty stack can read");
    require(!capabilities.canReadRange, "nonempty stack whose roots all refuse ranges does not advertise range reads");

    const auto fullRead = bridge.read(StorageReadRequest::all(std::string(kUnavailableRoot) + "root.usd"));
    require(fullRead.status.ok(), "full read succeeds without range support");
    require(fullRead.metadata.has_value() && !fullRead.metadata->supportsRangeRead,
        "successful full read does not imply range support");
}

void testStackWithNoRootsReportsNoRangeReads()
{
    using namespace ovstorage::usd_resolver;
    HeterogeneousRangeFakeBridge bridge({});

    const auto capabilities = bridge.capabilities();
    require(!capabilities.canRead, "stack with no roots cannot read");
    require(!capabilities.canReadRange, "stack with no roots does not advertise range reads");
    for (const auto root : { kNativeRoot, kSynthesizedRoot, kUnavailableRoot })
    {
        requireEq(bridge.rangeReadModeForRoute(std::string(root) + "root.usd"), StorageRangeReadMode::Unavailable,
            "stack with no roots reports no range-read route for " + std::string(root));
    }
}

void testMissingObjectsMapToNotFound()
{
    using namespace ovstorage::usd_resolver;
    FakeStorageBridge bridge(true);

    const auto statResult = bridge.stat("https://example.com/missing.usd");
    require(!statResult.status.ok(), "missing stat fails");
    requireEq(statResult.status.code, StorageErrorCode::NotFound, "missing stat error code");

    const auto readResult = bridge.read(StorageReadRequest::all("https://example.com/missing.usd"));
    require(!readResult.status.ok(), "missing read fails");
    requireEq(readResult.status.code, StorageErrorCode::NotFound, "missing read error code");
}

} // namespace

// A bridge with one kind of stat answers the existence stat with it (#422).
void testStatExistenceDefaultsToStat()
{
    using namespace ovstorage::usd_resolver;
    FakeStorageBridge fake(true);
    fake.add("https://example.com/root.usd", "#usda 1.0\n");
    StorageBridge& bridge = fake;

    const auto present = bridge.statExistence("https://example.com/root.usd");
    require(present.status.ok(), "default existence stat finds what stat finds");
    require(present.metadata.has_value() && present.metadata->size == static_cast<std::uint64_t>(10),
        "default existence stat carries stat's metadata");
    requireEq(bridge.statExistence("https://example.com/missing.usd").status.code, StorageErrorCode::NotFound,
        "default existence stat reports stat's NotFound");

    UnavailableStorageBridge unavailable("ovstorage shared library was not found");
    const auto failed = static_cast<StorageBridge&>(unavailable).statExistence("https://example.com/root.usd");
    requireEq(failed.status.code, StorageErrorCode::Unavailable, "unavailable existence stat error code");
    requireEq(failed.status.message, std::string("ovstorage shared library was not found"),
        "unavailable existence stat keeps the reason");
}

void testStatFieldsDefaultsToStatOrStatExistence()
{
    using namespace ovstorage::usd_resolver;
    using Fields = StorageStatFields;

    class ExistenceBridge final : public FakeStorageBridge
    {
    public:
        using FakeStorageBridge::FakeStorageBridge;

        StorageStatResult statExistence(std::string_view identifier) override
        {
            auto result = stat(identifier);
            if (result.metadata)
            {
                result.metadata->size = 0;
            }
            return result;
        }
    };

    const std::string identifier = "https://example.com/root.usd";
    ExistenceBridge bridge(true);
    bridge.add(identifier, "#usda 1.0\n");
    const auto existence = bridge.statFields(identifier, Fields::None);
    require(existence.status.ok() && existence.metadata && existence.metadata->size == 0,
        "empty field mask uses the existence stat");

    static_assert((Fields::Size | Fields::EntityTag | Fields::ModificationTime) == Fields::Metadata);
    static_assert((Fields::Metadata & Fields::ModificationTime) == Fields::ModificationTime);
    for (const auto fields : { Fields::Size, Fields::EntityTag, Fields::ModificationTime,
             Fields::Size | Fields::EntityTag, Fields::Size | Fields::ModificationTime,
             Fields::EntityTag | Fields::ModificationTime, Fields::Metadata })
    {
        const auto result = bridge.statFields(identifier, fields);
        require(result.status.ok() && result.metadata && result.metadata->size == 10,
            "non-empty field mask uses the metadata stat");
    }

    const std::string reason = "ovstorage shared library was not found";
    UnavailableStorageBridge unavailable(reason);
    for (const auto fields : { Fields::None, Fields::Metadata })
    {
        const auto result = unavailable.statFields(identifier, fields);
        requireEq(result.status.code, StorageErrorCode::Unavailable, "unavailable field stat error code");
        requireEq(result.status.message, reason, "unavailable field stat keeps the reason");
    }
}

int main()
{
    testErrorNames();
    testRangeReadModeNames();
    testWriteAccessOutcomeNames();
    testWriteAccessResults();
    testCheckWriteAccessDefaultsToUnreported();
    testUnavailableBridgeFailsClearly();
    testUnavailableBridgeCancelPendingIsNoOp();
    testFakeBridgeReadsAndStats();
    testStatExistenceDefaultsToStat();
    testStatFieldsDefaultsToStatOrStatExistence();
    testRangeReadsAreExplicitCapability();
    testBridgeWithoutRouteMetadataReportsItsAdvertisedRangeSupport();
    testHeterogeneousStackReportsRangeSupportPerRoute();
    testStackWhoseRootsAllRefuseRangesDoesNotAdvertiseRangeReads();
    testStackWithNoRootsReportsNoRangeReads();
    testMissingObjectsMapToNotFound();

    if (g_failures != 0)
    {
        std::cerr << g_failures << " storage bridge test failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "storage bridge tests passed\n";
    return EXIT_SUCCESS;
}
