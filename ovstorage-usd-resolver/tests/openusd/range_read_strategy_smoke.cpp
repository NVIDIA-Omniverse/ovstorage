// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Range-read reporting follows each root's reported `range_read_strategy`.
// Shipped backends all report `Native`, so this smoke wraps real `file`
// stacks in a plugin-ABI passthrough (`support/range_strategy_layer.hpp`)
// that rewrites the strategy chosen roots report. It covers:
//
//   A heterogeneous stack (native, materialize-only, cached read-through and
//     unsupported roots): the aggregate advertises range reads while each
//     identifier reports its own route's mode, and an identifier outside
//     every root reports `Unavailable`.
//
//   A nonempty stack whose roots are all unsupported: stat and read stay
//     available and succeed, but neither the aggregate nor any result claims
//     range support.
//
//   A stack whose roots all materialize: range reads are advertised and
//     every route reports `Synthesized`.
//
// The wrapper rewrites only the reported strategy; the file backend would
// still serve every byte. The bridge refuses range reads on `Unavailable`
// routes before dispatch, so the refusal is asserted here as well.

#include "../support/platform.hpp"

#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "support/host_stack_builder.hpp"
#include "support/range_strategy_layer.hpp"

#include "ovstorage_cxx17.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace
{

using ovstorage::usd_resolver::StorageBridge;
using ovstorage::usd_resolver::StorageObjectMetadata;
using ovstorage::usd_resolver::StorageRangeReadMode;
using ovstorage::usd_resolver::StorageReadRequest;
using ovstorage::usd_resolver::test_support::RangeStrategyOverride;

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

void writeTextFile(const std::filesystem::path& path, const std::string& text)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
}

const std::string kPayload = "#usda 1.0\n# range-read strategy smoke\n";

// One directory, published as one `file` root, holding `root.usda`.
struct FixtureRoot
{
    std::filesystem::path directory;
    std::string address;
};

FixtureRoot makeRoot(const std::filesystem::path& parent, const std::string& name)
{
    FixtureRoot root{ parent / name, {} };
    std::filesystem::create_directories(root.directory);
    writeTextFile(root.directory / "root.usda", kPayload);
    root.address = ovstorage::usd_resolver::test_support::fileUrl(root.directory / "root.usda");
    return root;
}

// A single `file` layer with one connection per fixture root.
ovstorage_cxx17::Stack buildFileLayer(
    ovstorage_cxx17::Registry& registry,
    const std::vector<FixtureRoot>& roots,
    std::string& outMessage)
{
    ovstorage_cxx17::StackBuilder builder;
    builder.add_layer(registry, "files", "file");
    for (const auto& root : roots)
    {
        const std::string rootUrl =
            ovstorage::usd_resolver::test_support::fileRootUrl(root.directory);
        builder.add_connection("files", ovstorage_cxx17::ConnectionRequest("file").config("root", rootUrl));
    }
    builder.set_root("files");
    auto built = builder.build();
    if (!built)
    {
        outMessage = "build failed: " + built.status().to_string();
        return {};
    }
    return std::move(built).value();
}

// Build the file stack, then wrap it so each root reports the paired
// strategy (`std::nullopt` keeps the backend's own answer). Override keys
// are the root URLs the unwrapped stack itself reports for each address.
std::unique_ptr<StorageBridge> buildBridge(
    const std::string& label,
    const std::vector<std::pair<FixtureRoot, std::optional<OvStoragePlugin_RangeReadStrategy>>>& roots)
{
    std::vector<FixtureRoot> fixtureRoots;
    for (const auto& entry : roots)
    {
        fixtureRoots.push_back(entry.first);
    }

    std::string message;
    auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
    require(registry.valid(), "host registry creates: " + message);
    auto layer = buildFileLayer(registry, fixtureRoots, message);
    require(layer.valid(), label + ": file stack builds: " + message);
    if (!layer.valid())
    {
        return nullptr;
    }

    std::vector<RangeStrategyOverride> overrides;
    for (const auto& [root, strategy] : roots)
    {
        if (!strategy.has_value())
        {
            continue;
        }
        auto routed = layer.root_info_for(root.address);
        require(static_cast<bool>(routed), label + ": unwrapped stack routes " + root.address);
        if (!routed)
        {
            return nullptr;
        }
        overrides.push_back({ routed.value().root(), *strategy });
    }

    auto wrapped = ovstorage::usd_resolver::test_support::wrapWithRangeStrategies(
        layer, std::move(overrides), message);
    require(wrapped.valid(), label + ": range-strategy wrapper imports: " + message);
    if (!wrapped.valid())
    {
        return nullptr;
    }

    ovstorage::usd_resolver::OvStorageBridgeOptions options;
    options.layerHandle = std::move(wrapped);
    ovstorage::usd_resolver::StorageStatus status;
    auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options), status);
    require(bridge != nullptr && status.ok(), label + ": bridge initializes: " + status.message);
    return status.ok() ? std::move(bridge) : nullptr;
}

void requireRangeMetadata(
    const std::optional<StorageObjectMetadata>& metadata,
    StorageRangeReadMode expected,
    const std::string& label)
{
    require(metadata.has_value(), label + ": result carries metadata");
    if (!metadata.has_value())
    {
        return;
    }
    require(metadata->rangeReadMode == expected,
        label + ": rangeReadMode is " + std::string(ovstorage::usd_resolver::toString(expected)) + ", got "
            + std::string(ovstorage::usd_resolver::toString(metadata->rangeReadMode)));
    require(metadata->supportsRangeRead == (expected != StorageRangeReadMode::Unavailable),
        label + ": supportsRangeRead matches rangeReadMode");
}

// The route's mode is reported on stat, whole-object read and materialize
// results alike; a successful whole-object read does not imply range support.
void requireRouteReports(StorageBridge& bridge, const std::string& address, StorageRangeReadMode expected,
    const std::string& label)
{
    require(bridge.rangeReadModeForRoute(address) == expected,
        label + ": route reports " + std::string(ovstorage::usd_resolver::toString(expected)) + ", got "
            + std::string(ovstorage::usd_resolver::toString(bridge.rangeReadModeForRoute(address))));

    const auto stated = bridge.stat(address);
    require(stated.status.ok(), label + ": stat succeeds: " + stated.status.message);
    requireRangeMetadata(stated.metadata, expected, label + ": stat");

    const auto whole = bridge.read(StorageReadRequest::all(address));
    require(whole.status.ok() && std::string(whole.bytes.begin(), whole.bytes.end()) == kPayload,
        label + ": whole-object read returns the payload: " + whole.status.message);
    requireRangeMetadata(whole.metadata, expected, label + ": whole-object read");

    const auto materialized = bridge.materialize(address);
    require(materialized.status.ok() && materialized.lease != nullptr,
        label + ": materialize succeeds: " + materialized.status.message);
    requireRangeMetadata(materialized.metadata, expected, label + ": materialize");
}

void testHeterogeneousStackReportsEachRoutesOwnRangeMode(const std::filesystem::path& base)
{
    const std::string label = "heterogeneous";
    const auto native = makeRoot(base, "native");
    const auto materializeOnly = makeRoot(base, "materialize-only");
    const auto cachedReadThrough = makeRoot(base, "cached-read-through");
    const auto unsupported = makeRoot(base, "unsupported");

    auto bridge = buildBridge(label, {
        { native, std::nullopt },
        { materializeOnly, OvStoragePlugin_RangeReadStrategy_MaterializeOnly },
        { cachedReadThrough, OvStoragePlugin_RangeReadStrategy_CachedReadThrough },
        { unsupported, OvStoragePlugin_RangeReadStrategy_Unsupported },
    });
    if (!bridge)
    {
        return;
    }

    require(bridge->capabilities().canReadRange,
        label + ": stack advertises range reads because some root serves them");

    requireRouteReports(*bridge, native.address, StorageRangeReadMode::Native, label + " native root");
    requireRouteReports(*bridge, materializeOnly.address, StorageRangeReadMode::Synthesized,
        label + " materialize-only root");
    requireRouteReports(*bridge, cachedReadThrough.address, StorageRangeReadMode::Synthesized,
        label + " cached-read-through root");
    requireRouteReports(*bridge, unsupported.address, StorageRangeReadMode::Unavailable,
        label + " unsupported root (aggregate range support does not reach this route)");

    const auto nativeWindow = bridge->read(StorageReadRequest::range(native.address, 1, 4));
    require(nativeWindow.status.ok()
            && std::string(nativeWindow.bytes.begin(), nativeWindow.bytes.end()) == kPayload.substr(1, 4),
        label + ": native root range read returns the window");
    requireRangeMetadata(nativeWindow.metadata, StorageRangeReadMode::Native, label + ": native root range read");

    const auto synthesizedWindow = bridge->read(StorageReadRequest::range(materializeOnly.address, 1, 4));
    require(synthesizedWindow.status.ok()
            && std::string(synthesizedWindow.bytes.begin(), synthesizedWindow.bytes.end()) == kPayload.substr(1, 4),
        label + ": materialize-only root range read returns the window");
    requireRangeMetadata(synthesizedWindow.metadata, StorageRangeReadMode::Synthesized,
        label + ": materialize-only root range read");

    const auto refusedWindow = bridge->read(StorageReadRequest::range(unsupported.address, 1, 4));
    require(refusedWindow.status.code == ovstorage::usd_resolver::StorageErrorCode::Unsupported && refusedWindow.bytes.empty(),
        label + ": unsupported root refuses a range read instead of serving it");

    const std::string outside =
        ovstorage::usd_resolver::test_support::fileUrl(base / "outside-every-root" / "root.usda");
    require(bridge->rangeReadModeForRoute(outside) == StorageRangeReadMode::Unavailable,
        label + ": identifier outside every root has no range-read route");
}

void testStackWhoseRootsAllRefuseRangesStillReadsButNeverClaimsRanges(const std::filesystem::path& base)
{
    const std::string label = "all-unsupported";
    const auto first = makeRoot(base, "first");
    const auto second = makeRoot(base, "second");

    auto bridge = buildBridge(label, {
        { first, OvStoragePlugin_RangeReadStrategy_Unsupported },
        { second, OvStoragePlugin_RangeReadStrategy_Unsupported },
    });
    if (!bridge)
    {
        return;
    }

    const auto caps = bridge->capabilities();
    require(caps.canStat, label + ": nonempty stack advertises canStat");
    require(caps.canRead, label + ": nonempty stack advertises canRead");
    require(!caps.canReadRange,
        label + ": stack does not advertise range reads merely because it has roots");

    requireRouteReports(*bridge, first.address, StorageRangeReadMode::Unavailable, label + " first root");
    requireRouteReports(*bridge, second.address, StorageRangeReadMode::Unavailable, label + " second root");
}

void testStackWhoseRootsAllMaterializeReportsSynthesizedRanges(const std::filesystem::path& base)
{
    const std::string label = "all-materialize-only";
    const auto first = makeRoot(base, "first");
    const auto second = makeRoot(base, "second");

    auto bridge = buildBridge(label, {
        { first, OvStoragePlugin_RangeReadStrategy_MaterializeOnly },
        { second, OvStoragePlugin_RangeReadStrategy_MaterializeOnly },
    });
    if (!bridge)
    {
        return;
    }

    require(bridge->capabilities().canReadRange, label + ": stack advertises synthesized range reads");
    requireRouteReports(*bridge, first.address, StorageRangeReadMode::Synthesized, label + " first root");
    requireRouteReports(*bridge, second.address, StorageRangeReadMode::Synthesized, label + " second root");
}

} // namespace

int main()
{
    const auto base = std::filesystem::temp_directory_path()
        / ("ovstorage-usd-resolver-range-read-strategy-smoke-"
           + std::to_string(ovstorage::usd_resolver::test_support::processId()));
    std::filesystem::remove_all(base);

    testHeterogeneousStackReportsEachRoutesOwnRangeMode(base / "heterogeneous");
    testStackWhoseRootsAllRefuseRangesStillReadsButNeverClaimsRanges(base / "all-unsupported");
    testStackWhoseRootsAllMaterializeReportsSynthesizedRanges(base / "all-materialize-only");

    std::filesystem::remove_all(base);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " range-read strategy smoke failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "range-read strategy smoke passed\n";
    return EXIT_SUCCESS;
}
