// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// ovstorage-authoritative routing and advisory root discovery. This smoke
// exercises:
//
//   `canWriteRoute` queries the live ovstorage route, not a cached raw-prefix
//     table. A bridge whose
//     only address root advertises `supports_write=false` returns
//     `false` for `canWriteRoute` regardless of the identifier's
//     scheme.
//
//   `capabilities()` any-reduction. With at least one write-capable
//     root, `canWrite`, `canWriteIfMatch`, and `canWriteNoOverwrite`
//     are all `true`. With only read-only roots, all three are
//     `false`.
//
//   Canonical route parity. A percent-encoded dot-segment spelling that direct
//     `LayerHandle` access accepts is also accepted by stat/read/materialize
//     through the resolver bridge.
//
//   Empty `list_address_roots()` keeps aggregate capabilities all-false but
//     does not trigger a resolver-owned operational error.
//
//   Range-read reporting comes from each root's `range_read_strategy`. A
//     file root is native for `capabilities()`, `rangeReadModeForRoute`, and
//     stat/read/range/materialize metadata; two file roots each route to
//     their own native strategy; unrouted identifiers and empty discovery
//     report `Unavailable`. With the HTTP plugin, a 206 range read through
//     the loopback server reports native metadata.
//
//   Non-regression: no scheme branch, `layer_kind` check, `unroutedGuard`,
//     or `findLongestPrefixRoot` remains in the concrete bridge.
//
//   Route ownership: `routesIdentifier` is true exactly when ovstorage's
//     live route (`root_info_for`) claims the identifier.
//
//   Composite-plugin `owning_target` plumbing. This test has no composite
//     fixture, so it exercises the
//     `resolveOwningTargetForIdentifier` helper against a real (file)
//     root — the shape of the answer (`nullopt` for a non-composite
//     route; authoritative lookup for `identifier`) — and asserts
//     the identifier→root routing shape composite dispatch will rely
//     on. A dedicated composite fixture smoke lives separately.
//
// The smoke is SDK-on only. It calls `ovstorage_cxx17::StackBuilder` directly to
// build test-only Stacks the same way `host_layer_handle_smoke`
// does — the two smokes share the "host builds its own Stack" shape.

#include "../support/platform.hpp"

#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "support/host_stack_builder.hpp"
#include "support/local_http_server.hpp"

#include "ovstorage_cxx17.hpp"

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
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

void writeTextFile(const std::filesystem::path& path, const std::string& text)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
}

// Build a Stack whose only root is a `file://` connection under
// `fileRoot`. Mirrors the shape used by `host_layer_handle_smoke` — the
// "host builds its own Stack" scenario.
ovstorage_cxx17::Stack buildFileLayer(
    ovstorage_cxx17::Registry& registry,
    const std::filesystem::path& fileRoot,
    std::string& outMessage)
{
    ovstorage_cxx17::StackBuilder builder;
    builder.add_layer(registry, "files", "file");
    const std::string rootUrl =
        ovstorage::usd_resolver::test_support::fileRootUrl(fileRoot);
    builder.add_connection("files", ovstorage_cxx17::ConnectionRequest("file").config("root", rootUrl));
    builder.set_root("files");
    auto built = builder.build();
    if (!built)
    {
        outMessage = "build failed: " + built.status().to_string();
        return {};
    }
    return std::move(built).value();
}

// Build a Stack whose single `file` layer has one connection per
// directory in `fileRoots`, so `list_address_roots()` reports one root each.
ovstorage_cxx17::Stack buildMultiRootFileLayer(
    ovstorage_cxx17::Registry& registry,
    const std::vector<std::filesystem::path>& fileRoots,
    std::string& outMessage)
{
    ovstorage_cxx17::StackBuilder builder;
    builder.add_layer(registry, "files", "file");
    for (const auto& fileRoot : fileRoots)
    {
        const std::string rootUrl =
            ovstorage::usd_resolver::test_support::fileRootUrl(fileRoot);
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

// Per-result range metadata must name the expected mode and keep
// `supportsRangeRead` consistent with it.
void requireRangeMetadata(
    const std::optional<ovstorage::usd_resolver::StorageObjectMetadata>& metadata,
    ovstorage::usd_resolver::StorageRangeReadMode expected,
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
    require(metadata->supportsRangeRead
            == (expected != ovstorage::usd_resolver::StorageRangeReadMode::Unavailable),
        label + ": supportsRangeRead matches rangeReadMode");
}

// Build a Stack that has an HTTP layer only. The shipped
// HTTP plugin advertises `Capabilities::empty()`
// (ovstorage-plugin-http/src/lib.rs), so its address roots have
// `supports_write=false` — a read-only route by construction. Requires
// the plugin dir so we can load libovstorage_plugin_http.so.
ovstorage_cxx17::Stack buildHttpLayer(
    ovstorage_cxx17::Registry& registry,
    const std::filesystem::path& pluginDir,
    std::string& outMessage,
    std::string rootUrl = "http://127.0.0.1/read-only-fixture/")
{
    const auto path = (pluginDir / ovstorage::usd_resolver::test_support::providerLibraryName("http")).string();
    const auto loaded = registry.load_plugin(path);
    if (!loaded.ok())
    {
        outMessage = "plugin load(http) failed: " + loaded.to_string();
        return {};
    }

    ovstorage_cxx17::StackBuilder builder;
    builder.add_layer(registry, "web", "http")
        .add_connection("web", ovstorage_cxx17::ConnectionRequest("http").config("root_url", rootUrl))
        .set_root("web");
    auto built = builder.build();
    if (!built)
    {
        outMessage = "build failed: " + built.status().to_string();
        return {};
    }
    return std::move(built).value();
}

// Build a Stack that has a valid "file" layer registration but zero
// `add_connection` calls. On POSIX such a layer publishes no address roots,
// so it is the empty-address-roots fixture below. On Windows ovstorage's file
// backend serves the whole local filesystem from a connection-less layer
// (one synthetic `file:///` root; plugin-file.md, "Serving the whole
// filesystem"), and the smoke checks that contract instead.
ovstorage_cxx17::Stack buildEmptyRootsLayer(
    ovstorage_cxx17::Registry& registry,
    std::string& outMessage)
{
    ovstorage_cxx17::StackBuilder builder;
    builder.add_layer(registry, "files", "file");
    builder.set_root("files");
    auto built = builder.build();
    if (!built)
    {
        outMessage = "build failed: " + built.status().to_string();
        return {};
    }
    return std::move(built).value();
}

// Routing-duplication guard. A regression that reintroduces a scheme branch,
// provider-kind (`layer_kind`) check, raw-prefix matcher, or operational root
// guard trips without touching CI.
// Falls back
// to "not found on disk → skip" if the smoke happens to run from an
// install tree without the source (e.g. binary-only rerun).
bool runRoutingDuplicationGate()
{
    // The test binary lives in the build directory; we resolve the
    // source path via the CMake-provided source-directory env variable
    // the smoke's ctest entry sets. If it isn't set (running the binary
    // by hand from an installed location), skip loudly.
    const char* srcDirEnv = std::getenv("OVS_RESOLVER_SOURCE_DIR");
    if (srcDirEnv == nullptr || srcDirEnv[0] == '\0')
    {
        std::cerr << "scheme-grep guard: OVS_RESOLVER_SOURCE_DIR not set; "
                     "skipping scheme-grep check (this is only informational)\n";
        return true;
    }
    const std::filesystem::path bridgeSrc =
        std::filesystem::path(srcDirEnv) / "src" / "ovstorage_stack_bridge.cpp";
    std::ifstream stream(bridgeSrc);
    if (!stream)
    {
        std::cerr << "scheme-grep guard: cannot open " << bridgeSrc.string()
                  << " for scheme-grep check; skipping\n";
        return true;
    }
    std::ostringstream contents;
    contents << stream.rdbuf();
    const std::string text = contents.str();
    return text.find("scheme ==") == std::string::npos &&
        text.find("layer_kind") == std::string::npos &&
        text.find("unroutedGuard") == std::string::npos &&
        text.find("findLongestPrefixRoot") == std::string::npos;
}

} // namespace

int main(int argc, char** argv)
{
    // Optional plugin directory argument enables the HTTP read-only
    // fixture. Without it we skip the HTTP-based fixture and rely on
    // the file-based fixtures alone; every check that does not need
    // HTTP still runs.
    std::optional<std::filesystem::path> pluginDir;
    if (argc >= 2 && argv[1] != nullptr && argv[1][0] != '\0')
    {
        pluginDir = std::filesystem::path(argv[1]);
    }

    const auto root = std::filesystem::temp_directory_path()
        / "ovstorage-usd-resolver-address-root-discovery-smoke";
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);

    const auto payloadPath = root / "root.usda";
    const std::string payload = "#usda 1.0\n# address-root discovery smoke\n";
    writeTextFile(payloadPath, payload);
    const std::string fileAddress =
        ovstorage::usd_resolver::test_support::fileUrl(payloadPath);

    // -------- Scheme-grep guard (static) --------
    // Run first so a regression trips before any dynamic setup.
    require(runRoutingDuplicationGate(),
        "routing duplication guard: scheme branches, layer_kind checks, and raw-prefix guards are "
        "absent from src/ovstorage_stack_bridge.cpp");

    // -------- Canonical route parity --------
    // The published root does not byte-prefix the encoded spelling below, but
    // ovstorage canonicalizes the dot segment and routes it to /b/root.usda.
    if (pluginDir.has_value())
    {
        using ovstorage::usd_resolver::test_support::LocalHttpServer;
        LocalHttpServer server(LocalHttpServer::ExtraObjects{
            { "/b/root.usda", payload }
        });
        require(server.ok(), "canonical-route: loopback HTTP server starts: " + server.error());
        if (server.ok())
        {
            const std::string authority =
                "http://127.0.0.1:" + std::to_string(server.port());
            const std::string rootUrl = authority + "/b/";
            const std::string encodedAddress =
                authority + "/a/%2e%2e/b/root.usda";

            std::string message;
            auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
            require(registry.valid(), "host registry creates: " + message);
            auto handle = buildHttpLayer(
                registry, *pluginDir, message, rootUrl);
            require(handle.valid(),
                "canonical-route: HTTP stack builds: " + message);
            if (handle.valid())
            {
                ovstorage_cxx17::StatOptions statOptions;
                statOptions.fields = ovstorage_cxx17::InfoFields::size |
                    ovstorage_cxx17::InfoFields::etag | ovstorage_cxx17::InfoFields::mtime;
                const auto direct = handle.stat(encodedAddress, statOptions);
                require(static_cast<bool>(direct),
                    "canonical-route: direct LayerHandle stat accepts encoded spelling");

                ovstorage::usd_resolver::OvStorageBridgeOptions options;
                options.layerHandle = std::move(handle);
                auto bridge = ovstorage::usd_resolver::createOvStorageBridge(
                    std::move(options));
                require(static_cast<bool>(bridge),
                    "canonical-route: resolver bridge is constructed");
                if (bridge)
                {
                    const auto stated = bridge->stat(encodedAddress);
                    require(stated.status.ok(),
                        "canonical-route: bridge stat has direct-route parity");

                    const auto read = bridge->read(
                        ovstorage::usd_resolver::StorageReadRequest::all(
                            encodedAddress));
                    require(read.status.ok() &&
                            std::string(read.bytes.begin(), read.bytes.end()) == payload,
                        "canonical-route: bridge read has direct-route parity");

                    const auto materialized = bridge->materialize(encodedAddress);
                    require(materialized.status.ok() &&
                            materialized.lease != nullptr &&
                            !materialized.localPath.empty(),
                        "canonical-route: bridge materialize has direct-route parity");
                    require(!bridge->canWriteRoute(encodedAddress),
                        "canonical-route: routed HTTP destination remains read-only");
                }
                require(server.extraRequestCount("/b/root.usda") > 0,
                    "canonical-route: canonical object path reached the server");
            }
        }
    }

    // -------- HTTP root serves native range reads --------
    // The HTTP plugin reports a native range-read strategy; a window read
    // reaches the loopback server as a Range request and returns exactly the
    // requested bytes with native metadata.
    if (pluginDir.has_value())
    {
        using ovstorage::usd_resolver::test_support::LocalHttpServer;
        LocalHttpServer server(LocalHttpServer::ExtraObjects{
            { "/range/root.usda", payload }
        });
        require(server.ok(), "http-range: loopback HTTP server starts: " + server.error());
        if (server.ok())
        {
            const std::string rootUrl =
                "http://127.0.0.1:" + std::to_string(server.port()) + "/range/";
            const std::string httpAddress = rootUrl + "root.usda";

            std::string message;
            auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
            require(registry.valid(), "host registry creates: " + message);
            auto handle = buildHttpLayer(registry, *pluginDir, message, rootUrl);
            require(handle.valid(), "http-range: HTTP stack builds: " + message);
            if (handle.valid())
            {
                ovstorage::usd_resolver::OvStorageBridgeOptions options;
                options.layerHandle = std::move(handle);
                auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
                require(static_cast<bool>(bridge), "http-range: bridge constructed");
                if (bridge)
                {
                    require(bridge->capabilities().canReadRange,
                        "http-range: HTTP-only bridge advertises canReadRange");
                    require(bridge->rangeReadModeForRoute(httpAddress)
                            == ovstorage::usd_resolver::StorageRangeReadMode::Native,
                        "http-range: HTTP route reports native range reads");

                    const auto window = bridge->read(
                        ovstorage::usd_resolver::StorageReadRequest::range(httpAddress, 1, 4));
                    require(window.status.ok(),
                        "http-range: range read succeeds: " + window.status.message);
                    require(std::string(window.bytes.begin(), window.bytes.end()) == payload.substr(1, 4),
                        "http-range: range read returns exactly the requested window");
                    requireRangeMetadata(window.metadata,
                        ovstorage::usd_resolver::StorageRangeReadMode::Native, "http-range: range read");
                }
                require(server.extraRequestCount("/range/root.usda") > 0,
                    "http-range: range read reached the server");
            }
        }
    }
    else
    {
        std::cerr << "http-range: plugin dir not provided; skipping HTTP native range-read fixture\n";
    }

    // -------- canWriteRoute reads capability, not scheme --------
    // Fixture: a bridge with a single HTTP root. The shipped HTTP plugin
    // advertises `supports_write=false`; the bridge must report
    // `canWriteRoute(http://...) == false` regardless of the historically
    // scheme-inferred hint.
    if (pluginDir.has_value())
    {
        std::string message;
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
        require(registry.valid(), "host registry creates: " + message);
        auto handle = buildHttpLayer(registry, *pluginDir, message);
        require(handle.valid(),
            "canWriteRoute-from-capability: HTTP-only host stack builds: " + message);
        if (handle.valid())
        {
            ovstorage::usd_resolver::OvStorageBridgeOptions options;
            options.layerHandle = std::move(handle);
            auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
            require(static_cast<bool>(bridge), "canWriteRoute-from-capability: bridge constructed");
            if (bridge)
            {
                // Use an address under the configured root so ovstorage's
                // route query reaches the HTTP root and reads its
                // `supports_write` bit.
                const std::string routed =
                    "http://127.0.0.1/read-only-fixture/thing";
                require(!bridge->canWriteRoute(routed),
                    "canWriteRoute-from-capability: canWriteRoute reads Capabilities::supports_write, "
                    "not scheme — HTTP root advertises supports_write=false");
                require(!bridge->canWriteNoOverwriteRoute(routed),
                    "canWriteRoute-from-capability: canWriteNoOverwriteRoute reads "
                    "Capabilities::supports_no_overwrite_write — HTTP root advertises none");
            }
        }
    }
    else
    {
        std::cerr << "canWriteRoute-from-capability: plugin dir not provided; "
                     "skipping HTTP-only fixture (still covered by the "
                     "any-reduction read-only case below)\n";
    }

    // -------- Capabilities any-reduction --------
    // Case (a): a single file root (write-capable) → all three write bits
    // are true.
    {
        std::string message;
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
        require(registry.valid(), "host registry creates: " + message);
        auto handle = buildFileLayer(registry, root, message);
        require(handle.valid(),
            "capabilities any-reduction (write-capable): file host stack builds: " + message);
        if (handle.valid())
        {
            ovstorage::usd_resolver::OvStorageBridgeOptions options;
            options.layerHandle = std::move(handle);
            auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
            require(static_cast<bool>(bridge),
                "capabilities any-reduction (write-capable): file-only bridge constructed");
            if (bridge)
            {
                const auto caps = bridge->capabilities();
                require(caps.canStat,
                    "capabilities any-reduction (write-capable): file-only bridge advertises canStat");
                require(caps.canRead,
                    "capabilities any-reduction (write-capable): file-only bridge advertises canRead");
                require(caps.canReadRange,
                    "capabilities any-reduction (write-capable): file-only bridge advertises canReadRange");
                require(caps.canMaterialize,
                    "capabilities any-reduction (write-capable): file-only bridge advertises canMaterialize");
                // File backend advertises `supports_write`,
                // `supports_no_overwrite_write`, and
                // `supports_if_match_write` on its root. The
                // any-reduction must light up all three. Asserting
                // each independently catches a regression where the
                // two precondition bits are silently re-derived from
                // `canWrite` — the exact class of bug the
                // address-root any-reduction was written to prevent.
                require(caps.canWrite,
                    "capabilities any-reduction (write-capable): file-only bridge advertises canWrite via any-reduction");
                require(caps.canWriteNoOverwrite,
                    "capabilities any-reduction (write-capable): file-only bridge advertises canWriteNoOverwrite "
                    "(file backend supports_no_overwrite_write)");
                require(caps.canWriteIfMatch,
                    "capabilities any-reduction (write-capable): file-only bridge advertises canWriteIfMatch "
                    "(file backend supports_if_match_write)");
            }
        }
    }

    // -------- File root serves native range reads --------
    // The file backend reports a native `range_read_strategy`. The aggregate,
    // the per-route query, and every per-result metadata block agree, and a
    // successful whole-object read carries the route's mode rather than
    // implying it.
    {
        std::string message;
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
        require(registry.valid(), "host registry creates: " + message);
        auto handle = buildFileLayer(registry, root, message);
        require(handle.valid(), "file-native-range: file host stack builds: " + message);
        if (handle.valid())
        {
            ovstorage::usd_resolver::OvStorageBridgeOptions options;
            options.layerHandle = std::move(handle);
            auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
            require(static_cast<bool>(bridge), "file-native-range: bridge constructed");
            if (bridge)
            {
                using ovstorage::usd_resolver::StorageRangeReadMode;
                using ovstorage::usd_resolver::StorageReadRequest;
                require(bridge->capabilities().canReadRange,
                    "file-native-range: bridge advertises canReadRange from the root's strategy");
                require(bridge->rangeReadModeForRoute(fileAddress) == StorageRangeReadMode::Native,
                    "file-native-range: file route reports native range reads");
                require(bridge->canWriteRoute(fileAddress),
                    "file-native-range: file route advertises supports_write");
                require(bridge->canWriteNoOverwriteRoute(fileAddress),
                    "file-native-range: file route advertises supports_no_overwrite_write, "
                    "so a missing-target Update may close create-only");
                require(bridge->canWriteIfMatchRoute(fileAddress),
                    "file-native-range: file route advertises supports_if_match_write");
                require(bridge->routesIdentifier(fileAddress),
                    "file-native-range: a live route claims an identifier under the file root");

                const auto stated = bridge->stat(fileAddress);
                require(stated.status.ok(), "file-native-range: stat succeeds: " + stated.status.message);
                requireRangeMetadata(stated.metadata, StorageRangeReadMode::Native, "file-native-range: stat");

                const auto whole = bridge->read(StorageReadRequest::all(fileAddress));
                require(whole.status.ok() && std::string(whole.bytes.begin(), whole.bytes.end()) == payload,
                    "file-native-range: whole-object read returns the payload");
                requireRangeMetadata(whole.metadata, StorageRangeReadMode::Native,
                    "file-native-range: whole-object read");

                const auto window = bridge->read(StorageReadRequest::range(fileAddress, 1, 4));
                require(window.status.ok(), "file-native-range: range read succeeds: " + window.status.message);
                require(std::string(window.bytes.begin(), window.bytes.end()) == payload.substr(1, 4),
                    "file-native-range: range read returns exactly the requested window");
                requireRangeMetadata(window.metadata, StorageRangeReadMode::Native, "file-native-range: range read");

                const auto materialized = bridge->materialize(fileAddress);
                require(materialized.status.ok() && materialized.lease != nullptr,
                    "file-native-range: materialize succeeds: " + materialized.status.message);
                requireRangeMetadata(materialized.metadata, StorageRangeReadMode::Native,
                    "file-native-range: materialize");
            }
        }
    }

    // -------- Multiple roots report range reads per route --------
    // One file layer with two connections publishes two address roots. Each
    // identifier routes to its own root's strategy; an identifier outside
    // both roots has no range-read route even though the aggregate is true.
    {
        const auto alphaRoot = root / "alpha";
        const auto betaRoot = root / "beta";
        std::filesystem::create_directories(alphaRoot);
        std::filesystem::create_directories(betaRoot);
        writeTextFile(alphaRoot / "root.usda", payload);
        writeTextFile(betaRoot / "root.usda", payload);
        const std::string alphaAddress =
            ovstorage::usd_resolver::test_support::fileUrl(alphaRoot / "root.usda");
        const std::string betaAddress =
            ovstorage::usd_resolver::test_support::fileUrl(betaRoot / "root.usda");

        std::string message;
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
        require(registry.valid(), "host registry creates: " + message);
        auto handle = buildMultiRootFileLayer(registry, { alphaRoot, betaRoot }, message);
        require(handle.valid(), "multi-root-range: two-root file stack builds: " + message);
        if (handle.valid())
        {
            const auto discovered = handle.list_address_roots();
            require(discovered && discovered.value().size() == 2,
                "multi-root-range: stack publishes two address roots");

            ovstorage::usd_resolver::OvStorageBridgeOptions options;
            options.layerHandle = std::move(handle);
            auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
            require(static_cast<bool>(bridge), "multi-root-range: bridge constructed");
            if (bridge)
            {
                using ovstorage::usd_resolver::StorageRangeReadMode;
                require(bridge->capabilities().canReadRange,
                    "multi-root-range: bridge advertises canReadRange");
                require(bridge->rangeReadModeForRoute(alphaAddress) == StorageRangeReadMode::Native,
                    "multi-root-range: first root's route reports native range reads");
                require(bridge->rangeReadModeForRoute(betaAddress) == StorageRangeReadMode::Native,
                    "multi-root-range: second root's route reports native range reads");
                require(bridge->rangeReadModeForRoute(fileAddress) == StorageRangeReadMode::Unavailable,
                    "multi-root-range: identifier outside both roots has no range-read route");
                require(bridge->routesIdentifier(alphaAddress) && bridge->routesIdentifier(betaAddress),
                    "multi-root-range: each root's live route claims its own identifier");
                require(!bridge->routesIdentifier(fileAddress),
                    "multi-root-range: no live route claims an identifier outside both roots");

                const auto alphaWindow = bridge->read(
                    ovstorage::usd_resolver::StorageReadRequest::range(alphaAddress, 1, 4));
                require(alphaWindow.status.ok()
                        && std::string(alphaWindow.bytes.begin(), alphaWindow.bytes.end()) == payload.substr(1, 4),
                    "multi-root-range: range read through the first root returns the window");
                requireRangeMetadata(alphaWindow.metadata, StorageRangeReadMode::Native,
                    "multi-root-range: first root range read");

                const auto betaStat = bridge->stat(betaAddress);
                require(betaStat.status.ok(), "multi-root-range: stat through the second root succeeds");
                requireRangeMetadata(betaStat.metadata, StorageRangeReadMode::Native,
                    "multi-root-range: second root stat");
            }
        }
    }

    // Case (b): HTTP-only bridge (read-only) → all three write bits false.
    if (pluginDir.has_value())
    {
        std::string message;
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
        require(registry.valid(), "host registry creates: " + message);
        auto handle = buildHttpLayer(registry, *pluginDir, message);
        require(handle.valid(),
            "capabilities any-reduction (read-only): HTTP-only host stack builds: " + message);
        if (handle.valid())
        {
            ovstorage::usd_resolver::OvStorageBridgeOptions options;
            options.layerHandle = std::move(handle);
            auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
            require(static_cast<bool>(bridge),
                "capabilities any-reduction (read-only): HTTP-only bridge constructed");
            if (bridge)
            {
                const auto caps = bridge->capabilities();
                require(!caps.canWrite,
                    "capabilities any-reduction (read-only): HTTP-only bridge does NOT advertise canWrite "
                    "(any-reduction over read-only roots)");
                require(!caps.canWriteNoOverwrite,
                    "capabilities any-reduction (read-only): HTTP-only bridge does NOT advertise canWriteNoOverwrite");
                require(!caps.canWriteIfMatch,
                    "capabilities any-reduction (read-only): HTTP-only bridge does NOT advertise canWriteIfMatch");
            }
        }
    }
    else
    {
        std::cerr << "capabilities any-reduction (read-only): plugin dir not provided; skipping HTTP-only read-only fixture\n";
    }

    // -------- Unrouted identifier delegates to ovstorage --------
    // A bridge whose root covers one `file://` namespace gets a file identifier
    // outside that namespace. The bridge maps ovstorage's authoritative
    // NoRoute result; it does not emit a resolver-owned raw-prefix refusal.
    {
        std::string message;
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
        require(registry.valid(), "host registry creates: " + message);
        auto handle = buildFileLayer(registry, root, message);
        require(handle.valid(),
            "unrouted-identifier: file-only host stack builds: " + message);
        if (handle.valid())
        {
            ovstorage::usd_resolver::OvStorageBridgeOptions options;
            options.layerHandle = std::move(handle);
            auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
            require(static_cast<bool>(bridge),
                "unrouted-identifier: bridge constructed");
            if (bridge)
            {
                // A valid native file URL outside the configured root. A
                // Unix-only file:///path URL is invalid on Windows and would
                // test normalization rather than the intended NoRoute result.
                const std::string unrouted = ovstorage::usd_resolver::test_support::fileUrl(
                    root.parent_path() / "ovstorage-usd-resolver-unrouted" / "root.usda");
                require(!bridge->canWriteRoute(unrouted),
                    "unrouted-identifier: canWriteRoute on unrouted identifier is false");
                require(!bridge->canWriteNoOverwriteRoute(unrouted),
                    "unrouted-identifier: canWriteNoOverwriteRoute on unrouted identifier is false");
                require(!bridge->routesIdentifier(unrouted),
                    "unrouted-identifier: no live route claims the unrouted identifier");
                require(bridge->rangeReadModeForRoute(unrouted)
                        == ovstorage::usd_resolver::StorageRangeReadMode::Unavailable,
                    "unrouted-identifier: unrouted identifier has no range-read route");

                const auto statResult = bridge->stat(unrouted);
                require(statResult.status.code
                        == ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "unrouted-identifier: stat maps ovstorage NoRoute to Unsupported");
                require(statResult.status.message
                        == "no configured file root matches address",
                    "unrouted-identifier: stat preserves ovstorage's routing message, got: "
                        + statResult.status.message);

                const auto readResult = bridge->read(
                    ovstorage::usd_resolver::StorageReadRequest::all(unrouted));
                require(readResult.status.code
                        == ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "unrouted-identifier: read maps ovstorage NoRoute to Unsupported");
                require(readResult.status.message
                        == "no configured file root matches address",
                    "unrouted-identifier: read preserves ovstorage's routing message, got: "
                        + readResult.status.message);

                const auto matResult = bridge->materialize(unrouted);
                require(matResult.status.code
                        == ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "unrouted-identifier: materialize maps ovstorage NoRoute to Unsupported");
                require(matResult.status.message
                        == "no configured file root matches address",
                    "unrouted-identifier: materialize preserves ovstorage's routing message, got: "
                        + matResult.status.message);
            }
        }
    }

    // -------- Empty address-root discovery --------
    {
#if defined(_WIN32)
        constexpr bool connectionLessFileLayerServesFilesystem = true;
#else
        constexpr bool connectionLessFileLayerServesFilesystem = false;
#endif
        std::string message;
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
        require(registry.valid(), "host registry creates: " + message);
        auto handle = buildEmptyRootsLayer(registry, message);
        require(handle.valid(),
            "empty-roots: host stack builds: " + message);
        if (handle.valid())
        {
            ovstorage::usd_resolver::OvStorageBridgeOptions options;
            options.layerHandle = std::move(handle);
            auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
            require(static_cast<bool>(bridge),
                "empty-roots: bridge constructed");
            if (bridge && !connectionLessFileLayerServesFilesystem)
            {
                const auto caps = bridge->capabilities();
                require(!caps.canStat,
                    "empty-roots: bridge does not advertise canStat");
                require(!caps.canRead,
                    "empty-roots: bridge does not advertise canRead");
                require(!caps.canReadRange,
                    "empty-roots: bridge does not advertise canReadRange");
                require(!caps.canMaterialize,
                    "empty-roots: bridge does not advertise canMaterialize");
                require(!caps.canWrite,
                    "empty-roots: bridge does not advertise canWrite");
                require(!caps.canWriteNoOverwrite,
                    "empty-roots: bridge does not advertise canWriteNoOverwrite");
                require(!caps.canWriteIfMatch,
                    "empty-roots: bridge does not advertise canWriteIfMatch");

                require(!bridge->canWriteRoute(fileAddress),
                    "empty-roots: canWriteRoute is false on empty-roots bridge");
                require(!bridge->canWriteNoOverwriteRoute(fileAddress),
                    "empty-roots: canWriteNoOverwriteRoute is false on empty-roots bridge");
                require(bridge->rangeReadModeForRoute(fileAddress)
                        == ovstorage::usd_resolver::StorageRangeReadMode::Unavailable,
                    "empty-roots: no range-read route on empty-roots bridge");

                const auto statResult = bridge->stat(fileAddress);
                require(statResult.status.code
                        == ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "empty-roots: stat reports Unsupported");
                require(statResult.status.message != "bridge has no address roots",
                    "empty-roots: stat is delegated to ovstorage");

                const auto readResult = bridge->read(
                    ovstorage::usd_resolver::StorageReadRequest::all(fileAddress));
                require(readResult.status.code
                        == ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "empty-roots: read reports Unsupported");
                require(readResult.status.message != "bridge has no address roots",
                    "empty-roots: read is delegated to ovstorage");

                const auto matResult = bridge->materialize(fileAddress);
                require(matResult.status.code
                        == ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "empty-roots: materialize reports Unsupported");
                require(matResult.status.message != "bridge has no address roots",
                    "empty-roots: materialize is delegated to ovstorage");
            }
            if (bridge && connectionLessFileLayerServesFilesystem)
            {
                // The synthetic `file:///` root routes every drive path, so
                // the bridge derives full file capabilities from it and the
                // payload is served through ovstorage.
                const auto caps = bridge->capabilities();
                require(caps.canStat && caps.canRead && caps.canReadRange && caps.canMaterialize,
                    "connection-less file layer (Windows): bridge advertises read capabilities");
                require(caps.canWrite && caps.canWriteNoOverwrite && caps.canWriteIfMatch,
                    "connection-less file layer (Windows): bridge advertises write capabilities");
                require(bridge->canWriteRoute(fileAddress) && bridge->canWriteNoOverwriteRoute(fileAddress),
                    "connection-less file layer (Windows): the payload address has a write route");
                require(bridge->rangeReadModeForRoute(fileAddress)
                        != ovstorage::usd_resolver::StorageRangeReadMode::Unavailable,
                    "connection-less file layer (Windows): the payload address has a range-read route");
                const auto statResult = bridge->stat(fileAddress);
                require(statResult.status.ok(),
                    "connection-less file layer (Windows): stat succeeds: " + statResult.status.message);
                const auto readResult = bridge->read(
                    ovstorage::usd_resolver::StorageReadRequest::all(fileAddress));
                require(readResult.status.ok(),
                    "connection-less file layer (Windows): read succeeds: " + readResult.status.message);
                const auto matResult = bridge->materialize(fileAddress);
                require(matResult.status.code != ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                    "connection-less file layer (Windows): materialize is routed: " + matResult.status.message);
            }
        }
    }

    // -------- resolveOwningTargetForIdentifier plumbing --------
    // Exercise the routing shape composite dispatch will use.
    //
    // Behavior contract:
    //   1. For an identifier whose scheme matches a real address root,
    //      the helper asks ovstorage for the canonical route and returns the
    //      value of `owning_target` from that root (which may be
    //      `std::nullopt` if the underlying plugin advertises no owning
    //      target, or a `std::string` naming the owning backend).
    //      Whether it's populated or not depends on the plugin: shipped
    //      non-composite backends (`file`, `http`, `s3`) leave it null,
    //      but a plugin that advertises composite ownership fills it in.
    //   2. For an identifier no root claims, the helper returns
    //      `std::nullopt`.
    //
    // Two assertions here:
    //   * Case (a): a routed identifier gets whatever the plugin
    //     surfaces (usually `nullopt` for the shipped file backend, but
    //     we do NOT over-constrain — the helper's contract is "return
    //     what the matched root reports").
    //   * Case (b): an unrouted identifier always gets `nullopt`.
    //
    // This test has no composite-plugin fixture for a non-null owning target.
    // It covers the plumbing and its "unrouted → nullopt" hard guard.
    {
        std::string message;
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(message);
        require(registry.valid(), "host registry creates: " + message);
        auto handle = buildFileLayer(registry, root, message);
        require(handle.valid(),
            "resolveOwningTargetForIdentifier: file host stack builds: " + message);
        if (handle.valid())
        {
            ovstorage::usd_resolver::OvStorageBridgeOptions options;
            options.layerHandle = std::move(handle);
            auto bridge = ovstorage::usd_resolver::createOvStorageBridge(std::move(options));
            require(static_cast<bool>(bridge),
                "resolveOwningTargetForIdentifier: bridge constructed");
            if (bridge)
            {
                // Case (a): routed identifier. The exact value depends on
                // plugin behavior; log it for informational output. The
                // helper's contract is that it returns what the matched
                // root reports — the composite path relies on this
                // pass-through, so the assertion is "no exception, no
                // crash, and the plumbing runs end-to-end."
                const auto ownedFile =
                    bridge->resolveOwningTargetForIdentifier(fileAddress);
                std::cerr << "resolveOwningTargetForIdentifier: file-root owning_target = "
                          << (ownedFile.has_value()
                                  ? ("\"" + *ownedFile + "\"")
                                  : std::string("nullopt"))
                          << " (plumbing pass-through — informational)\n";

                // Case (b): unrouted identifier always yields nullopt.
                // This is the hard guarantee callers depend on.
                const auto ownedNone =
                    bridge->resolveOwningTargetForIdentifier(
                        "http://not-covered.example/foo");
                require(!ownedNone.has_value(),
                    "resolveOwningTargetForIdentifier: unrouted identifier gets no owning_target");
            }
        }
    }

    std::filesystem::remove_all(root);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " address-root discovery smoke failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "address-root discovery smoke passed\n";
    return EXIT_SUCCESS;
}
