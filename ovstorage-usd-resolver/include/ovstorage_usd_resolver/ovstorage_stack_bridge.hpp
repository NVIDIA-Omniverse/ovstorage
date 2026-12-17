// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// ovstorage stack bridge — one concrete implementation of the
// `StorageBridge` contract, backed by an ovstorage_cxx17::Stack.
// See storage_bridge.hpp for the contract this satisfies, and
// docs/architecture.md § "ovstorage Boundary" for the layering rationale.
//
// Bridge options for the ovstorage-backed resolver:
//   - `layerHandle`: callers hand the bridge a pre-built
//     `ovstorage_cxx17::Stack`. The bridge adopts it verbatim and
//     derives capabilities / write routing from the built Stack's
//     address roots — it does not re-compose the stack itself.
//   - `configPath` / `loadDefaultConfig`: path to an ovstorage stack
//     configuration file. Loaded via ovstorage's
//     `StackConfig::from_toml_*` / `Stack::build` path; the
//     resolver does not re-implement stack composition on this side
//     of the boundary.
//   - `pluginDirectory`: optional trusted directory containing
//     native provider libraries (`libovstorage_plugin_*.so` on Linux,
//     `ovstorage_plugin_*.dll` on Windows, `.dylib` on macOS). The bridge loads
//     every matching library into the Registry used by StackConfig and
//     pins those plugins for the Stack lifetime. StackConfig
//     deliberately does not discover plugins itself.
//
// Bridge composition is ovstorage's responsibility: this header does
// not expose per-backend option fields. Programmatic callers either
// hand the bridge a fully composed `Stack` or select ovstorage's
// declarative StackConfig path plus an optional generic plugin source.

#pragma once

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/export.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"

// `OvStorageBridgeOptions::layerHandle` carries an owned
// `ovstorage_cxx17::Stack` handed in by a host that has already composed
// its own ovstorage stack. `Stack` is move-only in ovstorage's
// C++ wrapper, so this header must see its full definition when the
// ovstorage bridge library is being built or consumed. Every TU
// that links against `ovstorage::usd_resolver_ovstorage_bridge` gets the
// `OVS_USD_RESOLVER_HAS_OVSTORAGE_BRIDGE=1` define and the
// `OVS_OVSTORAGE_INCLUDE_DIR` on its include path via CMakeLists. The
// no-SDK CLI translation unit deliberately includes this header without
// linking the bridge library, so the include is guarded to preserve the
// "header is safe to include without the SDK" property documented in
// tools/ovstorage_usd_resolver_cli.cpp. A no-SDK caller sees the
// `layerHandle` field disappear from the struct — the same build already
// lacks `createOvStorageBridge`, so nobody could construct a bridge in
// that configuration anyway.
#ifdef OVS_USD_RESOLVER_HAS_OVSTORAGE_BRIDGE
#include "ovstorage_cxx17.hpp"
#endif

#include <filesystem>
#include <memory>
#include <optional>

namespace ovstorage::usd_resolver
{

struct OVS_USD_RESOLVER_TYPE_HIDDEN OvStorageBridgeOptions
{
    // Path to an ovstorage stack configuration file. Loaded via
    // ovstorage's `StackConfig::from_toml_*` / `Stack::build`
    // path; the resolver does not re-implement stack composition on
    // this side of the boundary. Setting `loadDefaultConfig` selects
    // ovstorage's documented default-path search instead of an
    // explicit path. Setting both is invalid.
    std::optional<std::filesystem::path> configPath;
    bool loadDefaultConfig = false;

    // Optional trusted provider-plugin directory used only by the
    // StackConfig construction path. Every regular file matching
    // the native provider naming convention is loaded, registered, and pinned for
    // the resulting Stack lifetime. The bridge does not infer
    // provider kinds or schemes from the TOML. Callers that need an
    // exact plugin allowlist should compose a Registry/Stack
    // themselves and use `layerHandle` instead.
    std::optional<std::filesystem::path> pluginDirectory;

#ifdef OVS_USD_RESOLVER_HAS_OVSTORAGE_BRIDGE
    // Host-provided `ovstorage_cxx17::Stack`, adopted by move at construction.
    // Hosts obtain a Stack from ovstorage_cxx17::StackBuilder::build(),
    // Stack::build(config, registry), Stack::adopt, or Stack::retain.
    // Stack is move-only (copy construction and assignment are deleted;
    // move construction is noexcept). The optional distinguishes an explicitly
    // provided Stack from an omitted programmatic construction path.
    // `std::optional<move-only>` is itself non-copyable, so the
    // struct as a whole is non-copyable **unconditionally** on
    // SDK-on builds (i.e. whenever this field exists) — engaged or
    // not. Call sites that used to copy `OvStorageBridgeOptions`
    // must `std::move` it into `createOvStorageBridge` /
    // `ovStorageBridgeFactory`.
    //
    // An engaged Stack with !valid() is rejected with InvalidArgument:
    // an optional<Stack> can be engaged while the underlying Stack is invalid
    // (default-constructed via `.emplace()`, moved-from, or reused
    // after `ovStorageBridgeFactory` already consumed it).
    // `ovStorageBridgeFactory` is explicitly single-shot — a second
    // invocation returns an `UnavailableStorageBridge`.
    std::optional<ovstorage_cxx17::Stack> layerHandle;
#endif
};

std::unique_ptr<StorageBridge> createOvStorageBridge(OvStorageBridgeOptions options);
// Checked construction for language bindings and hosts that need eager setup
// diagnostics without probing an arbitrary object. Existing construction
// behavior is unchanged; the status describes only configuration/build.
std::unique_ptr<StorageBridge> createOvStorageBridge(
    OvStorageBridgeOptions options, StorageStatus& initializationStatus);
StorageBridgeFactory ovStorageBridgeFactory(OvStorageBridgeOptions options);

} // namespace ovstorage::usd_resolver
