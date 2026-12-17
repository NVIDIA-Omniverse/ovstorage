// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Host-owned stack API, storage half.
//
// A host that builds the process's one ovstorage stack hands it to the
// resolver here. The resolver never composes a second stack on these paths:
// there is no configuration input, and `ResolverOptions::storageBridgeFactory`
// is replaced by a bridge over the host's stack.
//
// Resolver packages ship no static libraries. A package consumer that needs
// ovstorage's C runtime compiles ovstorage's C sources into its own binary
// and uses the headers supplied with those sources. The host exports its
// stack with `ovstorage_export_handle` and passes the resulting
// `OvStoragePlugin_LayerHandle` to `createStorageForSharedStack`. The plugin
// library (`ovstorage::usd_resolver_openusd`) exports that entry point and
// imports the handle with its private copy of `ovstorage_import_handle`.
// Both copies must support the same ovstorage plugin ABI version.
//
// ovstorage's Rust runtime can also export a handle. Its Python package's
// `LayerBase.export_handle()` returns the integer address of a heap-allocated
// `{state, vtable}` pair with the exported handle's layout. The host supplies
// the glue to read that pair, pass it here and free the allocation as
// ovstorage documents for `export_handle`. The Python path is untested.
//
// Only a source build linking the static `ovstorage::usd_resolver_host`
// target can call `createStorageForStack`. It borrows an
// `ovstorage_layer_handle_t*` from the same C-runtime copy for the duration
// of the call. Passing that pointer to another copy is undefined behaviour.
//
// On Linux, keep each copy's `ovstorage_*` runtime symbols out of the
// process's global scope so calls bind to the copy that owns the stack.
// Link only one copy into each binary. Use hidden visibility or a version
// script for C sources compiled into a host shared library or an executable
// linked with `--export-dynamic`. Check with `nm -D --defined-only` that
// neither the executable nor a library linked or opened with `RTLD_GLOBAL`
// exports those runtime symbols. Provider plugins and Python extension
// modules export `ovstorage_plugin_*` helpers under `RTLD_LOCAL`.
// A Windows DLL exports only functions marked for export, and ovstorage's
// headers mark none.
//
// Either result is an ordinary `ResolverStorage`: bind it to OpenUSD with
// `openusd_host.hpp`, which also states the order of operations.
//
// For both stack handoffs, `ResolverStorage::close()` marks the storage closed,
// cancels pending ovstorage operations, drains in-flight bridge calls, then
// releases the storage's stack reference. Pending operations report Cancelled.
// The drain has no timeout. A call that ignores cancellation or a blocked
// destructor can still prevent close() from returning.
// Once it returns, the host may destroy its handle and, subject to the lease
// rule below, unload its provider plugins even while context copies, stages,
// binders or workers still hold the storage. Those copies remain valid; later
// storage operations fail closed with Unavailable / "storage closed".
// close() retains `options.traceSink`: surviving copies still invoke it for
// failed operations, and the sink and its captures are destroyed with the last
// storage reference. Keep the sink's code, captured resources, and any module
// needed to invoke or destroy it alive until that last reference is released.
// A closed process default retains the storage until the next
// getDefaultResolverStorage() lookup, explicit replacement/clearing, or exit.
// For `createStorageForSharedStack`, the exporting C-runtime copy must stay
// loaded until close() returns or, if never closed, until the storage's last
// reference is released. An exported handle keeps the root Layer alive, not
// its producer or provider plugins. Without close(), the stack and plugin
// lifetime requirements therefore extend through every surviving context copy.
//
// close() reports still-live `MaterializedAsset` leases without waiting for
// them. A lease obtained from the stack's `LocalDelegate` (`OvstorageLocalLease`
// in src/ovstorage_stack_bridge.cpp) still calls into the stack's runtime when
// dropped. The host must release its stages and any other owners of these
// leases before unloading provider plugins or the exporting C-runtime copy;
// use the count returned by close() to confirm that no leases remain.
//
// A C++17 host needs only the resolver headers and ovstorage's C header to
// use this API. The concrete bridge's compiler floor applies when building
// the plugin or static host target from source.

#pragma once

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/export.hpp"
#include "ovstorage_usd_resolver/storage.hpp"

#include "ovstorage.h"

namespace ovstorage::usd_resolver
{

#if defined(OVS_USD_RESOLVER_HOST_STATIC)
// Adopt a stack built by the SAME C-runtime copy this resolver links.
//
// `borrowedStack` must be a live root from `ovstorage_build_stack_sync`,
// `ovstorage_build_stack_from_config_sync`, or `ovstorage_import_handle` of that
// copy. It is only used during this call: the storage takes its own counted
// reference to the same root Layer (an export/import round trip inside this
// copy, which never rebuilds or re-composes anything), so the host may destroy
// its handle whenever it likes afterwards; unloading its storage copy or
// provider plugins remains subject to the lifetime and lease rules above.
//
// `options` supplies schemes, trace sink, isolation key and Resolve-existence
// policy. Its `storageBridgeFactory` is ignored and replaced.
//
// Errors: a null stack is `InvalidArgument`; ovstorage handoff failures map
// through the resolver's ovstorage error taxonomy, except that an ovstorage
// `NotFound` is reported as `Unsupported`, because a setup failure is never
// evidence that a USD object is absent; option validation failures are
// returned unchanged.
ResolverStorageCreateResult createStorageForStack(
    const ovstorage_layer_handle_t* borrowedStack,
    ResolverOptions options = defaultResolverOptions());
#endif

// Adopt a stack exported by ANOTHER C-runtime copy (or by this one).
//
// Ownership of `exportedStack` transfers to this call unless it returns
// `InvalidArgument`. That code means the handle was not touched: its `state`
// or `vtable` is NULL, its vtable is smaller than this copy's (`struct_size`
// below `sizeof(OvStoragePlugin_LayerVTableV1)`, as from an exporter built
// against an older ovstorage, whose `drop` slot ovstorage does not trust), or
// `options` failed validation. The undersized-vtable diagnostic names the
// resolver's plugin ABI and the exported stack's plugin ABI when its header
// covers `abi_version`. The caller still owns the handle and disposes of it
// as its producer requires. Every other result, success or failure, means the
// handle was imported or dropped exactly once, and the caller must not use or
// drop it again. A handle whose `abi_version` this copy does not support is
// dropped and reported as `AbiMismatch`.
//
// Other errors are reported as for `createStorageForStack`.
//
// The exporting copy must stay loaded until close() returns or, if never
// closed, until the returned storage's last reference is released (ovstorage's
// export contract: an exported handle does not keep its producer loaded).
// The lifetime and lease rules above apply.
//
// The resolver calls through the handle's vtable, in this process, for `drop`
// and every storage operation. Pass only a handle that trusted code already
// running in this process exported; never one built from external or
// serialized input.
OVS_USD_RESOLVER_HOST_API ResolverStorageCreateResult createStorageForSharedStack(
    OvStoragePlugin_LayerHandle exportedStack,
    ResolverOptions options = defaultResolverOptions());

} // namespace ovstorage::usd_resolver
