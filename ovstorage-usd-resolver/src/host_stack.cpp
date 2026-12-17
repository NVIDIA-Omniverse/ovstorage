// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Host-owned stack adoption (host.hpp). Both entry points end in the same
// place: one owned `ovstorage_cxx17::Stack` in this copy of the C runtime,
// over the host's root Layer, handed to the existing concrete bridge through
// `OvStorageBridgeOptions::layerHandle`. No configuration is read and no
// stack is composed here.

#include "ovstorage_usd_resolver/host.hpp"

#include "ovstorage_error.hpp"
#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"

#include "ovstorage_cxx17.hpp"
#include "ovstorage_plugin.h"

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace ovstorage::usd_resolver
{
namespace
{

namespace ov = ovstorage_cxx17;

// Handoff failures are setup failures: never evidence that a USD object is
// absent, whatever ovstorage calls them.
StorageStatus handoffError(const ov::Status& status, std::string_view context)
{
    std::string message(context);
    const std::string& detail = status.message;
    if (!detail.empty())
    {
        message += ": ";
        message += detail;
    }
    auto code = detail::mapOvstorageError(status);
    if (code == StorageErrorCode::NotFound)
    {
        code = StorageErrorCode::Unsupported;
    }
    return StorageStatus::error(code, std::move(message));
}

ResolverStorageCreateResult adoptLayer(ov::Stack layer, ResolverOptions options)
{
    OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.layerHandle.emplace(std::move(layer));
    // Defer construction to the storage factory so its outer wait scope spans
    // both the concrete bridge's root snapshot and the storage's first listing.
    // A shutdown between two separate scopes could otherwise close GIL admission.
    auto pending = std::make_shared<std::optional<OvStorageBridgeOptions>>(std::move(bridgeOptions));
    auto initialization = std::make_shared<StorageStatus>();
    options.storageBridgeFactory = [pending, initialization]() -> std::unique_ptr<StorageBridge> {
        if (!*pending)
        {
            return std::make_unique<UnavailableStorageBridge>(
                "the host stack bridge was already adopted by a resolver storage");
        }
        auto bridgeOptions = std::move(**pending);
        pending->reset();
        return createOvStorageBridge(std::move(bridgeOptions), *initialization);
    };
    // Validation failure releases the pending imported reference without
    // invoking the factory. A setup failure still reports its original status.
    auto created = createResolverStorage(std::move(options));
    if (!initialization->ok())
    {
        return { std::move(*initialization), nullptr };
    }
    return created;
}

ResolverStorageCreateResult importAndAdopt(
    ov::SharedStack&& shared,
    ResolverOptions options,
    std::string_view context)
{
    auto imported = ov::Stack::adopt(std::move(shared));
    if (!imported)
    {
        return { handoffError(imported.status(), context), nullptr };
    }
    return adoptLayer(std::move(imported).value(), std::move(options));
}

} // namespace

#if defined(OVS_USD_RESOLVER_HOST_STATIC)
ResolverStorageCreateResult createStorageForStack(
    const ovstorage_layer_handle_t* borrowedStack,
    ResolverOptions options)
{
    if (borrowedStack == nullptr)
    {
        return {
            StorageStatus::error(StorageErrorCode::InvalidArgument,
                "createStorageForStack needs the host's built ovstorage_layer_handle_t*"),
            nullptr
        };
    }

    // Take the storage's own counted reference to the host's root: one more
    // owned proxy over the same Layer, minted and re-seated by this copy.
    auto shared = ov::StackRef(borrowedStack).share();
    if (!shared)
    {
        return { handoffError(shared.status(), "ovstorage_export_handle on the host stack failed"),
            nullptr };
    }
    return importAndAdopt(std::move(shared).value(), std::move(options),
        "ovstorage_import_handle of the host stack's own export failed");
}
#endif

ResolverStorageCreateResult createStorageForSharedStack(
    OvStoragePlugin_LayerHandle exportedStack,
    ResolverOptions options)
{
    // Every failure that leaves the handle untouched is found here, before the
    // import, and reported as InvalidArgument. The first two are exactly the
    // cases ovstorage_import_handle returns undisposed; once it runs, the
    // handle is consumed, and nothing after it reports InvalidArgument.
    if (exportedStack.state == nullptr || exportedStack.vtable == nullptr)
    {
        return { StorageStatus::error(StorageErrorCode::InvalidArgument,
                     "createStorageForSharedStack needs a non-null {state, vtable} pair; "
                     "the handle was not touched"),
            nullptr };
    }
    const auto structSize = exportedStack.vtable->struct_size;
    if (structSize < sizeof(*exportedStack.vtable))
    {
        const bool abiReadable = structSize >=
            offsetof(OvStoragePlugin_LayerVTableV1, abi_version) + sizeof(exportedStack.vtable->abi_version);
        const std::string exportedAbi = abiReadable
            ? std::to_string(exportedStack.vtable->abi_version)
            : "unreadable (struct_size covers no abi_version)";
        return { StorageStatus::error(StorageErrorCode::InvalidArgument,
                     "the exported stack's Layer vtable is smaller than this resolver's ovstorage copy's: "
                     "exported stack abi_version " + exportedAbi + " (struct_size " + std::to_string(structSize)
                         + "); resolver OVSTORAGE_PLUGIN_ABI_VERSION " + std::to_string(OVSTORAGE_PLUGIN_ABI_VERSION)
                         + " (struct_size " + std::to_string(sizeof(*exportedStack.vtable))
                         + "), so its drop slot is not trusted; the handle was not touched"),
            nullptr };
    }
    // The factory and option validation can allocate before import. A trusted
    // handle must also have an owner if either one throws.
    auto shared = ov::SharedStack::from_raw(exportedStack);
    options.storageBridgeFactory = unavailableStorageBridgeFactory("replaced by the host's exported stack");
    if (auto status = validateResolverOptions(options); !status.ok())
    {
        status.message += "; the handle was not touched";
        shared.release(); // InvalidArgument leaves ownership with the caller.
        return { std::move(status), nullptr };
    }
    auto created = importAndAdopt(std::move(shared), std::move(options),
        "ovstorage_import_handle of the host's exported stack failed");
    // The handle is consumed from here on. InvalidArgument is reserved for the
    // untouched rejections above, so a later one (none is expected) must not
    // tell the host it still owns the handle.
    if (created.status.code == StorageErrorCode::InvalidArgument)
    {
        created.status.code = StorageErrorCode::BackendError;
        created.status.message += "; the handle was consumed";
    }
    return created;
}

} // namespace ovstorage::usd_resolver
