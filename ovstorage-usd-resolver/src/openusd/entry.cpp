// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "capi/openusd_entry.h"
#include "default_storage.hpp"
#include "ovstorage_usd_resolver/host.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace
{
using namespace ovstorage::usd_resolver;
using ovstorage_cxx17::SharedStack;

// Core serializes install and shutdown. The bootstrap's two factory slots
// create independent storages and never access this reference.
std::shared_ptr<ResolverStorage> installedStorage;

int32_t reply(char* message, size_t capacity, ovstorage_usd_resolver_status_t status,
              std::string_view text = "") noexcept
{
    if (message && capacity)
    {
        auto size = std::min(text.size(), capacity - 1);
        // When truncating a diagnostic, leave the last UTF-8 character whole.
        while (size && size < text.size() && (static_cast<unsigned char>(text[size]) & 0xc0) == 0x80)
        {
            --size;
        }
        std::memcpy(message, text.data(), size);
        message[size] = '\0';
    }
    return status;
}

ResolverStorageCreateResult adoptExportedStack(OvStoragePlugin_LayerHandle stack, ResolverOptions options)
{
    // The producer can destroy its vtable as soon as import consumes the handle.
    const auto abiVersion = stack.state && stack.vtable && stack.vtable->struct_size >= sizeof(*stack.vtable)
        ? stack.vtable->abi_version : 0;
    auto result = createStorageForSharedStack(stack, std::move(options));
    if (result.status.code == StorageErrorCode::AbiMismatch)
    {
        result.status.message = "exported stack abi_version " + std::to_string(abiVersion)
            + "; resolver OVSTORAGE_PLUGIN_ABI_VERSION " + std::to_string(OVSTORAGE_PLUGIN_ABI_VERSION)
            + ": " + result.status.message;
    }
    return result;
}

ResolverStorageCreateResult createStorageFromConfig(const char* configUtf8, const char* pluginsUtf8,
                                                   ResolverOptions options)
{
    if (!configUtf8 || !*configUtf8)
    {
        return { StorageStatus::error(StorageErrorCode::InvalidArgument,
                     "an explicit stack configuration path is required"), nullptr };
    }
    OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.configPath = std::filesystem::u8path(configUtf8);
    if (pluginsUtf8 && *pluginsUtf8)
    {
        bridgeOptions.pluginDirectory = std::filesystem::u8path(pluginsUtf8);
    }
    // Build inside the storage's construction scope: shutdown must not split
    // Stack::build/the bridge's root snapshot from the storage's first listing.
    auto pending = std::make_shared<std::optional<OvStorageBridgeOptions>>(std::move(bridgeOptions));
    auto initialization = std::make_shared<StorageStatus>();
    options.storageBridgeFactory = [pending, initialization]() -> std::unique_ptr<StorageBridge> {
        if (!*pending)
        {
            return nullptr;
        }
        auto bridgeOptions = std::move(**pending);
        pending->reset();
        return createOvStorageBridge(std::move(bridgeOptions), *initialization);
    };
    auto created = createResolverStorage(std::move(options));
    if (!initialization->ok())
    {
        return { std::move(*initialization), nullptr };
    }
    return created;
}

int32_t install(OvStoragePlugin_LayerHandle stack, const char* runtimeDirectoryUtf8,
                char* message, size_t capacity) noexcept
try
{
    auto pending = SharedStack::from_raw(stack);
    const auto resources = std::filesystem::u8path(runtimeDirectoryUtf8) / "plugin";
    if (auto status = registerResolverPlugin(resources.u8string(), false); !status.ok())
    {
        return reply(message, capacity, OVS_USD_RESOLVER_INTERNAL, redactDiagnosticMessage(status.message));
    }

    PXR_NS::ArSetPreferredResolver(kPrimaryResolverTypeName);
    PXR_NS::ArGetResolver();
    const auto chosen = PXR_NS::TfType::Find(PXR_NS::ArGetUnderlyingResolver());
    if (chosen != PXR_NS::TfType::FindByName(kPrimaryResolverTypeName))
    {
        return reply(message, capacity, OVS_USD_RESOLVER_LATE,
            "OpenUSD selected " + chosen.GetTypeName() + ": something used OpenUSD's resolver before "
            "ovstorage_usd_resolver.initialize, usually an ovrtx renderer or an ovstage stage created first; "
            "call it before creating renderers or stages");
    }
    if (auto status = verifyResolverDispatch(); !status.ok())
    {
        return reply(message, capacity, OVS_USD_RESOLVER_INTERNAL, redactDiagnosticMessage(status.message));
    }

    auto options = defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    auto result = adoptExportedStack(pending.release(), std::move(options));
    if (!result.ok())
    {
        if (result.status.code == StorageErrorCode::InvalidArgument)
        {
            // Only this refusal leaves the exported handle with the caller.
            pending = SharedStack::from_raw(stack);
        }
        const auto code = result.status.code == StorageErrorCode::AbiMismatch
            ? OVS_USD_RESOLVER_ABI_MISMATCH : OVS_USD_RESOLVER_INTERNAL;
        return reply(message, capacity, code, redactDiagnosticMessage(result.status.message));
    }
    setDefaultResolverStorage(result.storage);
    installedStorage = std::move(result.storage);
    return reply(message, capacity, OVS_USD_RESOLVER_OK);
}
catch (...)
{
    return reply(message, capacity, OVS_USD_RESOLVER_INTERNAL, "resolver installation failed");
}

int32_t shutdown(int32_t* liveLeases, char* message, size_t capacity) noexcept
try
{
    if (liveLeases)
    {
        *liveLeases = 0;
    }
    if (installedStorage)
    {
        detail::clearDefaultResolverStorageIfCurrent(installedStorage);
        const auto count = installedStorage->close();
        installedStorage.reset();
        if (count)
        {
            if (liveLeases)
            {
                constexpr auto maxCount = static_cast<size_t>(std::numeric_limits<int32_t>::max());
                *liveLeases = static_cast<int32_t>(std::min(count, maxCount));
            }
            char detail[96];
            std::snprintf(detail, sizeof(detail), "%zu materialization leases still live", count);
            return reply(message, capacity, OVS_USD_RESOLVER_LEASES_LIVE, detail);
        }
    }
    return reply(message, capacity, OVS_USD_RESOLVER_OK);
}
catch (...)
{
    return reply(message, capacity, OVS_USD_RESOLVER_INTERNAL, "resolver shutdown failed");
}
} // namespace

extern "C" OVS_USD_RESOLVER_OPENUSD_API const ovstorage::usd_resolver::capi::OpenUsdEntryTable*
ovstorage_usd_resolver_openusd_entry(uint32_t version)
{
    using ovstorage::usd_resolver::capi::OpenUsdEntryTable;
    static constexpr OpenUsdEntryTable table{ sizeof(OpenUsdEntryTable), OVS_USD_RESOLVER_OPENUSD_ENTRY_VERSION,
        install, shutdown, adoptExportedStack, createStorageFromConfig };
    return version == table.version ? &table : nullptr;
}
