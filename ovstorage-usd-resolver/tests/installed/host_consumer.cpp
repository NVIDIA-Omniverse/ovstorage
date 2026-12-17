// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// This C++17 host compiles ovstorage's C sources into its shared library and
// links ovstorage::usd_resolver_openusd to pass the plugin an exported stack.

#include "ovstorage_usd_resolver/host.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include "ovstorage.h"

#include <iostream>
#include <string>

#if defined(_WIN32)
#define OVS_INSTALLED_HOST_EXPORT extern "C" __declspec(dllexport)
#else
#define OVS_INSTALLED_HOST_EXPORT extern "C" __attribute__((visibility("default")))
#endif

namespace resolver = ovstorage::usd_resolver;

OVS_INSTALLED_HOST_EXPORT int ovs_installed_host_consumer_run(const char* pluginDirectory, const char* fileRoot)
{
    const auto registered = resolver::registerResolverPlugin(pluginDirectory, /*verifyDispatch=*/false);
    if (!registered.ok())
    {
        std::cerr << "register: " << registered.message << '\n';
        return 1;
    }
    const auto verified = resolver::verifyResolverDispatch();
    if (!verified.ok())
    {
        std::cerr << "verify: " << verified.message << '\n';
        return 1;
    }

    // TOML literal strings keep Windows separators as written.
    const std::string config = "[ovstorage]\nroot = \"file\"\n\n[ovstorage.layers.file]\n\n"
                               "[[ovstorage.connections]]\nbackend_kind = \"file\"\nconfig = { root = '"
        + std::string(fileRoot) + "' }\n";
    ovstorage_error_t error{};
    ovstorage_stack_config_t* stackConfig = nullptr;
    ovstorage_registry_t* registry = ovstorage_create_registry();
    ovstorage_layer_handle_t* stack = nullptr;
    const bool built = registry
        && ovstorage_create_stack_config_from_toml_string(config.c_str(), &stackConfig, &error) == OVSTORAGE_STATUS_OK
        && ovstorage_build_stack_from_config_sync(stackConfig, registry, nullptr, &stack, &error) == OVSTORAGE_STATUS_OK;
    OvStoragePlugin_LayerHandle exported{};
    if (!built || ovstorage_export_handle(stack, &exported, &error) != OVSTORAGE_STATUS_OK)
    {
        const char* message = ovstorage_get_error_message(&error);
        std::cerr << (built ? "stack export failed: " : "stack build failed: ")
                  << (message ? message : "no error message") << '\n';
        ovstorage_clear_error(&error);
        ovstorage_destroy_layer_handle(stack);
        ovstorage_destroy_stack_config(stackConfig);
        ovstorage_destroy_registry(registry);
        return 1;
    }

    auto created = resolver::createStorageForSharedStack(exported);
    if (created.status.code == resolver::StorageErrorCode::InvalidArgument)
    {
        // Only this refusal leaves the exported handle with the host.
        exported.vtable->drop(exported.state);
    }
    ovstorage_destroy_layer_handle(stack);
    ovstorage_destroy_stack_config(stackConfig);
    ovstorage_destroy_registry(registry);
    if (!created.ok() || !created.storage)
    {
        std::cerr << "adopt: " << created.status.message << '\n';
        return 1;
    }
    if (resolver::makeContext(created.storage, "installed-host-consumer").IsEmpty())
    {
        std::cerr << "empty context\n";
        return 1;
    }
    std::cout << "installed host consumer OK\n";
    return 0;
}
