// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "support/dynamic_library.hpp"
#include "support/openusd_host_shim/host_shim.h"
#include "ovstorage_usd_resolver/configuration.hpp"
// Exercise today's producer through the oldest supported front's C contract.
#include "capi/rc8.h"
#include "ovstorage_defaults.h"

#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <string_view>
#include <thread>

namespace
{
namespace fs = std::filesystem;
using test_support::loadLibrary;
using test_support::symbol;
using ovstorage::usd_resolver::BlockingWaitHook;

void require(bool condition, const std::string& message)
{
    if (!condition)
        throw std::runtime_error(message);
}

struct Core
{
    decltype(&ovstorage_usd_resolver_api_version) version;
    decltype(&ovstorage_usd_resolver_initialize) initialize;
    decltype(&ovstorage_usd_resolver_shutdown) shutdown;
    decltype(&ovstorage_usd_resolver_last_error) lastError;

    explicit Core(decltype(loadLibrary(fs::path{})) handle)
    {
        version = symbol<decltype(version)>(handle, "ovstorage_usd_resolver_api_version");
        initialize = symbol<decltype(initialize)>(handle, "ovstorage_usd_resolver_initialize");
        shutdown = symbol<decltype(shutdown)>(handle, "ovstorage_usd_resolver_shutdown");
        lastError = symbol<decltype(lastError)>(handle, "ovstorage_usd_resolver_last_error");
        require(version() == OVS_USD_RESOLVER_API_VERSION, "unexpected core API version");
    }
};

struct Layer
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    int drops = 0;
    Layer() { vtable.drop = [](void* state) { ++static_cast<Layer*>(state)->drops; }; }
    OvStoragePlugin_LayerHandle exported() { return {this, &vtable}; }
};

void checkRefusal(const Core& core, const Layer& layer, OvStoragePlugin_LayerHandle* pair,
                  const fs::path& path, ovstorage_usd_resolver_status_t expected, std::string_view cause,
                  std::initializer_list<std::string> fragments = {})
{
    const auto before = pair ? *pair : OvStoragePlugin_LayerHandle{};
    const auto status = core.initialize(pair, path.u8string().c_str());
    const auto* error = core.lastError();
    const std::string message = error ? error : "";
    require(status == expected, "expected status " + std::to_string(expected) + ", got " +
            std::to_string(status) + ": " + message);
    require(message.rfind(cause, 0) == 0, "expected " + std::string(cause) + " prefix: " + message);
    for (const auto& fragment : fragments)
        require(message.find(fragment) != std::string::npos, "missing '" + fragment + "' in: " + message);

    if (expected == OVS_USD_RESOLVER_INVALID_ARGUMENT)
    {
        require(!pair || (pair->state == before.state && pair->vtable == before.vtable),
                "INVALID_ARGUMENT changed the exported pair");
        require(layer.drops == 0, "INVALID_ARGUMENT dropped the layer");
    }
    else
    {
        require(pair && !pair->state && !pair->vtable, "consumed pair was not cleared");
        require(layer.drops == 1, "expected one drop, got " + std::to_string(layer.drops));
    }
}

void initializeLayer(const Core& core, Layer& layer, const fs::path& openusd)
{
    auto pair = layer.exported();
    const auto status = core.initialize(&pair, openusd.u8string().c_str());
    if (status != OVS_USD_RESOLVER_OK)
        throw std::runtime_error(std::string("initialize failed: ") + core.lastError());
    require(!pair.state && !pair.vtable, "initialize did not clear the adopted pair");
    require(layer.drops == 0, "initialize dropped the adopted layer");
}

void shutdownWithoutLeases(const Core& core)
{
    int32_t leases = -1;
    const auto status = core.shutdown(&leases);
    if (status != OVS_USD_RESOLVER_OK)
        throw std::runtime_error(std::string("shutdown failed: ") + core.lastError());
    require(leases == 0, "shutdown reported " + std::to_string(leases) + " live leases");
}

void checkStagedModules(const fs::path& corePath)
{
    const auto modules = test_support::loadedModulePaths();
    for (const auto& expected : {corePath, corePath.parent_path() / OVS_TEST_PLUGIN_FILENAME})
    {
        unsigned count = 0;
        for (const auto& module : modules)
        {
            if (module.filename() == expected.filename())
            {
                require(fs::equivalent(module, expected), "expected " + expected.u8string() +
                        ", found loaded module " + module.u8string());
                ++count;
            }
        }
        require(count == 1, "expected one loaded " + expected.u8string() + ", found " + std::to_string(count));
    }
}

auto loadScopeProbe(const fs::path& probe, const fs::path& corePath)
{
    checkStagedModules(corePath);
    auto handle = loadLibrary(probe);
    // Opening the probe must reuse the plug-in and core installed in this process.
    checkStagedModules(corePath);
    return handle;
}

// A hook that probes the C API's process mutex from another thread. If
// either callback runs under that mutex, the probe cannot return and
// CTest's per-scenario timeout fails the test.
struct WaitHookProbe
{
    const Core& core;
    int entries = 0;
    int exits = 0;
    bool probing = false;
    bool passed = true;

    void probeProcessLock() noexcept
    {
        probing = true;
        std::thread worker([this] {
            if (core.initialize(nullptr, nullptr) != OVS_USD_RESOLVER_INVALID_ARGUMENT)
                passed = false;
        });
        worker.join();
        probing = false;
    }

    static void* enter(void* data) noexcept
    {
        auto& probe = *static_cast<WaitHookProbe*>(data);
        if (probe.probing)
            return nullptr;
        ++probe.entries;
        probe.probeProcessLock();
        return data;
    }

    static void leave(void* data, void* token) noexcept
    {
        if (!token)
            return;
        auto& probe = *static_cast<WaitHookProbe*>(data);
        ++probe.exits;
        probe.probeProcessLock();
    }
};

void run(const fs::path& stage, const fs::path& shim, const fs::path& probe, const fs::path& buildCore,
         const fs::path& scratch, const std::string& scenario, const char* actual, const char* replacement)
{
    fs::create_directories(scratch);
    auto corePath = scenario == "not-found" ? buildCore : stage / "lib" / buildCore.filename();

    const bool relativeCore = scenario == "relative-core" || scenario == "relative-core-chdir";
    const auto loadCore = [&]() {
#if defined(__linux__)
        if (relativeCore)
        {
            fs::current_path(stage);
            auto handle = dlopen(corePath.lexically_relative(stage).c_str(), RTLD_NOW | RTLD_LOCAL);
            if (!handle)
                throw std::runtime_error(dlerror());
            if (scenario == "relative-core-chdir")
            {
                const auto usd = fs::relative(OVS_TEST_OPENUSD_LIBRARY, stage);
                if (!dlopen(usd.c_str(), RTLD_NOW | RTLD_LOCAL))
                    throw std::runtime_error(dlerror());
            }
            return handle;
        }
#endif
        return loadLibrary(corePath);
    };
    const Core core(loadCore());
    const auto host = loadLibrary(shim);
    const auto getPath = symbol<decltype(&ovs_test_host_openusd_library_path)>(
        host, "ovs_test_host_openusd_library_path");
    const char* reported = getPath();
    require(reported && *reported, "host shim could not locate OpenUSD");
    auto openusd = fs::u8path(reported);
    if (scenario == "relative-core-chdir")
    {
        require(openusd.is_relative(), "host did not load OpenUSD from a relative path");
        openusd = fs::canonical(openusd);
        fs::current_path(scratch);
        std::error_code ec;
        require(!fs::equivalent(fs::u8path(reported), openusd, ec), "relative OpenUSD path still finds the library");
    }
    Layer layer;
    if (scenario == "success-scope" || relativeCore)
    {
        initializeLayer(core, layer, openusd);
        if (relativeCore)
            fs::current_path(stage); // The module path check below compares the loader's relative spelling.
        const auto primary = symbol<decltype(&ovs_test_host_primary_resolver_type)>(
            host, "ovs_test_host_primary_resolver_type");
        const char* type = primary();
        require(type && std::string_view(type) == "OvStorageUsdPrimaryResolver", "unexpected primary resolver: " +
                std::string(type ? type : "<null>"));
        const auto handle = loadScopeProbe(probe, corePath);
        require(symbol<int (*)()>(handle, "ovs_test_scope_probe_scope")() == 2, "expected ContextsAndUnboundCalls");
        require(symbol<int (*)()>(handle, "ovs_test_scope_probe_has_default")() == 1, "missing default storage");
        require(symbol<int (*)()>(handle, "ovs_test_scope_probe_verifies_existence")() == 1,
                "default storage did not enable existence verification");
        shutdownWithoutLeases(core);
        require(layer.drops == 1, "shutdown did not drop the installed layer exactly once");
        return;
    }
    if (scenario == "shutdown-hook")
    {
        initializeLayer(core, layer, openusd);
        const auto handle = loadScopeProbe(probe, corePath);
        const auto setHook = symbol<void (*)(const BlockingWaitHook*)>(handle, "ovs_test_scope_probe_set_wait_hook");
        WaitHookProbe wait{ core };
        const BlockingWaitHook hook{ WaitHookProbe::enter, WaitHookProbe::leave, &wait };
        setHook(&hook);
        shutdownWithoutLeases(core);
        const auto shutdownEntries = wait.entries;
        const auto shutdownExits = wait.exits;
        Layer next;
        initializeLayer(core, next, openusd);
        setHook(nullptr);
        shutdownWithoutLeases(core);
        require(wait.passed, "could not acquire the C API process lock from the wait hook");
        require(shutdownEntries == 1 && shutdownExits == 1, "shutdown must cover its close drain in one wait scope");
        require(wait.entries == 2 && wait.exits == 2, "initialize must bracket the same process lock");
        require(layer.drops == 1 && next.drops == 1, "each shutdown must drop its adopted layer exactly once");
        return;
    }
    if (scenario == "second-initialize")
    {
        initializeLayer(core, layer, openusd);
        Layer second;
        auto secondPair = second.exported();
        checkRefusal(core, second, &secondPair, openusd, OVS_USD_RESOLVER_ALREADY_INITIALIZED, "[already-initialized]");
        require(layer.drops == 0, "second initialize dropped the first layer");
        shutdownWithoutLeases(core);
        require(layer.drops == 1 && second.drops == 1, "unexpected layer drop counts after shutdown");
        return;
    }
    if (scenario == "late")
    {
        const auto touch = symbol<decltype(&ovs_test_host_touch_resolver)>(host, "ovs_test_host_touch_resolver");
        require(touch(), "host could not touch the OpenUSD resolver");
        auto pair = layer.exported();
        checkRefusal(core, layer, &pair, openusd, OVS_USD_RESOLVER_LATE, "[late]",
                     {"ArDefaultResolver", "something used OpenUSD's resolver before ovstorage_usd_resolver.initialize, "
                      "usually an ovrtx renderer or an ovstage stage created first; call it before creating renderers or stages"});
        const auto handle = loadScopeProbe(probe, corePath);
        require(symbol<int (*)()>(handle, "ovs_test_scope_probe_has_default")() == 0, "LATE installed default storage");
        return;
    }
    if (scenario == "abi-mismatch")
    {
        layer.vtable.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION - 1;
        auto pair = layer.exported();
        checkRefusal(core, layer, &pair, openusd, OVS_USD_RESOLVER_ABI_MISMATCH, "[abi-mismatch]",
                     {std::to_string(layer.vtable.abi_version), std::to_string(OVSTORAGE_PLUGIN_ABI_VERSION)});
        Layer good;
        initializeLayer(core, good, openusd);
        shutdownWithoutLeases(core);
        require(good.drops == 1 && layer.drops == 1, "unexpected layer drop counts after ABI mismatch recovery");
        return;
    }
    if (scenario == "shutdown")
    {
        shutdownWithoutLeases(core);
        require(core.shutdown(nullptr) == OVS_USD_RESOLVER_OK, "shutdown with null lease count failed");
        for (int i = 0; i < 2; ++i)
        {
            Layer fresh;
            initializeLayer(core, fresh, openusd);
            shutdownWithoutLeases(core);
            require(fresh.drops == 1, "shutdown did not drop the installed layer exactly once");
        }
        return;
    }
    auto pair = layer.exported();
    if (scenario == "malformed-handle")
    {
        auto reject = [&](OvStoragePlugin_LayerHandle* handle) {
            checkRefusal(core, layer, handle, openusd, OVS_USD_RESOLVER_INVALID_ARGUMENT, "[invalid-argument]");
        };
        reject(nullptr);
        pair.state = nullptr;
        reject(&pair);
        pair = {&layer, nullptr};
        reject(&pair);
        pair = layer.exported();
        layer.vtable.struct_size = sizeof(layer.vtable) - 1;
        reject(&pair);
    }
    else if (scenario == "unloaded-path")
    {
        const auto missing = scratch / "absent-library";
        require(fs::is_regular_file(probe) && !fs::exists(missing), "invalid unloaded-path fixtures");
        for (const auto& path : {probe, missing})
            checkRefusal(core, layer, &pair, path, OVS_USD_RESOLVER_INVALID_ARGUMENT, "[invalid-argument]",
                         {"pass the path", "ovstage_usd_get_openusd_library_path()"});
    }
    else if (scenario == "not-found")
        checkRefusal(core, layer, &pair, openusd, OVS_USD_RESOLVER_NOT_FOUND, "[not-found]",
                     {corePath.make_preferred().u8string(), "build-info.json"});
    else if (scenario == "build-mismatch" || scenario == "split-ar-build-mismatch")
        checkRefusal(core, layer, &pair, openusd, OVS_USD_RESOLVER_BUILD_MISMATCH, "[build-mismatch]",
                     {actual, replacement});
    else if (scenario == "library-name")
        checkRefusal(core, layer, &pair, openusd, OVS_USD_RESOLVER_BUILD_MISMATCH, "[build-mismatch]",
                     {replacement, "host loaded"});
    else if (scenario == "two-openusd")
    {
        const auto copy = (scratch / openusd.filename()).make_preferred();
        // A second real copy of OpenUSD aborts in its static registration, so load a stand-in with its name.
        fs::copy_file(fs::u8path(OVS_TEST_DUPLICATE_MODULE), copy, fs::copy_options::overwrite_existing);
        loadLibrary(copy);
        checkRefusal(core, layer, &pair, openusd, OVS_USD_RESOLVER_TWO_OPENUSD, "[two-openusd]",
                     {openusd.u8string(), copy.u8string()});
    }
    else
        throw std::runtime_error("unknown scenario: " + scenario);
    for (const auto& module : test_support::loadedModulePaths())
        require(module.filename() != OVS_TEST_PLUGIN_FILENAME, "plug-in already loaded: " + module.u8string());
}
} // namespace

int main(int argc, char** argv)
{
    if (argc != 7 && argc != 9)
    {
        std::cerr << "expected <runtime stage> <host shim> <scope probe> <build-tree core> <scratch> <scenario> [actual replacement]\n";
        return EXIT_FAILURE;
    }
    const std::string scenario = argv[6];
    int result = EXIT_SUCCESS;
    try
    {
        run(fs::u8path(argv[1]), fs::u8path(argv[2]), fs::u8path(argv[3]), fs::u8path(argv[4]),
            fs::u8path(argv[5]), scenario, argc == 9 ? argv[7] : "", argc == 9 ? argv[8] : "");
        std::cout << scenario << " passed" << std::endl;
    }
    catch (const std::exception& error)
    {
        std::cerr << scenario << ": " << error.what() << std::endl;
        result = EXIT_FAILURE;
    }
    // A failed assertion can leave an installed layer pointing into the unwound stack.
    // Two OpenUSD copies must never tear down together, even on success.
    if (result == EXIT_FAILURE || scenario == "two-openusd")
        std::_Exit(result);
    return result;
}
