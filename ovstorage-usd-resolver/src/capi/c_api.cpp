// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "openusd_entry.h"

#include "../blocking_wait.hpp"
#include "build_identity.hpp"
#include "build_info.hpp"
#include "process_modules.hpp"

#if defined(OVS_USD_RESOLVER_CORE_HAS_OVSTORAGE_PLUGIN_ABI)
#include "ovstorage_plugin.h"
#endif

#include <algorithm>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace
{
namespace capi = ovstorage::usd_resolver::capi;
namespace detail = ovstorage::usd_resolver::detail;
namespace fs = std::filesystem;
using Status = ovstorage_usd_resolver_status_t;

struct ProcessState
{
    std::mutex mutex;
    bool initialized = false;
    void* plugin = nullptr; // Retain the loader reference across shutdown and failed installs.
    const capi::OpenUsdEntryTable* table = nullptr;
};

ProcessState& processState()
{
    static ProcessState state;
    return state;
}

thread_local const char* lastError = "";

// Keep both getters local to this core. A call through a public symbol can
// resolve to an earlier globally loaded core with separate thread-local state.
const char* currentError() noexcept
try
{
    return lastError;
}
catch (...)
{
    return "[internal] could not read the resolver error";
}

// Accept the raw int32_t from the plug-in. Only expose known status values
// through the public enum, and preserve the last non-OK message on success.
Status report(int32_t code, std::string_view message) noexcept
{
    const char* tag;
    switch (code)
    {
    case OVS_USD_RESOLVER_OK: return OVS_USD_RESOLVER_OK;
    case OVS_USD_RESOLVER_INVALID_ARGUMENT: tag = "[invalid-argument]"; break;
    case OVS_USD_RESOLVER_NOT_FOUND: tag = "[not-found]"; break;
    case OVS_USD_RESOLVER_BUILD_MISMATCH: tag = "[build-mismatch]"; break;
    case OVS_USD_RESOLVER_TWO_OPENUSD: tag = "[two-openusd]"; break;
    case OVS_USD_RESOLVER_ABI_MISMATCH: tag = "[abi-mismatch]"; break;
    case OVS_USD_RESOLVER_LATE: tag = "[late]"; break;
    case OVS_USD_RESOLVER_ALREADY_INITIALIZED: tag = "[already-initialized]"; break;
    case OVS_USD_RESOLVER_LEASES_LIVE: tag = "[leases-live]"; break;
    default:
        code = OVS_USD_RESOLVER_INTERNAL;
        tag = "[internal]";
        break;
    }
    try
    {
        thread_local std::string text;
        text.assign(tag).append(" ").append(message);
        lastError = text.c_str();
    }
    catch (...)
    {
        // Even allocation failure while formatting an error must preserve
        // the status that tells the caller who owns the handle.
        lastError = tag;
    }
    return static_cast<Status>(code);
}

#if defined(OVS_USD_RESOLVER_CORE_HAS_OVSTORAGE_PLUGIN_ABI)
bool canConsume(const OvStoragePlugin_LayerHandle* stack)
{
    return stack && stack->state && stack->vtable &&
        stack->vtable->struct_size >= sizeof(OvStoragePlugin_LayerVTableV1) && stack->vtable->drop;
}

Status checkOpenUsdLibrary(const capi::BuildInfo& info, const capi::OpenUsdLibrary& expected,
                           const capi::LoadedModule& loaded)
{
    const auto actual = capi::readLoadedBuildIdentity(loaded);
    if (actual.identity.empty() || expected.buildId.rfind("sha256:", 0) == 0 ||
        actual.identity != expected.buildId)
    {
        return report(OVS_USD_RESOLVER_BUILD_MISMATCH,
            "OpenUSD package " + info.openusdPackage + " version " + info.openusdVersion + " expects " +
            (expected.buildId.empty() ? "<none>" : expected.buildId) + ", but " + loaded.path.u8string() +
            " has " + (actual.identity.empty() ? "<none>" : actual.identity) +
            (actual.reason.empty() ? "" : " (" + actual.reason + ")"));
    }
    if (loaded.name != capi::normalizedModuleName(expected.name))
        return report(OVS_USD_RESOLVER_BUILD_MISMATCH, "the plugin expects OpenUSD library " +
                      expected.name + ", but the host loaded " + loaded.name);
    return OVS_USD_RESOLVER_OK;
}

Status duplicateOpenUsd(const capi::LoadedModule& first, const capi::LoadedModule& second)
{
    return report(OVS_USD_RESOLVER_TWO_OPENUSD, "both " + first.path.u8string() + " and " +
                  second.path.u8string() + " are loaded as " + first.name);
}

Status checkOpenUsd(const capi::BuildInfo& info, const char* openusdPath)
{
    constexpr auto pathHint = "pass the path ovstage_usd_get_openusd_library_path() returns";
    fs::path path;
    try
    {
        path = fs::u8path(openusdPath);
    }
    catch (const std::system_error&)
    {
        return report(OVS_USD_RESOLVER_INVALID_ARGUMENT, pathHint);
    }

    const auto modules = capi::loadedModules();
    const auto loaded = std::find_if(modules.begin(), modules.end(), [&](const capi::LoadedModule& module) {
        std::error_code ec;
        return fs::equivalent(module.path, path, ec);
    });
    if (loaded == modules.end())
        return report(OVS_USD_RESOLVER_INVALID_ARGUMENT, pathHint);

    const auto status = checkOpenUsdLibrary(info, info.openusd, *loaded);
    if (status != OVS_USD_RESOLVER_OK)
        return status;

    const auto expectedArName = info.openusdAr ? capi::normalizedModuleName(info.openusdAr->name) : std::string{};
    const capi::LoadedModule* ar = nullptr;
    for (const auto& module : modules)
    {
        if (&module != &*loaded && module.name == loaded->name)
            return duplicateOpenUsd(*loaded, module);
        if (info.openusdAr && module.name == expectedArName)
        {
            if (ar)
                return duplicateOpenUsd(*ar, module);
            ar = &module;
        }
    }
    if (!info.openusdAr)
        return OVS_USD_RESOLVER_OK;
    if (!ar || ar == &*loaded)
        return report(OVS_USD_RESOLVER_BUILD_MISMATCH, "expected a separate loaded OpenUSD Ar library " +
                      info.openusdAr->name + " with build ID " + info.openusdAr->buildId);
    return checkOpenUsdLibrary(info, *info.openusdAr, *ar);
}

Status prepareInstall(ProcessState& state, const char* openusdPath, std::string& runtimeDirectory)
try
{
    if (state.initialized)
        return report(OVS_USD_RESOLVER_ALREADY_INITIALIZED, "the resolver is already initialized");

    capi::BuildInfo info;
    std::string error;
    try
    {
        const auto core = capi::modulePathOf(reinterpret_cast<const void*>(&processState));
        if (!core)
            return report(OVS_USD_RESOLVER_NOT_FOUND, "cannot locate the resolver core to read build-info.json");
        if (!capi::readRuntimeBuildInfo(*core, info, error))
            return report(OVS_USD_RESOLVER_NOT_FOUND, error);
    }
    catch (const std::system_error& e)
    {
        return report(OVS_USD_RESOLVER_NOT_FOUND, e.what());
    }
    if (auto status = checkOpenUsd(info, openusdPath); status != OVS_USD_RESOLVER_OK)
        return status;

    runtimeDirectory = info.runtimeDirectory.u8string();
    if (state.table)
        return OVS_USD_RESOLVER_OK;
#if defined(_WIN32)
    constexpr auto filename = "ovstorage_usd_resolver.dll";
#else
    constexpr auto filename = "libovstorage_usd_resolver.so";
#endif
    const auto path = info.runtimeDirectory / "lib" / filename;
    if (!state.plugin)
        state.plugin = capi::loadLibraryByFullPath(path, error);
    if (!state.plugin)
        return report(OVS_USD_RESOLVER_INTERNAL, "cannot load " + path.u8string() + ": " + error);

    const auto entry = reinterpret_cast<decltype(&ovstorage_usd_resolver_openusd_entry)>(
        capi::findSymbol(state.plugin, OVS_USD_RESOLVER_OPENUSD_ENTRY_SYMBOL));
    if (!entry)
        return report(OVS_USD_RESOLVER_INTERNAL,
                      path.u8string() + " is missing " OVS_USD_RESOLVER_OPENUSD_ENTRY_SYMBOL);
    const auto* table = entry(OVS_USD_RESOLVER_OPENUSD_ENTRY_VERSION);
    if (!table || table->struct_size < sizeof(*table) || table->version != OVS_USD_RESOLVER_OPENUSD_ENTRY_VERSION ||
        !table->install || !table->shutdown)
        return report(OVS_USD_RESOLVER_INTERNAL, path.u8string() + " did not supply a compatible OpenUSD entry table");
    state.table = table;
    return OVS_USD_RESOLVER_OK;
}
catch (...)
{
    return report(OVS_USD_RESOLVER_INTERNAL, "could not prepare the resolver for installation");
}

Status consumeStack(ProcessState& state, OvStoragePlugin_LayerHandle& caller, Status status,
                    const std::string& runtimeDirectory)
{
    const auto stack = std::exchange(caller, OvStoragePlugin_LayerHandle{});
    if (status != OVS_USD_RESOLVER_OK)
    {
        stack.vtable->drop(stack.state);
        return status;
    }

    char message[1024]{};
    auto result = state.table->install(stack, runtimeDirectory.c_str(), message, sizeof(message));
    state.initialized = result == OVS_USD_RESOLVER_OK;
    // install owns the stack even if it violates its status contract.
    if (result == OVS_USD_RESOLVER_INVALID_ARGUMENT)
        result = OVS_USD_RESOLVER_INTERNAL;
    message[sizeof(message) - 1] = '\0';
    return report(result, message);
}
#endif
} // namespace

uint32_t ovstorage_usd_resolver_api_version(void)
{
    return OVS_USD_RESOLVER_API_VERSION;
}

uint32_t ovstorage_usd_resolver_get_api_version(void)
{
    return OVS_USD_RESOLVER_API_VERSION;
}

Status ovstorage_usd_resolver_initialize(void* exported_stack_handle, const char* openusd_library_path)
try
{
    auto& state = processState();
    // A concurrent shutdown can hold this lock while it drains storage.
    // Give up the GIL before contending for it, and restore only after unlock.
    std::optional<detail::BlockingWaitScope> wait;
    std::unique_lock lock(state.mutex, std::defer_lock);
    [[maybe_unused]] Status status = OVS_USD_RESOLVER_OK;
    try
    {
        wait.emplace();
        lock.lock();
    }
    catch (...)
    {
        // Even here the caller retains an invalid pair and transfers a valid one.
        status = report(OVS_USD_RESOLVER_INTERNAL, "could not lock the resolver for initialization");
    }
    const detail::WaitsUnderLock nested;
#if defined(OVS_USD_RESOLVER_CORE_HAS_OVSTORAGE_PLUGIN_ABI)
    auto* stack = static_cast<OvStoragePlugin_LayerHandle*>(exported_stack_handle);
    if (!openusd_library_path || !*openusd_library_path)
        return report(OVS_USD_RESOLVER_INVALID_ARGUMENT, "a nonempty OpenUSD library path is required");
    if (!canConsume(stack))
        return report(OVS_USD_RESOLVER_INVALID_ARGUMENT,
                      "the exported stack needs a non-null state and full-sized vtable with a drop callback");
    std::string runtimeDirectory;
    if (status == OVS_USD_RESOLVER_OK)
        status = prepareInstall(state, openusd_library_path, runtimeDirectory);
    if (status == OVS_USD_RESOLVER_INVALID_ARGUMENT)
        return status;
    return consumeStack(state, *stack, status, runtimeDirectory);
#else
    (void)exported_stack_handle;
    (void)openusd_library_path;
    return report(OVS_USD_RESOLVER_INVALID_ARGUMENT,
                  "this core was built without ovstorage's plug-in ABI header and the handle was not touched");
#endif
}
catch (...)
{
    return report(OVS_USD_RESOLVER_INTERNAL, "resolver initialization failed");
}

Status ovstorage_usd_resolver_shutdown(int32_t* live_leases)
try
{
    auto& state = processState();
    const detail::BlockingWaitScope wait;
    std::lock_guard lock(state.mutex);
    // The outer scope also covers the nested wait in ResolverStorage::close().
    const detail::WaitsUnderLock nested;
    int32_t unused = 0;
    if (!live_leases)
        live_leases = &unused;
    *live_leases = 0;
    if (!state.initialized)
        return OVS_USD_RESOLVER_OK;

    char message[1024]{};
    const auto result = state.table->shutdown(live_leases, message, sizeof(message));
    if (result == OVS_USD_RESOLVER_OK || result == OVS_USD_RESOLVER_LEASES_LIVE)
        state.initialized = false;
    message[sizeof(message) - 1] = '\0';
    return report(result, message);
}
catch (...)
{
    return report(OVS_USD_RESOLVER_INTERNAL, "resolver shutdown failed");
}

const char* ovstorage_usd_resolver_last_error(void)
{
    return currentError();
}

const char* ovstorage_usd_resolver_get_last_error(void)
{
    return currentError();
}
