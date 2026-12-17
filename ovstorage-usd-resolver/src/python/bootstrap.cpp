// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#include "capi/openusd_entry.h"
#include "gil_release.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_plugin.h"
#include <pxr/base/plug/registry.h>
#include <pxr/base/plug/plugin.h>
#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#define OVS_BOOTSTRAP_API extern "C" __declspec(dllexport)
#else
#define OVS_BOOTSTRAP_API extern "C" __attribute__((visibility("default")))
#endif

extern "C" {
typedef void (*ovs_python_trace_fn)(void*, const char* operation, const char* identifier,
    const char* code, const char* status_message, const char* message);
// Python C API entry points the package passes in (#315), so this library
// links no Python: PyEval_SaveThread, PyEval_RestoreThread, the current
// thread state getter and, before Python 3.12, PyGILState_GetThisThreadState.
typedef void* (*ovs_python_save_thread_fn)();
typedef void (*ovs_python_restore_thread_fn)(void*);
typedef void* (*ovs_python_thread_state_fn)();
}

namespace
{
using namespace ovstorage::usd_resolver;
struct StorageHandle { std::shared_ptr<ResolverStorage> storage; };
struct Binding
{
    ScopedDefaultContext context;
    explicit Binding(std::shared_ptr<ResolverStorage> storage) : context(std::move(storage), "python") {}
};
thread_local std::vector<Binding*> bindings;
struct TraceCallbacks
{
    std::mutex mutex;
    std::condition_variable drained;
    std::condition_variable releaseReady;
    std::list<void*> released;
    std::size_t inFlight = 0;
    bool closed = false;
};
// Each traced storage retains the gate, even if a host keeps it past Python exit.
const auto traceCallbacks = std::make_shared<TraceCallbacks>();

struct TraceLifetime
{
    std::shared_ptr<TraceCallbacks> callbacks;
    // Allocate the notification before publishing the sink. Its destructor
    // can run on any native thread and must neither allocate nor enter Python.
    std::list<void*> token;

    explicit TraceLifetime(void* data) : callbacks(traceCallbacks), token{data} {}
    ~TraceLifetime()
    {
        std::lock_guard lock(callbacks->mutex);
        if (!callbacks->closed && token.front())
        {
            callbacks->released.splice(callbacks->released.end(), token);
            callbacks->releaseReady.notify_one();
        }
    }
};

struct AdmittedTrace
{
    TraceCallbacks& callbacks;
    ~AdmittedTrace()
    {
        std::lock_guard lock(callbacks.mutex);
        if (--callbacks.inFlight == 0 && callbacks.closed)
            callbacks.drained.notify_all();
    }
};

ResolverOptions pythonResolverOptions(int verifyExistence, ovs_python_trace_fn trace, void* traceData)
{
    auto options = defaultResolverOptions();
    options.resolveVerifiesExistence = verifyExistence != 0;
    if (trace)
    {
        auto lifetime = std::make_shared<TraceLifetime>(traceData);
        options.traceSink = [trace, traceData, lifetime](const ResolverTraceEvent& event) {
            const auto& callbacks = lifetime->callbacks;
            {
                std::lock_guard lock(callbacks->mutex);
                if (callbacks->closed) return;
                ++callbacks->inFlight;
            }
            const AdmittedTrace admission{*callbacks};
            const std::string code(toString(event.status.code));
            trace(traceData, event.operation.c_str(), event.identifier.c_str(), code.c_str(),
                event.status.message.c_str(), event.message.c_str());
        };
    }
    return options;
}

using python::GilRelease;
// Process lifetime, like the retained hook installations below.
auto* const gilReleaseGate = new python::GilReleaseGate;

void errorText(char* output, std::size_t capacity, const char* text) noexcept
{
    if (!output || capacity == 0) return;
    const auto size = std::min(capacity - 1, std::strlen(text));
    std::memcpy(output, text, size);
    output[size] = '\0';
}
void diagnostic(char* output, std::size_t capacity, const std::string& message)
{
    errorText(output, capacity, redactDiagnosticMessage(message).c_str());
}

const capi::OpenUsdEntryTable* openUsdEntry(char* error, std::size_t size)
{
    static const auto* const table = ovstorage_usd_resolver_openusd_entry(OVS_USD_RESOLVER_OPENUSD_ENTRY_VERSION);
    if (!table) errorText(error, size, "resolver plug-in does not support the required OpenUSD entry table version");
    return table;
}
}

// ABI 10 adds `ovs_python_set_default_storage_unscoped`, the canonical setter
// that takes no `DefaultStorageScope`, and makes `scope` in the legacy
// `ovs_python_set_default_storage` ignored rather than validated.
OVS_BOOTSTRAP_API unsigned ovs_python_abi_version() noexcept { return 10; }

// Installs the resolver's blocking-wait hook with the calling Python's GIL
// functions (#315): a thread that holds the GIL releases it while the
// resolver waits for its ovstorage stack, so Python code the stack runs on a
// worker thread can take it. `owner` is null from Python 3.12, where
// `current` is per thread. The package calls this once, before it creates a
// storage; the functions must stay valid for the life of the process. All
// four null removes the hook; a call with only some of the first three is
// refused and changes nothing.
OVS_BOOTSTRAP_API int ovs_python_set_gil_release(void* save, void* restore, void* current, void* owner,
    char* error, std::size_t size) noexcept
{
    try
    {
        if (!save && !restore && !current && !owner)
        {
            setBlockingWaitHook({});
            return 1;
        }
        if (!save || !restore || !current)
        { errorText(error, size, "PyEval_SaveThread, PyEval_RestoreThread and the thread state getter are required"); return 0; }
        // Kept for the life of the process: a wait that entered with an
        // earlier installation still leaves through it.
        static auto* const installed = new std::list<GilRelease>;
        static std::mutex installedMutex;
        GilRelease* release;
        {
            std::lock_guard lock(installedMutex);
            release = &installed->emplace_back(*gilReleaseGate,
                reinterpret_cast<ovs_python_save_thread_fn>(save),
                reinterpret_cast<ovs_python_restore_thread_fn>(restore),
                reinterpret_cast<ovs_python_thread_state_fn>(current),
                reinterpret_cast<ovs_python_thread_state_fn>(owner));
        }
        BlockingWaitHook hook;
        hook.enter = GilRelease::enter;
        hook.leave = GilRelease::leave;
        hook.userData = release;
        setBlockingWaitHook(hook);
        return 1;
    }
    catch (...) { errorText(error, size, "installing the GIL release failed"); return 0; }
}

// Called from a Python-owned thread through CDLL, with the GIL released.
// A null result ends the loop at shutdown.
OVS_BOOTSTRAP_API void* ovs_python_wait_released_trace() noexcept
{
    std::unique_lock lock(traceCallbacks->mutex);
    traceCallbacks->releaseReady.wait(lock, [] {
        return traceCallbacks->closed || !traceCallbacks->released.empty();
    });
    if (traceCallbacks->closed) return nullptr;
    void* data = traceCallbacks->released.front();
    traceCallbacks->released.pop_front();
    return data;
}

OVS_BOOTSTRAP_API void ovs_python_quiesce_traces() noexcept
{
    // The unconditional Python atexit CDLL call releases the GIL. Close and
    // drain admitted trace callbacks while GIL admission is still open, so an
    // already-admitted callback that calls another storage cannot deadlock
    // waiting for a worker (#315). Never hold the trace lock across GIL drain.
    {
        std::unique_lock lock(traceCallbacks->mutex);
        traceCallbacks->closed = true;
        traceCallbacks->releaseReady.notify_all();
        traceCallbacks->drained.wait(lock, [] { return traceCallbacks->inFlight == 0; });
    }
    gilReleaseGate->close();
    gilReleaseGate->drain();
}

OVS_BOOTSTRAP_API int ovs_python_register(const char* resources, char* error, std::size_t size) noexcept
{
    try
    {
        if (!resources || !*resources) { errorText(error, size, "plugin resources path is required"); return 0; }
        PXR_NS::PlugRegistry::GetInstance().RegisterPlugins(resources);
        if (!PXR_NS::PlugRegistry::GetInstance().GetPluginWithName("ovstorage USD Resolver"))
        { errorText(error, size, "resolver plugin metadata was not registered"); return 0; }
        return 1;
    }
    catch (...) { errorText(error, size, "plugin registration failed"); return 0; }
}

OVS_BOOTSTRAP_API void* ovs_python_storage_create(const char* config, const char* plugins,
    int verifyExistence, ovs_python_trace_fn trace, void* traceData, char* error, std::size_t size) noexcept
{
    try
    {
        if (!config || !*config) { errorText(error, size, "an explicit stack configuration path is required"); return nullptr; }
        const auto* table = openUsdEntry(error, size);
        if (!table) return nullptr;
        auto options = pythonResolverOptions(verifyExistence, trace, traceData);
        auto result = table->createStorageFromConfig(config, plugins, std::move(options));
        if (!result.status.ok()) { diagnostic(error, size, result.status.message); return nullptr; }
        return new StorageHandle { std::move(result.storage) };
    }
    catch (...) { errorText(error, size, "resolver storage construction failed"); return nullptr; }
}

OVS_BOOTSTRAP_API void* ovs_python_storage_adopt(void* exported, int verifyExistence,
    ovs_python_trace_fn trace, void* traceData, int* consumed, char* error, std::size_t size) noexcept
{
    if (consumed) *consumed = 0;
    if (!exported || !consumed)
    {
        errorText(error, size, "an exported stack box and consumed output are required");
        return nullptr;
    }
    auto* box = static_cast<OvStoragePlugin_LayerHandle*>(exported);
    try
    {
        const auto* table = openUsdEntry(error, size);
        if (!table) return nullptr;
        auto options = pythonResolverOptions(verifyExistence, trace, traceData);
        *consumed = 1;
        auto result = table->adoptExportedStack(*box, std::move(options));
        if (result.status.code == StorageErrorCode::InvalidArgument)
        {
            *consumed = 0;
            diagnostic(error, size, result.status.message);
            return nullptr;
        }
        *box = {};
        if (!result.status.ok())
        {
            diagnostic(error, size, result.status.message);
            return nullptr;
        }
        return new StorageHandle { std::move(result.storage) };
    }
    catch (...)
    {
        // An exception cannot safely return a potentially consumed handle.
        if (*consumed) *box = {};
        errorText(error, size, "exported stack adoption failed");
        return nullptr;
    }
}

// Deprecated scope parameter, retained until 2.0.0. Every int is accepted
// and ignored. The C++ compatibility setter owns the process-wide warning.
OVS_BOOTSTRAP_API int ovs_python_set_default_storage(void* handle, int /*scope*/, char* error, std::size_t size) noexcept
{
    try
    {
        setDefaultResolverStorage(handle ? static_cast<StorageHandle*>(handle)->storage : nullptr,
            DefaultStorageScope::ContextsAndUnboundCalls);
        return 1;
    }
    catch (...) { errorText(error, size, "setting the default storage failed"); return 0; }
}

// Canonical registration/clearing, without a deprecated scope or warning.
OVS_BOOTSTRAP_API int ovs_python_set_default_storage_unscoped(void* handle, char* error, std::size_t size) noexcept
{
    try
    {
        setDefaultResolverStorage(handle ? static_cast<StorageHandle*>(handle)->storage : nullptr);
        return 1;
    }
    catch (...) { errorText(error, size, "setting the default storage failed"); return 0; }
}

OVS_BOOTSTRAP_API int ovs_python_set_local_form_routing(int routing, char* error, std::size_t size) noexcept
{
    try
    {
        LocalFormRouting selected;
        switch (routing)
        {
        case 0: selected = LocalFormRouting::Route; break;
        case 1: selected = LocalFormRouting::KeepLocal; break;
        default: errorText(error, size, "unknown local-form routing"); return 0;
        }
        const auto status = setPrimaryLocalFormRouting(selected);
        if (!status.ok()) { diagnostic(error, size, status.message); return 0; }
        return 1;
    }
    catch (...) { errorText(error, size, "setting local-form routing failed"); return 0; }
}

OVS_BOOTSTRAP_API int ovs_python_set_default_search_path(const char* const* entries, std::size_t count,
    char* error, std::size_t size) noexcept
{
    try
    {
        if (!entries && count != 0) { errorText(error, size, "search path entries are required"); return 0; }
        std::vector<std::string> directories;
        directories.reserve(count);
        for (std::size_t index = 0; index < count; ++index)
        {
            if (!entries[index]) { errorText(error, size, "search path entry is null"); return 0; }
            directories.emplace_back(entries[index]);
        }
        const auto status = setDefaultSearchPath(directories);
        if (!status.ok()) { diagnostic(error, size, status.message); return 0; }
        return 1;
    }
    catch (...) { errorText(error, size, "setting the default search path failed"); return 0; }
}

OVS_BOOTSTRAP_API int ovs_python_set_write_message(const char* message, char* error, std::size_t size) noexcept
{
    try
    {
        if (!message) { errorText(error, size, "write message text is required"); return 0; }
        setDefaultWriteMessage(message);
        return 1;
    }
    catch (...) { errorText(error, size, "setting the write message failed"); return 0; }
}

OVS_BOOTSTRAP_API int ovs_python_clear_write_message(char* error, std::size_t size) noexcept
{
    try
    {
        clearDefaultWriteMessage();
        return 1;
    }
    catch (...) { errorText(error, size, "clearing the write message failed"); return 0; }
}

OVS_BOOTSTRAP_API int ovs_python_storage_release_stack(void* handle, int* liveLeases,
    char* error, std::size_t size) noexcept
{
    try
    {
        if (!handle) { errorText(error, size, "storage handle is required"); return 0; }
        const auto count = static_cast<StorageHandle*>(handle)->storage->close();
        if (liveLeases) *liveLeases = static_cast<int>(count);
        return 1;
    }
    catch (...) { errorText(error, size, "releasing the stack failed"); return 0; }
}

OVS_BOOTSTRAP_API void ovs_python_storage_destroy(void* handle) noexcept
{
    delete static_cast<StorageHandle*>(handle);
}

OVS_BOOTSTRAP_API void* ovs_python_bind(void* handle, char* error, std::size_t size) noexcept
{
    try
    {
        if (!handle) { errorText(error, size, "storage is closed"); return nullptr; }
        auto binding = std::make_unique<Binding>(static_cast<StorageHandle*>(handle)->storage);
        bindings.push_back(binding.get());
        return binding.release();
    }
    catch (...) { errorText(error, size, "context binding failed"); return nullptr; }
}

OVS_BOOTSTRAP_API int ovs_python_unbind(void* handle, char* error, std::size_t size) noexcept
{
    auto* binding = static_cast<Binding*>(handle);
    // Test the thread-local stack before dereferencing a potentially stale
    // handle. Wrong-thread/out-of-order exits leave the valid binding intact.
    if (bindings.empty() || bindings.back() != binding)
    { errorText(error, size, "context must exit on its entering thread in reverse nesting order"); return 0; }
    bindings.pop_back();
    delete binding;
    return 1;
}
