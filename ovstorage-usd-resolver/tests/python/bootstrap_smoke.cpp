// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_defaults.h"
#include "../openusd/support/fake_storage_bridge.hpp"

#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/diagnosticMgr.h>
#include <pxr/usd/sdf/layer.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

extern "C" {
int ovs_test_close_cancels_held_operations(int (*closeOwner)(void*));
typedef void (*ovs_python_trace_fn)(void*, const char*, const char*, const char*, const char*, const char*);
unsigned ovs_python_abi_version() noexcept;
void ovs_python_quiesce_traces() noexcept;
void* ovs_python_storage_adopt(void*, int, ovs_python_trace_fn, void*, int*, char*, std::size_t) noexcept;
void* ovs_python_storage_create(const char*, const char*, int, ovs_python_trace_fn, void*, char*, std::size_t) noexcept;
int ovs_python_storage_release_stack(void*, int*, char*, std::size_t) noexcept;
void ovs_python_storage_destroy(void*) noexcept;
int ovs_python_set_default_storage(void*, int, char*, std::size_t) noexcept;
int ovs_python_set_default_storage_unscoped(void*, char*, std::size_t) noexcept;
int ovs_python_set_local_form_routing(int, char*, std::size_t) noexcept;
int ovs_python_set_default_search_path(const char* const*, std::size_t, char*, std::size_t) noexcept;
int ovs_python_set_write_message(const char*, char*, std::size_t) noexcept;
int ovs_python_clear_write_message(char*, std::size_t) noexcept;
int ovs_python_set_gil_release(void*, void*, void*, void*, char*, std::size_t) noexcept;
}

namespace
{
int failures = 0;
void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

// The native compatibility entry and C++ overload must share one warning.
class DeprecationRecorder final : public PXR_NS::TfDiagnosticMgr::Delegate
{
public:
    DeprecationRecorder() { PXR_NS::TfDiagnosticMgr::GetInstance().AddDelegate(this); }
    ~DeprecationRecorder() override { PXR_NS::TfDiagnosticMgr::GetInstance().RemoveDelegate(this); }
    void IssueError(const PXR_NS::TfError&) override {}
    void IssueStatus(const PXR_NS::TfStatus&) override {}
    void IssueFatalError(const PXR_NS::TfCallContext&, const std::string&) override { std::abort(); }
    void IssueWarning(const PXR_NS::TfWarning& warning) override
    {
        if (warning.GetCommentary().find("DefaultStorageScope") != std::string::npos) ++count;
    }
    std::atomic<int> count{0};
};

void checkSearchPath()
{
    namespace ovsr = ovstorage::usd_resolver;
    char error[2048]{};
    const char* entries[] = { "assets", "https://example.com/library" };
    const std::vector<std::string> expected{ entries[0], entries[1] };
    require(ovs_python_set_default_search_path(entries, 2, error, sizeof(error)) == 1
            && ovsr::getDefaultSearchPath() == expected,
        "local and remote search roots are preserved in order");

    const char* invalid[] = { "replacement", "file:///assets" };
    require(ovs_python_set_default_search_path(invalid, 2, error, sizeof(error)) == 0
            && std::string(error).find("not supported") != std::string::npos
            && ovsr::getDefaultSearchPath() == expected,
        "an unsupported search root reports the native diagnostic and preserves the search path");
    const char* malformed[] = { "replacement", nullptr };
    require(ovs_python_set_default_search_path(malformed, 2, error, sizeof(error)) == 0
            && std::string(error).find("search path entry is null") != std::string::npos
            && ovsr::getDefaultSearchPath() == expected,
        "a null entry is rejected without applying preceding entries");
    require(ovs_python_set_default_search_path(nullptr, 1, error, sizeof(error)) == 0
            && std::string(error).find("search path entries are required") != std::string::npos
            && ovsr::getDefaultSearchPath() == expected,
        "a missing non-empty array is rejected and preserves the search path");
    require(ovs_python_set_default_search_path(nullptr, 0, error, sizeof(error)) == 1
            && ovsr::getDefaultSearchPath().empty(),
        "an empty array clears the search path");
}

void checkWriteMessages(const char* pluginResourceDirectory)
{
    namespace ovsr = ovstorage::usd_resolver;
    auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
    auto fixture = ovsr::test_support::makeStorageCapturingBridge(objects, true);
    require(fixture.ok(), "write-message storage creation succeeds");
    if (!fixture.ok())
    {
        return;
    }

    PXR_NS::PlugRegistry::GetInstance().RegisterPlugins(pluginResourceDirectory);
    ovsr::ScopedDefaultContext binding(fixture.result.storage);
    const std::string url = ovsr::defaultResolverOptions().remoteUriSchemes.front()
        + "://example.com/python-checkpoint.usda";
    auto layer = PXR_NS::SdfLayer::CreateNew(url);
    require(static_cast<bool>(layer), "write-message layer creation succeeds");
    if (!layer)
    {
        return;
    }

    auto saveAndCheck = [&](const std::optional<std::string>& expected, const std::string& label) {
        layer->SetComment(label);
        require(layer->IsDirty(), label + " dirties the layer before saving");
        fixture.bridge->clearWriteRequests();
        require(layer->Save(), label + " saves the layer");
        const auto& requests = fixture.bridge->writeRequests();
        require(requests.size() == 1, label + " issues exactly one bridge write");
        if (requests.size() == 1)
        {
            require(requests.front().identifier == url, label + " writes the intended layer");
            require(requests.front().message == expected, label + " carries the expected message");
        }
    };

    char error[2048]{};
    const std::string message = u8"checkpoint from Python \u2713";
    require(ovs_python_set_write_message(message.c_str(), error, sizeof(error)) == 1,
        "setting the process default write message succeeds");
    saveAndCheck(message, "Python set write message");
    require(ovs_python_set_write_message(nullptr, error, sizeof(error)) == 0
            && std::string(error).find("write message text is required") != std::string::npos,
        "a null write message is rejected with the text requirement");
    require(ovs_python_clear_write_message(error, sizeof(error)) == 1,
        "clearing the process default write message succeeds");
    saveAndCheck(std::nullopt, "Python clear write message");

    // Seed another message so an empty-set no-op cannot pass after clearing.
    require(ovs_python_set_write_message("before empty clear", error, sizeof(error)) == 1,
        "setting another process default write message succeeds");
    saveAndCheck("before empty clear", "Python set another write message");
    require(ovs_python_set_write_message("", error, sizeof(error)) == 1,
        "an empty write message is accepted to clear the process default");
    saveAndCheck(std::nullopt, "Python empty write message");
    require(ovs_python_clear_write_message(error, sizeof(error)) == 1,
        "clearing an empty process default write message succeeds");
}

// Stand-ins for PyEval_SaveThread, PyEval_RestoreThread and the thread
// state getters, so the GIL release is checked without a Python (#315).
struct FakeGil
{
    static inline int threadState = 0;
    static inline int otherThreadState = 0;
    static inline void* current = &threadState;
    static inline void* owner = &threadState;
    static inline int saves = 0;
    static inline int restores = 0;
    static inline std::atomic<bool> held{ true };
    static void* save()
    {
        ++saves;
        held = false;
        return &threadState;
    }
    static void restore(void* state)
    {
        ++restores;
        require(state == &threadState, "restore receives the saved thread state");
        held = true;
    }
    // A nested scope must see no thread state while the fake GIL is released.
    static void* currentState() { return held.load() ? current : nullptr; }
    static void* ownerState() { return owner; }
};

// The fake GIL state observed when the concrete ovstorage bridge's constructor
// lists the adopted Layer's address roots: 1 held, 0 released, -1 not reached.
// Record only the constructor's first snapshot, not later storage listings.
std::atomic<int> g_gilHeldDuringConstruction{ -1 };
std::atomic<bool> g_constructionProbeUsed{ false };

// An exported Layer whose `list_address_roots` is the concrete bridge's
// constructor-time work under test: the constructor calls it through the
// imported proxy while the adopting thread waits for the answer.
struct ConstructionProbeLayer
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    int drops = 0;
    ConstructionProbeLayer()
    {
        vtable.drop = [](void* state) {
            ++static_cast<ConstructionProbeLayer*>(state)->drops;
        };
        vtable.list_address_roots = [](void* state,
                                       const OvStoragePlugin_ListAddressRootsRequest* request,
                                       const OvStoragePlugin_CancelTokenFFI* cancel,
                                       OvStoragePlugin_OnComplete onComplete,
                                       void* userData) {
            if (!g_constructionProbeUsed.exchange(true))
            {
                g_gilHeldDuringConstruction.store(FakeGil::held.load() ? 1 : 0);
            }
            // Everything else, releasing the request and answering Unsupported
            // included, stays with the runtime's own slot: an empty root list
            // is a valid construction shape, and construction success is not
            // what this probe measures.
            OVSTORAGE_UNSUPPORTED_VTABLE.list_address_roots(state, request, cancel, onComplete, userData);
        };
    }
    OvStoragePlugin_LayerHandle exported() { return { this, &vtable }; }
};

void checkGilRelease()
{
    namespace ovsr = ovstorage::usd_resolver;
    auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
    auto fixture = ovsr::test_support::makeStorageCapturingBridge(objects);
    require(fixture.ok(), "GIL-release storage creation succeeds");
    if (!fixture.ok())
    {
        return;
    }
    const auto scheme = ovsr::defaultResolverOptions().remoteUriSchemes.front();
    int probe = 0;
    const auto statOnce = [&]() {
        FakeGil::saves = FakeGil::restores = 0;
        fixture.result.storage->stat(scheme + "://example.com/gil-" + std::to_string(++probe) + ".usda");
    };

    char error[2048]{};
    auto* const save = reinterpret_cast<void*>(&FakeGil::save);
    auto* const restore = reinterpret_cast<void*>(&FakeGil::restore);
    auto* const current = reinterpret_cast<void*>(&FakeGil::currentState);
    auto* const owner = reinterpret_cast<void*>(&FakeGil::ownerState);
    require(ovs_python_set_gil_release(save, restore, nullptr, nullptr, error, sizeof(error)) == 0
            && std::string(error).find("thread state getter") != std::string::npos,
        "a GIL release without a thread state getter is refused");
    statOnce();
    require(FakeGil::saves == 0, "a refused GIL release installs nothing");

    require(ovs_python_set_gil_release(save, restore, current, nullptr, error, sizeof(error)) == 1,
        "installing the Python 3.12+ GIL release succeeds");
    statOnce();
    require(FakeGil::saves > 0 && FakeGil::saves == FakeGil::restores && FakeGil::held,
        "a bridge call releases the held GIL and takes it back");
    FakeGil::current = nullptr;
    statOnce();
    require(FakeGil::saves == 0, "a thread without the GIL releases nothing");

    require(ovs_python_set_gil_release(save, restore, current, owner, error, sizeof(error)) == 1,
        "installing the pre-3.12 GIL release succeeds");
    FakeGil::current = &FakeGil::otherThreadState;
    statOnce();
    require(FakeGil::saves == 0, "a thread whose state is not the GIL holder's releases nothing");
    FakeGil::current = &FakeGil::threadState;
    statOnce();
    require(FakeGil::saves > 0 && FakeGil::saves == FakeGil::restores && FakeGil::held,
        "the GIL holder's own thread releases and takes back the GIL");

    require(ovs_python_set_gil_release(nullptr, nullptr, nullptr, nullptr, error, sizeof(error)) == 1,
        "clearing the GIL release succeeds");
    statOnce();
    require(FakeGil::saves == 0, "a cleared GIL release is not called");
}

// Adoption constructs the concrete bridge inside the storage's own factory.
// One GIL release must span its root snapshot and the storage's initial listing.
void checkConstructionCoversConcreteBridge()
{
    char error[2048]{};

    // Control: without a hook the constructor lists the address roots while
    // the creating thread still holds the fake GIL.
    {
        ConstructionProbeLayer layer;
        auto box = layer.exported();
        g_gilHeldDuringConstruction.store(-1);
        g_constructionProbeUsed.store(false);
        int consumed = 0;
        void* handle = ovs_python_storage_adopt(&box, 0, nullptr, nullptr, &consumed, error, sizeof(error));
        require(handle && consumed == 1,
            std::string("adopting a probe layer without a hook succeeds: ") + error);
        require(g_constructionProbeUsed.load(),
            "the concrete bridge constructor lists the adopted layer's address roots");
        require(g_gilHeldDuringConstruction.load() == 1,
            "without a hook the constructor's listing runs with the fake GIL held");
        if (handle)
        {
            int leases = -1;
            require(ovs_python_storage_release_stack(handle, &leases, error, sizeof(error)) == 1,
                std::string("releasing the probe storage succeeds: ") + error);
        }
        ovs_python_storage_destroy(handle);
        require(layer.drops == 1, "the probe layer is dropped exactly once");
    }

    auto* const save = reinterpret_cast<void*>(&FakeGil::save);
    auto* const restore = reinterpret_cast<void*>(&FakeGil::restore);
    auto* const current = reinterpret_cast<void*>(&FakeGil::currentState);
    require(ovs_python_set_gil_release(save, restore, current, nullptr, error, sizeof(error)) == 1,
        std::string("installing the GIL release for construction succeeds: ") + error);

    // With the hook installed the constructor's listing observes a released
    // GIL: it is inside the scope the core enters around its bridge factory,
    // not merely a bridge call after construction.
    {
        ConstructionProbeLayer layer;
        auto box = layer.exported();
        const int savesBefore = FakeGil::saves;
        const int restoresBefore = FakeGil::restores;
        g_gilHeldDuringConstruction.store(-1);
        g_constructionProbeUsed.store(false);
        int consumed = 0;
        void* handle = ovs_python_storage_adopt(&box, 0, nullptr, nullptr, &consumed, error, sizeof(error));
        require(handle && consumed == 1,
            std::string("adopting a probe layer with the hook succeeds: ") + error);
        require(g_constructionProbeUsed.load(),
            "the concrete bridge constructor lists the adopted layer's address roots");
        require(g_gilHeldDuringConstruction.load() == 0,
            "the constructor's listing runs with the fake GIL released");
        require(FakeGil::saves - savesBefore == 1 && FakeGil::restores - restoresBefore == 1,
            "one GIL release covers both listings during adoption");
        require(FakeGil::held, "construction returns with the fake GIL held again");
        if (handle)
        {
            int leases = -1;
            require(ovs_python_storage_release_stack(handle, &leases, error, sizeof(error)) == 1,
                std::string("releasing the probe storage succeeds: ") + error);
            require(FakeGil::saves == FakeGil::restores, "every construction-time wait took the GIL back");
        }
        ovs_python_storage_destroy(handle);
        require(layer.drops == 1, "the probe layer is dropped exactly once");
    }

    require(FakeGil::saves == FakeGil::restores, "construction leaves the fake GIL as it found it");
    require(ovs_python_set_gil_release(nullptr, nullptr, nullptr, nullptr, error, sizeof(error)) == 1,
        "clearing the construction GIL release succeeds");
}

void checkCheckedConfigurationCoversConstruction()
{
    namespace ovsr = ovstorage::usd_resolver;
    const std::string config = "[ovstorage]\nroot = \"file\"\n[ovstorage.layers.file]\n";
    std::error_code fileError;
    auto file = ovsr::test_support::createFakeLeaseFile("gil-config.toml",
        std::vector<std::uint8_t>(config.begin(), config.end()), fileError);
    require(file && !fileError, "the checked configuration fixture is created");
    if (!file) return;
    char error[2048]{};
    require(ovs_python_set_gil_release(reinterpret_cast<void*>(&FakeGil::save),
                reinterpret_cast<void*>(&FakeGil::restore), reinterpret_cast<void*>(&FakeGil::currentState),
                nullptr, error, sizeof(error)) == 1, "installing the checked configuration hook succeeds");
    const auto savesBefore = FakeGil::saves;
    const auto restoresBefore = FakeGil::restores;
    const auto path = file->path().u8string();
    void* handle = ovs_python_storage_create(path.c_str(), nullptr, 0, nullptr, nullptr, error, sizeof(error));
    require(handle, std::string("checked file configuration creates a storage: ") + error);
    require(FakeGil::saves - savesBefore == 1 && FakeGil::restores - restoresBefore == 1,
        "one GIL release spans checked configuration and the storage's initial listing");
    ovs_python_storage_destroy(handle);

    const auto missing = path + ".missing";
    handle = ovs_python_storage_create(missing.c_str(), nullptr, 0, nullptr, nullptr, error, sizeof(error));
    require(!handle && std::string(error).find("StackConfig::from_toml_path failed") != std::string::npos,
        "deferred bridge creation preserves checked configuration failures");
    ovs_python_storage_destroy(handle);
    require(ovs_python_set_gil_release(nullptr, nullptr, nullptr, nullptr, error, sizeof(error)) == 1,
        "clearing the checked configuration hook succeeds");
}

// Bounded latches for a single admitted caller during the real bootstrap's
// close/drain. Other threads have no fake thread state and cannot keep the
// gate's in-flight count above zero on this caller's behalf.
struct ShutdownLatch
{
    std::promise<void> arrived, release;
    std::future<void> arrivedFuture = arrived.get_future();
    std::future<void> releaseFuture = release.get_future();
    void block()
    {
        arrived.set_value();
        if (releaseFuture.wait_for(std::chrono::seconds(10)) != std::future_status::ready)
            std::abort();
    }
    bool wait() { return arrivedFuture.wait_for(std::chrono::seconds(5)) == std::future_status::ready; }
    void open() { release.set_value(); }
};

struct ShutdownGil
{
    static inline thread_local bool caller = false;
    static inline int state = 0;
    static inline std::atomic<bool> held{ true };
    static inline std::atomic<int> saves{ 0 }, restores{ 0 };
    static inline ShutdownLatch restoring;
    static void* current() { return caller && held.load() ? &state : nullptr; }
    static void* save() { ++saves; held = false; return &state; }
    static void restore(void* token)
    {
        if (token != &state) std::abort();
        restoring.block();
        ++restores;
        held = true;
    }
};

struct ShutdownProbeLayer
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    std::atomic<int> listings{ 0 }, heldListings{ 0 }, drops{ 0 };
    ShutdownLatch firstListing;
    ShutdownProbeLayer()
    {
        vtable.drop = [](void* state) { ++static_cast<ShutdownProbeLayer*>(state)->drops; };
        vtable.list_address_roots = [](void* state,
                                       const OvStoragePlugin_ListAddressRootsRequest* request,
                                       const OvStoragePlugin_CancelTokenFFI* cancel,
                                       OvStoragePlugin_OnComplete onComplete,
                                       void* userData) {
            auto& layer = *static_cast<ShutdownProbeLayer*>(state);
            if (ShutdownGil::held) ++layer.heldListings;
            if (layer.listings.fetch_add(1) == 0) layer.firstListing.block();
            OVSTORAGE_UNSUPPORTED_VTABLE.list_address_roots(state, request, cancel, onComplete, userData);
        };
    }
    OvStoragePlugin_LayerHandle exported() { return { this, &vtable }; }
};

struct Layer
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    int drops = 0;
    Layer()
    {
        vtable.drop = [](void* state) {
            auto& layer = *static_cast<Layer*>(state);
            ++layer.drops;
            // The bootstrap must capture the ABI before consumption.
            layer.vtable.abi_version = 0;
        };
    }
    OvStoragePlugin_LayerHandle exported() { return { this, &vtable }; }
};

void checkReleaseStackCancelsHeldOperations()
{
    const auto release = [](void* handle) {
        int leases = -1;
        char error[2048]{};
        const int released = ovs_python_storage_release_stack(handle, &leases, error, sizeof(error));
        ovs_python_storage_destroy(handle);
        if (!released)
            std::cerr << "FAIL: release_stack: " << error << '\n';
        return released && leases == 0 ? 1 : 0;
    };
    require(ovs_test_close_cancels_held_operations(release) == 1,
        "release_stack cancels held operations and returns zero live leases");
}

void checkTraceCallbackAndQuiesce()
{
    namespace ovsr = ovstorage::usd_resolver;
    using TraceFields = std::array<std::string, 5>;
    static std::vector<TraceFields> events;
    static std::promise<void> callbackEntered;
    static std::promise<void> releaseCallback;
    auto record = [](void* data, const char* operation, const char* identifier, const char* code,
                      const char* statusMessage, const char* message) {
        require(data == &events, "trace callback receives its user data");
        if (std::string_view(operation) == "test.hold")
        {
            callbackEntered.set_value();
            releaseCallback.get_future().wait();
            return;
        }
        events.push_back({operation, identifier, code, statusMessage, message});
    };

    Layer layer;
    auto box = layer.exported();
    int consumed = 0;
    char error[2048]{};
    void* handle = ovs_python_storage_adopt(&box, 0, record, &events, &consumed, error, sizeof(error));
    require(handle && consumed == 1, std::string("adopting the traced layer succeeds: ") + error);
    if (!handle) return;
    require(ovs_python_set_default_storage_unscoped(handle, error, sizeof(error)) == 1,
        "installing the traced default succeeds");
    auto storage = ovsr::getDefaultResolverStorage();
    ovs_python_storage_destroy(handle);
    require(static_cast<bool>(storage), "the default retains the traced storage");
    if (!storage) return;

    const auto scheme = ovsr::defaultResolverOptions().remoteUriSchemes.front();
    const auto url = scheme + "://example.com/missing.usda";
    const auto result = storage->materialize(url);
    require(!result.ok(), "materializing the missing object fails");
    const TraceFields begin{"open_asset.begin", url, "success", "", ""};
    const TraceFields end{"open_asset.end", url, std::string(ovsr::toString(result.status.code)),
        result.status.message, result.status.message};
    require(std::find(events.begin(), events.end(), begin) != events.end(), "the callback receives open_asset.begin");
    require(std::find(events.begin(), events.end(), end) != events.end(), "open_asset.end carries the failure cause");

    const auto signedUrl = url + "?token=secret";
    storage->emitTrace("resolve.end", signedUrl, ovsr::StorageStatus::error(
        ovsr::StorageErrorCode::NotFound, "missing " + signedUrl), "checked " + signedUrl);
    const auto redacted = url + "?<redacted>";
    require(!events.empty() && events.back() == TraceFields{"resolve.end", redacted, "not_found",
        "missing " + redacted, "checked " + redacted}, "the callback preserves both redacted messages");

    require(ovs_python_set_default_storage_unscoped(nullptr, error, sizeof(error)) == 1,
        "clearing the traced default succeeds");
    using namespace std::chrono_literals;
    // Keep only the trace callback in flight (no admitted GIL wait) so the
    // trace drain itself is checked in isolation.
    auto worker = std::async(std::launch::async, [&] {
        storage->emitTrace("test.hold", url, ovsr::StorageStatus::success());
    });
    require(callbackEntered.get_future().wait_for(5s) == std::future_status::ready,
        "the worker enters the trace callback before shutdown");
    auto quiesce = std::async(std::launch::async, ovs_python_quiesce_traces);

    // Observe admission closing while the worker is still inside the callback.
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    std::size_t beforeProbe;
    do
    {
        beforeProbe = events.size();
        storage->emitTrace("test.probe", url, ovsr::StorageStatus::success());
        if (events.size() == beforeProbe) break;
        std::this_thread::yield();
    } while (std::chrono::steady_clock::now() < deadline);
    require(events.size() == beforeProbe, "shutdown refuses new traces while draining the admitted one");
    require(quiesce.wait_for(20ms) == std::future_status::timeout,
        "shutdown waits for the held trace callback");
    releaseCallback.set_value();
    worker.get();
    require(quiesce.wait_for(5s) == std::future_status::ready,
        "shutdown completes once the held trace callback returns");
    quiesce.get();

    const auto count = events.size();
    require(!storage->materialize(url).ok(), "materializing through the retained storage still fails");
    require(events.size() == count, "quiescing suppresses callbacks from the retained storage");
}

void checkGilDrainOnQuiesce()
{
    namespace ovsr = ovstorage::usd_resolver;
    using namespace std::chrono_literals;
    char error[2048]{};
    ShutdownProbeLayer adoptingLayer;
    int adoptingConsumed = 0;
    char adoptingError[2048]{};
    require(ovs_python_set_gil_release(reinterpret_cast<void*>(&ShutdownGil::save),
                reinterpret_cast<void*>(&ShutdownGil::restore), reinterpret_cast<void*>(&ShutdownGil::current),
                nullptr, error, sizeof(error)) == 1, "installing the shutdown GIL hook succeeds");
    auto adopting = std::async(std::launch::async, [&]() {
        ShutdownGil::caller = true;
        auto exported = adoptingLayer.exported();
        return ovs_python_storage_adopt(&exported, 0, nullptr, nullptr,
            &adoptingConsumed, adoptingError, sizeof(adoptingError));
    });
    require(adoptingLayer.firstListing.wait(), "the single GIL-holding caller reaches the first listing");
    auto quiesce = std::async(std::launch::async, ovs_python_quiesce_traces);
    require(quiesce.wait_for(20ms) == std::future_status::timeout,
        "the real shutdown export drains the sole admitted GIL wait");
    adoptingLayer.firstListing.open();
    require(ShutdownGil::restoring.wait(), "the adopting caller reaches its GIL restore");
    require(adoptingLayer.listings == 2,
        "both adoption listings finish before the sole caller starts restoring the GIL");
    require(quiesce.wait_for(20ms) == std::future_status::timeout,
        "the real shutdown drain stays blocked through completion of GIL restore");
    ShutdownGil::restoring.open();
    void* adoptingHandle = adopting.get();
    require(quiesce.wait_for(5s) == std::future_status::ready,
        "the real shutdown drain finishes once the sole GIL restore completes");
    quiesce.get();
    require(adoptingHandle && adoptingConsumed == 1,
        std::string("adoption completes across shutdown: ") + adoptingError);
    require(adoptingLayer.listings == 2 && adoptingLayer.heldListings == 0,
        "neither adoption listing runs with the GIL held after shutdown closes admission");
    require(ShutdownGil::saves == 1 && ShutdownGil::restores == 1 && ShutdownGil::held,
        "one admission spans adoption through the completed restore");
    ovs_python_storage_destroy(adoptingHandle);
    require(adoptingLayer.drops == 1, "the shutdown adoption releases its layer exactly once");

    require(ovs_python_set_gil_release(reinterpret_cast<void*>(&FakeGil::save),
                reinterpret_cast<void*>(&FakeGil::restore), reinterpret_cast<void*>(&FakeGil::currentState),
                nullptr, error, sizeof(error)) == 1, "installing after shutdown cannot reopen the gate");
    const int savedAtShutdown = FakeGil::saves;
    auto afterShutdown = ovsr::test_support::makeStorageCapturingBridge(
        std::make_shared<ovsr::test_support::ObjectMap>());
    require(afterShutdown.ok(), "storage construction after quiesce remains available to native callers");
    require(FakeGil::saves == savedAtShutdown && FakeGil::held,
        "the real bootstrap shutdown export permanently closes GIL-release admission");
    require(ovs_python_set_gil_release(nullptr, nullptr, nullptr, nullptr, error, sizeof(error)) == 1,
        "clearing the shutdown test hook succeeds");
}

struct TraceNestedGil
{
    static inline thread_local bool caller = false;
    static inline int state = 0;
    static inline std::atomic<bool> held{ false };
    static inline std::atomic<int> saves{ 0 }, restores{ 0 };
    static void* current() { return caller && held.load() ? &state : nullptr; }
    static void* save() { ++saves; held.store(false); return &state; }
    static void restore(void* token)
    {
        if (token != &state) std::abort();
        ++restores;
        held.store(true);
    }
};

struct TraceNestedProbeBridge final : ovstorage::usd_resolver::StorageBridge
{
    std::atomic<int> stats{ 0 }, heldStats{ 0 };
    ovstorage::usd_resolver::StorageCapabilities capabilities() const override { return {}; }
    ovstorage::usd_resolver::StorageStatResult stat(std::string_view) override
    {
        ++stats;
        if (TraceNestedGil::held.load()) ++heldStats;
        ovstorage::usd_resolver::StorageObjectMetadata metadata;
        metadata.size = 1;
        return { ovstorage::usd_resolver::StorageStatus::success(), metadata };
    }
    ovstorage::usd_resolver::StorageReadResult read(const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        return { ovstorage::usd_resolver::StorageStatus::error(
                     ovstorage::usd_resolver::StorageErrorCode::Unsupported, "unused"),
            {}, std::nullopt };
    }
    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view) override
    {
        return { ovstorage::usd_resolver::StorageStatus::error(
                     ovstorage::usd_resolver::StorageErrorCode::Unsupported, "unused"),
            {}, nullptr, std::nullopt };
    }
    ovstorage::usd_resolver::StorageWriteResult write(const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        return { ovstorage::usd_resolver::StorageStatus::error(
                     ovstorage::usd_resolver::StorageErrorCode::Unsupported, "unused"),
            std::nullopt };
    }
};

void checkTraceCallbackNestedWaitOnQuiesce()
{
    namespace ovsr = ovstorage::usd_resolver;
    using namespace std::chrono_literals;
    char error[2048]{};

    TraceNestedProbeBridge* secondBridge = nullptr;
    auto secondOptions = ovsr::defaultResolverOptions();
    secondOptions.storageBridgeFactory = [&]() -> std::unique_ptr<ovsr::StorageBridge> {
        auto bridge = std::make_unique<TraceNestedProbeBridge>();
        secondBridge = bridge.get();
        return bridge;
    };
    auto secondCreated = ovsr::createResolverStorage(std::move(secondOptions));
    require(secondCreated.ok() && secondCreated.storage && secondBridge,
        "creating the second storage for nested shutdown trace test succeeds");
    if (!secondCreated.ok() || !secondCreated.storage || !secondBridge) return;

    require(ovs_python_set_gil_release(reinterpret_cast<void*>(&TraceNestedGil::save),
                reinterpret_cast<void*>(&TraceNestedGil::restore),
                reinterpret_cast<void*>(&TraceNestedGil::current),
                nullptr, error, sizeof(error)) == 1,
        "installing the trace-nested shutdown GIL hook succeeds");

    struct CallbackContext
    {
        std::shared_ptr<ovsr::ResolverStorage> secondStorage;
        std::string url;
        std::atomic<int> probes{ 0 };
        ShutdownLatch nestedCall;
        std::atomic<bool> nestedStatOk{ false };
        std::atomic<bool> restoredBeforeReturn{ false };
    };
    const auto scheme = ovsr::defaultResolverOptions().remoteUriSchemes.front();
    CallbackContext context{ secondCreated.storage, scheme + "://example.com/trace-nested.usda" };
    auto onTrace = [](void* data, const char* operation, const char*, const char*, const char*, const char*) {
        auto& ctx = *static_cast<CallbackContext*>(data);
        if (std::string_view(operation) == "test.probe")
        {
            ++ctx.probes;
            return;
        }
        if (std::string_view(operation) != "test.nested") return;
        ctx.nestedCall.block();
        TraceNestedGil::caller = true;
        TraceNestedGil::held.store(true);
        ctx.nestedStatOk.store(ctx.secondStorage->stat(ctx.url).status.ok());
        ctx.restoredBeforeReturn.store(TraceNestedGil::held.load());
        TraceNestedGil::held.store(false);
        TraceNestedGil::caller = false;
    };

    Layer layer;
    auto box = layer.exported();
    int consumed = 0;
    void* handle = ovs_python_storage_adopt(&box, 0, onTrace, &context, &consumed, error, sizeof(error));
    require(handle && consumed == 1, std::string("adopting the traced layer succeeds: ") + error);
    if (!handle) return;
    require(ovs_python_set_default_storage_unscoped(handle, error, sizeof(error)) == 1,
        "installing the traced storage as default succeeds");
    auto storage = ovsr::getDefaultResolverStorage();
    ovs_python_storage_destroy(handle);
    require(ovs_python_set_default_storage_unscoped(nullptr, error, sizeof(error)) == 1,
        "clearing the traced default succeeds");
    require(static_cast<bool>(storage), "the traced storage is retained");
    if (!storage) return;

    auto worker = std::async(std::launch::async, [&] {
        storage->emitTrace("test.nested", context.url, ovsr::StorageStatus::success());
    });
    require(context.nestedCall.wait(), "the sole trace callback enters before shutdown");
    require(TraceNestedGil::saves == 0, "no GIL wait holds the gate open before shutdown");

    auto quiesce = std::async(std::launch::async, ovs_python_quiesce_traces);
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    int beforeProbe = 0;
    do
    {
        beforeProbe = context.probes.load();
        storage->emitTrace("test.probe", context.url, ovsr::StorageStatus::success());
        if (context.probes.load() == beforeProbe) break;
        std::this_thread::yield();
    } while (std::chrono::steady_clock::now() < deadline);
    require(context.probes.load() == beforeProbe, "shutdown closes trace admission while draining the callback");
    require(quiesce.wait_for(50ms) == std::future_status::timeout,
        "shutdown stays blocked waiting for the admitted trace callback");

    context.nestedCall.open();
    worker.get();
    require(quiesce.wait_for(5s) == std::future_status::ready,
        "shutdown completes after the admitted trace callback finishes its nested storage call");
    quiesce.get();
    require(context.nestedStatOk.load() && context.restoredBeforeReturn.load(),
        "the admitted trace callback's nested stat succeeds and restores its GIL");
    require(secondBridge->stats == 1 && secondBridge->heldStats == 0,
        "the admitted trace callback's nested storage call releases the GIL during shutdown");
    require(TraceNestedGil::saves == 1 && TraceNestedGil::restores == 1,
        "GIL admission stays open while draining admitted trace callbacks");

    TraceNestedGil::caller = true;
    TraceNestedGil::held.store(true);
    require(secondCreated.storage->stat(context.url).status.ok(),
        "native stat remains available after shutdown");
    TraceNestedGil::held.store(false);
    TraceNestedGil::caller = false;
    require(TraceNestedGil::saves == 1 && secondBridge->heldStats == 1,
        "GIL admission closes permanently once admitted trace callbacks have drained");
    require(ovs_python_set_gil_release(nullptr, nullptr, nullptr, nullptr, error, sizeof(error)) == 1,
        "clearing the trace-nested shutdown test hook succeeds");
}
}

int main(int argc, char** argv)
{
    if (argc != 2 && argc != 3)
    {
        std::cerr << "usage: " << argv[0]
                  << " <plugin-resource-directory> [--shutdown-gil-drain|--shutdown-trace-nested-wait]\n";
        return EXIT_FAILURE;
    }
    if (argc == 3)
    {
        const std::string_view mode(argv[2]);
        if (mode == "--shutdown-gil-drain")
        {
            checkGilDrainOnQuiesce();
            return failures ? EXIT_FAILURE : EXIT_SUCCESS;
        }
        if (mode == "--shutdown-trace-nested-wait")
        {
            checkTraceCallbackNestedWaitOnQuiesce();
            return failures ? EXIT_FAILURE : EXIT_SUCCESS;
        }
        std::cerr << "unknown mode: " << mode << '\n';
        return EXIT_FAILURE;
    }

    namespace ovsr = ovstorage::usd_resolver;
    // Installed before any default-storage call, so the once-per-process
    // deprecation warning cannot be missed and nothing else can warn first.
    // Not const: Tf calls its non-const delegate hooks on this object.
    DeprecationRecorder deprecationWarnings;
    char error[2048]{};
    require(ovs_python_abi_version() == 10, "private bootstrap ABI is 10");
    for (const int routing : { 1, 0, 1, 0 })
    {
        require(ovs_python_set_local_form_routing(routing, error, sizeof(error)) == 1,
            "routing can be replaced before resolver construction");
    }
    require(ovs_python_set_local_form_routing(7, error, sizeof(error)) == 0
            && std::string(error).find("unknown local-form routing") != std::string::npos,
        "an unknown routing value is refused");
    checkSearchPath();
    checkWriteMessages(argv[1]);
    require(ovs_python_set_local_form_routing(1, error, sizeof(error)) == 0
            && std::string(error).find("late local-form routing choice") != std::string::npos
            && std::string(error).find("stay routed") != std::string::npos,
        "resolver construction fixes the last valid routing choice");
    error[0] = '\0';
    int leases = -1;
    require(ovs_python_storage_release_stack(nullptr, &leases, error, sizeof(error)) == 0
            && error[0], "releasing a null storage is rejected with a diagnostic");
    int consumed = -1;
    require(!ovs_python_storage_adopt(nullptr, 0, nullptr, nullptr, &consumed, error, sizeof(error))
            && consumed == 0 && error[0], "null export is rejected without consumption");

    Layer invalid;
    auto missingOutput = invalid.exported();
    require(!ovs_python_storage_adopt(&missingOutput, 0, nullptr, nullptr, nullptr, error, sizeof(error))
            && missingOutput.state == &invalid && missingOutput.vtable == &invalid.vtable,
        "missing consumed output leaves the export untouched");

    // A real short header ensures the bootstrap cannot assume abi_version is
    // readable before checking struct_size (including under memory sanitizers).
    const std::size_t shortHeader = sizeof(std::size_t);
    const std::string resolverAbi = "OVSTORAGE_PLUGIN_ABI_VERSION " + std::to_string(OVSTORAGE_PLUGIN_ABI_VERSION);
    for (auto box : { OvStoragePlugin_LayerHandle{ nullptr, &invalid.vtable },
             OvStoragePlugin_LayerHandle{ &invalid, nullptr },
             OvStoragePlugin_LayerHandle{ &invalid,
                 reinterpret_cast<const OvStoragePlugin_LayerVTableV1*>(&shortHeader) } })
    {
        const auto before = box;
        consumed = -1;
        error[0] = '\0';
        require(!ovs_python_storage_adopt(&box, 0, nullptr, nullptr, &consumed, error, sizeof(error)),
            "malformed export is rejected");
        require(consumed == 0 && box.state == before.state && box.vtable == before.vtable,
            "InvalidArgument preserves both box fields");
        require(error[0] && invalid.drops == 0, "untouched rejection diagnoses without dropping");
        if (before.state && before.vtable)
        {
            const std::string message(error);
            require(message.find("abi_version unreadable (struct_size covers no abi_version)") != std::string::npos
                    && message.find(resolverAbi) != std::string::npos,
                "the short header diagnostic names the unreadable field and the resolver ABI: " + message);
        }
    }

    Layer undersized;
    undersized.vtable.struct_size = sizeof(undersized.vtable) - 1;
    undersized.vtable.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION + 7;
    auto undersizedBox = undersized.exported();
    consumed = -1;
    error[0] = '\0';
    require(!ovs_python_storage_adopt(&undersizedBox, 0, nullptr, nullptr, &consumed, error, sizeof(error)),
        "an undersized vtable with a readable ABI is rejected");
    require(consumed == 0 && undersized.drops == 0
            && undersizedBox.state == &undersized && undersizedBox.vtable == &undersized.vtable,
        "the undersized export retains both fields without dropping the layer");
    const std::string undersizedMessage(error);
    require(undersizedMessage.find("abi_version " + std::to_string(undersized.vtable.abi_version)) != std::string::npos
            && undersizedMessage.find(resolverAbi) != std::string::npos,
        "the undersized vtable diagnostic names the distinct plugin ABIs: " + undersizedMessage);

    Layer mismatch;
    const auto foreignAbi = OVSTORAGE_PLUGIN_ABI_VERSION + 1000;
    mismatch.vtable.abi_version = foreignAbi;
    auto box = mismatch.exported();
    consumed = -1;
    require(!ovs_python_storage_adopt(&box, 0, nullptr, nullptr, &consumed, error, sizeof(error)),
        "unsupported ABI is rejected");
    require(consumed == 1 && !box.state && !box.vtable && mismatch.drops == 1,
        "ABI mismatch consumes and clears the box, dropping exactly once");
    const std::string message(error);
    require(message.find("abi_version " + std::to_string(foreignAbi)) != std::string::npos
            && message.find(resolverAbi) != std::string::npos
            && message.find("foreign Layer handle has an unsupported abi_version") != std::string::npos,
        "ABI mismatch names both pre-consumption versions and retains ovstorage's detail: " + message);

    Layer missingSlot;
    missingSlot.vtable.stat = nullptr;
    box = missingSlot.exported();
    require(!ovs_python_storage_adopt(&box, 0, nullptr, nullptr, &consumed, error, sizeof(error))
            && consumed == 1 && !box.state && !box.vtable && missingSlot.drops == 1,
        "a matching ABI with a missing required slot is also consumed on rejection");

    // The canonical surface first, so its quietness cannot be masked by a
    // warning another part of this binary caused.
    require(ovs_python_set_default_storage_unscoped(nullptr, error, sizeof(error)) == 1
            && !ovsr::getDefaultResolverStorage(), "clearing an empty default succeeds");
    require(ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsOnly,
        "no registered default reports the contexts-only scope");
    Layer first;
    Layer second;
    box = first.exported();
    void* firstHandle = ovs_python_storage_adopt(&box, 1, nullptr, nullptr, &consumed, error, sizeof(error));
    require(firstHandle && consumed == 1 && !box.state && !box.vtable && first.drops == 0,
        std::string("successful adoption consumes the box and retains the layer: ") + error);
    box = second.exported();
    void* secondHandle = ovs_python_storage_adopt(&box, 0, nullptr, nullptr, &consumed, error, sizeof(error));
    require(secondHandle && consumed == 1 && !box.state && !box.vtable && second.drops == 0,
        "a second stack can be adopted independently");
    if (firstHandle && secondHandle)
    {
        require(ovs_python_set_default_storage_unscoped(firstHandle, error, sizeof(error)) == 1,
            "the canonical setter installs the first default");
        require(ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
            "a registered default serves every unbound call");
        auto snapshot = ovsr::getDefaultResolverStorage();
        require(snapshot && snapshot->resolveVerifiesExistence(), "adoption enables existence verification");
        ovs_python_storage_destroy(firstHandle);
        firstHandle = nullptr;
        require(first.drops == 0, "the process default retains a destroyed Python storage handle");
        // The canonical C++ one-argument form selects the same single behavior
        // and is not a deprecated surface.
        ovsr::setDefaultResolverStorage(snapshot);
        require(ovsr::getDefaultResolverStorage() == snapshot
                && ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
            "the one-argument C++ setter also serves every unbound call");
        require(ovs_python_set_default_storage_unscoped(secondHandle, error, sizeof(error)) == 1,
            "the canonical setter replaces the process default");
        require(ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
            "replacement keeps the single unbound-call behavior");
        auto replacement = ovsr::getDefaultResolverStorage();
        require(replacement && replacement != snapshot && !replacement->resolveVerifiesExistence(),
            "the replacement has its own existence policy");
        require(first.drops == 0, "a snapshot retains the old default after replacement");
        snapshot.reset();
        require(first.drops == 1, "the old default drops exactly once after its last reference");
        require(deprecationWarnings.count.load() == 0,
            "the canonical path emits no scope warning");
        ovs_python_storage_destroy(secondHandle);
        secondHandle = nullptr;
        replacement.reset();
        require(second.drops == 0, "the process default owns the replacement");
    }
    ovs_python_storage_destroy(firstHandle);
    ovs_python_storage_destroy(secondHandle);
    require(ovs_python_set_default_storage_unscoped(nullptr, error, sizeof(error)) == 1
            && !ovsr::getDefaultResolverStorage(), "null clears the process default");
    require(ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsOnly,
        "clearing restores the contexts-only scope");
    require(first.drops == 1 && second.drops == 1, "both adopted layers are released exactly once");

    // The deprecated surfaces: every legacy scope int is accepted — nothing is
    // refused any more — and all of them resolve to the single serving
    // behavior, as do the deprecated C++ two-argument calls.
    Layer scoped;
    box = scoped.exported();
    void* scopedHandle = ovs_python_storage_adopt(&box, 0, nullptr, nullptr, &consumed, error, sizeof(error));
    require(scopedHandle && consumed == 1 && !box.state && !box.vtable && scoped.drops == 0,
        std::string("the deprecated-scope fixture adopts its layer: ") + error);
    if (scopedHandle)
    {
        std::shared_ptr<ovsr::ResolverStorage> installed;
        for (const int scope : { 0, 1, 2, 7, -1 })
        {
            error[0] = '\0';
            require(ovs_python_set_default_storage(scopedHandle, scope, error, sizeof(error)) == 1
                    && error[0] == '\0',
                "legacy scope " + std::to_string(scope) + " is accepted without an error");
            auto current = ovsr::getDefaultResolverStorage();
            require(static_cast<bool>(current),
                "legacy scope " + std::to_string(scope) + " installs the storage as the default");
            require(ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
                "legacy scope " + std::to_string(scope) + " serves every unbound call");
            if (!installed) installed = current;
            else require(current == installed,
                "legacy scope " + std::to_string(scope) + " reaches the same default as the other values");
        }
        // A null handle still clears through the deprecated entry point, and a
        // scope value cannot keep a cleared default registered.
        for (const int scope : { 0, 2, 7 })
        {
            error[0] = '\0';
            require(ovs_python_set_default_storage(nullptr, scope, error, sizeof(error)) == 1
                    && !ovsr::getDefaultResolverStorage()
                    && ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsOnly,
                "a null handle clears the default whatever legacy scope accompanies it");
        }
        installed.reset();
        // The deprecated C++ overload is the warning's owner: the bootstrap
        // forwards to it rather than keeping its own once-per-process state,
        // so the two surfaces together still warn exactly once.
        for (const auto scope : { ovsr::DefaultStorageScope::ContextsOnly,
                 ovsr::DefaultStorageScope::ContextsAndUnboundReads,
                 ovsr::DefaultStorageScope::ContextsAndUnboundCalls })
        {
            for (int repeat = 0; repeat < 2; ++repeat)
            {
                error[0] = '\0';
                require(ovs_python_set_default_storage(scopedHandle, 2, error, sizeof(error)) == 1
                        && ovsr::getDefaultResolverStorageScope()
                            == ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
                    "the deprecated bootstrap setter installs the single behavior");
                const auto storage = ovsr::getDefaultResolverStorage();
                require(static_cast<bool>(storage), "the deprecated setter retains a readable default");
                if (!storage) continue;
                ovsr::setDefaultResolverStorage(storage, scope);
                require(ovsr::getDefaultResolverStorage() == storage
                        && ovsr::getDefaultResolverStorageScope()
                            == ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
                    "the deprecated C++ overload keeps serving every unbound call");
            }
        }
        require(deprecationWarnings.count.load() == 1,
            "the deprecated scope warns exactly once per process across both surfaces, saw "
            + std::to_string(deprecationWarnings.count.load()));
        require(ovs_python_set_default_storage_unscoped(nullptr, error, sizeof(error)) == 1
                && !ovsr::getDefaultResolverStorage(), "the canonical setter clears the scoped fixture");
        require(deprecationWarnings.count.load() == 1,
            "the canonical path adds no deprecation warning");
        ovs_python_storage_destroy(scopedHandle);
    }
    require(scoped.drops == 1, "the deprecated-scope layer is released exactly once");

    Layer released;
    box = released.exported();
    void* handle = ovs_python_storage_adopt(&box, 0, nullptr, nullptr, &consumed, error, sizeof(error));
    require(handle && consumed == 1 && !box.state && !box.vtable && released.drops == 0,
        "the release-stack fixture adopts and retains its layer");
    if (handle)
    {
        require(ovs_python_set_default_storage(handle, 2, error, sizeof(error)) == 1,
            "installing the release-stack default succeeds");
        require(ovsr::getDefaultResolverStorageScope() == ovsr::DefaultStorageScope::ContextsAndUnboundCalls,
            "a legacy scope-2 install serves every unbound call");
        leases = -1;
        require(ovs_python_storage_release_stack(handle, &leases, error, sizeof(error)) == 1
                && leases == 0 && released.drops == 1,
            "release_stack drops the adopted layer while the Python handle survives");
        require(!ovsr::getDefaultResolverStorage(), "lookup retires the released process default");
        leases = -1;
        require(ovs_python_storage_release_stack(handle, &leases, error, sizeof(error)) == 1
                && leases == 0 && released.drops == 1,
            "repeated release_stack succeeds without dropping the layer again");
    }
    ovs_python_storage_destroy(handle);
    require(released.drops == 1, "destroying the released Python handle does not drop the layer again");
    require(ovs_python_set_default_storage_unscoped(nullptr, error, sizeof(error)) == 1
            && !ovsr::getDefaultResolverStorage(), "clearing the retired default still succeeds");
    require(deprecationWarnings.count.load() == 1,
        "the deprecated scope still warned exactly once after every surface ran");
    checkReleaseStackCancelsHeldOperations();
    // Quiescing closes GIL admission permanently; run it last.
    checkGilRelease();
    checkConstructionCoversConcreteBridge();
    checkCheckedConfigurationCoversConstruction();
    checkTraceCallbackAndQuiesce();
    require(ovs_python_set_gil_release(reinterpret_cast<void*>(&FakeGil::save),
                reinterpret_cast<void*>(&FakeGil::restore), reinterpret_cast<void*>(&FakeGil::currentState),
                nullptr, error, sizeof(error)) == 1, "installing after shutdown cannot reopen the gate");
    const int savedAtShutdown = FakeGil::saves;
    auto afterShutdown = ovsr::test_support::makeStorageCapturingBridge(
        std::make_shared<ovsr::test_support::ObjectMap>());
    require(afterShutdown.ok(), "storage construction after quiesce remains available to native callers");
    require(FakeGil::saves == savedAtShutdown && FakeGil::held,
        "the real bootstrap shutdown export permanently closes GIL-release admission");
    require(ovs_python_set_gil_release(nullptr, nullptr, nullptr, nullptr, error, sizeof(error)) == 1,
        "clearing the shutdown test hook succeeds");
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
