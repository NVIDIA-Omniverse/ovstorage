// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "python/gil_release.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>

#if defined(_WIN32)
#define API extern "C" __declspec(dllexport)
#else
#define API extern "C" __attribute__((visibility("default")))
#endif

using namespace ovstorage::usd_resolver;
using namespace ovstorage::usd_resolver::python;

namespace {

enum class Mode { SingleWait, SuccessiveWaits, ReprobeContinuation };

// Intentionally process-lifetime, matching production hook ownership.
auto* gate = new GilReleaseGate;
GilRelease* release = nullptr;
std::mutex mutex;
std::condition_variable cv;
Mode mode = Mode::SingleWait;

// Mode::SingleWait state.
bool admitted = false;
bool quiescing = false;
std::atomic<bool> restored{false};

// Mode::SuccessiveWaits state.
bool wait1Admitted = false;
bool wait2Admitted = false;
bool waitBAdmitted = false;
bool releaseWait1 = false;
bool releaseWait2 = false;
bool releaseWaitB = false;
std::atomic<bool> successiveAFinished{false};
std::atomic<bool> successiveBFinished{false};

// Mode::ReprobeContinuation state.
struct TwoStatBridgeState {
    std::mutex mutex;
    std::condition_variable cv;
    int entered = 0;
    bool releaseFirst = false;
    bool releaseSecond = false;
};

class TwoStatBridge final : public StorageBridge {
public:
    explicit TwoStatBridge(std::shared_ptr<TwoStatBridgeState> state)
        : m_state(std::move(state)) {}

    StorageCapabilities capabilities() const override {
        StorageCapabilities caps;
        caps.canStat = true;
        caps.canWrite = true;
        return caps;
    }

    StorageStatResult stat(std::string_view) override {
        std::unique_lock lock(m_state->mutex);
        const int slot = ++m_state->entered;
        m_state->cv.notify_all();
        StorageStatResult result;
        if (slot == 1) {
            m_state->cv.wait(lock, [this] { return m_state->releaseFirst; });
            result.status = StorageStatus::error(StorageErrorCode::NotFound, "missing");
            return result;
        }
        m_state->cv.wait(lock, [this] { return m_state->releaseSecond; });
        result.status = StorageStatus::success();
        return result;
    }

    StorageReadResult read(const StorageReadRequest&) override {
        StorageReadResult result;
        result.status = StorageStatus::error(StorageErrorCode::Unsupported, "unused");
        return result;
    }

    StorageMaterializeResult materialize(std::string_view) override {
        StorageMaterializeResult result;
        result.status = StorageStatus::error(StorageErrorCode::Unsupported, "unused");
        return result;
    }

    StorageWriteResult write(const StorageWriteRequest&) override {
        StorageWriteResult result;
        result.status = StorageStatus::success();
        return result;
    }

private:
    std::shared_ptr<TwoStatBridgeState> m_state;
};

constexpr const char* kReprobeLayer = "omniverse://exit-probe/reprobe.usd";
auto* reprobeBridgeState = new std::shared_ptr<TwoStatBridgeState>();
auto* reprobeStorage = new std::shared_ptr<ResolverStorage>();
std::mutex traceMutex;
std::condition_variable traceCv;
int waitTraceCount = 0;
std::atomic<bool> p1Ok{false};
std::atomic<bool> p2Ok{false};
std::atomic<bool> reproberOk{false};

} // namespace

API void install(void* save, void* restore, void* current, void* owner) {
    release = new GilRelease(*gate, reinterpret_cast<GilRelease::Save>(save),
        reinterpret_cast<GilRelease::Restore>(restore),
        reinterpret_cast<GilRelease::ThreadState>(current),
        reinterpret_cast<GilRelease::ThreadState>(owner));
    setBlockingWaitHook(BlockingWaitHook{&GilRelease::enter, &GilRelease::leave, release});
}

// Mode::SingleWait: must enter through PyDLL with this daemon's GIL held.
API int blocking_wait() {
    void* token = GilRelease::enter(release);
    if (!token) return 0;
    {
        std::unique_lock lock(mutex);
        admitted = true;
        cv.notify_all();
        cv.wait(lock, [] { return quiescing; });
    }
    GilRelease::leave(release, token);
    restored = true;
    return 1;
}

// CDLL lets the daemon run; no sleeps or Python-thread scheduling assumptions.
API void wait_admitted() {
    std::unique_lock lock(mutex);
    cv.wait(lock, [] { return admitted; });
}

// Mode::SuccessiveWaits: Daemon A runs two separate waits across gate->close()
// while Daemon B remains in flight.
API void arm_successive_waits() {
    std::lock_guard lock(mutex);
    mode = Mode::SuccessiveWaits;
}

API int successive_wait_a() {
    void* token1 = GilRelease::enter(release);
    if (!token1) return 0;
    {
        std::unique_lock lock(mutex);
        wait1Admitted = true;
        cv.notify_all();
        cv.wait(lock, [] { return releaseWait1; });
    }
    GilRelease::leave(release, token1);

    // Wait 2 starts after gate->close() while Daemon B is still in flight.
    void* token2 = GilRelease::enter(release);
    if (!token2) return 0;
    {
        std::unique_lock lock(mutex);
        wait2Admitted = true;
        cv.notify_all();
        cv.wait(lock, [] { return releaseWait2; });
    }
    GilRelease::leave(release, token2);
    successiveAFinished = true;
    return 1;
}

API int successive_wait_b() {
    void* token = GilRelease::enter(release);
    if (!token) return 0;
    {
        std::unique_lock lock(mutex);
        waitBAdmitted = true;
        cv.notify_all();
        cv.wait(lock, [] { return releaseWaitB; });
    }
    GilRelease::leave(release, token);
    successiveBFinished = true;
    return 1;
}

API void wait_successive_ready() {
    std::unique_lock lock(mutex);
    cv.wait(lock, [] { return wait1Admitted && waitBAdmitted; });
}

API int successive_finished() {
    return successiveAFinished.load() && successiveBFinished.load();
}

// Mode::ReprobeContinuation: real ResolverStorage::resolveExistence(..., Reprobe)
// wakes from an older NotFound and joins an in-flight second probe after close().
API int reprobe_setup() {
    auto state = std::make_shared<TwoStatBridgeState>();
    auto options = defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    options.resolveExistencePositiveTtl = std::chrono::seconds(60);
    options.resolveExistenceNegativeTtl = std::chrono::seconds(60);
    options.traceSink = [](const ResolverTraceEvent& event) {
        if (event.operation == "resolve_existence_cache.wait") {
            {
                std::lock_guard lock(traceMutex);
                ++waitTraceCount;
            }
            traceCv.notify_all();
        }
    };
    options.storageBridgeFactory = [state]() -> std::unique_ptr<StorageBridge> {
        return std::make_unique<TwoStatBridge>(state);
    };
    auto created = createResolverStorage(std::move(options));
    if (!created.ok() || !created.storage) return 0;
    *reprobeBridgeState = std::move(state);
    *reprobeStorage = std::move(created.storage);
    {
        std::lock_guard lock(mutex);
        mode = Mode::ReprobeContinuation;
    }
    return 1;
}

API int reprobe_p1() {
    const auto result = (*reprobeStorage)->resolveExistence(kReprobeLayer, CachedAbsence::Reuse);
    const bool ok = result.status.code == StorageErrorCode::NotFound;
    p1Ok = ok;
    return ok ? 1 : 0;
}

API void reprobe_wait_p1_in_flight() {
    auto& state = **reprobeBridgeState;
    std::unique_lock lock(state.mutex);
    state.cv.wait(lock, [&state] { return state.entered >= 1; });
}

API int reprobe_waiter() {
    const auto result = (*reprobeStorage)->resolveExistence(kReprobeLayer, CachedAbsence::Reprobe);
    const bool ok = result.status.ok();
    reproberOk = ok;
    return ok ? 1 : 0;
}

API int reprobe_wait_first_coalesce_and_write() {
    {
        std::unique_lock lock(traceMutex);
        traceCv.wait(lock, [] { return waitTraceCount >= 1; });
    }
    StorageWriteRequest request;
    request.identifier = kReprobeLayer;
    request.bytes = {'v', '2'};
    return (*reprobeStorage)->write(std::move(request)).status.ok() ? 1 : 0;
}

API int reprobe_p2() {
    const auto result = (*reprobeStorage)->resolveExistence(kReprobeLayer, CachedAbsence::Reuse);
    const bool ok = result.status.ok();
    p2Ok = ok;
    return ok ? 1 : 0;
}

API void reprobe_wait_p2_in_flight() {
    auto& state = **reprobeBridgeState;
    std::unique_lock lock(state.mutex);
    state.cv.wait(lock, [&state] { return state.entered >= 2; });
}

API int reprobe_finished() {
    int waits = 0;
    {
        std::lock_guard lock(traceMutex);
        waits = waitTraceCount;
    }
    return p1Ok.load() && p2Ok.load() && reproberOk.load() && waits >= 2;
}

API void ovs_python_quiesce_traces() {
    Mode currentMode;
    {
        std::lock_guard lock(mutex);
        currentMode = mode;
    }
    gate->close();
    if (currentMode == Mode::SingleWait) {
        {
            std::lock_guard lock(mutex);
            quiescing = true;
        }
        cv.notify_all();
    } else if (currentMode == Mode::SuccessiveWaits) {
        {
            std::lock_guard lock(mutex);
            releaseWait1 = true;
        }
        cv.notify_all();
        {
            std::unique_lock lock(mutex);
            cv.wait(lock, [] { return wait2Admitted; });
            releaseWait2 = true;
            releaseWaitB = true;
        }
        cv.notify_all();
    } else {
        auto& state = **reprobeBridgeState;
        {
            std::lock_guard lock(state.mutex);
            state.releaseFirst = true;
        }
        state.cv.notify_all();
        {
            std::unique_lock lock(traceMutex);
            traceCv.wait(lock, [] { return waitTraceCount >= 2; });
        }
        {
            std::lock_guard lock(state.mutex);
            state.releaseSecond = true;
        }
        state.cv.notify_all();
    }
    gate->drain();
}

API int admission_closed() { return GilRelease::enter(release) == nullptr; }
API int restore_finished() { return restored; }
