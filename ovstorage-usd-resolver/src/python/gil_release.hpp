// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <condition_variable>
#include <cstddef>
#include <mutex>

namespace ovstorage::usd_resolver::python
{
// Shared by every installation, including hooks retained by an active wait.
// Shutdown must call close/drain without the GIL. No lock spans a Python call.
class GilReleaseGate
{
public:
    bool admit() noexcept
    {
        std::lock_guard lock(m_mutex);
        // Once closed and drained, never admit again: Python is free to enter
        // finalization, where PyEval_RestoreThread can abort the process.
        // While other waits are still draining, admit so a GIL-holding
        // continuation or concurrent waiter cannot deadlock them or drain().
        if (m_closed && m_inFlight == 0) return false;
        ++m_inFlight;
        return true;
    }
    void complete() noexcept
    {
        std::lock_guard lock(m_mutex);
        if (--m_inFlight == 0) m_drained.notify_all();
    }
    void close() noexcept
    {
        std::lock_guard lock(m_mutex);
        m_closed = true;
    }
    void drain() noexcept
    {
        std::unique_lock lock(m_mutex);
        m_drained.wait(lock, [this] { return m_inFlight == 0; });
    }
private:
    std::mutex m_mutex;
    std::condition_variable m_drained;
    std::size_t m_inFlight = 0;
    bool m_closed = false;
};

class GilRelease
{
public:
    using Save = void* (*)();
    using Restore = void (*)(void*);
    using ThreadState = void* (*)();
    GilRelease(GilReleaseGate& gate, Save save, Restore restore,
               ThreadState current, ThreadState owner) noexcept
        : m_gate(gate), m_save(save), m_restore(restore), m_current(current), m_owner(owner) {}

    static void* enter(void* data) noexcept
    {
        auto& self = *static_cast<GilRelease*>(data);
        // Count before SaveThread: shutdown can race even with the save itself.
        if (!self.m_gate.admit()) return nullptr;
        // Before 3.12 current is the GIL holder's state, not necessarily ours.
        void* const state = self.m_current();
        if (!state || (self.m_owner && state != self.m_owner()))
        {
            self.m_gate.complete();
            return nullptr;
        }
        void* const token = self.m_save();
        if (!token) self.m_gate.complete();
        return token;
    }
    static void leave(void* data, void* token) noexcept
    {
        if (!token) return;
        auto& self = *static_cast<GilRelease*>(data);
        self.m_restore(token);
        // RestoreThread can block acquiring the GIL. It must return before
        // shutdown is allowed to hand control back to Python finalization.
        self.m_gate.complete();
    }
private:
    GilReleaseGate& m_gate;
    Save m_save;
    Restore m_restore;
    ThreadState m_current;
    ThreadState m_owner;
};
} // namespace ovstorage::usd_resolver::python
