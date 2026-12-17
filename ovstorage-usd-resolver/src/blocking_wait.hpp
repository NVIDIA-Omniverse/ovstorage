// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/configuration.hpp"

namespace ovstorage::usd_resolver::detail
{

// Enter before acquiring the locks required by a wait; leave after releasing
// them, so a host can safely give up and take back the GIL on this thread.
class BlockingWaitScope
{
public:
    BlockingWaitScope();
    BlockingWaitScope(const BlockingWaitScope&) = delete;
    BlockingWaitScope& operator=(const BlockingWaitScope&) = delete;
    ~BlockingWaitScope();

private:
    BlockingWaitHook m_hook;
    void* m_token = nullptr;
};

// Suppress a nested hook while holding a lock already covered by an outer
// BlockingWaitScope. Without such a lock, nested waits call the hook again.
class WaitsUnderLock
{
public:
    WaitsUnderLock() noexcept;
    WaitsUnderLock(const WaitsUnderLock&) = delete;
    WaitsUnderLock& operator=(const WaitsUnderLock&) = delete;
    ~WaitsUnderLock();
};

} // namespace ovstorage::usd_resolver::detail
