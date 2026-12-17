// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "openusd/write_message.hpp"

#include <cstdlib>
#include <iostream>
#include <thread>
#include <type_traits>

using namespace ovstorage::usd_resolver;
using detail::effectiveWriteMessage;

static_assert(!std::is_copy_constructible_v<ScopedWriteMessage>);
static_assert(!std::is_copy_assignable_v<ScopedWriteMessage>);
static_assert(!std::is_move_constructible_v<ScopedWriteMessage>);
static_assert(!std::is_move_assignable_v<ScopedWriteMessage>);

namespace
{
int failures = 0;

void require(bool condition, const char* description)
{
    if (!condition)
    {
        ++failures;
        std::cerr << "FAIL: " << description << '\n';
    }
}
} // namespace

int main()
{
    require(!effectiveWriteMessage(), "initial default is absent");
    setDefaultWriteMessage("default");
    require(effectiveWriteMessage() == "default", "process default is visible");
    const auto snapshot = effectiveWriteMessage();
    clearDefaultWriteMessage();
    require(!effectiveWriteMessage(), "clear removes the default");
    require(snapshot == "default", "a snapshot owns its message after clear");
    setDefaultWriteMessage("default");
    setDefaultWriteMessage("");
    require(!effectiveWriteMessage(), "empty default means absent");

    setDefaultWriteMessage("default");
    {
        ScopedWriteMessage outer("outer");
        require(effectiveWriteMessage() == "outer", "scope overrides default");
        {
            ScopedWriteMessage suppressed("");
            require(!effectiveWriteMessage(), "empty scope suppresses default");
            {
                ScopedWriteMessage inner("inner");
                require(effectiveWriteMessage() == "inner", "inner scope overrides empty scope");
            }
            require(!effectiveWriteMessage(), "inner exit restores empty suppression");
        }
        require(effectiveWriteMessage() == "outer", "nested exit restores outer scope");

        bool workerSawDefault = false;
        bool workerSawOverride = false;
        bool workerRestoredDefault = false;
        std::thread worker([&] {
            workerSawDefault = effectiveWriteMessage() == "default";
            {
                ScopedWriteMessage scope("worker");
                workerSawOverride = effectiveWriteMessage() == "worker";
                setDefaultWriteMessage("updated");
                workerSawOverride = workerSawOverride && effectiveWriteMessage() == "worker";
            }
            workerRestoredDefault = effectiveWriteMessage() == "updated";
        });
        worker.join();
        require(workerSawDefault, "new thread sees process default, not parent scope");
        require(workerSawOverride, "worker scope wins even after process default changes");
        require(workerRestoredDefault, "worker exit reveals current process default");
        require(effectiveWriteMessage() == "outer", "worker operations preserve parent scope");
    }
    require(effectiveWriteMessage() == "updated", "outer exit reveals updated process default");

    try
    {
        ScopedWriteMessage scope("unwinding");
        clearDefaultWriteMessage();
        require(effectiveWriteMessage() == "unwinding", "clear does not change active override");
        throw 1;
    }
    catch (int)
    {
    }
    require(!effectiveWriteMessage(), "exception unwinding restores unset thread value");
    clearDefaultWriteMessage();
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
