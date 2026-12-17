// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Header-conformance gate at -std=c++20: the same single include as the
// C++17 probe, built only on a toolchain that clears the C++20 floor.  A
// C++20 host includes the C++17 wrapper too, and -Wdeprecated-declarations
// is on under -Wall -Werror, so a call the newer standard deprecates (such
// as std::filesystem::u8path) that the header still parses fails here.
// tests/cxx17.rs calls the probe so the object is pulled into the link.

#define OVSTORAGE_NO_ORIGINAL_NAMES 1
#include "ovstorage_cxx17.hpp"

extern "C" int ovstorage_c_source_header_cxx17_cpp20(void);

extern "C" int ovstorage_c_source_header_cxx17_cpp20(void)
{
    namespace ov = ovstorage_cxx17;
    static_assert(!std::is_copy_constructible_v<ov::ConnectionChange>);
    static_assert(!std::is_copy_assignable_v<ov::ConnectionChange>);
    static_assert(std::is_nothrow_move_constructible_v<ov::ConnectionChange>);
    static_assert(std::is_nothrow_move_assignable_v<ov::ConnectionChange>);
    int changes = 0;
    int completions = 0;
    ov::StackRef{}.watch_connections_async(
        [owned = std::make_unique<int>(1), &changes](ov::ConnectionChange&) { changes += *owned; },
        [owned = std::make_unique<int>(1), &completions](ov::Status status) {
            if (status.is(OVSTORAGE_STATUS_INVALID_ARGUMENT)) {
                completions += *owned;
            }
        });
    return changes == 0 && completions == 1 ? 0 : 1;
}
