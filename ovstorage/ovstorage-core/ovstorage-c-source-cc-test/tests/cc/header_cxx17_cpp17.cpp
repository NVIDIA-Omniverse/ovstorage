// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Header-conformance gate: this translation unit includes exactly one
// shipped header and nothing else.  The C++17 wrapper is header-only, so a
// change that stops it compiling as standalone C++17 under
// -Wall -Wextra -Werror -pedantic-errors fails this crate's build instead of
// the first downstream consumer's.  tests/cxx17.rs calls the probe so the
// object is pulled into the link on every target.

#define OVSTORAGE_NO_ORIGINAL_NAMES 1
#include "ovstorage_cxx17.hpp"

extern "C" int ovstorage_c_source_header_cxx17_cpp17(void);

extern "C" int ovstorage_c_source_header_cxx17_cpp17(void)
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
