// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The C++17 mirror of `ovstorage_local_delegate_is_pinned`, for
// local_delegate_pinning_c.c: wraps a delegate the C driver owns, asks the
// wrapper, and hands the delegate back.

#include "ovstorage_cxx17.hpp"

extern "C" int ovstorage_c_source_cxx17_delegate_is_pinned(OvStorage_LocalDelegate* delegate)
{
    ovstorage_cxx17::LocalDelegate wrapped(delegate);
    const bool pinned = wrapped.is_pinned();
    (void)wrapped.release();
    return pinned ? 1 : 0;
}
