// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The C++20 mirror of `ovstorage_local_delegate_is_pinned`, for
// local_delegate_pinning_c.c. `ovstorage::LocalDelegate` has no release, so
// this takes ownership of the delegate and destroys it.

#include "ovstorage.hpp"

extern "C" int ovstorage_c_source_cpp20_delegate_is_pinned(OvStorage_LocalDelegate* delegate)
{
    const ovstorage::LocalDelegate wrapped(delegate);
    return wrapped.is_pinned() ? 1 : 0;
}
