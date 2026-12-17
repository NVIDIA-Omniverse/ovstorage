/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The exported surface of one C++17-wrapper copy (two_copy_cxx17_lib.cpp).
 *
 * There is no include guard on purpose: the header declares the functions for
 * the copy named by the current OVSTORAGE_CXX17_COPY_PREFIX, so the driver
 * includes it once per copy.  The includer supplies CXX17_COPY_FN and
 * CXX17_COPY_EXPORT.
 *
 * Every status is an `OvStorage_Status` value.  `which` names one of the two
 * Stacks a copy holds: 0 = the Stack it built, 1 = the Stack it adopted.
 */

#include <stddef.h>
#include <stdint.h>

#include "ovstorage_plugin.h"

/* Code addresses, for dladdr: the copy's out-of-line
 * `ovstorage_cxx17::Stack::adopt` (the wrapper's inline code as this library
 * binds it) and its C `ovstorage_import_handle`. */
CXX17_COPY_EXPORT const void *CXX17_COPY_FN(wrapper_address)(void);
CXX17_COPY_EXPORT const void *CXX17_COPY_FN(c_api_address)(void);

/* `Stack::build` over a TOML StackConfig with one `file` connection. */
CXX17_COPY_EXPORT int CXX17_COPY_FN(build_file_stack)(const char *root_url);

/* `Stack::share()` on the built Stack, released to raw C. */
CXX17_COPY_EXPORT int CXX17_COPY_FN(share)(OvStoragePlugin_LayerHandle *out);

/* `Stack::adopt(SharedStack::from_raw(handle))` into this copy. */
CXX17_COPY_EXPORT int CXX17_COPY_FN(adopt)(OvStoragePlugin_LayerHandle handle);

/* `SharedStack::from_raw(handle)` destroyed without adopting it: the
 * wrapper drops it through the producer's vtable. */
CXX17_COPY_EXPORT void CXX17_COPY_FN(discard)(OvStoragePlugin_LayerHandle handle);

/* Blocking wrapper calls through one of the two Stacks. */
CXX17_COPY_EXPORT int CXX17_COPY_FN(read_equals)(int which,
                                                 const char *address,
                                                 const void *expected,
                                                 size_t expected_len);
CXX17_COPY_EXPORT int CXX17_COPY_FN(write)(int which,
                                           const char *address,
                                           const void *data,
                                           size_t len);

/* Destroy one Stack, or everything this copy holds. */
CXX17_COPY_EXPORT void CXX17_COPY_FN(release)(int which);
CXX17_COPY_EXPORT void CXX17_COPY_FN(teardown)(void);
