// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef OVSTORAGE_USD_RESOLVER_H
#define OVSTORAGE_USD_RESOLVER_H

#include <stdint.h>

/* The public C API is versioned by API version and struct sizes. 1.x grows only by appending. */
#define OVS_USD_RESOLVER_API_VERSION 1
#define OVSTORAGE_USD_RESOLVER_API_VERSION OVS_USD_RESOLVER_API_VERSION

#if defined(_WIN32)
#    if defined(OVS_USD_RESOLVER_CORE_EXPORTS)
#        define OVS_USD_RESOLVER_C_API __declspec(dllexport)
#    else
#        define OVS_USD_RESOLVER_C_API __declspec(dllimport)
#    endif
#else
#    define OVS_USD_RESOLVER_C_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

OVS_USD_RESOLVER_C_API uint32_t ovstorage_usd_resolver_get_api_version(void);
OVS_USD_RESOLVER_C_API uint32_t ovstorage_usd_resolver_api_version(void);

typedef enum ovstorage_usd_resolver_status_t {
    OVS_USD_RESOLVER_OK = 0,
    OVS_USD_RESOLVER_INVALID_ARGUMENT = 1,
    OVS_USD_RESOLVER_NOT_FOUND = 2,
    OVS_USD_RESOLVER_BUILD_MISMATCH = 3,
    OVS_USD_RESOLVER_TWO_OPENUSD = 4,
    OVS_USD_RESOLVER_ABI_MISMATCH = 5,
    OVS_USD_RESOLVER_LATE = 6,
    OVS_USD_RESOLVER_ALREADY_INITIALIZED = 7,
    OVS_USD_RESOLVER_LEASES_LIVE = 8,
    OVS_USD_RESOLVER_INTERNAL = 99
} ovstorage_usd_resolver_status_t;

/* Full names retain the original enum type and values. */
#define OVSTORAGE_USD_RESOLVER_OK OVS_USD_RESOLVER_OK
#define OVSTORAGE_USD_RESOLVER_INVALID_ARGUMENT OVS_USD_RESOLVER_INVALID_ARGUMENT
#define OVSTORAGE_USD_RESOLVER_NOT_FOUND OVS_USD_RESOLVER_NOT_FOUND
#define OVSTORAGE_USD_RESOLVER_BUILD_MISMATCH OVS_USD_RESOLVER_BUILD_MISMATCH
#define OVSTORAGE_USD_RESOLVER_TWO_OPENUSD OVS_USD_RESOLVER_TWO_OPENUSD
#define OVSTORAGE_USD_RESOLVER_ABI_MISMATCH OVS_USD_RESOLVER_ABI_MISMATCH
#define OVSTORAGE_USD_RESOLVER_LATE OVS_USD_RESOLVER_LATE
#define OVSTORAGE_USD_RESOLVER_ALREADY_INITIALIZED OVS_USD_RESOLVER_ALREADY_INITIALIZED
#define OVSTORAGE_USD_RESOLVER_LEASES_LIVE OVS_USD_RESOLVER_LEASES_LIVE
#define OVSTORAGE_USD_RESOLVER_INTERNAL OVS_USD_RESOLVER_INTERNAL

/* exported_stack_handle points to a writable OvStoragePlugin_LayerHandle {state, vtable}
 * from ovstorage_export_handle(). INVALID_ARGUMENT leaves the pair untouched. On every
 * other result the resolver takes the pair, nulls it in the caller, and releases it exactly once.
 * openusd_library_path is the NUL-terminated UTF-8 full path of the OpenUSD library
 * loaded in this process that the host is bound to, e.g. ovstage_usd_get_openusd_library_path().ptr. */
OVS_USD_RESOLVER_C_API ovstorage_usd_resolver_status_t ovstorage_usd_resolver_initialize(
    void* exported_stack_handle, const char* openusd_library_path);

/* Clears the default if it still refers to the installed storage, cancels pending
 * ovstorage operations, drains in-flight calls and releases the adopted handle.
 * Reports the remaining lease count through live_leases when supplied. */
OVS_USD_RESOLVER_C_API ovstorage_usd_resolver_status_t ovstorage_usd_resolver_shutdown(int32_t* live_leases);

/* The calling thread's message for its last non-OK result, starting with its cause in brackets ("[late] ..."). */
OVS_USD_RESOLVER_C_API const char* ovstorage_usd_resolver_get_last_error(void);
OVS_USD_RESOLVER_C_API const char* ovstorage_usd_resolver_last_error(void);

#ifdef __cplusplus
}
#endif

#endif
