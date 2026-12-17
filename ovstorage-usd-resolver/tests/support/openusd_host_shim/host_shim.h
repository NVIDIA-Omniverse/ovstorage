// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef OVS_TEST_HOST_SHIM_H
#define OVS_TEST_HOST_SHIM_H

#if defined(_WIN32)
#  if defined(ovstorage_usd_resolver_test_host_shim_EXPORTS)
#    define OVS_TEST_HOST_API __declspec(dllexport)
#  else
#    define OVS_TEST_HOST_API __declspec(dllimport)
#  endif
#else
#  define OVS_TEST_HOST_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Both strings are borrowed from the loaded libraries. */
OVS_TEST_HOST_API const char* ovs_test_host_openusd_library_path(void);
OVS_TEST_HOST_API int ovs_test_host_touch_resolver(void);
OVS_TEST_HOST_API const char* ovs_test_host_primary_resolver_type(void);
OVS_TEST_HOST_API int ovs_test_host_open_layer(const char* url);
OVS_TEST_HOST_API int ovs_test_host_write_usdc(const char* path);
OVS_TEST_HOST_API void* ovs_test_host_open_stage(const char* url);
OVS_TEST_HOST_API void ovs_test_host_close_stage(void* stage);
/* An open asset holds a materialization lease until it is closed; a stage releases its layers' assets once read. */
OVS_TEST_HOST_API void* ovs_test_host_open_asset(const char* url);
OVS_TEST_HOST_API void ovs_test_host_close_asset(void* asset);

#ifdef __cplusplus
}
#endif

#endif
