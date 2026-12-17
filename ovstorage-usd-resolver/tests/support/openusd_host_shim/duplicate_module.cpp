// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// A dependency-free library for the TWO_OPENUSD scenario. The test loads it under the OpenUSD
// library's file name, with no SONAME, so the loaded-module list holds two modules of that name.
// A second real copy of OpenUSD cannot stand in: its static registration aborts the process,
// which is the hazard that check exists to report before the plug-in loads.

#if defined(_WIN32)
#define OVS_TEST_DUPLICATE_API extern "C" __declspec(dllexport)
#else
#define OVS_TEST_DUPLICATE_API extern "C" __attribute__((visibility("default")))
#endif

OVS_TEST_DUPLICATE_API int ovs_test_duplicate_module(void)
{
    return 1;
}
