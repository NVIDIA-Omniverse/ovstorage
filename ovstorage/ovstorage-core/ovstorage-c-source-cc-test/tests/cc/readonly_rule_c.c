/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Exposes the C host's file read-only rule (file_readonly_rule.h) to
 * tests/roundtrip.rs with an explicit platform, so the Windows directory
 * branch is checked on every CI platform against the Rust host's case table.
 */

#include "../../../../ovstorage-c-source/src/file_readonly_rule.h"

#include <stdint.h>

uint32_t ovstorage_c_source_readonly_rule(int is_directory, int readonly,
                                          int windows, int *out_denies_writes)
{
    *out_denies_writes =
        ovc_file_readonly_denies_writes(is_directory != 0, readonly != 0,
                                        windows != 0)
            ? 1
            : 0;
    return ovc_file_effective_permissions_for(is_directory != 0, readonly != 0,
                                              windows != 0);
}
