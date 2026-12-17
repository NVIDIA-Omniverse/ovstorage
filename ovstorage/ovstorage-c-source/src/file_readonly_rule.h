/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The file backend's read-only rule, kept apart from file_backend.c so a
 * portable test can call it with either platform: the C twin of the Rust
 * host's readonly_flag_denies_writes and effective_permissions_for
 * (ovstorage-core/ovstorage/src/file/mod.rs).
 */

#ifndef OVSTORAGE_C_SOURCE_FILE_READONLY_RULE_H
#define OVSTORAGE_C_SOURCE_FILE_READONLY_RULE_H

#include <stdbool.h>
#include <stdint.h>

/* OvStoragePlugin_EffectivePermissions bit values (frozen ABI contract). */
#define OVC_FILE_PERMISSION_READ (UINT32_C(1) << 0)
#define OVC_FILE_PERMISSION_WRITE (UINT32_C(1) << 1)
#define OVC_FILE_PERMISSION_DELETE (UINT32_C(1) << 2)
#define OVC_FILE_PERMISSION_UPDATE_METADATA (UINT32_C(1) << 3)
#define OVC_FILE_PERMISSION_ALL                                               \
    (OVC_FILE_PERMISSION_READ | OVC_FILE_PERMISSION_WRITE |                   \
     OVC_FILE_PERMISSION_DELETE | OVC_FILE_PERMISSION_UPDATE_METADATA)

/* Whether an entry's read-only bit denies writes: it does, except on a Win32
 * directory, where FILE_ATTRIBUTE_READONLY is a marker the shell sets on
 * special and customized folders (Documents, Desktop) and Windows does not
 * enforce for creating, writing or deleting the entries in it. */
static inline bool ovc_file_readonly_denies_writes(bool is_directory,
                                                   bool readonly, bool windows)
{
    return readonly && !(windows && is_directory);
}

/* Effective permissions from an entry's read-only bit: a read-only entry
 * advertises READ, except a Win32 directory with the attribute, which
 * advertises everything but DELETE (removing the directory itself is still
 * refused); everything else the full set. */
static inline uint32_t ovc_file_effective_permissions_for(bool is_directory,
                                                          bool readonly,
                                                          bool windows)
{
    if (!readonly) {
        return OVC_FILE_PERMISSION_ALL;
    }
    if (ovc_file_readonly_denies_writes(is_directory, readonly, windows)) {
        return OVC_FILE_PERMISSION_READ;
    }
    return OVC_FILE_PERMISSION_READ | OVC_FILE_PERMISSION_WRITE |
           OVC_FILE_PERMISSION_UPDATE_METADATA;
}

#endif /* OVSTORAGE_C_SOURCE_FILE_READONLY_RULE_H */
