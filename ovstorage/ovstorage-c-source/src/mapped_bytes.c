/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Read-only file mappings delivered as ovstorage_bytes_t.
 *
 * A whole-object ovstorage_read_bytes that resolves to a local file hands the
 * caller a view of that file rather than a copy of it. The Bytes value's
 * free_ctx names a mapping record, tagged with OVC_BYTES_OWNER_MAPPING_TAG,
 * that owns the view and the delegate's lease: ovstorage_destroy_bytes unmaps
 * the view and only then releases the lease, so a pinned file stays pinned for
 * as long as the caller can read it.
 */

#include "internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <io.h>
#define OVC_MAPPED_BYTES_SUPPORTED 1
#else
#include <unistd.h>
#if defined(_POSIX_MAPPED_FILES) && _POSIX_MAPPED_FILES > 0
#include <sys/mman.h>
#define OVC_MAPPED_BYTES_SUPPORTED 1
#endif
#endif

#define OVC_MAPPED_BYTES_DEFAULT_MIN UINT64_C(65536)

typedef struct ovc_mapped_bytes {
    void *base;
    size_t len;
    OvStoragePlugin_LeaseHandle lease;
} ovc_mapped_bytes;

static ovc_mutex g_ovc_mapped_bytes_config_lock = OVC_MUTEX_INITIALIZER;
static int g_ovc_mapped_bytes_config_loaded;
static int g_ovc_mapped_bytes_enabled;
static uint64_t g_ovc_mapped_bytes_min;

/* A decimal uint64 or false; the threshold keeps its default otherwise. */
static bool ovc_mapped_bytes_parse_u64(const char *text, uint64_t *out)
{
    uint64_t value;

    if (text == NULL || *text == '\0') {
        return false;
    }
    value = 0;
    for (; *text != '\0'; ++text) {
        unsigned digit;

        if (*text < '0' || *text > '9') {
            return false;
        }
        digit = (unsigned)(*text - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

static void ovc_mapped_bytes_config_load(void)
{
    char *switch_value;
    char *min_value;

    switch_value = ovc_env_dup("OVSTORAGE_C_MMAP");
    min_value = ovc_env_dup("OVSTORAGE_C_MMAP_MIN_BYTES");
    g_ovc_mapped_bytes_enabled =
        switch_value == NULL || strcmp(switch_value, "0") != 0;
    if (!ovc_mapped_bytes_parse_u64(min_value, &g_ovc_mapped_bytes_min)) {
        g_ovc_mapped_bytes_min = OVC_MAPPED_BYTES_DEFAULT_MIN;
    }
    free(switch_value);
    free(min_value);
}

bool ovc_mapped_bytes_wanted(uint64_t size)
{
#if defined(OVC_MAPPED_BYTES_SUPPORTED)
    bool wanted;

    if (size == 0 || size > (uint64_t)SIZE_MAX) {
        return false;
    }
    if (ovc_mutex_lock(&g_ovc_mapped_bytes_config_lock) != 0) {
        return false;
    }
    if (!g_ovc_mapped_bytes_config_loaded) {
        ovc_mapped_bytes_config_load();
        g_ovc_mapped_bytes_config_loaded = 1;
    }
    wanted = g_ovc_mapped_bytes_enabled && size > g_ovc_mapped_bytes_min;
    (void)ovc_mutex_unlock(&g_ovc_mapped_bytes_config_lock);
    return wanted;
#else
    (void)size;
    return false;
#endif
}

FILE *ovc_mapped_bytes_open(const char *path)
{
    /* The handle closes after the map, so it does not outlast the view; it
     * refuses writers between this open and the map
     * (ovc_file_open_read_stream). */
    return ovc_file_open_read_stream(path);
}

int ovc_mapped_bytes_map(FILE *file,
                         size_t len,
                         OvStoragePlugin_LeaseHandle *lease,
                         ovstorage_bytes_t *out)
{
#if defined(OVC_MAPPED_BYTES_SUPPORTED)
    ovc_mapped_bytes *record;
    void *base;

    if (file == NULL || len == 0 || out == NULL) {
        return -1;
    }
    record = (ovc_mapped_bytes *)malloc(sizeof(*record));
    if (record == NULL) {
        return -1;
    }
    if (((uintptr_t)record & OVC_BYTES_OWNER_TAG_MASK) != 0) {
        free(record);
        return -1;
    }
#if defined(_WIN32)
    {
        HANDLE mapping;

        mapping = CreateFileMappingW((HANDLE)_get_osfhandle(_fileno(file)),
                                     NULL,
                                     PAGE_READONLY,
                                     0,
                                     0,
                                     NULL);
        if (mapping == NULL) {
            free(record);
            return -1;
        }
        base = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, len);
        /* The view keeps the section, and the section the file, alive. */
        (void)CloseHandle(mapping);
        if (base == NULL) {
            free(record);
            return -1;
        }
    }
#else
    base = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fileno(file), 0);
    if (base == MAP_FAILED) {
        free(record);
        return -1;
    }
#endif
    record->base = base;
    record->len = len;
    record->lease.state = NULL;
    record->lease.drop_fn = NULL;
    if (lease != NULL) {
        record->lease = *lease;
        lease->state = NULL;
        lease->drop_fn = NULL;
    }
    out->data = (const uint8_t *)base;
    out->len = len;
    out->free_ctx =
        (void *)((uintptr_t)record | OVC_BYTES_OWNER_MAPPING_TAG);
    return 0;
#else
    (void)file;
    (void)len;
    (void)lease;
    (void)out;
    return -1;
#endif
}

bool ovc_bytes_owner_is_mapping(const ovstorage_bytes_t *bytes)
{
    return bytes != NULL &&
           ((uintptr_t)bytes->free_ctx & OVC_BYTES_OWNER_MAPPING_TAG) != 0;
}

void ovc_mapped_bytes_release(void *free_ctx)
{
    ovc_mapped_bytes *record;

    record = (ovc_mapped_bytes *)((uintptr_t)free_ctx &
                                  ~OVC_BYTES_OWNER_TAG_MASK);
    if (record == NULL) {
        return;
    }
#if defined(_WIN32)
    (void)UnmapViewOfFile(record->base);
#elif defined(OVC_MAPPED_BYTES_SUPPORTED)
    (void)munmap(record->base, record->len);
#endif
    /* Unmapped first: the lease pins the file for as long as it is mapped. */
    if (record->lease.drop_fn != NULL) {
        record->lease.drop_fn(record->lease.state);
    }
    free(record);
}
