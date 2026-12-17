/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* The pinned-delegate contract `OvStorage_LocalDelegate` states, through the
 * shipped C host: the built-in file backend's delegate is unpinned; a
 * byte_cache hit through the in-tree cache cdylib is pinned, and while it is
 * held, eviction plus a rewrite through the stack leave its file's bytes and
 * identity unchanged; the C++17 and C++20 `is_pinned()` mirrors agree with
 * `ovstorage_local_delegate_is_pinned`. */
#include "ovstorage.h"
#include "../../../../ovstorage-c-source/src/temp_dir.h"
#include "file_url.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#define fopen(path, mode) ovc_test_fopen(path, mode)
#else
#include <pthread.h>
#include <unistd.h>
#endif

/* The C++ mirrors (local_delegate_pinning_cxx17.cpp and _cpp20.cpp). The
 * C++17 one hands the delegate back; the C++20 wrapper has no release, so
 * that one consumes it. */
int ovstorage_c_source_cxx17_delegate_is_pinned(OvStorage_LocalDelegate *delegate);
typedef int (*cpp20_is_pinned_fn)(OvStorage_LocalDelegate *delegate);

/* Every object here is this size, and the cache's budget is two of them. */
#define OBJECT_SIZE 4096u
#define FILLERS 4

typedef struct Completion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    int had_error;
    OvStorage_Status status;
    OvStorage_LocalDelegate *delegate;
    char message[512];
} Completion;

static int completion_init(Completion *c)
{
    memset(c, 0, sizeof(*c));
    if (pthread_mutex_init(&c->mutex, NULL) != 0) {
        return 0;
    }
    if (pthread_cond_init(&c->changed, NULL) != 0) {
        (void)pthread_mutex_destroy(&c->mutex);
        return 0;
    }
    return 1;
}

static void completion_prepare(Completion *c)
{
    (void)pthread_mutex_lock(&c->mutex);
    c->done = 0;
    c->had_error = 0;
    c->status = OvStorage_Status_Internal;
    c->delegate = NULL;
    c->message[0] = '\0';
    (void)pthread_mutex_unlock(&c->mutex);
}

/* Called with the mutex held. */
static void completion_finish(Completion *c,
                              OvStorage_Status status,
                              const OvStorage_Error *error)
{
    c->status = status;
    c->had_error = error != NULL;
    if (error != NULL && error->message != NULL) {
        (void)snprintf(c->message, sizeof(c->message), "%s", error->message);
    }
    c->done = 1;
    (void)pthread_cond_signal(&c->changed);
    (void)pthread_mutex_unlock(&c->mutex);
}

static void on_info(OvStorage_Status status,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Completion *c = (Completion *)user_data;
    ovstorage_info_destroy(info);
    (void)pthread_mutex_lock(&c->mutex);
    completion_finish(c, status, error);
}

static void on_read(OvStorage_Status status,
                    OvStorage_Bytes bytes,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Completion *c = (Completion *)user_data;
    ovstorage_bytes_destroy(&bytes);
    ovstorage_info_destroy(info);
    (void)pthread_mutex_lock(&c->mutex);
    completion_finish(c, status, error);
}

static void on_local(OvStorage_Status status,
                     OvStorage_LocalDelegate *delegate,
                     const OvStorage_Error *error,
                     void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    c->delegate = delegate;
    completion_finish(c, status, error);
}

static int completion_succeeded(Completion *c, const char *what)
{
    (void)pthread_mutex_lock(&c->mutex);
    while (!c->done) {
        (void)pthread_cond_wait(&c->changed, &c->mutex);
    }
    (void)pthread_mutex_unlock(&c->mutex);
    if (c->status != OvStorage_Status_Ok || c->had_error) {
        fprintf(stderr, "%s: status=%d: %s\n", what, (int)c->status, c->message);
        return 0;
    }
    return 1;
}

static int write_object(OvStorage_LayerHandle *handle,
                        Completion *c,
                        const char *address,
                        const uint8_t *bytes,
                        size_t len)
{
    completion_prepare(c);
    ovstorage_write(handle, address, bytes, len, NULL, NULL, on_info, c);
    return completion_succeeded(c, address);
}

static int read_object(OvStorage_LayerHandle *handle,
                       Completion *c,
                       const char *address)
{
    completion_prepare(c);
    ovstorage_read_bytes(handle, address, NULL, NULL, on_read, c);
    return completion_succeeded(c, address);
}

static OvStorage_LocalDelegate *read_local(OvStorage_LayerHandle *handle,
                                           Completion *c,
                                           const char *address)
{
    completion_prepare(c);
    ovstorage_read_local_file(handle, address, NULL, NULL, on_local, c);
    if (!completion_succeeded(c, address)) {
        ovstorage_local_delegate_destroy(c->delegate);
        return NULL;
    }
    return c->delegate;
}

/* What tells two files apart: the device and inode on POSIX, the volume
 * serial number and file index on Windows. */
typedef struct FileIdentity {
    uint64_t device;
    uint64_t file;
} FileIdentity;

static int file_identity(const char *path, FileIdentity *out)
{
#if defined(_WIN32)
    BY_HANDLE_FILE_INFORMATION information;
    wchar_t *wide = ovc_test_wide_path(path);
    HANDLE file;
    BOOL ok;

    if (wide == NULL) {
        return 0;
    }
    file = CreateFileW(wide, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(wide);
    if (file == INVALID_HANDLE_VALUE) {
        return 0;
    }
    ok = GetFileInformationByHandle(file, &information);
    (void)CloseHandle(file);
    if (!ok) {
        return 0;
    }
    out->device = information.dwVolumeSerialNumber;
    out->file = ((uint64_t)information.nFileIndexHigh << 32) | information.nFileIndexLow;
    return 1;
#else
    struct stat status;

    if (stat(path, &status) != 0) {
        return 0;
    }
    out->device = (uint64_t)status.st_dev;
    out->file = (uint64_t)status.st_ino;
    return 1;
#endif
}

/* Whether the file at `path` holds exactly `expected`. */
static int file_holds(const char *path, const uint8_t *expected, size_t len)
{
    uint8_t buffer[OBJECT_SIZE + 1];
    size_t got;
    FILE *file = fopen(path, "rb");

    if (file == NULL || len > OBJECT_SIZE) {
        if (file != NULL) {
            (void)fclose(file);
        }
        return 0;
    }
    got = fread(buffer, 1, sizeof(buffer), file);
    (void)fclose(file);
    return got == len && memcmp(buffer, expected, len) == 0;
}

static int add_string(OvStorage_ConnectionRequest *request, const char *key, const char *value)
{
    OvStorage_ConfigValue *config = ovstorage_config_value_create_string(value);
    if (config == NULL) {
        return 0;
    }
    if (!ovstorage_connection_request_add_config(request, key, config)) {
        ovstorage_config_value_destroy(config);
        return 0;
    }
    return 1;
}

static int add_layer_string(OvStorage_Stack *stack,
                            const char *instance,
                            const char *key,
                            const char *value,
                            OvStorage_Error *error)
{
    OvStorage_ConfigValue *config = ovstorage_config_value_create_string(value);
    if (config == NULL) {
        return 0;
    }
    if (ovstorage_stack_add_layer_config(stack, instance, key, config, error) !=
        OvStorage_Status_Ok) {
        ovstorage_config_value_destroy(config);
        return 0;
    }
    return 1;
}

/* A one-backend stack of `kind`, connected with `root_key = root`, wrapped in
 * a byte_cache over `cache_dir` when it is not NULL. */
static int build(const OvStorage_Registry *registry,
                 const char *kind,
                 const char *root_key,
                 const char *root,
                 const char *cache_dir,
                 OvStorage_LayerHandle **handle,
                 OvStorage_Error *error)
{
    char path[4096];
    int written;
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = ovstorage_connection_request_create(kind);
    OvStorage_ConfigValue *budget = NULL;
    int ok = 0;

    if (stack == NULL || request == NULL || !add_string(request, root_key, root) ||
        ovstorage_stack_add_layer(stack, registry, kind, kind, error) != OvStorage_Status_Ok ||
        ovstorage_stack_add_connection(stack, kind, &request, error) != OvStorage_Status_Ok) {
        goto done;
    }
    if (cache_dir == NULL) {
        if (ovstorage_stack_set_root(stack, kind, error) != OvStorage_Status_Ok) {
            goto done;
        }
    } else {
        if (ovstorage_stack_add_layer(stack, registry, "byte_cache", "byte_cache", error) !=
                OvStorage_Status_Ok ||
            ovstorage_stack_set_inner(stack, "byte_cache", kind, error) != OvStorage_Status_Ok ||
            ovstorage_stack_set_root(stack, "byte_cache", error) != OvStorage_Status_Ok) {
            goto done;
        }
        written = snprintf(path, sizeof(path), "%s/cache", cache_dir);
        if (written < 0 || (size_t)written >= sizeof(path) ||
            !add_layer_string(stack, "byte_cache", "cache_root", path, error)) {
            goto done;
        }
        budget = ovstorage_config_value_create_int(2 * (int64_t)OBJECT_SIZE);
        if (budget == NULL ||
            ovstorage_stack_add_layer_config(stack, "byte_cache", "max_bytes", budget, error) !=
                OvStorage_Status_Ok) {
            goto done;
        }
        budget = NULL;
    }
    if (ovstorage_stack_build(stack, NULL, handle, error) != OvStorage_Status_Ok) {
        goto done;
    }
    stack = NULL; /* A successful build consumes the builder. */
    ok = *handle != NULL;

done:
    ovstorage_config_value_destroy(budget);
    ovstorage_connection_request_destroy(request);
    ovstorage_stack_destroy(stack);
    return ok;
}

/* The file backend's delegate names the live source file: unpinned, in C
 * and in both C++ mirrors. */
static int unpinned_file_backend(const OvStorage_Registry *registry,
                                 const char *directory,
                                 cpp20_is_pinned_fn cpp20_is_pinned,
                                 Completion *c,
                                 OvStorage_Error *error)
{
    static const uint8_t payload[] = "an unpinned file";
    char encoded[3 * (OVC_TEMP_DIR_PATH_MAX + 2) + 8];
    char root[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char address[3 * OVC_TEMP_DIR_PATH_MAX + 160];
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_LocalDelegate *delegate = NULL;
    int result = 10;

    if (test_file_url_path(directory, encoded, sizeof(encoded)) != 0) {
        return result;
    }
    (void)snprintf(root, sizeof(root), "file://%s/", encoded);
    (void)snprintf(address, sizeof(address), "%sunpinned.bin", root);
    if (!build(registry, "file", "root", root, NULL, &handle, error) ||
        !write_object(handle, c, address, payload, sizeof(payload) - 1)) {
        goto done;
    }
    result = 11;
    delegate = read_local(handle, c, address);
    if (delegate == NULL || ovstorage_local_delegate_is_pinned(delegate)) {
        fprintf(stderr, "the file backend's delegate must report unpinned\n");
        goto done;
    }
    result = 12;
    if (ovstorage_c_source_cxx17_delegate_is_pinned(delegate) != 0) {
        fprintf(stderr, "the C++17 is_pinned() disagrees with C on an unpinned delegate\n");
        goto done;
    }
    result = 13;
    if (cpp20_is_pinned != NULL) {
        OvStorage_LocalDelegate *consumed = read_local(handle, c, address);
        if (consumed == NULL || cpp20_is_pinned(consumed) != 0) {
            fprintf(stderr, "the C++20 is_pinned() disagrees with C on an unpinned delegate\n");
            goto done;
        }
    }
    result = 0;

done:
    ovstorage_local_delegate_destroy(delegate);
    ovstorage_layer_handle_destroy(handle);
    return result;
}

/* A byte_cache hit is pinned, and holding it keeps its file in place through
 * eviction and a rewrite of the object. */
static int pinned_byte_cache_hit(const OvStorage_Registry *registry,
                                 const char *directory,
                                 cpp20_is_pinned_fn cpp20_is_pinned,
                                 Completion *c,
                                 OvStorage_Error *error)
{
    static const char object[] = "test://pinned/object.bin";
    uint8_t original[OBJECT_SIZE];
    uint8_t other[OBJECT_SIZE];
    char address[64];
    char held_path[4096];
    char first_filler_path[4096] = {0};
    FileIdentity before;
    FileIdentity after;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_LocalDelegate *delegate = NULL;
    int filler;
    int result = 20;

    memset(original, 'o', sizeof(original));
    if (!build(registry, "test", "test_root", "test://pinned/", directory, &handle, error) ||
        !write_object(handle, c, object, original, sizeof(original)) ||
        !read_object(handle, c, object)) {
        goto done;
    }
    result = 21;
    /* The read above leaves the object cached, so this is a hit. */
    delegate = read_local(handle, c, object);
    if (delegate == NULL || !ovstorage_local_delegate_is_pinned(delegate)) {
        fprintf(stderr, "a byte_cache hit's delegate must report pinned\n");
        goto done;
    }
    result = 22;
    if (ovstorage_c_source_cxx17_delegate_is_pinned(delegate) != 1) {
        fprintf(stderr, "the C++17 is_pinned() disagrees with C on a pinned delegate\n");
        goto done;
    }
    result = 23;
    if (cpp20_is_pinned != NULL) {
        OvStorage_LocalDelegate *consumed = read_local(handle, c, object);
        if (consumed == NULL || cpp20_is_pinned(consumed) != 1) {
            fprintf(stderr, "the C++20 is_pinned() disagrees with C on a pinned delegate\n");
            goto done;
        }
    }
    result = 24;
    if (strlen(ovstorage_local_delegate_path(delegate)) >= sizeof(held_path)) {
        goto done;
    }
    (void)snprintf(held_path, sizeof(held_path), "%s", ovstorage_local_delegate_path(delegate));
    if (!file_holds(held_path, original, sizeof(original)) ||
        !file_identity(held_path, &before)) {
        fprintf(stderr, "the pinned delegate's file does not hold the object\n");
        goto done;
    }

    /* Fill the cache past its two-object budget, then write a new version
     * of the object through the stack. */
    result = 25;
    for (filler = 0; filler < FILLERS; ++filler) {
        memset(other, 'a' + filler, sizeof(other));
        (void)snprintf(address, sizeof(address), "test://pinned/filler-%d.bin", filler);
        if (!write_object(handle, c, address, other, sizeof(other)) ||
            !read_object(handle, c, address)) {
            goto done;
        }
        if (filler == 0) {
            /* Where the first filler is cached, to show eviction took it. */
            OvStorage_LocalDelegate *first = read_local(handle, c, address);
            const char *path = ovstorage_local_delegate_path(first);
            if (first == NULL || !ovstorage_local_delegate_is_pinned(first) ||
                strlen(path) >= sizeof(first_filler_path)) {
                ovstorage_local_delegate_destroy(first);
                fprintf(stderr, "the first filler is not cached\n");
                goto done;
            }
            (void)snprintf(first_filler_path, sizeof(first_filler_path), "%s", path);
            ovstorage_local_delegate_destroy(first);
        }
    }
    memset(other, 'n', sizeof(other));
    if (!write_object(handle, c, object, other, sizeof(other)) ||
        !read_object(handle, c, object)) {
        goto done;
    }

    result = 28;
    if (file_identity(first_filler_path, &after)) {
        fprintf(stderr, "the fills never evicted anything, so the pinned file was "
                        "never under pressure\n");
        goto done;
    }
    result = 26;
    if (!file_identity(held_path, &after) || after.device != before.device ||
        after.file != before.file) {
        fprintf(stderr, "eviction or the rewrite replaced a pinned delegate's file\n");
        goto done;
    }
    result = 27;
    if (!file_holds(held_path, original, sizeof(original))) {
        fprintf(stderr, "a pinned delegate's bytes changed while it was held\n");
        goto done;
    }
    result = 0;

done:
    ovstorage_local_delegate_destroy(delegate);
    ovstorage_layer_handle_destroy(handle);
    return result;
}

/* `cache_dir` is an empty directory the caller owns and removes afterwards:
 * the byte cache keeps its index and blobs under it. */
int ovstorage_c_source_local_delegate_pinning_contract(const char *cache_plugin_path,
                                                       const char *test_plugin_path,
                                                       const char *cache_dir,
                                                       cpp20_is_pinned_fn cpp20_is_pinned)
{
    OvStorage_Plugin *cache_plugin = NULL;
    OvStorage_Plugin *test_plugin = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_Error error = {0};
    Completion completion;
    char directory[OVC_TEMP_DIR_PATH_MAX] = {0};
    int result = 1;

    if (!completion_init(&completion)) {
        return result;
    }
    result = 2;
    registry = ovstorage_registry_create();
    if (registry == NULL ||
        ovstorage_load_plugin(cache_plugin_path, true, &cache_plugin, &error) !=
            OvStorage_Status_Ok ||
        ovstorage_registry_add_plugin(registry, cache_plugin, &error) != OvStorage_Status_Ok ||
        ovstorage_load_plugin(test_plugin_path, true, &test_plugin, &error) !=
            OvStorage_Status_Ok ||
        ovstorage_registry_add_plugin(registry, test_plugin, &error) != OvStorage_Status_Ok) {
        goto cleanup;
    }
    result = 3;
    if (ovc_temp_dir_create("ovstorage-c-delegate-pin", directory, sizeof(directory)) != 0) {
        directory[0] = '\0';
        goto cleanup;
    }

    result = unpinned_file_backend(registry, directory, cpp20_is_pinned, &completion, &error);
    if (result != 0) {
        goto cleanup;
    }
    result = pinned_byte_cache_hit(registry, cache_dir, cpp20_is_pinned, &completion, &error);

cleanup:
    if (result != 0) {
        fprintf(stderr, "local delegate pinning C contract failed (%d): %s\n", result,
                error.message == NULL ? "see scenario diagnostics" : error.message);
    }
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(test_plugin);
    ovstorage_plugin_destroy(cache_plugin);
    ovstorage_error_clear(&error);
    (void)pthread_cond_destroy(&completion.changed);
    (void)pthread_mutex_destroy(&completion.mutex);
    if (directory[0] != '\0') {
        char path[OVC_TEMP_DIR_PATH_MAX + 32];
        (void)snprintf(path, sizeof(path), "%s/unpinned.bin", directory);
        if ((unlink(path) != 0 && errno != ENOENT) || rmdir(directory) != 0) {
            fprintf(stderr, "failed to remove the file backend's test directory\n");
        }
    }
    return result;
}
