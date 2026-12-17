/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* The mapped whole-object read contract of `ovstorage_read_bytes`, through
 * the shipped C host: a local or cached file is delivered as a read-only
 * mapping of that file, valid and pinned until `ovstorage_bytes_destroy`, and
 * every case the mapping does not cover is copied as before.
 *
 * A standalone executable, one scenario per run (argv[1]), so mapped_read.rs
 * can run each under AddressSanitizer and with its own environment. The
 * runtime is compiled with OVC_MAPPED_READ_TEST_HOOKS; this file supplies the
 * hook. A cache lease count is asked of the parent over stdout and stdin,
 * which reads it from the byte cache's index.
 *
 * Arguments: scenario, scratch directory (holding empty `local/` and `cache/`
 * directories), cache plugin, test plugin, runtime copy B (each `-` when the
 * scenario needs none). */
#if defined(_WIN32) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "../../../../ovstorage-c-source/src/internal.h"
#include "ovstorage.h"
#include "file_url.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <psapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "psapi.lib")
#endif
#else
#include <sys/stat.h>
#endif
#if defined(__linux__)
#include <dlfcn.h>
#endif

#define OBJECT_SIZE (1024u * 1024u)
#define PATH_CAP 4096

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            fprintf(stderr, "mapped_read: %s:%d: check failed: %s\n",       \
                    __FILE__, __LINE__, #condition);                        \
            goto done;                                                      \
        }                                                                   \
    } while (0)

/* ---- the runtime hook ------------------------------------------------- */

enum { HOOK_BEFORE_OPEN = 0, HOOK_BEFORE_MAP = 1 };
enum {
    HOOK_NONE,
    HOOK_FAIL_MAP,
    HOOK_MODIFY_BEFORE_OPEN,
    HOOK_MODIFY_BEFORE_MAP,
    HOOK_CANCEL_BEFORE_MAP
};

/* Set while no read is in flight; the read's dispatch orders it before the
 * runtime thread that calls the hook, and its completion orders the hook's
 * writes before the scenario reads them. */
static int g_hook_mode = HOOK_NONE;
static int g_hook_map_calls;
static int g_hook_modified;
static OvStorage_CancelToken *g_hook_cancel;

/* Append one byte to `path`, the change the identity checks must see. */
static int append_byte(const char *path)
{
    FILE *file = fopen(path, "ab");
    int appended;
    if (file == NULL) {
        return 0;
    }
    appended = fputc('!', file) != EOF;
    return fclose(file) == 0 && appended;
}

int ovc_test_mapped_read_hook(int stage, const char *path);

int ovc_test_mapped_read_hook(int stage, const char *path)
{
    if (stage == HOOK_BEFORE_MAP) {
        ++g_hook_map_calls;
        if (g_hook_mode == HOOK_MODIFY_BEFORE_MAP) {
            g_hook_modified = append_byte(path);
        } else if (g_hook_mode == HOOK_CANCEL_BEFORE_MAP) {
            ovstorage_cancel_token_cancel(g_hook_cancel);
        }
        return g_hook_mode == HOOK_FAIL_MAP;
    }
    if (stage == HOOK_BEFORE_OPEN && g_hook_mode == HOOK_MODIFY_BEFORE_OPEN) {
        g_hook_modified = append_byte(path);
    }
    return 0;
}

/* ---- completions ------------------------------------------------------ */

typedef struct Completion {
    ovc_completion_latch latch;
    OvStorage_Status status;
    OvStorage_Bytes bytes;
    OvStorage_LocalDelegate *delegate;
    char message[512];
} Completion;

static void completion_finish(Completion *c, OvStorage_Status status, const OvStorage_Error *error)
{
    c->status = status;
    if (error != NULL && error->message != NULL) {
        (void)snprintf(c->message, sizeof(c->message), "%s", error->message);
    }
    if (ovc_completion_latch_complete(&c->latch) != 0) {
        abort();
    }
}

static void on_info(OvStorage_Status status, OvStorage_Info *info, const OvStorage_Error *error,
                    void *user_data)
{
    ovstorage_info_destroy(info);
    completion_finish((Completion *)user_data, status, error);
}

static void on_read(OvStorage_Status status, OvStorage_Bytes bytes, OvStorage_Info *info,
                    const OvStorage_Error *error, void *user_data)
{
    ((Completion *)user_data)->bytes = bytes;
    ovstorage_info_destroy(info);
    completion_finish((Completion *)user_data, status, error);
}

static void on_local(OvStorage_Status status, OvStorage_LocalDelegate *delegate,
                     const OvStorage_Error *error, void *user_data)
{
    ((Completion *)user_data)->delegate = delegate;
    completion_finish((Completion *)user_data, status, error);
}

static int completion_start(Completion *c)
{
    memset(c, 0, sizeof(*c));
    c->status = OvStorage_Status_Internal;
    return ovc_completion_latch_init(&c->latch) == 0;
}

static void completion_wait(Completion *c, const char *what)
{
    if (ovc_completion_latch_wait(&c->latch) != 0 ||
        ovc_completion_latch_destroy(&c->latch) != 0) {
        abort();
    }
    if (c->status != OvStorage_Status_Ok) {
        fprintf(stderr, "mapped_read: %s: status %d: %s\n", what, (int)c->status, c->message);
    }
}

static OvStorage_Status write_object(OvStorage_LayerHandle *handle, const char *address,
                                     const uint8_t *data, size_t len)
{
    Completion c;
    if (!completion_start(&c)) {
        return OvStorage_Status_Internal;
    }
    ovstorage_write(handle, address, data, len, NULL, NULL, on_info, &c);
    completion_wait(&c, address);
    return c.status;
}

/* `options` NULL reads the whole object. The caller owns `*out`. */
static OvStorage_Status read_bytes_cancellable(OvStorage_LayerHandle *handle,
                                               const char *address,
                                               const OvStorage_ReadOptions *options,
                                               const OvStorage_CancelToken *cancel,
                                               OvStorage_Bytes *out)
{
    Completion c;
    memset(out, 0, sizeof(*out));
    if (!completion_start(&c)) {
        return OvStorage_Status_Internal;
    }
    ovstorage_read_bytes(handle, address, options, cancel, on_read, &c);
    completion_wait(&c, address);
    *out = c.bytes;
    return c.status;
}

static OvStorage_Status read_bytes(OvStorage_LayerHandle *handle, const char *address,
                                   const OvStorage_ReadOptions *options, OvStorage_Bytes *out)
{
    return read_bytes_cancellable(handle, address, options, NULL, out);
}

/* The local file a read of `address` resolves to, copied into `path`; the
 * delegate's pin is reported in `*pinned`. */
static int local_path_of(OvStorage_LayerHandle *handle, const char *address, char *path,
                         size_t cap, int *pinned)
{
    Completion c;
    const char *delegate_path;
    int ok = 0;
    if (!completion_start(&c)) {
        return 0;
    }
    ovstorage_read_local_file(handle, address, NULL, NULL, on_local, &c);
    completion_wait(&c, address);
    if (c.status == OvStorage_Status_Ok && c.delegate != NULL) {
        delegate_path = ovstorage_local_delegate_path(c.delegate);
        *pinned = ovstorage_local_delegate_is_pinned(c.delegate) ? 1 : 0;
        ok = delegate_path != NULL && strlen(delegate_path) < cap;
        if (ok) {
            (void)snprintf(path, cap, "%s", delegate_path);
        }
    }
    ovstorage_local_delegate_destroy(c.delegate);
    return ok;
}

/* ---- what backs a buffer ---------------------------------------------- */

/* A file's identity, compared against the mapping that holds a buffer: its
 * inode and resolved path on Linux, its NT device path on Windows. */
typedef struct FileName {
#if defined(_WIN32)
    wchar_t nt_path[PATH_CAP];
#else
    char path[PATH_CAP];
    unsigned long long inode;
#endif
} FileName;

static int file_name_of(const char *path, FileName *out)
{
#if defined(_WIN32)
    wchar_t *wide = ovc_utf8_path_to_wide(path);
    HANDLE file;
    DWORD written;
    if (wide == NULL) {
        return 0;
    }
    file = CreateFileW(wide, FILE_READ_ATTRIBUTES,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(wide);
    if (file == INVALID_HANDLE_VALUE) {
        return 0;
    }
    written = GetFinalPathNameByHandleW(file, out->nt_path, PATH_CAP,
                                        FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
    (void)CloseHandle(file);
    return written != 0 && written < (DWORD)PATH_CAP;
#else
    struct stat status;
    if (realpath(path, out->path) == NULL || stat(out->path, &status) != 0) {
        return 0;
    }
    out->inode = (unsigned long long)status.st_ino;
    return 1;
#endif
}

#if defined(_WIN32)
/* The mapped name in the form file_name_of produces. A view can be named
 * through a short (8.3) directory name, so reopen it by its NT path and take
 * the normalized name; a path that no longer opens keeps its raw name. */
static void normalize_nt_path(wchar_t *nt_path)
{
    static const wchar_t global_root[] = L"\\\\?\\GLOBALROOT";
    wchar_t full[PATH_CAP + sizeof(global_root) / sizeof(global_root[0])];
    wchar_t normalized[PATH_CAP];
    HANDLE file;
    DWORD written;

    if (wcslen(nt_path) >= (size_t)PATH_CAP) {
        return;
    }
    wcscpy(full, global_root);
    wcscat(full, nt_path);
    file = CreateFileW(full, FILE_READ_ATTRIBUTES,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    written = GetFinalPathNameByHandleW(file, normalized, PATH_CAP,
                                        FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
    (void)CloseHandle(file);
    if (written != 0 && written < (DWORD)PATH_CAP) {
        wcscpy(nt_path, normalized);
    }
}
#endif

/* Whether [data, data + len) lies inside one file-backed mapping, and of
 * which file. */
static int mapping_of(const void *data, size_t len, FileName *out)
{
    if (data == NULL || len == 0) {
        return 0;
    }
#if defined(_WIN32)
    {
        MEMORY_BASIC_INFORMATION region;
        if (VirtualQuery(data, &region, sizeof(region)) == 0 || region.Type != MEM_MAPPED ||
            region.State != MEM_COMMIT ||
            (const char *)region.BaseAddress + region.RegionSize < (const char *)data + len) {
            return 0;
        }
        if (GetMappedFileNameW(GetCurrentProcess(), (LPVOID)data, out->nt_path, PATH_CAP) == 0) {
            return 0;
        }
        normalize_nt_path(out->nt_path);
        return 1;
    }
#else
    {
        uintptr_t begin = (uintptr_t)data;
        uintptr_t end = begin + len;
        char line[PATH_CAP + 256];
        int found = 0;
        FILE *maps = fopen("/proc/self/maps", "r");
        if (maps == NULL) {
            return 0;
        }
        while (!found && fgets(line, sizeof(line), maps) != NULL) {
            unsigned long long low;
            unsigned long long high;
            unsigned long long offset;
            unsigned long long inode;
            char perms[8];
            char device[32];
            int consumed = 0;
            size_t length;
            if (sscanf(line, "%llx-%llx %7s %llx %31s %llu %n", &low, &high, perms, &offset,
                       device, &inode, &consumed) < 6 ||
                low > begin || end > high) {
                continue;
            }
            found = -1;
            if (inode != 0 && consumed > 0) {
                length = strcspn(line + consumed, "\n");
                if (length < sizeof(out->path)) {
                    memcpy(out->path, line + consumed, length);
                    out->path[length] = '\0';
                    out->inode = inode;
                    found = 1;
                }
            }
        }
        (void)fclose(maps);
        return found == 1;
    }
#endif
}

#if defined(_WIN32)
/* `path` past its first two components, the volume: `\Device\HarddiskVolumeN`
 * from Windows, `\??\X:` from some emulations of it. */
static const wchar_t *volume_relative(const wchar_t *path)
{
    int separators = 0;
    for (; *path != L'\0'; ++path) {
        if (*path == L'\\' && ++separators == 3) {
            return path;
        }
    }
    return path;
}
#endif

static int same_file(const FileName *mapped, const FileName *expected)
{
#if defined(_WIN32)
    return _wcsicmp(volume_relative(mapped->nt_path), volume_relative(expected->nt_path)) == 0;
#else
    return mapped->inode == expected->inode && strcmp(mapped->path, expected->path) == 0;
#endif
}

/* Whether `bytes` is a mapping of the file `expected` names. */
static int mapped_from(const OvStorage_Bytes *bytes, const FileName *expected)
{
    FileName mapped;
    return mapping_of(bytes->data, bytes->len, &mapped) && same_file(&mapped, expected);
}

/* An empty buffer still has a first byte's address to look up. */
static int mapped_at_all(const OvStorage_Bytes *bytes)
{
    FileName mapped;
    return mapping_of(bytes->data, bytes->len == 0 ? 1 : bytes->len, &mapped);
}

/* After destroy: no mapping of `expected` still covers the old range. */
static int unmapped(const void *data, size_t len, const FileName *expected)
{
    FileName mapped;
    return !mapping_of(data, len, &mapped) || !same_file(&mapped, expected);
}

/* ---- the parent's lease count ----------------------------------------- */

/* `blob`'s lease count in the cache index under `state_dir`, -1 for no row,
 * -2 when the parent does not answer. */
static long lease_count(const char *state_dir, const char *blob)
{
    char line[64];
    printf("MAPPED_READ_LEASES\t%s\t%s\n", state_dir, blob);
    (void)fflush(stdout);
    if (fgets(line, sizeof(line), stdin) == NULL) {
        return -2;
    }
    return strtol(line, NULL, 10);
}

/* ---- fixtures --------------------------------------------------------- */

/* `first` + `second` into `out`, or 0 when it does not fit. */
static int join(char *out, size_t cap, const char *first, const char *second)
{
    int written = snprintf(out, cap, "%s%s", first, second);
    return written >= 0 && (size_t)written < cap;
}

typedef struct Paths {
    char local[PATH_CAP];
    char cache[PATH_CAP];
    char cache_root[PATH_CAP];
    char state_dir[PATH_CAP];
    char root_url[3 * PATH_CAP];
} Paths;

static int paths_init(Paths *paths, const char *scratch)
{
    char encoded[3 * PATH_CAP];
    char url[3 * PATH_CAP];
    return join(paths->local, sizeof(paths->local), scratch, "/local") &&
           join(paths->cache, sizeof(paths->cache), scratch, "/cache") &&
           join(paths->cache_root, sizeof(paths->cache_root), scratch, "/cache/cache") &&
           join(paths->state_dir, sizeof(paths->state_dir), scratch, "/cache/cache/ovcache-1/state") &&
           test_file_url_path(paths->local, encoded, sizeof(encoded)) == 0 &&
           join(url, sizeof(url), "file://", encoded) &&
           join(paths->root_url, sizeof(paths->root_url), url, "/");
}

static void fill(uint8_t *data, size_t len, unsigned seed)
{
    size_t index;
    for (index = 0; index < len; ++index) {
        data[index] = (uint8_t)(index * 31u + seed + index / 4093u);
    }
}

/* `<local>/<name>` and its file URL. */
static int local_names(const Paths *paths, const char *name, char *path, size_t path_cap,
                       char *address, size_t address_cap)
{
    char directory[PATH_CAP + 1];
    return join(directory, sizeof(directory), paths->local, "/") &&
           join(path, path_cap, directory, name) &&
           join(address, address_cap, paths->root_url, name);
}

/* Write `len` bytes of pattern `seed` straight to `<local>/<name>`, and
 * compose its path and address. */
static int local_file(const Paths *paths, const char *name, size_t len, unsigned seed,
                      uint8_t **out_data, char *path, size_t path_cap, char *address,
                      size_t address_cap)
{
    uint8_t *data = (uint8_t *)malloc(len == 0 ? 1 : len);
    FILE *file;
    int ok;
    if (data == NULL) {
        return 0;
    }
    fill(data, len, seed);
    if (!local_names(paths, name, path, path_cap, address, address_cap)) {
        free(data);
        return 0;
    }
    file = fopen(path, "wb");
    ok = file != NULL && (len == 0 || fwrite(data, 1, len, file) == len);
    if (file != NULL && fclose(file) != 0) {
        ok = 0;
    }
    if (!ok) {
        free(data);
        return 0;
    }
    *out_data = data;
    return 1;
}

static int add_string(OvStorage_ConnectionRequest *request, const char *key, const char *value)
{
    OvStorage_ConfigValue *config = ovstorage_config_value_create_string(value);
    if (config != NULL && ovstorage_connection_request_add_config(request, key, config)) {
        return 1;
    }
    ovstorage_config_value_destroy(config);
    return 0;
}

static int add_layer_config(OvStorage_Stack *stack, const char *key, OvStorage_ConfigValue *config)
{
    if (config != NULL &&
        ovstorage_stack_add_layer_config(stack, "byte_cache", key, config, NULL) ==
            OvStorage_Status_Ok) {
        return 1;
    }
    ovstorage_config_value_destroy(config);
    return 0;
}

/* A one-backend stack of `kind` rooted at `root`, under a byte_cache with a
 * `budget`-byte cap when `paths` is not NULL. */
static OvStorage_LayerHandle *build(const OvStorage_Registry *registry, const char *kind,
                                    const char *root_key, const char *root, const Paths *paths,
                                    int64_t budget)
{
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = ovstorage_connection_request_create(kind);
    OvStorage_LayerHandle *handle = NULL;

    if (stack == NULL || request == NULL || !add_string(request, root_key, root) ||
        ovstorage_stack_add_layer(stack, registry, kind, kind, NULL) != OvStorage_Status_Ok ||
        ovstorage_stack_add_connection(stack, kind, &request, NULL) != OvStorage_Status_Ok) {
        goto done;
    }
    if (paths == NULL) {
        if (ovstorage_stack_set_root(stack, kind, NULL) != OvStorage_Status_Ok) {
            goto done;
        }
    } else if (ovstorage_stack_set_product_info(stack, "Kit", "107.1", NULL) !=
                   OvStorage_Status_Ok ||
               ovstorage_stack_add_layer(stack, registry, "byte_cache", "byte_cache", NULL) !=
                   OvStorage_Status_Ok ||
               ovstorage_stack_set_inner(stack, "byte_cache", kind, NULL) !=
                   OvStorage_Status_Ok ||
               ovstorage_stack_set_root(stack, "byte_cache", NULL) != OvStorage_Status_Ok ||
               !add_layer_config(stack, "cache_root",
                                 ovstorage_config_value_create_string(paths->cache_root)) ||
               !add_layer_config(stack, "max_bytes", ovstorage_config_value_create_int(budget))) {
        goto done;
    }
    if (ovstorage_stack_build(stack, NULL, &handle, NULL) == OvStorage_Status_Ok) {
        stack = NULL;
    }
done:
    ovstorage_connection_request_destroy(request);
    ovstorage_stack_destroy(stack);
    return handle;
}

typedef struct Plugins {
    OvStorage_Plugin *cache;
    OvStorage_Plugin *test;
    OvStorage_Registry *registry;
} Plugins;

static int plugins_load(Plugins *plugins, const char *cache_path, const char *test_path)
{
    OvStorage_Error error = {0};
    int ok;
    memset(plugins, 0, sizeof(*plugins));
    plugins->registry = ovstorage_registry_create();
    ok = plugins->registry != NULL;
    if (ok && strcmp(cache_path, "-") != 0) {
        ok = ovstorage_load_plugin(cache_path, true, &plugins->cache, &error) ==
                 OvStorage_Status_Ok &&
             ovstorage_registry_add_plugin(plugins->registry, plugins->cache, &error) ==
                 OvStorage_Status_Ok;
    }
    if (ok && strcmp(test_path, "-") != 0) {
        ok = ovstorage_load_plugin(test_path, true, &plugins->test, &error) ==
                 OvStorage_Status_Ok &&
             ovstorage_registry_add_plugin(plugins->registry, plugins->test, &error) ==
                 OvStorage_Status_Ok;
    }
    if (!ok) {
        fprintf(stderr, "mapped_read: plugin setup failed: %s\n",
                error.message != NULL ? error.message : "(no message)");
    }
    ovstorage_error_clear(&error);
    return ok;
}

static void plugins_destroy(Plugins *plugins)
{
    ovstorage_registry_destroy(plugins->registry);
    ovstorage_plugin_destroy(plugins->test);
    ovstorage_plugin_destroy(plugins->cache);
}

/* ---- scenarios -------------------------------------------------------- */

/* A whole read of a 1 MiB file through the built-in file backend is a
 * mapping of that file, and destroy unmaps it. */
static int local_file_returns_mapped_bytes(const Paths *paths, const Plugins *plugins)
{
    char path[PATH_CAP];
    char address[3 * PATH_CAP];
    uint8_t *expected = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Bytes bytes = {0};
    FileName file;
    const void *data;
    int failed = 1;

    CHECK(local_file(paths, "local.bin", OBJECT_SIZE, 1, &expected, path, sizeof(path), address,
                     sizeof(address)));
    CHECK(file_name_of(path, &file));
    handle = build(plugins->registry, "file", "root", paths->root_url, NULL, 0);
    CHECK(handle != NULL);
    CHECK(read_bytes(handle, address, NULL, &bytes) == OvStorage_Status_Ok);
    CHECK(bytes.len == OBJECT_SIZE && memcmp(bytes.data, expected, OBJECT_SIZE) == 0);
    CHECK(mapped_from(&bytes, &file));
    data = bytes.data;
    ovstorage_bytes_destroy(&bytes);
    CHECK(bytes.data == NULL && bytes.len == 0 && bytes.free_ctx == NULL);
    CHECK(unmapped(data, OBJECT_SIZE, &file));
    failed = 0;
done:
    ovstorage_bytes_destroy(&bytes);
    ovstorage_layer_handle_destroy(handle);
    free(expected);
    return failed;
}

/* Write and read `address` so the byte cache holds it, then report the CAS
 * blob a hit maps, which must be pinned. */
static int cache_object(OvStorage_LayerHandle *handle, const char *address, const uint8_t *data,
                        char *blob, size_t blob_cap)
{
    OvStorage_Bytes bytes = {0};
    int pinned = 0;
    if (write_object(handle, address, data, OBJECT_SIZE) != OvStorage_Status_Ok ||
        read_bytes(handle, address, NULL, &bytes) != OvStorage_Status_Ok) {
        ovstorage_bytes_destroy(&bytes);
        return 0;
    }
    ovstorage_bytes_destroy(&bytes);
    if (!local_path_of(handle, address, blob, blob_cap, &pinned) || !pinned) {
        fprintf(stderr, "mapped_read: %s is not a pinned cache hit\n", address);
        return 0;
    }
    return 1;
}

static int under(const char *path, const char *root)
{
    FileName resolved_path;
    FileName resolved_root;
#if defined(_WIN32)
    size_t length;
    if (!file_name_of(path, &resolved_path) || !file_name_of(root, &resolved_root)) {
        return 0;
    }
    length = wcslen(resolved_root.nt_path);
    return _wcsnicmp(resolved_path.nt_path, resolved_root.nt_path, length) == 0 &&
           resolved_path.nt_path[length] == L'\\';
#else
    size_t length;
    if (!file_name_of(path, &resolved_path) || !file_name_of(root, &resolved_root)) {
        return 0;
    }
    length = strlen(resolved_root.path);
    return strncmp(resolved_path.path, resolved_root.path, length) == 0 &&
           resolved_path.path[length] == '/';
#endif
}

/* A byte_cache hit through the in-tree cache cdylib is a mapping of its CAS
 * blob, whose pin is held until destroy. */
static int cached_file_returns_mapped_bytes(const Paths *paths, const Plugins *plugins)
{
    static const char object[] = "test://mapped/cached.bin";
    char blob[PATH_CAP];
    uint8_t *expected = (uint8_t *)malloc(OBJECT_SIZE);
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Bytes bytes = {0};
    FileName file;
    const void *data;
    int failed = 1;

    CHECK(expected != NULL);
    fill(expected, OBJECT_SIZE, 2);
    handle = build(plugins->registry, "test", "test_root", "test://mapped/", paths,
                   64 * (int64_t)OBJECT_SIZE);
    CHECK(handle != NULL);
    CHECK(cache_object(handle, object, expected, blob, sizeof(blob)));
    CHECK(under(blob, paths->cache_root));
    CHECK(file_name_of(blob, &file));
    CHECK(lease_count(paths->state_dir, blob) == 0);
    CHECK(read_bytes(handle, object, NULL, &bytes) == OvStorage_Status_Ok);
    CHECK(bytes.len == OBJECT_SIZE && memcmp(bytes.data, expected, OBJECT_SIZE) == 0);
    CHECK(mapped_from(&bytes, &file));
    CHECK(lease_count(paths->state_dir, blob) == 1);
    data = bytes.data;
    ovstorage_bytes_destroy(&bytes);
    CHECK(lease_count(paths->state_dir, blob) == 0);
    CHECK(unmapped(data, OBJECT_SIZE, &file));
    failed = 0;
done:
    ovstorage_bytes_destroy(&bytes);
    ovstorage_layer_handle_destroy(handle);
    free(expected);
    return failed;
}

/* With a cache hit's mapping held, eviction and a rewrite of the object
 * leave its bytes, its blob and its lease alone; destroy releases the lease
 * and unmaps the blob. */
static int valid_until_destroy(const Paths *paths, const Plugins *plugins)
{
    static const char object[] = "test://mapped/held.bin";
    enum { FILLERS = 4 };
    char blob[PATH_CAP];
    char first_filler_blob[PATH_CAP];
    char address[64];
    uint8_t *original = (uint8_t *)malloc(OBJECT_SIZE);
    uint8_t *other = (uint8_t *)malloc(OBJECT_SIZE);
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Bytes held = {0};
    OvStorage_Bytes fresh = {0};
    FileName file;
    FileName first_filler;
    const void *data;
    int filler;
    int failed = 1;

    CHECK(original != NULL && other != NULL);
    fill(original, OBJECT_SIZE, 3);
    /* The cache's budget is two objects. */
    handle = build(plugins->registry, "test", "test_root", "test://mapped/", paths,
                   2 * (int64_t)OBJECT_SIZE);
    CHECK(handle != NULL);
    CHECK(cache_object(handle, object, original, blob, sizeof(blob)));
    CHECK(file_name_of(blob, &file));
    CHECK(read_bytes(handle, object, NULL, &held) == OvStorage_Status_Ok);
    CHECK(held.len == OBJECT_SIZE && mapped_from(&held, &file));
    CHECK(lease_count(paths->state_dir, blob) == 1);

    for (filler = 0; filler < FILLERS; ++filler) {
        char filler_blob[PATH_CAP];
        fill(other, OBJECT_SIZE, 10u + (unsigned)filler);
        (void)snprintf(address, sizeof(address), "test://mapped/filler-%d.bin", filler);
        CHECK(cache_object(handle, address, other, filler_blob, sizeof(filler_blob)));
        if (filler == 0) {
            (void)snprintf(first_filler_blob, sizeof(first_filler_blob), "%s", filler_blob);
            CHECK(file_name_of(first_filler_blob, &first_filler));
        }
    }
    fill(other, OBJECT_SIZE, 99);
    CHECK(write_object(handle, object, other, OBJECT_SIZE) == OvStorage_Status_Ok);
    CHECK(read_bytes(handle, object, NULL, &fresh) == OvStorage_Status_Ok);
    CHECK(fresh.len == OBJECT_SIZE && memcmp(fresh.data, other, OBJECT_SIZE) == 0);
    ovstorage_bytes_destroy(&fresh);

    /* Eviction ran: the first filler's blob is gone. */
    CHECK(!file_name_of(first_filler_blob, &first_filler));
    CHECK(memcmp(held.data, original, OBJECT_SIZE) == 0);
    CHECK(mapped_from(&held, &file));
    CHECK(lease_count(paths->state_dir, blob) == 1);
    data = held.data;
    ovstorage_bytes_destroy(&held);
    {
        long count = lease_count(paths->state_dir, blob);
        CHECK(count == 0 || count == -1);
    }
    CHECK(unmapped(data, OBJECT_SIZE, &file));
    failed = 0;
done:
    ovstorage_bytes_destroy(&held);
    ovstorage_bytes_destroy(&fresh);
    ovstorage_layer_handle_destroy(handle);
    free(original);
    free(other);
    return failed;
}

/* Rewrite a local file through the stack while a mapping of it is held. On
 * Windows the write may be refused with PermissionDenied (see
 * ovstorage_read_bytes); the held bytes never change. */
static int rewrite_while_mapped(const Paths *paths, const Plugins *plugins)
{
    static const char name[] = "rewrite.bin";
    char address[3 * PATH_CAP];
    uint8_t *original = (uint8_t *)malloc(OBJECT_SIZE);
    uint8_t *other = (uint8_t *)malloc(OBJECT_SIZE);
    char path[PATH_CAP];
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Bytes held = {0};
    OvStorage_Bytes fresh = {0};
    OvStorage_Status status;
    FileName file;
    int failed = 1;

    CHECK(original != NULL && other != NULL);
    fill(original, OBJECT_SIZE, 4);
    fill(other, OBJECT_SIZE, 5);
    CHECK(local_names(paths, name, path, sizeof(path), address, sizeof(address)));
    handle = build(plugins->registry, "file", "root", paths->root_url, NULL, 0);
    CHECK(handle != NULL);
    CHECK(write_object(handle, address, original, OBJECT_SIZE) == OvStorage_Status_Ok);
    CHECK(file_name_of(path, &file));
    CHECK(read_bytes(handle, address, NULL, &held) == OvStorage_Status_Ok);
    CHECK(held.len == OBJECT_SIZE && mapped_from(&held, &file));

    status = write_object(handle, address, other, OBJECT_SIZE);
    fprintf(stderr, "mapped_read: a rewrite while mapped completed with status %d\n",
            (int)status);
#if defined(_WIN32)
    CHECK(status == OvStorage_Status_Ok || status == OvStorage_Status_PermissionDenied);
#else
    CHECK(status == OvStorage_Status_Ok);
#endif
    CHECK(memcmp(held.data, original, OBJECT_SIZE) == 0);
    if (status == OvStorage_Status_Ok) {
        CHECK(read_bytes(handle, address, NULL, &fresh) == OvStorage_Status_Ok);
        CHECK(fresh.len == OBJECT_SIZE && memcmp(fresh.data, other, OBJECT_SIZE) == 0);
#if !defined(_WIN32)
        /* The inode tells the replacement apart; a Windows view names only a path. */
        CHECK(!mapped_from(&fresh, &file));
#endif
        ovstorage_bytes_destroy(&fresh);
    }
    CHECK(memcmp(held.data, original, OBJECT_SIZE) == 0);
    ovstorage_bytes_destroy(&held);
    /* Once the mapping is gone the rewrite goes through on every platform. */
    CHECK(write_object(handle, address, other, OBJECT_SIZE) == OvStorage_Status_Ok);
    CHECK(read_bytes(handle, address, NULL, &fresh) == OvStorage_Status_Ok);
    CHECK(fresh.len == OBJECT_SIZE && memcmp(fresh.data, other, OBJECT_SIZE) == 0);
    failed = 0;
done:
    ovstorage_bytes_destroy(&held);
    ovstorage_bytes_destroy(&fresh);
    ovstorage_layer_handle_destroy(handle);
    free(original);
    free(other);
    return failed;
}

/* What a read must deliver: a copy, or a mapping of the file. */
enum { WANT_COPY, WANT_MAPPED };

/* What backs `bytes`, for a failed check. */
static void describe_backing(const OvStorage_Bytes *bytes, const FileName *expected)
{
    FileName mapped;
    int found = mapping_of(bytes->data, bytes->len == 0 ? 1 : bytes->len, &mapped);
#if defined(_WIN32)
    MEMORY_BASIC_INFORMATION region;
    memset(&region, 0, sizeof(region));
    (void)VirtualQuery(bytes->data, &region, sizeof(region));
    fprintf(stderr, "mapped_read: buffer type 0x%lx state 0x%lx region %lu bytes; map attempts %d\n",
            (unsigned long)region.Type, (unsigned long)region.State,
            (unsigned long)region.RegionSize, g_hook_map_calls);
    fwprintf(stderr, L"mapped_read: mapped %ls; expected %ls\n", found ? mapped.nt_path : L"(none)",
             expected->nt_path);
#else
    fprintf(stderr, "mapped_read: mapped %s (inode %llu); expected %s (inode %llu); map attempts %d\n",
            found ? mapped.path : "(none)", found ? mapped.inode : 0ULL, expected->path,
            expected->inode, g_hook_map_calls);
#endif
}

/* Read `name` (`len` bytes) whole, or the `window` when it is not NULL, and
 * require the expected bytes delivered as `want` says. */
static int read_expect(OvStorage_LayerHandle *handle, const Paths *paths, const char *name,
                       size_t len, const OvStorage_ReadOptions *window, int want)
{
    char path[PATH_CAP];
    char address[3 * PATH_CAP];
    uint8_t *expected = NULL;
    OvStorage_Bytes bytes = {0};
    FileName file;
    size_t start = 0;
    size_t span = len;
    int failed = 1;
    int delivered = 0;

    CHECK(local_file(paths, name, len, (unsigned)len, &expected, path, sizeof(path), address,
                     sizeof(address)));
    CHECK(file_name_of(path, &file));
    if (window != NULL) {
        start = (size_t)window->range_start;
        span = window->has_range_end ? (size_t)(window->range_end_inclusive - start + 1)
                                     : len - start;
    }
    CHECK(read_bytes(handle, address, window, &bytes) == OvStorage_Status_Ok);
    delivered = 1;
    CHECK(bytes.len == span);
    CHECK(span == 0 || memcmp(bytes.data, expected + start, span) == 0);
    if (want == WANT_MAPPED) {
        CHECK(mapped_from(&bytes, &file));
    } else {
        CHECK(!mapped_at_all(&bytes));
    }
    failed = 0;
done:
    if (failed) {
        fprintf(stderr, "mapped_read: reading %s (%lu bytes) as %s\n", name, (unsigned long)len,
                want == WANT_COPY ? "a copy" : "a mapping");
        if (delivered) {
            describe_backing(&bytes, &file);
        }
    }
    ovstorage_bytes_destroy(&bytes);
    free(expected);
    return failed;
}

/* Everything the mapping does not cover is copied, and a refused mapping
 * is not an error. */
static int fallbacks(const Paths *paths, const Plugins *plugins)
{
    OvStorage_ReadOptions whole_range = {0};
    OvStorage_ReadOptions window = {0};
    OvStorage_LayerHandle *handle;
    int failed = 1;

    handle = build(plugins->registry, "file", "root", paths->root_url, NULL, 0);
    CHECK(handle != NULL);
    CHECK(read_expect(handle, paths, "empty.bin", 0, NULL, WANT_COPY) == 0);
    CHECK(read_expect(handle, paths, "small.bin", 1000, NULL, WANT_COPY) == 0);
    /* At the default threshold copied, one byte over mapped. */
    CHECK(read_expect(handle, paths, "at-threshold.bin", 65536, NULL, WANT_COPY) == 0);
    CHECK(read_expect(handle, paths, "over-threshold.bin", 65537, NULL, WANT_MAPPED) == 0);
    whole_range.has_range = true;
    CHECK(read_expect(handle, paths, "whole-range.bin", OBJECT_SIZE, &whole_range, WANT_COPY) == 0);
    window.has_range = true;
    window.range_start = 4096;
    window.has_range_end = true;
    window.range_end_inclusive = 4096 + 300000 - 1;
    CHECK(read_expect(handle, paths, "window.bin", OBJECT_SIZE, &window, WANT_COPY) == 0);

    g_hook_map_calls = 0;
    g_hook_mode = HOOK_FAIL_MAP;
    CHECK(read_expect(handle, paths, "refused.bin", OBJECT_SIZE, NULL, WANT_COPY) == 0);
    g_hook_mode = HOOK_NONE;
    CHECK(g_hook_map_calls == 1);
    failed = 0;
done:
    g_hook_mode = HOOK_NONE;
    ovstorage_layer_handle_destroy(handle);
    return failed;
}

/* Run with OVSTORAGE_C_MMAP=0: a mappable read is copied. */
static int fallback_disabled(const Paths *paths, const Plugins *plugins)
{
    OvStorage_LayerHandle *handle;
    int failed = 1;

    handle = build(plugins->registry, "file", "root", paths->root_url, NULL, 0);
    CHECK(handle != NULL);
    CHECK(read_expect(handle, paths, "disabled.bin", OBJECT_SIZE, NULL, WANT_COPY) == 0);
    failed = 0;
done:
    ovstorage_layer_handle_destroy(handle);
    return failed;
}

/* Run with OVSTORAGE_C_MMAP_MIN_BYTES=0: a file of any non-empty size is
 * mapped where the platform maps it. */
static int min_bytes_zero(const Paths *paths, const Plugins *plugins)
{
    OvStorage_LayerHandle *handle;
    int failed = 1;

    handle = build(plugins->registry, "file", "root", paths->root_url, NULL, 0);
    CHECK(handle != NULL);
    /* Below the default threshold, so copied unless the threshold is lifted. */
    CHECK(read_expect(handle, paths, "small.bin", 16384, NULL, WANT_MAPPED) == 0);
    CHECK(read_expect(handle, paths, "one-byte.bin", 1, NULL, WANT_MAPPED) == 0);
    CHECK(read_expect(handle, paths, "empty.bin", 0, NULL, WANT_COPY) == 0);
    failed = 0;
done:
    ovstorage_layer_handle_destroy(handle);
    return failed;
}

/* A file that changes between the delegate's info and the open fails the
 * read with ObjectModified, and so does one that changes between the open and
 * the map on POSIX. On Windows the open shares the file for reading and
 * deletion only, so that second writer is refused and the read is mapped. */
static int identity_mismatch(const Paths *paths, const Plugins *plugins)
{
    char path[PATH_CAP];
    char address[3 * PATH_CAP];
    uint8_t *expected = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Bytes bytes = {0};
    OvStorage_Status status;
    FileName file;
    int failed = 1;

    CHECK(local_file(paths, "changing.bin", OBJECT_SIZE, 6, &expected, path, sizeof(path),
                     address, sizeof(address)));
    handle = build(plugins->registry, "file", "root", paths->root_url, NULL, 0);
    CHECK(handle != NULL);
    g_hook_modified = 0;
    g_hook_mode = HOOK_MODIFY_BEFORE_OPEN;
    status = read_bytes(handle, address, NULL, &bytes);
    g_hook_mode = HOOK_NONE;
    CHECK(g_hook_modified);
    CHECK(status == OvStorage_Status_ObjectModified);
    CHECK(bytes.data == NULL && bytes.len == 0 && bytes.free_ctx == NULL);
    free(expected);
    expected = NULL;

    CHECK(local_file(paths, "changing-at-map.bin", OBJECT_SIZE, 8, &expected, path, sizeof(path),
                     address, sizeof(address)));
    CHECK(file_name_of(path, &file));
    g_hook_modified = 0;
    g_hook_mode = HOOK_MODIFY_BEFORE_MAP;
    status = read_bytes(handle, address, NULL, &bytes);
    g_hook_mode = HOOK_NONE;
#if defined(_WIN32)
    CHECK(!g_hook_modified);
    CHECK(status == OvStorage_Status_Ok);
    CHECK(bytes.len == OBJECT_SIZE && memcmp(bytes.data, expected, OBJECT_SIZE) == 0);
    CHECK(mapped_from(&bytes, &file));
#else
    CHECK(g_hook_modified);
    CHECK(status == OvStorage_Status_ObjectModified);
    CHECK(bytes.data == NULL && bytes.len == 0 && bytes.free_ctx == NULL);
#endif
    failed = 0;
done:
    g_hook_mode = HOOK_NONE;
    ovstorage_bytes_destroy(&bytes);
    ovstorage_layer_handle_destroy(handle);
    free(expected);
    return failed;
}

/* A cancel that lands while the file is opened and mapped completes the read
 * as Cancelled, not as a delivered mapping. */
static int cancel_during_map(const Paths *paths, const Plugins *plugins)
{
    char path[PATH_CAP];
    char address[3 * PATH_CAP];
    uint8_t *expected = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Bytes bytes = {0};
    OvStorage_Status status;
    int failed = 1;

    g_hook_cancel = ovstorage_cancel_token_create();
    CHECK(g_hook_cancel != NULL);
    CHECK(local_file(paths, "cancelled.bin", OBJECT_SIZE, 11, &expected, path, sizeof(path),
                     address, sizeof(address)));
    handle = build(plugins->registry, "file", "root", paths->root_url, NULL, 0);
    CHECK(handle != NULL);
    g_hook_map_calls = 0;
    g_hook_mode = HOOK_CANCEL_BEFORE_MAP;
    status = read_bytes_cancellable(handle, address, NULL, g_hook_cancel, &bytes);
    g_hook_mode = HOOK_NONE;
    CHECK(g_hook_map_calls == 1);
    CHECK(status == OvStorage_Status_Cancelled);
    CHECK(bytes.data == NULL && bytes.len == 0 && bytes.free_ctx == NULL);
    failed = 0;
done:
    g_hook_mode = HOOK_NONE;
    ovstorage_bytes_destroy(&bytes);
    ovstorage_layer_handle_destroy(handle);
    ovstorage_cancel_token_destroy(g_hook_cancel);
    g_hook_cancel = NULL;
    free(expected);
    return failed;
}

#if defined(__linux__)
typedef OvStorage_Status (*copy_import_fn)(OvStoragePlugin_LayerHandle, OvStorage_LayerHandle **);
typedef OvStorage_Status (*copy_read_hold_fn)(OvStorage_LayerHandle *, const char *,
                                              OvStorage_Bytes *);
typedef void (*copy_bytes_destroy_fn)(OvStorage_Bytes *);
typedef void (*copy_destroy_handle_fn)(OvStorage_LayerHandle *);

/* Resolve `name` into the function pointer at `out`, left NULL if absent. */
static void copy_symbol(void *image, const char *name, void *out, size_t size)
{
    void *symbol = dlsym(image, name);
    if (symbol == NULL || size != sizeof(symbol)) {
        fprintf(stderr, "mapped_read: runtime copy B lacks %s\n", name);
        return;
    }
    memcpy(out, &symbol, size);
}
#endif

/* This copy builds file backend -> byte_cache and exports it; runtime copy B
 * imports it and reads, and copy B's Bytes is a mapping. Then the same over a
 * byte_cache hit, whose lease crosses into copy B with the mapping. */
static int imported_stack(const Paths *paths, const Plugins *plugins, const char *runtime_b)
{
#if defined(__linux__)
    char path[PATH_CAP];
    char address[3 * PATH_CAP];
    uint8_t *expected = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_LayerHandle *imported = NULL;
    OvStoragePlugin_LayerHandle exported;
    OvStorage_Bytes bytes = {0};
    copy_import_fn import_b = NULL;
    copy_read_hold_fn read_b = NULL;
    copy_bytes_destroy_fn bytes_destroy_b = NULL;
    copy_destroy_handle_fn destroy_handle_b = NULL;
    FileName source;
    FileName mapped;
    FileName cached;
    char blob[PATH_CAP];
    const void *data;
    void *image;
    int failed = 1;

    memset(&exported, 0, sizeof(exported));
    /* Never dlclose copy B: its runtime installs process-exit cleanup. */
    image = dlopen(runtime_b, RTLD_NOW | RTLD_LOCAL);
    CHECK(image != NULL);
    copy_symbol(image, "ovc_cc_copy_import", &import_b, sizeof(import_b));
    copy_symbol(image, "ovc_cc_copy_read_hold", &read_b, sizeof(read_b));
    copy_symbol(image, "ovc_cc_copy_bytes_destroy", &bytes_destroy_b, sizeof(bytes_destroy_b));
    copy_symbol(image, "ovc_cc_copy_destroy_handle", &destroy_handle_b,
                sizeof(destroy_handle_b));
    CHECK(import_b != NULL && read_b != NULL && bytes_destroy_b != NULL &&
          destroy_handle_b != NULL);
    CHECK(local_file(paths, "imported.bin", OBJECT_SIZE, 7, &expected, path, sizeof(path),
                     address, sizeof(address)));
    CHECK(file_name_of(path, &source));
    handle = build(plugins->registry, "file", "root", paths->root_url, paths,
                   64 * (int64_t)OBJECT_SIZE);
    CHECK(handle != NULL);
    CHECK(ovstorage_export_handle(handle, &exported, NULL) == OvStorage_Status_Ok);
    CHECK(import_b(exported, &imported) == OvStorage_Status_Ok);
    CHECK(read_b(imported, address, &bytes) == OvStorage_Status_Ok);
    CHECK(bytes.len == OBJECT_SIZE && memcmp(bytes.data, expected, OBJECT_SIZE) == 0);
    CHECK(mapping_of(bytes.data, bytes.len, &mapped));
    fprintf(stderr, "mapped_read: copy B's Bytes maps %s\n", mapped.path);
    /* The file backend's own file, or the byte cache's CAS copy of it. */
    CHECK(same_file(&mapped, &source) || under(mapped.path, paths->cache_root));
    data = bytes.data;
    bytes_destroy_b(&bytes);
    CHECK(bytes.data == NULL && bytes.free_ctx == NULL);
    CHECK(unmapped(data, OBJECT_SIZE, &mapped));
    destroy_handle_b(imported);
    imported = NULL;
    ovstorage_layer_handle_destroy(handle);
    handle = NULL;

    /* A pinned hit: copy B's mapping holds the lease copy A's cache minted,
     * and copy B's destroy releases it. One cache over these roots at a time. */
    fill(expected, OBJECT_SIZE, 9);
    handle = build(plugins->registry, "test", "test_root", "test://mapped/", paths,
                   64 * (int64_t)OBJECT_SIZE);
    CHECK(handle != NULL);
    CHECK(cache_object(handle, "test://mapped/imported.bin", expected, blob, sizeof(blob)));
    CHECK(file_name_of(blob, &cached));
    CHECK(ovstorage_export_handle(handle, &exported, NULL) == OvStorage_Status_Ok);
    CHECK(import_b(exported, &imported) == OvStorage_Status_Ok);
    CHECK(read_b(imported, "test://mapped/imported.bin", &bytes) == OvStorage_Status_Ok);
    CHECK(bytes.len == OBJECT_SIZE && memcmp(bytes.data, expected, OBJECT_SIZE) == 0);
    CHECK(mapped_from(&bytes, &cached));
    CHECK(lease_count(paths->state_dir, blob) == 1);
    data = bytes.data;
    bytes_destroy_b(&bytes);
    CHECK(lease_count(paths->state_dir, blob) == 0);
    CHECK(unmapped(data, OBJECT_SIZE, &cached));
    failed = 0;
done:
    if (bytes_destroy_b != NULL) {
        bytes_destroy_b(&bytes);
    }
    if (destroy_handle_b != NULL) {
        destroy_handle_b(imported);
    }
    ovstorage_layer_handle_destroy(handle);
    free(expected);
    return failed;
#else
    (void)paths;
    (void)plugins;
    (void)runtime_b;
    fprintf(stderr, "mapped_read: the imported-stack scenario needs the Linux two-copy harness\n");
    return 1;
#endif
}

int main(int argc, char **argv)
{
    Paths paths;
    Plugins plugins;
    const char *scenario;
    int failed;

    if (argc != 6) {
        fprintf(stderr,
                "usage: mapped_read_c SCENARIO SCRATCH CACHE_PLUGIN|- TEST_PLUGIN|- RUNTIME_B|-\n");
        return 2;
    }
    scenario = argv[1];
    if (!paths_init(&paths, argv[2])) {
        fprintf(stderr, "mapped_read: scratch path is too long: %s\n", argv[2]);
        return 2;
    }
    if (!plugins_load(&plugins, argv[3], argv[4])) {
        plugins_destroy(&plugins);
        return 2;
    }
    if (strcmp(scenario, "local_file") == 0) {
        failed = local_file_returns_mapped_bytes(&paths, &plugins);
    } else if (strcmp(scenario, "cached_file") == 0) {
        failed = cached_file_returns_mapped_bytes(&paths, &plugins);
    } else if (strcmp(scenario, "valid_until_destroy") == 0) {
        failed = valid_until_destroy(&paths, &plugins);
    } else if (strcmp(scenario, "rewrite_while_mapped") == 0) {
        failed = rewrite_while_mapped(&paths, &plugins);
    } else if (strcmp(scenario, "fallbacks") == 0) {
        failed = fallbacks(&paths, &plugins);
    } else if (strcmp(scenario, "fallback_disabled") == 0) {
        failed = fallback_disabled(&paths, &plugins);
    } else if (strcmp(scenario, "min_bytes_zero") == 0) {
        failed = min_bytes_zero(&paths, &plugins);
    } else if (strcmp(scenario, "identity_mismatch") == 0) {
        failed = identity_mismatch(&paths, &plugins);
    } else if (strcmp(scenario, "cancel_during_map") == 0) {
        failed = cancel_during_map(&paths, &plugins);
    } else if (strcmp(scenario, "imported_stack") == 0) {
        failed = imported_stack(&paths, &plugins, argv[5]);
    } else {
        fprintf(stderr, "mapped_read: unknown scenario %s\n", scenario);
        failed = 2;
    }
    plugins_destroy(&plugins);
    if (failed == 0) {
        fprintf(stderr, "mapped_read %s: PASS\n", scenario);
    }
    return failed;
}
