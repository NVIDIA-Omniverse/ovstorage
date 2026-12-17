/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Two separately compiled copies of the standalone C runtime in one process.
 *
 * Kit 111 puts several independently compiled copies of ovstorage-c-source
 * into one process (the Kit host, the omniclient shim, the usd-resolver, the
 * ovrtx adapter) and hands a Stack between them through
 * ovstorage_export_handle / ovstorage_import_handle.  build.rs builds the whole
 * src/ set twice, into two DLLs on Windows or hidden shared libraries on
 * Linux (copy A and copy B), and links this driver against both. Only the
 * prefixed shim entries (a_* / b_*) are visible; every ovstorage_* / ovc_*
 * symbol is private to its image, which the Linux harness also checks with nm.
 *
 * The driver links NO ovstorage_* symbol of its own: it names only the shim
 * entries, and includes ovstorage.h / ovstorage_plugin.h solely for the shared
 * ABI types, enums and macros (OvStoragePlugin_LayerHandle, OvStorage_Status,
 * OVSTORAGE_PLUGIN_ABI_VERSION) that the two copies agree on.
 *
 * Invocation:
 *   two_copy                       -- the file-backend leg (Linux)
 *   two_copy watch <core> <http> <root>
 *                                  -- 440 subscriptions in a parent-owned root
 *   two_copy http <plugin> <base> <payload>
 *                                  -- also the loopback-http leg, where <payload>
 *                                     is the body the origin serves for <base>/origin/object
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "ovstorage.h"
#include "ovstorage_plugin.h"
#include "file_url.h"
#include "../../../../ovstorage-c-source/src/temp_dir.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#include <wchar.h>
#define rmdir(path) ovc_test_remove_dir(path)
#else
#include <unistd.h>
#endif

/* Each copy's exported shim surface, built from tests/cc/two_copy_shim.c. */
#define OVC_TC_DECLARE(prefix)                                                 \
    extern const char *prefix##_version(void);                                 \
    extern uint32_t prefix##_abi(void);                                        \
    extern int prefix##_build_file_stack(const char *root_url, void **out);    \
    extern int prefix##_build_http_stack(const char *plugin_path,              \
                                         const char *root_url, void **out);     \
    extern int prefix##_load_plugin_into_registry(const char *plugin_path,     \
                                                   char *error, size_t size);  \
    extern int prefix##_export(void *layer, OvStoragePlugin_LayerHandle *out);  \
    extern int prefix##_import(OvStoragePlugin_LayerHandle handle, void **out);  \
    extern void prefix##_layer_destroy(void *layer);                           \
    extern int prefix##_stat(void *layer, const char *address);                \
    extern int prefix##_write(void *layer, const char *address,                \
                              const uint8_t *data, size_t len);                 \
    extern int prefix##_read_eq(void *layer, const char *address,              \
                                const uint8_t *expected, size_t len);           \
    extern int prefix##_delete(void *layer, const char *address);

OVC_TC_DECLARE(a)
OVC_TC_DECLARE(b)

extern int a_build_token_layer(const char *, const char *, const char *, void **);
extern int a_init_authority(void **);
extern int b_init_authority(void **);
extern int b_token_for(void *, void *, const char *, const char *, char *, size_t);
extern int a_build_kit_stack(const char *, const char *, const char *, void **);
extern size_t a_thread_count(void);
extern size_t a_pump_count(void);
extern size_t b_pump_count(void);
extern size_t a_scan_count(void);
extern int b_watch_topology(void *, const char *, size_t, size_t,
                            size_t (*)(void), size_t (*)(void),
                            size_t (*)(void));

#define OVC_CHECK(expr, message)                                               \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "two-copy: %s\n", (message));                      \
            goto cleanup;                                                      \
        }                                                                      \
    } while (0)

#if !defined(_WIN32)
static void ovc_stub_drop(void *state)
{
    ++*(size_t *)state;
}

/*
 * A handle advertising another Layer ABI is refused with IncompatibleType and
 * consumed exactly once.  The stub lives in the driver, so the drop counter is
 * driver-owned and the "exactly once" assertion is direct.
 */
static int ovc_two_copy_reject_foreign_abi(void)
{
    OvStoragePlugin_LayerVTableV1 vtable;
    OvStoragePlugin_LayerHandle handle;
    void *imported = NULL;
    size_t drop_calls = 0;

    memset(&vtable, 0, sizeof(vtable));
    vtable.struct_size = sizeof(vtable);
    vtable.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION + 1;
    vtable.drop = ovc_stub_drop;
    handle.state = &drop_calls;
    handle.vtable = &vtable;

    if (b_import(handle, &imported) != OvStorage_Status_IncompatibleType) {
        fprintf(stderr, "two-copy: a foreign Layer ABI was not refused\n");
        return 0;
    }
    if (imported != NULL) {
        fprintf(stderr, "two-copy: a refused import still produced a handle\n");
        return 0;
    }
    if (drop_calls != 1) {
        fprintf(stderr,
                "two-copy: a foreign-ABI handle was consumed %zu times, not once\n",
                drop_calls);
        return 0;
    }
    return 1;
}

#endif

static int ovc_two_copy_identity(void)
{
    /* Both copies report the same version and ABI, each from its own image:
     * the strings compare equal but live at distinct addresses. */
    if (strcmp(a_version(), b_version()) != 0) {
        fprintf(stderr, "two-copy: copies report different versions (%s / %s)\n",
                a_version(), b_version());
        return 0;
    }
    if (a_version() == b_version()) {
        fprintf(stderr, "two-copy: both copies returned the same version storage; "
                        "the images are not distinct\n");
        return 0;
    }
    if (a_abi() != OVSTORAGE_PLUGIN_ABI_VERSION ||
        b_abi() != OVSTORAGE_PLUGIN_ABI_VERSION) {
        fprintf(stderr, "two-copy: a copy's plugin ABI (%u / %u) is not %d\n",
                a_abi(), b_abi(), OVSTORAGE_PLUGIN_ABI_VERSION);
        return 0;
    }
    return 1;
}


#if !defined(_WIN32)
/* The credential authority is a per-copy convention, not a gate a lent
 * handle enforces. Copy A owns a stack with a token-holding connection and
 * mints its own authority; copy B, lent that stack, mints B's own authority
 * (its substrate was never initialized) and reads the token through the
 * imported handle. A later change that refuses this is a deliberate one. */
static int ovc_two_copy_authority_leg(void)
{
    void *layer_a = NULL;
    void *import_b = NULL;
    void *authority_a = NULL;
    void *authority_b = NULL;
    OvStoragePlugin_LayerHandle exported;
    char token[128];
    int exit_code = 1;
    int status;

    memset(&exported, 0, sizeof(exported));
    OVC_CHECK(a_build_token_layer("tokens", "conn", "copy-a-token", &layer_a) ==
                  OvStorage_Status_Ok,
              "copy A could not build its token layer");
    OVC_CHECK(a_init_authority(&authority_a) == OvStorage_Status_Ok &&
                  authority_a != NULL,
              "copy A did not mint its authority");
    OVC_CHECK(a_export(layer_a, &exported) == 0, "copy A could not export");
    status = b_import(exported, &import_b);
    memset(&exported, 0, sizeof(exported)); /* consumed */
    OVC_CHECK(status == OvStorage_Status_Ok && import_b != NULL,
              "copy B could not import A's handle");
    OVC_CHECK(b_init_authority(&authority_b) == OvStorage_Status_Ok &&
                  authority_b != NULL && authority_b != authority_a,
              "copy B did not mint its own authority");
    status = b_token_for(authority_b, import_b, "tokens", "conn", token, sizeof(token));
    OVC_CHECK(status == OvStorage_Status_Ok && strcmp(token, "copy-a-token") == 0,
              "copy B's authority did not read the token through the lent handle");
    status = b_token_for(authority_a, import_b, "tokens", "conn", token, sizeof(token));
    OVC_CHECK(status == OvStorage_Status_InvalidArgument,
              "copy B accepted copy A's authority handle");
    exit_code = 0;

cleanup:
    if (exported.vtable != NULL) {
        exported.vtable->drop(exported.state);
    }
    b_layer_destroy(import_b);
    a_layer_destroy(layer_a);
    return exit_code;
}

static int ovc_two_copy_file_leg(void)
{
    static const uint8_t payload[] = "ovstorage two-copy file handoff";
    static const uint8_t second[] = "written through copy B";
    char dir[] = "/tmp/ovstorage-two-copyXXXXXX";
    char root_url[256];
    char object[256];
    char second_addr[256];
    char native_object[256];
    char native_second[256];
    void *layer_a = NULL;
    void *import_b = NULL;
    void *survivor_b = NULL;
    OvStoragePlugin_LayerHandle exported;
    OvStoragePlugin_LayerHandle second_export;
    int exit_code = 1;
    int have_dir = 0;
    int status = 0;

    memset(&exported, 0, sizeof(exported));
    memset(&second_export, 0, sizeof(second_export));

    OVC_CHECK(mkdtemp(dir) != NULL, "could not create a temp directory");
    have_dir = 1;
    snprintf(root_url, sizeof(root_url), "file://%s/", dir);
    snprintf(object, sizeof(object), "file://%s/object.bin", dir);
    snprintf(second_addr, sizeof(second_addr), "file://%s/second.bin", dir);
    snprintf(native_object, sizeof(native_object), "%s/object.bin", dir);
    snprintf(native_second, sizeof(native_second), "%s/second.bin", dir);

    OVC_CHECK(a_build_file_stack(root_url, &layer_a) == 0,
              "copy A could not build its file stack");
    OVC_CHECK(a_write(layer_a, object, payload, sizeof(payload) - 1) == 0,
              "copy A could not write the object");

    /* A exports, B imports and drives the shared Stack. */
    OVC_CHECK(a_export(layer_a, &exported) == 0, "copy A could not export");
    status = b_import(exported, &import_b);
    /* A genuine export passes the import's struct_size and abi_version checks,
     * so the import consumes it whatever status it returns: never drop it again. */
    memset(&exported, 0, sizeof(exported));
    OVC_CHECK(status == OvStorage_Status_Ok, "copy B could not import A's handle");
    OVC_CHECK(import_b != NULL, "copy B's import produced no handle");
    OVC_CHECK(b_stat(import_b, object) == 0, "copy B could not stat A's object");
    OVC_CHECK(b_read_eq(import_b, object, payload, sizeof(payload) - 1) == 0,
              "copy B did not read back A's write");
    OVC_CHECK(b_write(import_b, second_addr, second, sizeof(second) - 1) == 0,
              "copy B could not write through the import");
    OVC_CHECK(a_read_eq(layer_a, second_addr, second, sizeof(second) - 1) == 0,
              "copy A did not see B's write");

    /* The import outlives the producer's handle: a second export survives A's
     * handle being destroyed, because the root proxy holds the last ref. */
    OVC_CHECK(a_export(layer_a, &second_export) == 0, "copy A could not re-export");
    a_layer_destroy(layer_a);
    layer_a = NULL;
    status = b_import(second_export, &survivor_b);
    memset(&second_export, 0, sizeof(second_export)); /* consumed, as above */
    OVC_CHECK(status == OvStorage_Status_Ok,
              "copy B could not import after A's handle was destroyed");
    OVC_CHECK(b_read_eq(survivor_b, object, payload, sizeof(payload) - 1) == 0,
              "copy B did not read A's object after A's handle was destroyed");

    OVC_CHECK(b_delete(survivor_b, second_addr) == 0,
              "copy B could not delete the second object");
    OVC_CHECK(b_delete(import_b, object) == 0,
              "copy B could not delete the first object");

    OVC_CHECK(ovc_two_copy_reject_foreign_abi(), "foreign-ABI rejection failed");

    exit_code = 0;

cleanup:
    if (exported.state != NULL && exported.vtable != NULL &&
        exported.vtable->drop != NULL) {
        exported.vtable->drop(exported.state);
    }
    if (second_export.state != NULL && second_export.vtable != NULL &&
        second_export.vtable->drop != NULL) {
        second_export.vtable->drop(second_export.state);
    }
    /* Releasing each import drops the producer's reference; ASan proves it is
     * dropped exactly once. */
    b_layer_destroy(import_b);
    b_layer_destroy(survivor_b);
    a_layer_destroy(layer_a);
    if (have_dir) {
        (void)unlink(native_object);
        (void)unlink(native_second);
        (void)rmdir(dir);
    }
    return exit_code;
}

static int ovc_two_copy_http_leg(const char *plugin_path, const char *base,
                                 const char *payload)
{
    char root_url[512];
    char object[512];
    char error[1024];
    void *layer_a = NULL;
    void *import_b = NULL;
    OvStoragePlugin_LayerHandle exported;
    int exit_code = 1;
    int status = 0;

    memset(&exported, 0, sizeof(exported));
    snprintf(root_url, sizeof(root_url), "%s/origin/", base);
    snprintf(object, sizeof(object), "%s/origin/object", base);

    /* Only copy A owns the Rust http plugin. Copy B's load is refused, so it
     * reaches the plugin through A's imported stack. */
    OVC_CHECK(a_load_plugin_into_registry(plugin_path, error, sizeof(error)) ==
                  OvStorage_Status_Ok,
              "copy A could not load the http plugin");
    OVC_CHECK(b_load_plugin_into_registry(plugin_path, error, sizeof(error)) ==
                  OvStorage_Status_InvalidArgument,
              "copy B did not reject the http plugin image bound to A");
    OVC_CHECK(strstr(error, "plugin init returned null plugin_state") != NULL &&
                  strstr(error, "already be bound to another runtime copy's host callbacks") != NULL,
              "copy B's refusal did not identify the host binding conflict");

    OVC_CHECK(a_build_http_stack(plugin_path, root_url, &layer_a) == 0,
              "copy A could not build its http stack");
    OVC_CHECK(a_export(layer_a, &exported) == 0, "copy A could not export http");
    status = b_import(exported, &import_b);
    memset(&exported, 0, sizeof(exported)); /* consumed, as above */
    OVC_CHECK(status == OvStorage_Status_Ok,
              "copy B could not import A's http handle");
    OVC_CHECK(import_b != NULL, "copy B's http import produced no handle");
    OVC_CHECK(b_stat(import_b, object) == 0,
              "copy B could not stat the loopback origin through the import");
    OVC_CHECK(b_read_eq(import_b, object, (const uint8_t *)payload,
                        strlen(payload)) == 0,
              "copy B did not read the loopback origin's payload "
              "through the import");

    exit_code = 0;

cleanup:
    if (exported.state != NULL && exported.vtable != NULL &&
        exported.vtable->drop != NULL) {
        exported.vtable->drop(exported.state);
    }
    b_layer_destroy(import_b);
    a_layer_destroy(layer_a);
    return exit_code;
}

#endif

static int ovc_two_copy_watch_leg(const char *core, const char *http,
                                  const char *root)
{
    char encoded[3 * OVC_TEMP_DIR_PATH_MAX];
    char url[3 * OVC_TEMP_DIR_PATH_MAX + 16];
    void *producer = NULL;
    void *consumer = NULL;
    OvStoragePlugin_LayerHandle exported = {0};
    int exit_code = 1;
    int status;

    OVC_CHECK(strlen(root) < OVC_TEMP_DIR_PATH_MAX, "watch root length");
    OVC_CHECK(test_file_url_path(root, encoded, sizeof(encoded)) == 0, "watch root URL");
    snprintf(url, sizeof(url), "file://%s/", encoded);
    OVC_CHECK(a_build_kit_stack(core, http, url, &producer) == 0, "Kit stack build");
    OVC_CHECK(a_export(producer, &exported) == 0, "Kit stack export");
    status = b_import(exported, &consumer);
    memset(&exported, 0, sizeof(exported));
    OVC_CHECK(status == OvStorage_Status_Ok, "Kit stack import");
    OVC_CHECK(b_watch_topology(consumer, root, 440, 20, a_thread_count,
                               a_pump_count, a_scan_count) == 0,
              "Kit watch topology");
    OVC_CHECK(a_pump_count() == 0 && b_pump_count() == 0, "watch pump exists");
    exit_code = 0;

cleanup:
    if (exported.vtable != NULL) {
        exported.vtable->drop(exported.state);
    }
    b_layer_destroy(consumer);
    a_layer_destroy(producer);
    return exit_code;
}

#if defined(_WIN32)
static char *ovc_two_copy_utf8(const wchar_t *wide)
{
    int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1,
                                     NULL, 0, NULL, NULL);
    char *utf8;
    if (length == 0) {
        return NULL;
    }
    utf8 = malloc((size_t)length);
    if (utf8 != NULL && WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            wide, -1, utf8, length, NULL, NULL) == 0) {
        free(utf8);
        return NULL;
    }
    return utf8;
}

int wmain(int argc, wchar_t **argv)
{
    char *core;
    char *http;
    char *root;
    int result;
    if (argc != 5 || wcscmp(argv[1], L"watch") != 0 || !ovc_two_copy_identity()) {
        fprintf(stderr, "usage: two_copy watch <core> <http> <root>\n");
        return EXIT_FAILURE;
    }
    core = ovc_two_copy_utf8(argv[2]);
    http = ovc_two_copy_utf8(argv[3]);
    root = ovc_two_copy_utf8(argv[4]);
    result = core != NULL && http != NULL && root != NULL
        ? ovc_two_copy_watch_leg(core, http, root) : EXIT_FAILURE;
    free(core);
    free(http);
    free(root);
    return result;
}
#else

int main(int argc, char **argv)
{
    if (!ovc_two_copy_identity()) {
        return EXIT_FAILURE;
    }
    if (argc > 1 && strcmp(argv[1], "watch") == 0) {
        if (argc != 5) {
            fprintf(stderr, "usage: two_copy watch <core> <http> <root>\n");
            return EXIT_FAILURE;
        }
        return ovc_two_copy_watch_leg(argv[2], argv[3], argv[4]);
    }
    /* First: no other leg may have initialized either copy's substrate. */
    if (ovc_two_copy_authority_leg() != 0) {
        return EXIT_FAILURE;
    }
    if (ovc_two_copy_file_leg() != 0) {
        return EXIT_FAILURE;
    }
    if (argc >= 5 && strcmp(argv[1], "http") == 0) {
        if (ovc_two_copy_http_leg(argv[2], argv[3], argv[4]) != 0) {
            return EXIT_FAILURE;
        }
    }
    return EXIT_SUCCESS;
}
#endif
