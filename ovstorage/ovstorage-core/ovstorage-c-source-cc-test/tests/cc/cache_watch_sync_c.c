/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "ovstorage.h"
#include "../../../../ovstorage-c-source/src/temp_dir.h"
#include "file_url.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#define fopen(path, mode) ovc_test_fopen(path, mode)
#else
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#endif

typedef struct Completion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    bool done;
    OvStorage_Status status;
    bool has_size;
    uint64_t size;
    unsigned entries;
    bool opened;
    unsigned changes;
    bool terminal;
    OvStorage_Status terminal_status;
} Completion;

static void on_info(OvStorage_Status status, OvStorage_Info *info,
                    const OvStorage_Error *error, void *context)
{
    Completion *c = context;
    pthread_mutex_lock(&c->mutex);
    c->status = error == NULL ? status : error->code;
    c->has_size = info != NULL && info->has_size;
    c->size = c->has_size ? info->size : 0;
    ovstorage_info_destroy(info);
    c->done = true;
    pthread_cond_signal(&c->changed);
    pthread_mutex_unlock(&c->mutex);
}

static void on_list(const OvStorage_Info *entry, const OvStorage_Error *error,
                    bool done, void *context)
{
    Completion *c = context;
    pthread_mutex_lock(&c->mutex);
    if (entry != NULL) {
        ++c->entries;
    }
    if (done) {
        c->status = error == NULL ? OvStorage_Status_Ok : error->code;
        c->done = true;
        pthread_cond_signal(&c->changed);
    }
    pthread_mutex_unlock(&c->mutex);
}

static void on_watch(const OvStorage_BackendChangeEvent *event,
                     const OvStorage_Error *error, bool done, void *context)
{
    Completion *c = context;
    pthread_mutex_lock(&c->mutex);
    if (done) {
        c->terminal_status = error == NULL ? OvStorage_Status_Ok : error->code;
        c->terminal = true;
    } else if (event != NULL && event->kind == OvStorage_BackendChangeEventKind_Opened) {
        c->opened = true;
    } else if (event != NULL) {
        ++c->changes;
    }
    pthread_cond_signal(&c->changed);
    pthread_mutex_unlock(&c->mutex);
}

/* A timeout ends the isolated child: a late callback still owns its context. */
static bool wait_for(Completion *c, bool *flag, const char *step)
{
    bool reached;
#if defined(_WIN32)
    ULONGLONG deadline = GetTickCount64() + 30000;
#else
    struct timespec deadline;
    if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
        perror("clock_gettime");
        abort();
    }
    deadline.tv_sec += 30;
#endif
    pthread_mutex_lock(&c->mutex);
    while (!*flag && !(flag == &c->opened && c->terminal)) {
        int rc;
#if defined(_WIN32)
        ULONGLONG now = GetTickCount64();
        rc = now >= deadline || !SleepConditionVariableSRW(
            &c->changed, &c->mutex, (DWORD)(deadline - now), 0);
#else
        rc = pthread_cond_timedwait(&c->changed, &c->mutex, &deadline);
#endif
        if (rc != 0 && !*flag) {
            fprintf(stderr, "cache watch sync: wait for %s failed (%d)\n", step, rc);
            abort();
        }
    }
    reached = *flag;
    if (flag == &c->done) {
        c->done = false;
    }
    pthread_mutex_unlock(&c->mutex);
    return reached;
}

static bool expect_stat(OvStorage_LayerHandle *handle, Completion *c, const char *url,
                        OvStorage_Status expected_status, uint64_t expected_size)
{
    ovstorage_stat(handle, url, NULL, NULL, on_info, c);
    wait_for(c, &c->done, url);
    if (c->status == expected_status &&
        (expected_status != OvStorage_Status_Ok || (c->has_size && c->size == expected_size))) {
        return true;
    }
    fprintf(stderr, "stat %s: status=%d has_size=%d size=%llu, expected status=%d size=%llu\n",
            url, (int)c->status, (int)c->has_size, (unsigned long long)c->size,
            (int)expected_status, (unsigned long long)expected_size);
    return false;
}

static bool write_file(const char *path, const char *body)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return false;
    }
    bool wrote = fputs(body, f) >= 0;
    return fclose(f) == 0 && wrote;
}

/* Each step has a distinct return code and reports the failed operation. */
#define CHECK(code, expr) do {                                                  \
    if (!(expr)) {                                                              \
        fprintf(stderr, "cache watch sync step %d: %s failed%s%s\n", code, #expr, \
                error.message == NULL ? "" : ": ",                              \
                error.message == NULL ? "" : error.message);                    \
        result = code;                                                          \
        goto cleanup;                                                           \
    }                                                                           \
} while (0)

int ovstorage_c_source_cache_watch_sync_contract(const char *cache_plugin_path)
{
    static const char before[] = "old";
    static const char after[] = "longer replacement";
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char dir_path[sizeof(directory) + sizeof("/d")];
    char obj_path[sizeof(dir_path) + sizeof("/obj")];
    char new_path[sizeof(dir_path) + sizeof("/new")];
    char encoded[3 * sizeof(directory) + 2];
    char root[sizeof(encoded) + sizeof("file:///")];
    char prefix[sizeof(root) + sizeof("d/")];
    char obj_url[sizeof(prefix) + sizeof("obj")];
    char new_url[sizeof(prefix) + sizeof("new")];
    OvStorage_Error error = {0};
    OvStorage_Registry *registry = NULL;
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Stack *stack = NULL;
    OvStorage_ConnectionRequest *connection = NULL;
    OvStorage_ConfigValue *config = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_CancelToken *cancel = NULL;
    OvStorage_WatchDirectoryOptions options = {0};
    Completion c = {0};
    unsigned changes;
    bool have_directory = false;
    int result = 0;

    if (pthread_mutex_init(&c.mutex, NULL) != 0) {
        fprintf(stderr, "cache watch sync: mutex init failed\n");
        return 1;
    }
    if (pthread_cond_init(&c.changed, NULL) != 0) {
        fprintf(stderr, "cache watch sync: condition init failed\n");
        pthread_mutex_destroy(&c.mutex);
        return 2;
    }
    CHECK(3, ovc_temp_dir_create("ovstorage-cache-watch", directory, sizeof(directory)) == 0);
    have_directory = true;
    snprintf(dir_path, sizeof(dir_path), "%s/d", directory);
    snprintf(obj_path, sizeof(obj_path), "%s/obj", dir_path);
    snprintf(new_path, sizeof(new_path), "%s/new", dir_path);
    CHECK(4, test_file_url_path(directory, encoded, sizeof(encoded)) == 0);
    snprintf(root, sizeof(root), "file://%s/", encoded);
    snprintf(prefix, sizeof(prefix), "%sd/", root);
    snprintf(obj_url, sizeof(obj_url), "%sobj", prefix);
    snprintf(new_url, sizeof(new_url), "%snew", prefix);

    registry = ovstorage_registry_create();
    CHECK(5, registry != NULL);
    CHECK(6, ovstorage_load_plugin(cache_plugin_path, true, &plugin, &error) == OvStorage_Status_Ok);
    CHECK(7, ovstorage_registry_add_plugin(registry, plugin, &error) == OvStorage_Status_Ok);
    stack = ovstorage_stack_create();
    CHECK(8, stack != NULL);
    CHECK(9, ovstorage_stack_add_layer(stack, registry, "files", "file", &error) == OvStorage_Status_Ok);
    connection = ovstorage_connection_request_create("file");
    CHECK(10, connection != NULL);
    config = ovstorage_config_value_create_string(root);
    CHECK(11, config != NULL && ovstorage_connection_request_add_config(connection, "root", config));
    config = NULL;
    CHECK(12, ovstorage_stack_add_connection(stack, "files", &connection, &error) == OvStorage_Status_Ok);
    CHECK(13, ovstorage_stack_add_layer(stack, registry, "metadata_cache", "metadata_cache", &error) ==
              OvStorage_Status_Ok);
    CHECK(14, ovstorage_stack_set_inner(stack, "metadata_cache", "files", &error) == OvStorage_Status_Ok);
    CHECK(15, ovstorage_stack_set_root(stack, "metadata_cache", &error) == OvStorage_Status_Ok);
    config = ovstorage_config_value_create_int(600);
    CHECK(16, config != NULL && ovstorage_stack_add_layer_config(
              stack, "metadata_cache", "ttl_seconds", config, &error) == OvStorage_Status_Ok);
    config = NULL;
    CHECK(17, ovstorage_stack_build(stack, NULL, &handle, &error) == OvStorage_Status_Ok);
    stack = NULL;

    ovstorage_create_directory(handle, prefix, NULL, on_info, &c);
    wait_for(&c, &c.done, "create d/");
    CHECK(18, c.status == OvStorage_Status_Ok);
    CHECK(19, write_file(obj_path, before));
    CHECK(20, expect_stat(handle, &c, obj_url, OvStorage_Status_Ok, sizeof(before) - 1));
    ovstorage_list(handle, prefix, NULL, NULL, on_list, &c);
    wait_for(&c, &c.done, "list d/");
    CHECK(21, c.status == OvStorage_Status_Ok && c.entries == 1);

    /* Both mutations precede the watch baseline. The old answers prove that
     * both the object row and the complete parent listing serve cache hits. */
    CHECK(22, write_file(obj_path, after));
    CHECK(23, write_file(new_path, before));
    CHECK(24, expect_stat(handle, &c, obj_url, OvStorage_Status_Ok, sizeof(before) - 1));
    CHECK(25, expect_stat(handle, &c, new_url, OvStorage_Status_NotFound, 0));

    cancel = ovstorage_cancel_token_create();
    CHECK(26, cancel != NULL);
    options.recursive = false;
    ovstorage_watch_directory(handle, prefix, &options, cancel, on_watch, &c);
    CHECK(27, wait_for(&c, &c.opened, "Opened"));
    CHECK(28, expect_stat(handle, &c, obj_url, OvStorage_Status_Ok, sizeof(after) - 1));
    CHECK(29, expect_stat(handle, &c, new_url, OvStorage_Status_Ok, sizeof(before) - 1));
    pthread_mutex_lock(&c.mutex);
    changes = c.changes;
    pthread_mutex_unlock(&c.mutex);
    CHECK(30, changes == 0);

cleanup:
    if (cancel != NULL) {
        ovstorage_cancel_token_cancel(cancel);
        wait_for(&c, &c.terminal, "watch terminal");
        if (c.terminal_status != OvStorage_Status_Cancelled) {
            fprintf(stderr, "cache watch sync: watch terminal status=%d\n", (int)c.terminal_status);
            if (result == 0) {
                result = 31;
            }
        }
        ovstorage_cancel_token_destroy(cancel);
    }
    ovstorage_layer_handle_destroy(handle);
    ovstorage_config_value_destroy(config);
    ovstorage_connection_request_destroy(connection);
    ovstorage_stack_destroy(stack);
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(plugin);
    ovstorage_error_clear(&error);
    pthread_cond_destroy(&c.changed);
    pthread_mutex_destroy(&c.mutex);
    if (have_directory) {
        (void)unlink(new_path);
        (void)unlink(obj_path);
        (void)rmdir(dir_path);
        if (rmdir(directory) != 0) {
            perror("cache watch sync: remove fixture");
            if (result == 0) {
                result = 32;
            }
        }
    }
    return result;
}
