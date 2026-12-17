/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "../../../../ovstorage-c-source/src/internal.h"
#include "ovstorage.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

/* Compile this translation unit into each runtime copy. The driver serializes
 * facade calls, pins auth before building stacks, and keeps each runtime image
 * mapped while its handles or exports exist. Callbacks can run concurrently.
 * Status-returning entrypoints return OvStorage_Status; lock acquisition alone
 * returns 0 or errno. Buffers belong to the caller, including connection IDs.
 * Define OVC_TWO_COPY_FACADE_TEST_MAIN for the standalone facade smoke test.
 */
#if defined(_WIN32)
#define OVC_COPY_EXPORT __declspec(dllexport)
#else
#define OVC_COPY_EXPORT __attribute__((visibility("default")))
#endif

OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_pin_auth(const char *auth_dir, const char *ns);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_install_sink(void);
OVC_COPY_EXPORT size_t ovc_cc_copy_sink_count(int level);
OVC_COPY_EXPORT void ovc_cc_copy_sink_last_error(char *buf, size_t len);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_load_plugin(const char *path, OvStorage_Plugin **out_plugin, char *err_buf, size_t len);
OVC_COPY_EXPORT OvStorage_Registry *ovc_cc_copy_registry_create(void);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_registry_add(OvStorage_Registry *registry, const OvStorage_Plugin *plugin);
OVC_COPY_EXPORT void ovc_cc_copy_registry_destroy(OvStorage_Registry *registry);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_build_test_stack(OvStorage_Registry *registry, OvStorage_LayerHandle **out_handle, char *connection_id, size_t len);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_authenticate(OvStorage_LayerHandle *handle, const char *connection_id);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_build_wrapped_file_stack(OvStorage_Registry *registry, const char *root_url, OvStorage_LayerHandle **out_handle);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_read(OvStorage_LayerHandle *handle, const char *address, void *buf, size_t cap, size_t *out_len);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_read_hold(OvStorage_LayerHandle *handle, const char *address, OvStorage_Bytes *out_bytes);
OVC_COPY_EXPORT void ovc_cc_copy_bytes_destroy(OvStorage_Bytes *bytes);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_watch(OvStorage_LayerHandle *handle, const char *prefix, const char *created_path);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_export(OvStorage_LayerHandle *handle, OvStoragePlugin_LayerHandle *out_handle);
OVC_COPY_EXPORT OvStorage_Status ovc_cc_copy_import(OvStoragePlugin_LayerHandle handle, OvStorage_LayerHandle **out_handle);
OVC_COPY_EXPORT void ovc_cc_copy_destroy_handle(OvStorage_LayerHandle *handle);
OVC_COPY_EXPORT void ovc_cc_copy_destroy_plugin(OvStorage_Plugin *plugin);
OVC_COPY_EXPORT int ovc_cc_copy_lock_acquire(const char *path, uint64_t timeout_ms);
OVC_COPY_EXPORT void ovc_cc_copy_lock_release(void);

static struct {
    ovc_mutex mutex;
    int initialized;
    size_t counts[5];
    char last_error[2048];
} copy_sink;
static ovc_lockfile copy_lock = {OVC_INVALID_FILE, 0};

static void copy_check(int result)
{
    if (result != 0) {
        fprintf(stderr, "two-copy facade: internal synchronization failure %d\n", result);
        abort();
    }
}

static void copy_text(char *buf, size_t cap, const char *text, size_t len)
{
    if (buf != NULL && cap != 0) {
        size_t count = len < cap - 1 ? len : cap - 1;
        if (count != 0) {
            memcpy(buf, text, count);
        }
        buf[count] = '\0';
    }
}

static void copy_log(void *state, OvStorage_PluginLogLevel level,
                     const char *target, size_t target_len,
                     const char *message, size_t message_len)
{
    (void)state;
    (void)target;
    (void)target_len;
    copy_check(ovc_mutex_lock(&copy_sink.mutex));
    if ((unsigned int)level < 5) {
        ++copy_sink.counts[level];
    }
    /* Warning and above: a refusal the caller also receives as a status logs at Warning. */
    if (level >= OvStorage_PluginLogLevel_Warn) {
        copy_text(copy_sink.last_error, sizeof(copy_sink.last_error), message, message_len);
    }
    copy_check(ovc_mutex_unlock(&copy_sink.mutex));
}

OvStorage_Status ovc_cc_copy_pin_auth(const char *auth_dir, const char *ns)
{
    OvStorage_InitAuthSubstrateOptions options = {auth_dir, ns};
    if (auth_dir == NULL || auth_dir[0] == '\0') {
        return OvStorage_Status_InvalidArgument;
    }
    return ovstorage_init_auth_substrate(&options, NULL);
}

OvStorage_Status ovc_cc_copy_install_sink(void)
{
    OvStorage_PluginLogOptions options = {OvStorage_PluginLogLevel_Trace, copy_log, &copy_sink};
    if (!copy_sink.initialized) {
        if (ovc_mutex_init(&copy_sink.mutex) != 0) {
            return OvStorage_Status_Internal;
        }
        copy_sink.initialized = 1;
    }
    copy_check(ovc_mutex_lock(&copy_sink.mutex));
    memset(copy_sink.counts, 0, sizeof(copy_sink.counts));
    copy_sink.last_error[0] = '\0';
    copy_check(ovc_mutex_unlock(&copy_sink.mutex));
    return ovstorage_set_plugin_log_options(&options, NULL);
}

size_t ovc_cc_copy_sink_count(int level)
{
    size_t count;
    if (!copy_sink.initialized || level < 0 || level >= 5) {
        return 0;
    }
    copy_check(ovc_mutex_lock(&copy_sink.mutex));
    count = copy_sink.counts[level];
    copy_check(ovc_mutex_unlock(&copy_sink.mutex));
    return count;
}

void ovc_cc_copy_sink_last_error(char *buf, size_t len)
{
    if (!copy_sink.initialized) {
        copy_text(buf, len, "", 0);
        return;
    }
    copy_check(ovc_mutex_lock(&copy_sink.mutex));
    copy_text(buf, len, copy_sink.last_error, strlen(copy_sink.last_error));
    copy_check(ovc_mutex_unlock(&copy_sink.mutex));
}

OvStorage_Status ovc_cc_copy_load_plugin(const char *path,
                                        OvStorage_Plugin **out_plugin,
                                        char *err_buf, size_t len)
{
    OvStorage_Error error = {0};
    OvStorage_Status status = ovstorage_load_plugin(path, true, out_plugin, &error);
    const char *message = error.message != NULL ? error.message : "";
    copy_text(err_buf, len, message, strlen(message));
    ovstorage_error_clear(&error);
    return status;
}

OvStorage_Registry *ovc_cc_copy_registry_create(void)
{
    return ovstorage_registry_create();
}

OvStorage_Status ovc_cc_copy_registry_add(OvStorage_Registry *registry,
                                         const OvStorage_Plugin *plugin)
{
    return ovstorage_registry_add_plugin(registry, plugin, NULL);
}

void ovc_cc_copy_registry_destroy(OvStorage_Registry *registry)
{
    ovstorage_registry_destroy(registry);
}

typedef struct {
    ovc_completion_latch latch;
    OvStorage_Status status;
    OvStorage_Connection *connection;
    OvStorage_Bytes bytes;
    int authenticated;
} CopyCompletion;

static int copy_completion_init(CopyCompletion *completion)
{
    memset(completion, 0, sizeof(*completion));
    completion->status = OvStorage_Status_Ok;
    return ovc_completion_latch_init(&completion->latch);
}

static void copy_completion_wait(CopyCompletion *completion)
{
    ovc_completion_latch *latch = &completion->latch;
    copy_check(ovc_mutex_lock(&latch->mutex));
    while (!latch->completed) {
        /* A timeout must abort: a late callback still owns this stack address. */
        copy_check(ovc_cond_timedwait_ns(&latch->condition, &latch->mutex,
                                       UINT64_C(30000000000)));
    }
    copy_check(ovc_mutex_unlock(&latch->mutex));
    copy_check(ovc_completion_latch_destroy(latch));
}

static void copy_on_connection(OvStorage_Status status,
                                OvStorage_Connection *connection,
                                const OvStorage_Error *error, void *user_data)
{
    CopyCompletion *completion = (CopyCompletion *)user_data;
    completion->status = error != NULL ? error->code : status;
    completion->connection = connection;
    copy_check(ovc_completion_latch_complete(&completion->latch));
}

/* add_config consumes its value only on success. */
static int copy_config(OvStorage_ConnectionRequest *request, const char *key,
                       OvStorage_ConfigValue *value)
{
    if (value != NULL && ovstorage_connection_request_add_config(request, key, value)) {
        return 1;
    }
    ovstorage_config_value_destroy(value);
    return 0;
}

OvStorage_Status ovc_cc_copy_build_test_stack(OvStorage_Registry *registry,
                                             OvStorage_LayerHandle **out_handle,
                                             char *connection_id, size_t len)
{
    OvStorage_Stack *stack = NULL;
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Status status = OvStorage_Status_Internal;
    CopyCompletion completion;
    if (out_handle == NULL || connection_id == NULL || len == 0) {
        return OvStorage_Status_InvalidArgument;
    }
    *out_handle = NULL;
    connection_id[0] = '\0';
    stack = ovstorage_stack_create();
    request = ovstorage_connection_request_create("test");
    if (stack == NULL || request == NULL ||
        !copy_config(request, "test_root", ovstorage_config_value_create_string("test://demo/")) ||
        !copy_config(request, "test_auth_drives_host_callbacks", ovstorage_config_value_create_bool(true))) {
        goto cleanup;
    }
    status = ovstorage_stack_add_layer(stack, registry, "test", "test", NULL);
    if (status != OvStorage_Status_Ok) goto cleanup;
    status = ovstorage_stack_set_root(stack, "test", NULL);
    if (status != OvStorage_Status_Ok) goto cleanup;
    status = ovstorage_stack_build(stack, NULL, &handle, NULL);
    if (status != OvStorage_Status_Ok) goto cleanup;
    stack = NULL;
    if (copy_completion_init(&completion) != 0) {
        status = OvStorage_Status_Internal;
        goto cleanup;
    }
    ovstorage_add_connection(handle, "test", &request, NULL, copy_on_connection, &completion);
    copy_completion_wait(&completion);
    status = completion.status;
    if (status == OvStorage_Status_Ok) {
        if (completion.connection == NULL || completion.connection->id == NULL) {
            status = OvStorage_Status_Internal;
        } else if (strlen(completion.connection->id) >= len) {
            status = OvStorage_Status_ResourceExhausted;
        } else {
            copy_text(connection_id, len, completion.connection->id, strlen(completion.connection->id));
            *out_handle = handle;
            handle = NULL;
        }
    }
    ovstorage_connection_destroy(completion.connection);
cleanup:
    ovstorage_connection_request_destroy(request);
    ovstorage_stack_destroy(stack);
    ovstorage_layer_handle_destroy(handle);
    return status;
}

static void copy_on_auth(OvStorage_AuthEvent *event, const OvStorage_Error *error,
                          bool done, void *user_data)
{
    CopyCompletion *completion = (CopyCompletion *)user_data;
    if (error != NULL) {
        completion->status = error->code;
    }
    if (event != NULL) {
        if (event->kind == OvStorage_AuthEventKind_Succeeded) {
            completion->authenticated = 1;
        } else if (event->kind == OvStorage_AuthEventKind_Failed) {
            completion->status = event->as.failed.code;
        } else if (event->kind == OvStorage_AuthEventKind_Cancelled) {
            completion->status = OvStorage_Status_Cancelled;
        }
    }
    ovstorage_auth_event_destroy(event);
    if (done) {
        if (completion->status == OvStorage_Status_Ok && !completion->authenticated) {
            completion->status = OvStorage_Status_Internal;
        }
        copy_check(ovc_completion_latch_complete(&completion->latch));
    }
}

OvStorage_Status ovc_cc_copy_authenticate(OvStorage_LayerHandle *handle,
                                         const char *connection_id)
{
    CopyCompletion completion;
    if (copy_completion_init(&completion) != 0) return OvStorage_Status_Internal;
    ovstorage_authenticate_connection(handle, "test", connection_id,
                                      OvStorage_InteractiveAuthCapability_None,
                                      false, NULL, copy_on_auth, &completion);
    copy_completion_wait(&completion);
    return completion.status;
}

OvStorage_Status ovc_cc_copy_build_wrapped_file_stack(OvStorage_Registry *registry,
                                                     const char *root_url,
                                                     OvStorage_LayerHandle **out_handle)
{
    OvStorage_Stack *stack;
    OvStorage_ConnectionRequest *request;
    OvStorage_Status status = OvStorage_Status_Internal;
    if (out_handle == NULL || root_url == NULL) return OvStorage_Status_InvalidArgument;
    *out_handle = NULL;
    stack = ovstorage_stack_create();
    request = ovstorage_connection_request_create("file");
    if (stack == NULL || request == NULL ||
        !copy_config(request, "root", ovstorage_config_value_create_string(root_url))) {
        goto cleanup;
    }
    status = ovstorage_stack_add_layer(stack, registry, "files", "file", NULL);
    if (status != OvStorage_Status_Ok) goto cleanup;
    status = ovstorage_stack_add_layer(stack, registry, "wrap", "cc-test-two-copy-wrapper", NULL);
    if (status != OvStorage_Status_Ok) goto cleanup;
    status = ovstorage_stack_set_inner(stack, "wrap", "files", NULL);
    if (status != OvStorage_Status_Ok) goto cleanup;
    status = ovstorage_stack_set_root(stack, "wrap", NULL);
    if (status != OvStorage_Status_Ok) goto cleanup;
    status = ovstorage_stack_add_connection(stack, "files", &request, NULL);
    if (status != OvStorage_Status_Ok) goto cleanup;
    status = ovstorage_stack_build(stack, NULL, out_handle, NULL);
    if (status == OvStorage_Status_Ok) stack = NULL;
cleanup:
    ovstorage_connection_request_destroy(request);
    ovstorage_stack_destroy(stack);
    return status;
}

static void copy_on_read(OvStorage_Status status, OvStorage_Bytes bytes,
                          OvStorage_Info *info, const OvStorage_Error *error,
                          void *user_data)
{
    CopyCompletion *completion = (CopyCompletion *)user_data;
    completion->status = error != NULL ? error->code : status;
    completion->bytes = bytes;
    ovstorage_info_destroy(info);
    copy_check(ovc_completion_latch_complete(&completion->latch));
}

/* On insufficient capacity, report the required size and leave buf untouched. */
OvStorage_Status ovc_cc_copy_read(OvStorage_LayerHandle *handle, const char *address,
                                  void *buf, size_t cap, size_t *out_len)
{
    CopyCompletion completion;
    if (out_len == NULL || (cap != 0 && buf == NULL)) return OvStorage_Status_InvalidArgument;
    *out_len = 0;
    if (copy_completion_init(&completion) != 0) return OvStorage_Status_Internal;
    ovstorage_read_bytes(handle, address, NULL, NULL, copy_on_read, &completion);
    copy_completion_wait(&completion);
    if (completion.status == OvStorage_Status_Ok) {
        *out_len = completion.bytes.len;
        if (completion.bytes.len > cap) {
            completion.status = OvStorage_Status_ResourceExhausted;
        } else if (completion.bytes.len != 0) {
            memcpy(buf, completion.bytes.data, completion.bytes.len);
        }
    }
    ovstorage_bytes_destroy(&completion.bytes);
    return completion.status;
}

/* A whole read whose Bytes the caller holds and releases through this copy. */
OvStorage_Status ovc_cc_copy_read_hold(OvStorage_LayerHandle *handle, const char *address,
                                       OvStorage_Bytes *out_bytes)
{
    CopyCompletion completion;
    if (out_bytes == NULL) return OvStorage_Status_InvalidArgument;
    memset(out_bytes, 0, sizeof(*out_bytes));
    if (copy_completion_init(&completion) != 0) return OvStorage_Status_Internal;
    ovstorage_read_bytes(handle, address, NULL, NULL, copy_on_read, &completion);
    copy_completion_wait(&completion);
    *out_bytes = completion.bytes;
    return completion.status;
}

void ovc_cc_copy_bytes_destroy(OvStorage_Bytes *bytes)
{
    ovstorage_bytes_destroy(bytes);
}

typedef struct {
    ovc_mutex mutex;
    ovc_cond changed;
    size_t opened;
    size_t decorated;
    size_t terminals;
    bool done;
    OvStorage_Status status;
} CopyWatch;

static void copy_on_watch(const OvStorage_BackendChangeEvent *event,
                           const OvStorage_Error *error, bool done, void *context)
{
    CopyWatch *watch = (CopyWatch *)context;
    copy_check(ovc_mutex_lock(&watch->mutex));
    if (watch->done) abort();
    if (error != NULL) watch->status = error->code;
    if (event != NULL) {
        if (event->kind == OvStorage_BackendChangeEventKind_Opened) {
            ++watch->opened;
        } else if (event->kind == OvStorage_BackendChangeEventKind_Object &&
                   event->change_kind == OvStorage_ChangeKind_Created &&
                   event->has_size && event->size == 761) {
            ++watch->decorated;
        }
    }
    watch->done = done;
    if (done) ++watch->terminals;
    copy_check(ovc_cond_broadcast(&watch->changed));
    copy_check(ovc_mutex_unlock(&watch->mutex));
}

static void copy_watch_wait(CopyWatch *watch, const size_t *count,
                             uint64_t timeout_ns)
{
    uint64_t deadline = ovc_monotonic_ns() + timeout_ns;
    while (!watch->done && (count == NULL || *count == 0)) {
        uint64_t now = ovc_monotonic_ns();
        int result;
        if (now >= deadline) {
            fprintf(stderr, "two-copy watch: callback deadline exceeded "
                    "(opened=%zu, decorated=%zu, terminals=%zu, status=%d)\n",
                    watch->opened, watch->decorated, watch->terminals,
                    (int)watch->status);
            abort();
        }
        result = ovc_cond_timedwait_ns(&watch->changed, &watch->mutex,
                                       deadline - now);
        if (result != ETIMEDOUT) copy_check(result);
    }
}

OvStorage_Status ovc_cc_copy_watch(OvStorage_LayerHandle *handle,
                                    const char *prefix, const char *created_path)
{
    CopyWatch watch;
    OvStorage_WatchDirectoryOptions options = {0};
    OvStorage_CancelToken *cancel = ovstorage_cancel_token_create();
    FILE *file;
    memset(&watch, 0, sizeof(watch));
    if (cancel == NULL) return OvStorage_Status_Internal;
    copy_check(ovc_mutex_init(&watch.mutex));
    copy_check(ovc_cond_init(&watch.changed));
    options.poll_interval_ms = 50;
    ovstorage_watch_directory(handle, prefix, &options, cancel,
                               copy_on_watch, &watch);
    copy_check(ovc_mutex_lock(&watch.mutex));
    copy_watch_wait(&watch, &watch.opened, UINT64_C(10000000000));
    if (!watch.done) {
        file = fopen(created_path, "wb");
        if (file == NULL || fputs("created", file) < 0 || fclose(file) != 0) abort();
        copy_watch_wait(&watch, &watch.decorated, UINT64_C(10000000000));
    }
    copy_check(ovc_mutex_unlock(&watch.mutex));
    ovstorage_cancel_token_cancel(cancel);
    copy_check(ovc_mutex_lock(&watch.mutex));
    copy_watch_wait(&watch, NULL, UINT64_C(1000000000));
    /* The public watch contract reports explicit cancellation as Cancelled. */
    if (watch.opened == 1 && watch.decorated == 1 && watch.terminals == 1 &&
        watch.status == OvStorage_Status_Cancelled) {
        watch.status = OvStorage_Status_Ok;
    } else {
        fprintf(stderr, "two-copy watch: unexpected delivery "
                "(opened=%zu, decorated=%zu, terminals=%zu, status=%d)\n",
                watch.opened, watch.decorated, watch.terminals, (int)watch.status);
        if (watch.status == OvStorage_Status_Ok ||
            watch.status == OvStorage_Status_Cancelled) {
            watch.status = OvStorage_Status_Internal;
        }
    }
    copy_check(ovc_mutex_unlock(&watch.mutex));
    ovstorage_cancel_token_destroy(cancel);
    copy_check(ovc_cond_destroy(&watch.changed));
    copy_check(ovc_mutex_destroy(&watch.mutex));
    return watch.status;
}

OvStorage_Status ovc_cc_copy_export(OvStorage_LayerHandle *handle,
                                    OvStoragePlugin_LayerHandle *out_handle)
{
    return ovstorage_export_handle(handle, out_handle, NULL);
}

OvStorage_Status ovc_cc_copy_import(OvStoragePlugin_LayerHandle handle,
                                    OvStorage_LayerHandle **out_handle)
{
    return ovstorage_import_handle(handle, out_handle, NULL);
}

void ovc_cc_copy_destroy_handle(OvStorage_LayerHandle *handle)
{
    ovstorage_layer_handle_destroy(handle);
}

void ovc_cc_copy_destroy_plugin(OvStorage_Plugin *plugin)
{
    ovstorage_plugin_destroy(plugin);
}

int ovc_cc_copy_lock_acquire(const char *path, uint64_t timeout_ms)
{
    if (path == NULL || path[0] == '\0') return EINVAL;
    if (copy_lock.file != OVC_INVALID_FILE) return EBUSY;
    if (timeout_ms > UINT64_MAX / UINT64_C(1000000)) return EOVERFLOW;
    if (ovc_lockfile_acquire(path, timeout_ms * UINT64_C(1000000), &copy_lock) == 0) return 0;
    return errno;
}

void ovc_cc_copy_lock_release(void)
{
    ovc_lockfile_release(&copy_lock);
}

#ifdef OVC_TWO_COPY_FACADE_TEST_MAIN

/* Arguments: explicit auth directory, wrapper plugin, test plugin, file root
 * URL, object URL, lock path. The object contains "two-copy-facade\n". */
#define COPY_TEST(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "facade check failed at line %d: %s\n", __LINE__, #condition); \
        abort(); \
    } \
} while (0)

int main(int argc, char **argv)
{
    OvStorage_Plugin *wrapper = NULL, *test = NULL;
    OvStorage_Registry *registry;
    OvStorage_LayerHandle *handle = NULL, *imported = NULL;
    OvStoragePlugin_LayerHandle exported;
    char error[512], id[256], buf[64];
    size_t len = 0;
    COPY_TEST(argc == 7);
    COPY_TEST(ovc_cc_copy_pin_auth(NULL, "facade") == OvStorage_Status_InvalidArgument);
    COPY_TEST(ovc_cc_copy_pin_auth(argv[1], "facade") == OvStorage_Status_Ok);
    COPY_TEST(ovc_cc_copy_install_sink() == OvStorage_Status_Ok);
    copy_log(&copy_sink, OvStorage_PluginLogLevel_Error, "test", 4, "diagnostic", 10);
    COPY_TEST(ovc_cc_copy_sink_count(OvStorage_PluginLogLevel_Error) == 1);
    ovc_cc_copy_sink_last_error(buf, 5);
    COPY_TEST(strcmp(buf, "diag") == 0);
    COPY_TEST(ovc_cc_copy_install_sink() == OvStorage_Status_Ok);
    COPY_TEST(ovc_cc_copy_sink_count(OvStorage_PluginLogLevel_Error) == 0);
    ovc_cc_copy_sink_last_error(buf, sizeof(buf));
    COPY_TEST(buf[0] == '\0');
    COPY_TEST(ovc_cc_copy_load_plugin("/missing/two-copy-plugin", &test, error, sizeof(error)) != OvStorage_Status_Ok);
    COPY_TEST(test == NULL && error[0] != '\0');
    COPY_TEST(ovc_cc_copy_load_plugin(argv[2], &wrapper, error, sizeof(error)) == OvStorage_Status_Ok);
    COPY_TEST(error[0] == '\0');
    registry = ovc_cc_copy_registry_create();
    COPY_TEST(registry != NULL);
    COPY_TEST(ovc_cc_copy_registry_add(registry, wrapper) == OvStorage_Status_Ok);
    COPY_TEST(ovc_cc_copy_build_wrapped_file_stack(registry, argv[4], &handle) == OvStorage_Status_Ok);
    COPY_TEST(ovc_cc_copy_read(handle, argv[5], NULL, 0, &len) == OvStorage_Status_ResourceExhausted);
    COPY_TEST(len == sizeof("two-copy-facade\n") - 1);
    COPY_TEST(ovc_cc_copy_export(handle, &exported) == OvStorage_Status_Ok);
    COPY_TEST(ovc_cc_copy_import(exported, &imported) == OvStorage_Status_Ok);
    COPY_TEST(ovc_cc_copy_read(imported, argv[5], buf, sizeof(buf), &len) == OvStorage_Status_Ok);
    COPY_TEST(len == sizeof("two-copy-facade\n") - 1 && memcmp(buf, "two-copy-facade\n", len) == 0);
    ovc_cc_copy_destroy_handle(imported);
    ovc_cc_copy_destroy_handle(handle);
    COPY_TEST(ovc_cc_copy_load_plugin(argv[3], &test, error, sizeof(error)) == OvStorage_Status_Ok);
    COPY_TEST(ovc_cc_copy_registry_add(registry, test) == OvStorage_Status_Ok);
    COPY_TEST(ovc_cc_copy_build_test_stack(registry, &handle, id, sizeof(id)) == OvStorage_Status_Ok);
    COPY_TEST(id[0] != '\0');
    COPY_TEST(ovc_cc_copy_authenticate(handle, id) == OvStorage_Status_Ok);
    ovc_cc_copy_destroy_handle(handle);
    COPY_TEST(ovc_cc_copy_build_test_stack(registry, &handle, id, 1) == OvStorage_Status_ResourceExhausted);
    COPY_TEST(handle == NULL && id[0] == '\0');
    ovc_cc_copy_registry_destroy(registry);
    ovc_cc_copy_destroy_plugin(test);
    ovc_cc_copy_destroy_plugin(wrapper);
    ovc_cc_copy_lock_release();
    COPY_TEST(ovc_cc_copy_lock_acquire(argv[6], UINT64_MAX) == EOVERFLOW);
    COPY_TEST(ovc_cc_copy_lock_acquire(argv[6], 0) == 0);
    COPY_TEST(ovc_cc_copy_lock_acquire(argv[6], 0) == EBUSY);
    ovc_cc_copy_lock_release();
    COPY_TEST(ovc_cc_copy_lock_acquire(argv[6], 1) == 0);
    ovc_cc_copy_lock_release();
    puts("two-copy facade smoke test passed");
    return 0;
}
#endif
