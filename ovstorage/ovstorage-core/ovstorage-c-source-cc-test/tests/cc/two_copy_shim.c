/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * One embedded copy of the standalone C runtime, behind a thin prefixed shim.
 *
 * build.rs compiles the whole src/ set plus this file twice, once with
 * -DOVC_TWO_COPY_PREFIX=a and once with =b, into separate DLLs on Windows
 * and -fvisibility=hidden shared libraries on Linux. The ovstorage_* / ovc_*
 * symbols are therefore private to each library -- the two copies never
 * interpose on one another, which is the supported Kit-111 arrangement.
 * The ONLY thing the two-copy driver links
 * against is the handful of prefixed, default-visibility entry points below;
 * everything they reach stays inside the image that defines them.
 *
 * Each copy keeps its own worker pool, host callbacks and credential store, so
 * these entries open their own temp auth dir per process via the environment
 * the driver pins.  The only object that crosses between copies is an
 * OvStoragePlugin_LayerHandle minted by ovstorage_export_handle -- the shared
 * plugin ABI from ovstorage_plugin.h -- never an OvStorage_LayerHandle*.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "ovstorage.h"
#include "ovstorage_defaults.h"

#if defined(_WIN32)
#include "windows_posix_compat.h"
#else
#include <pthread.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef OVC_TWO_COPY_PREFIX
#error "define OVC_TWO_COPY_PREFIX to the copy's exported-symbol prefix"
#endif

/* Paste the copy prefix onto each exported entry: a_build_file_stack, ... */
#define OVC_TC_CAT2(a, b) a##b
#define OVC_TC_CAT(a, b) OVC_TC_CAT2(a, b)
#define OVC_TC_JOIN2(a, b) OVC_TC_CAT(a, OVC_TC_CAT(_, b))
#define OVC_TC(name) OVC_TC_JOIN2(OVC_TWO_COPY_PREFIX, name)

/* Export only the prefixed facade. Runtime symbols stay private to each DLL
 * on Windows and use hidden visibility in the Linux shared libraries. */
#if defined(_WIN32)
#define OVC_TC_EXPORT __declspec(dllexport)
#else
#define OVC_TC_EXPORT __attribute__((visibility("default")))
#endif

/* ----------------------------------------------------------------------- */
/* A minimal synchronous completion, enough to drive one op at a time.     */

typedef struct OvcTcCompletion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    int had_error;
    OvStorage_Status status;
    OvStorage_Info *info;
    OvStorage_Bytes bytes;
} OvcTcCompletion;

static int ovc_tc_completion_init(OvcTcCompletion *completion)
{
    memset(completion, 0, sizeof(*completion));
    if (pthread_mutex_init(&completion->mutex, NULL) != 0) {
        return 0;
    }
    if (pthread_cond_init(&completion->changed, NULL) != 0) {
        (void)pthread_mutex_destroy(&completion->mutex);
        return 0;
    }
    return 1;
}

static void ovc_tc_completion_destroy(OvcTcCompletion *completion)
{
    ovstorage_info_destroy(completion->info);
    completion->info = NULL;
    ovstorage_bytes_destroy(&completion->bytes);
    (void)pthread_cond_destroy(&completion->changed);
    (void)pthread_mutex_destroy(&completion->mutex);
}

static void ovc_tc_completion_wait(OvcTcCompletion *completion)
{
    (void)pthread_mutex_lock(&completion->mutex);
    while (!completion->done) {
        (void)pthread_cond_wait(&completion->changed, &completion->mutex);
    }
    (void)pthread_mutex_unlock(&completion->mutex);
}

static void ovc_tc_signal(OvcTcCompletion *completion)
{
    completion->done = 1;
    (void)pthread_cond_signal(&completion->changed);
    (void)pthread_mutex_unlock(&completion->mutex);
}

static void ovc_tc_on_info(OvStorage_Status status,
                           OvStorage_Info *info,
                           const OvStorage_Error *error,
                           void *user_data)
{
    OvcTcCompletion *completion = (OvcTcCompletion *)user_data;

    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = status;
    completion->info = info;
    completion->had_error = error != NULL;
    ovc_tc_signal(completion);
}

static void ovc_tc_on_read(OvStorage_Status status,
                           OvStorage_Bytes bytes,
                           OvStorage_Info *info,
                           const OvStorage_Error *error,
                           void *user_data)
{
    OvcTcCompletion *completion = (OvcTcCompletion *)user_data;

    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = status;
    completion->bytes = bytes;
    completion->info = info;
    completion->had_error = error != NULL;
    ovc_tc_signal(completion);
}

static void ovc_tc_on_status(OvStorage_Status status,
                             const OvStorage_Error *error,
                             void *user_data)
{
    OvcTcCompletion *completion = (OvcTcCompletion *)user_data;

    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = status;
    completion->had_error = error != NULL;
    ovc_tc_signal(completion);
}

/* ----------------------------------------------------------------------- */
/* Identity.                                                               */

OVC_TC_EXPORT const char *OVC_TC(version)(void)
{
    return ovstorage_version();
}

OVC_TC_EXPORT uint32_t OVC_TC(abi)(void)
{
    return ovstorage_plugin_abi_version();
}

/* ----------------------------------------------------------------------- */
/* Stack construction.                                                     */

OVC_TC_EXPORT int OVC_TC(build_file_stack)(const char *root_url, void **out_layer)
{
    OvStorage_Registry *registry = ovstorage_registry_create();
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_ConfigValue *root_value = NULL;
    OvStorage_LayerHandle *layer = NULL;
    OvStorage_StackBuildOptions build_options = {0};
    OvStorage_Error error = {0};
    int status = 1;

    *out_layer = NULL;
    if (registry == NULL || stack == NULL) {
        goto cleanup;
    }
    if (ovstorage_stack_add_layer(stack, registry, "files", "file", &error) !=
            OvStorage_Status_Ok ||
        ovstorage_stack_set_root(stack, "files", &error) != OvStorage_Status_Ok) {
        goto cleanup;
    }
    request = ovstorage_connection_request_create("file");
    root_value = ovstorage_config_value_create_string(root_url);
    if (request == NULL || root_value == NULL ||
        !ovstorage_connection_request_add_config(request, "root", root_value)) {
        goto cleanup;
    }
    root_value = NULL; /* owned by the request now */
    if (ovstorage_stack_add_connection(stack, "files", &request, &error) !=
        OvStorage_Status_Ok) {
        goto cleanup;
    }
    request = NULL; /* consumed */
    if (ovstorage_stack_build(stack, &build_options, &layer, &error) !=
        OvStorage_Status_Ok) {
        goto cleanup;
    }
    stack = NULL; /* consumed by build */
    *out_layer = layer;
    layer = NULL;
    status = 0;

cleanup:
    ovstorage_layer_handle_destroy(layer);
    ovstorage_stack_destroy(stack);
    ovstorage_connection_request_destroy(request);
    ovstorage_config_value_destroy(root_value);
    ovstorage_registry_destroy(registry);
    ovstorage_error_clear(&error);
    return status;
}

OVC_TC_EXPORT int OVC_TC(build_kit_stack)(const char *core_plugin, const char *http_plugin,
                                          const char *root_url, void **out_layer)
{
    OvStorage_Registry *registry = ovstorage_registry_create();
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_ConfigValue *root_value = NULL;
    OvStorage_LayerHandle *layer = NULL;
    OvStorage_StackBuildOptions build_options = {0};
    OvStorage_Error error = {0};
    int status = 1;
    OvStorage_Plugin *plugins[2] = {NULL, NULL};
    const char *paths[2] = {core_plugin, http_plugin};
    const char *children[] = {"files"};
    size_t i;

    *out_layer = NULL;
    if (registry == NULL || stack == NULL) {
        goto cleanup;
    }
    for (i = 0; i < 2; ++i) {
        if (ovstorage_load_plugin(paths[i], true, &plugins[i], &error) != OvStorage_Status_Ok ||
            ovstorage_registry_add_plugin(registry, plugins[i], &error) != OvStorage_Status_Ok) {
            goto cleanup;
        }
    }
    if (ovstorage_stack_add_layer(stack, registry, "alias", "alias", &error) != OvStorage_Status_Ok ||
        ovstorage_stack_add_layer(stack, registry, "follower", "redirect_follower", &error) != OvStorage_Status_Ok ||
        ovstorage_stack_add_layer(stack, registry, "router", "router", &error) != OvStorage_Status_Ok ||
        ovstorage_stack_set_inner(stack, "alias", "follower", &error) != OvStorage_Status_Ok ||
        ovstorage_stack_set_inner(stack, "follower", "router", &error) != OvStorage_Status_Ok) {
        goto cleanup;
    }
    if (ovstorage_stack_add_layer(stack, registry, "files", "file", &error) !=
            OvStorage_Status_Ok ||
        ovstorage_stack_set_children(stack, "router", children, 1, &error) != OvStorage_Status_Ok ||
        ovstorage_stack_set_root(stack, "alias", &error) != OvStorage_Status_Ok) {
        goto cleanup;
    }
    request = ovstorage_connection_request_create("file");
    root_value = ovstorage_config_value_create_string(root_url);
    if (request == NULL || root_value == NULL ||
        !ovstorage_connection_request_add_config(request, "root", root_value)) {
        goto cleanup;
    }
    root_value = NULL; /* owned by the request now */
    if (ovstorage_stack_add_connection(stack, "files", &request, &error) !=
        OvStorage_Status_Ok) {
        goto cleanup;
    }
    request = NULL; /* consumed */
    if (ovstorage_stack_build(stack, &build_options, &layer, &error) !=
        OvStorage_Status_Ok) {
        goto cleanup;
    }
    stack = NULL; /* consumed by build */
    *out_layer = layer;
    layer = NULL;
    status = 0;

cleanup:
    if (status != 0) {
        fprintf(stderr, "Kit stack build: %s\n", error.message == NULL ? "allocation failure" : error.message);
    }
    ovstorage_layer_handle_destroy(layer);
    ovstorage_stack_destroy(stack);
    ovstorage_connection_request_destroy(request);
    ovstorage_config_value_destroy(root_value);
    ovstorage_registry_destroy(registry);
    for (i = 0; i < 2; ++i) {
        ovstorage_plugin_destroy(plugins[i]);
    }
    ovstorage_error_clear(&error);
    return status;
}

OVC_TC_EXPORT int OVC_TC(build_http_stack)(const char *plugin_path,
                                           const char *root_url,
                                           void **out_layer)
{
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Registry *registry = ovstorage_registry_create();
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_ConfigValue *root_value = NULL;
    OvStorage_LayerHandle *layer = NULL;
    OvStorage_StackBuildOptions build_options = {0};
    OvStorage_Error error = {0};
    int status = 1;

    *out_layer = NULL;
    if (registry == NULL || stack == NULL) {
        goto cleanup;
    }
    if (ovstorage_load_plugin(plugin_path, true, &plugin, &error) !=
            OvStorage_Status_Ok ||
        ovstorage_registry_add_plugin(registry, plugin, &error) !=
            OvStorage_Status_Ok) {
        goto cleanup;
    }
    if (ovstorage_stack_add_layer(stack, registry, "http", "http", &error) !=
            OvStorage_Status_Ok ||
        ovstorage_stack_set_root(stack, "http", &error) != OvStorage_Status_Ok) {
        goto cleanup;
    }
    request = ovstorage_connection_request_create("http");
    root_value = ovstorage_config_value_create_string(root_url);
    if (request == NULL || root_value == NULL ||
        !ovstorage_connection_request_add_config(request, "root_url", root_value)) {
        goto cleanup;
    }
    root_value = NULL;
    if (ovstorage_stack_add_connection(stack, "http", &request, &error) !=
        OvStorage_Status_Ok) {
        goto cleanup;
    }
    request = NULL;
    if (ovstorage_stack_build(stack, &build_options, &layer, &error) !=
        OvStorage_Status_Ok) {
        goto cleanup;
    }
    stack = NULL;
    *out_layer = layer;
    layer = NULL;
    status = 0;

cleanup:
    ovstorage_layer_handle_destroy(layer);
    ovstorage_stack_destroy(stack);
    ovstorage_connection_request_destroy(request);
    ovstorage_config_value_destroy(root_value);
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(plugin);
    ovstorage_error_clear(&error);
    return status;
}

/*
 * Try loading the plugin into this copy's registry and immediately discard it.
 * A Rust plugin image binds to the first runtime copy that loads it. The http
 * leg loads it into copy A and verifies that copy B's load is refused; copy B
 * reaches the plugin through the handle it imports from A. Return the status
 * and diagnostic so the driver can distinguish a host-binding refusal from an
 * unrelated load failure.
 */
OVC_TC_EXPORT int OVC_TC(load_plugin_into_registry)(const char *plugin_path,
                                                   char *message,
                                                   size_t message_size)
{
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Registry *registry = ovstorage_registry_create();
    OvStorage_Error error = {0};
    OvStorage_Status status = OvStorage_Status_Internal;

    if (registry != NULL) {
        status = ovstorage_load_plugin(plugin_path, true, &plugin, &error);
        if (status == OvStorage_Status_Ok) {
            status = ovstorage_registry_add_plugin(registry, plugin, &error);
        }
    }
    if (message != NULL && message_size != 0) {
        (void)snprintf(message, message_size, "%s",
                       error.message == NULL ? "" : error.message);
    }
    ovstorage_plugin_destroy(plugin);
    ovstorage_registry_destroy(registry);
    ovstorage_error_clear(&error);
    return status;
}

/* ----------------------------------------------------------------------- */
/* Handle handoff -- the one ABI-typed value that crosses between copies.  */

OVC_TC_EXPORT int OVC_TC(export)(void *layer, OvStoragePlugin_LayerHandle *out)
{
    OvStorage_Error error = {0};
    OvStorage_Status status =
        ovstorage_export_handle((OvStorage_LayerHandle *)layer, out, &error);
    ovstorage_error_clear(&error);
    return status == OvStorage_Status_Ok ? 0 : (int)status;
}

/* Returns the status as a plain int so the driver can assert the exact code
 * (e.g. IncompatibleType) for a handshake negative; out is NULL on failure. */
OVC_TC_EXPORT int OVC_TC(import)(OvStoragePlugin_LayerHandle handle, void **out_layer)
{
    OvStorage_LayerHandle *imported = NULL;
    OvStorage_Error error = {0};
    OvStorage_Status status =
        ovstorage_import_handle(handle, &imported, &error);
    ovstorage_error_clear(&error);
    *out_layer = imported;
    return (int)status;
}

OVC_TC_EXPORT void OVC_TC(layer_destroy)(void *layer)
{
    ovstorage_layer_handle_destroy((OvStorage_LayerHandle *)layer);
}

/* ----------------------------------------------------------------------- */
/* Driving a layer. Each returns the op status (0 == Ok).                  */

OVC_TC_EXPORT int OVC_TC(stat)(void *layer, const char *address)
{
    OvStorage_StatOptions options = {0};
    OvcTcCompletion completion;
    int status;

    if (!ovc_tc_completion_init(&completion)) {
        return -1;
    }
    ovstorage_stat((const OvStorage_LayerHandle *)layer, address, &options, NULL,
                   ovc_tc_on_info, &completion);
    ovc_tc_completion_wait(&completion);
    status = (completion.status == OvStorage_Status_Ok && !completion.had_error)
                 ? 0
                 : (int)completion.status;
    ovc_tc_completion_destroy(&completion);
    return status;
}

OVC_TC_EXPORT int OVC_TC(write)(void *layer,
                                const char *address,
                                const uint8_t *data,
                                size_t len)
{
    OvStorage_WriteOptions options = {0};
    OvcTcCompletion completion;
    int status;

    if (!ovc_tc_completion_init(&completion)) {
        return -1;
    }
    ovstorage_write((OvStorage_LayerHandle *)layer, address, data, len, &options,
                    NULL, ovc_tc_on_info, &completion);
    ovc_tc_completion_wait(&completion);
    status = (completion.status == OvStorage_Status_Ok && !completion.had_error)
                 ? 0
                 : (int)completion.status;
    ovc_tc_completion_destroy(&completion);
    return status;
}

OVC_TC_EXPORT int OVC_TC(read_eq)(void *layer,
                                  const char *address,
                                  const uint8_t *expected,
                                  size_t len)
{
    OvStorage_ReadOptions options = {0};
    OvcTcCompletion completion;
    int status = 1;

    if (!ovc_tc_completion_init(&completion)) {
        return -1;
    }
    ovstorage_read_bytes((OvStorage_LayerHandle *)layer, address, &options, NULL,
                         ovc_tc_on_read, &completion);
    ovc_tc_completion_wait(&completion);
    if (completion.status == OvStorage_Status_Ok && !completion.had_error &&
        completion.bytes.len == len && completion.bytes.data != NULL &&
        memcmp(completion.bytes.data, expected, len) == 0) {
        status = 0;
    } else if (completion.status != OvStorage_Status_Ok) {
        status = (int)completion.status;
    }
    ovc_tc_completion_destroy(&completion);
    return status;
}

OVC_TC_EXPORT int OVC_TC(delete)(void *layer, const char *address)
{
    OvcTcCompletion completion;
    int status;

    if (!ovc_tc_completion_init(&completion)) {
        return -1;
    }
    ovstorage_delete((OvStorage_LayerHandle *)layer, address, NULL,
                     ovc_tc_on_status, &completion);
    ovc_tc_completion_wait(&completion);
    status = (completion.status == OvStorage_Status_Ok && !completion.had_error)
                 ? 0
                 : (int)completion.status;
    ovc_tc_completion_destroy(&completion);
    return status;
}

/* The consumer owns delivery workers, while scans belong to the producer's
 * file Layer. Explicit callbacks keep both copies' private counters observable. */
extern size_t ovc_thread_live_count(void);
extern size_t ovc_stream_pump_live_count(void);
extern size_t ovc_file_watch_test_scan_round(void);
extern int ovstorage_c_source_watch_topology_run(
    const OvStorage_LayerHandle *, const char *, size_t, size_t,
    size_t (*)(void), size_t (*)(void), size_t (*)(void), size_t (*)(void));
static size_t (*producer_threads)(void);
static size_t (*producer_pumps)(void);

OVC_TC_EXPORT size_t OVC_TC(thread_count)(void)
{
    return ovc_thread_live_count();
}

OVC_TC_EXPORT size_t OVC_TC(pump_count)(void)
{
    return ovc_stream_pump_live_count();
}

OVC_TC_EXPORT size_t OVC_TC(scan_count)(void)
{
    /* Count one completed round in the producer's scheduler, not this copy's. */
    return ovc_file_watch_test_scan_round();
}

static size_t all_threads(void)
{
    return ovc_thread_live_count() + producer_threads();
}

static size_t all_pumps(void)
{
    return ovc_stream_pump_live_count() + producer_pumps();
}

OVC_TC_EXPORT int OVC_TC(watch_topology)(void *layer, const char *root,
                                         size_t n, size_t d,
                                         size_t (*threads)(void),
                                         size_t (*pumps)(void),
                                         size_t (*scans)(void))
{
    int result;
    producer_threads = threads;
    producer_pumps = pumps;
    result = ovstorage_c_source_watch_topology_run(layer, root, n, d,
                                                   all_threads, NULL,
                                                   all_pumps, scans);
    producer_threads = NULL;
    producer_pumps = NULL;
    return result;
}

/* ----------------------------------------------------------------------- */
/* Credential authority across copies.                                     */

/* This copy's private ABI allocator, so values its runtime releases come
 * from the allocator it frees with. */
void *ovc_abi_alloc(size_t byte_count);

/* One connection `id` on layer `target` holding access token `token`. The
 * strings are static for the process. */
typedef struct OvcTcTokenLayer {
    const char *target;
    const char *id;
    const char *token;
} OvcTcTokenLayer;

static OvStoragePlugin_Str ovc_tc_abi_str(const char *text)
{
    OvStoragePlugin_Str value;
    size_t len = strlen(text);

    value.ptr = (char *)ovc_abi_alloc(len == 0 ? 1 : len);
    if (value.ptr == NULL) {
        abort();
    }
    memcpy(value.ptr, text, len);
    value.len = len;
    return value;
}

static void ovc_tc_token_layer_drop(void *state)
{
    free(state);
}

static void ovc_tc_token_layer_list_connections(
    void *state,
    const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    const OvcTcTokenLayer *layer = (const OvcTcTokenLayer *)state;
    OvStoragePlugin_ListConnectionsResult *result;
    OvStoragePlugin_Connection *row;

    (void)cancel;
    ovstorage_plugin_list_connections_request_release(request);
    result = (OvStoragePlugin_ListConnectionsResult *)ovc_abi_alloc(sizeof(*result));
    row = (OvStoragePlugin_Connection *)ovc_abi_alloc(sizeof(*row));
    if (result == NULL || row == NULL) {
        abort();
    }
    memset(result, 0, sizeof(*result));
    memset(row, 0, sizeof(*row));
    row->id.id = ovc_tc_abi_str(layer->id);
    row->backend_kind = ovc_tc_abi_str("token-test");
    row->display_name = ovc_tc_abi_str(layer->id);
    row->source.tag = OvStoragePlugin_ConnectionSourceTag_Runtime;
    row->auth_state.tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
    row->owning_target.present = true;
    row->owning_target.value = ovc_tc_abi_str(layer->target);
    result->snapshot.connections.ptr = row;
    result->snapshot.connections.len = 1;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

static void ovc_tc_token_layer_current_access_token(
    void *state,
    const OvStoragePlugin_CurrentAccessTokenRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    const OvcTcTokenLayer *layer = (const OvcTcTokenLayer *)state;
    OvStoragePlugin_AccessToken *token;

    (void)cancel;
    ovstorage_plugin_current_access_token_request_release(request);
    token = (OvStoragePlugin_AccessToken *)ovc_abi_alloc(sizeof(*token));
    if (token == NULL) {
        abort();
    }
    memset(token, 0, sizeof(*token));
    token->struct_size = sizeof(*token);
    token->access_token = ovc_tc_abi_str(layer->token);
    token->generation = 1;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, token, NULL, user_data);
}

static OvStoragePlugin_LayerVTableV1 ovc_tc_token_vtable;

/* Build a native Layer in this copy holding one connection with an access
 * token, imported as this copy's handle. */
OVC_TC_EXPORT int OVC_TC(build_token_layer)(const char *target, const char *id,
                                            const char *token, void **out_layer)
{
    OvcTcTokenLayer *layer = (OvcTcTokenLayer *)malloc(sizeof(*layer));
    OvStoragePlugin_LayerHandle raw;
    OvStorage_LayerHandle *imported = NULL;
    OvStorage_Error error = {0};
    OvStorage_Status status;

    if (layer == NULL) {
        return (int)OvStorage_Status_Internal;
    }
    layer->target = target;
    layer->id = id;
    layer->token = token;
    ovc_tc_token_vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    ovc_tc_token_vtable.drop = ovc_tc_token_layer_drop;
    ovc_tc_token_vtable.list_connections = ovc_tc_token_layer_list_connections;
    ovc_tc_token_vtable.current_access_token = ovc_tc_token_layer_current_access_token;
    raw.state = layer;
    raw.vtable = &ovc_tc_token_vtable;
    status = ovstorage_import_handle(raw, &imported, &error);
    ovstorage_error_clear(&error);
    *out_layer = imported;
    return (int)status;
}

/* Mint this copy's credential authority. Returns the status; a minted handle
 * is written to `out_authority`. */
OVC_TC_EXPORT int OVC_TC(init_authority)(void **out_authority)
{
    OvStorage_CredentialAuthority *authority = NULL;
    OvStorage_Error error = {0};
    OvStorage_Status status =
        ovstorage_init_auth_substrate_with_authority(NULL, &authority, &error);

    ovstorage_error_clear(&error);
    *out_authority = authority;
    return (int)status;
}

typedef struct OvcTcToken {
    OvcTcCompletion completion;
    char token[128];
} OvcTcToken;

static void ovc_tc_on_token(OvStorage_Status status,
                            const OvStorage_AccessToken *token,
                            const OvStorage_Error *error,
                            void *user_data)
{
    OvcTcToken *answer = (OvcTcToken *)user_data;

    (void)pthread_mutex_lock(&answer->completion.mutex);
    answer->completion.status = status;
    answer->completion.had_error = error != NULL;
    if (token != NULL && token->access_token != NULL) {
        snprintf(answer->token, sizeof(answer->token), "%s", token->access_token);
    }
    ovc_tc_signal(&answer->completion);
}

/* Read the token of `target`/`id` through `layer` with `authority`. Returns
 * the status and copies the token into `out_token`. */
OVC_TC_EXPORT int OVC_TC(token_for)(void *authority, void *layer, const char *target,
                                    const char *id, char *out_token, size_t capacity)
{
    OvStorage_TokenSelector selector;
    OvcTcToken answer;
    int status;

    memset(&answer, 0, sizeof(answer));
    if (!ovc_tc_completion_init(&answer.completion)) {
        return (int)OvStorage_Status_Internal;
    }
    memset(&selector, 0, sizeof(selector));
    selector.struct_size = sizeof(selector);
    selector.owning_target = target;
    selector.connection_id = id;
    ovstorage_token_for((const OvStorage_CredentialAuthority *)authority,
                        (const OvStorage_LayerHandle *)layer, &selector, NULL,
                        ovc_tc_on_token, &answer);
    ovc_tc_completion_wait(&answer.completion);
    status = (int)answer.completion.status;
    snprintf(out_token, capacity, "%s", answer.token);
    ovc_tc_completion_destroy(&answer.completion);
    return status;
}
