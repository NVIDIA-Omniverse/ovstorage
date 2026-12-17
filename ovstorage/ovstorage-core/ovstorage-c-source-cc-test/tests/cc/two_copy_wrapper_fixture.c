/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* Build the plugin with vtables.c, plugin_values.c, streams.c, cancel.c, and
 * plat.c. Define OVC_TWO_COPY_WRAPPER_TEST_MAIN to build its POSIX smoke driver
 * with the runtime sources; pass the plugin path, file root URL, and object
 * URL. The object must contain "two-copy-wrapper\n". */

#ifndef OVC_TWO_COPY_WRAPPER_TEST_MAIN

#include "ovstorage_plugin.h"
#include "ovstorage_defaults.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define OVC_TEST_EXPORT __declspec(dllexport)
#else
#define OVC_TEST_EXPORT __attribute__((visibility("default")))
#endif

#define OVC_WRAPPER_PLUGIN_MAGIC 0x77726170706572ULL

OVC_TEST_EXPORT size_t ovstorage_test_two_copy_plugin_drops = 0;
OVC_TEST_EXPORT size_t ovstorage_test_two_copy_pull_watches = 0;

typedef struct {
    unsigned long long magic;
} WrapperPluginState;

typedef struct {
    OvStoragePlugin_LayerHandle inner;
    WrapperPluginState *plugin;
} WrapperLayerState;

static OvStoragePlugin_LayerVTableV1 g_wrapper_layer_vtable;
static char g_wrapper_kind[] = "cc-test-two-copy-wrapper";
static char g_wrapper_display_name[] = "C source two-copy wrapper";

/* plat.c provides the fixture's POSIX malloc/free ABI allocator. */
void ovc_abi_free(void *allocation);
void *ovc_abi_alloc(size_t size);

typedef struct {
    OvStoragePlugin_BackendChangeStream *inner;
} WrapperWatch;

typedef struct {
    OvStoragePlugin_OnComplete complete;
    void *context;
} WrapperWatchOpen;

static uint32_t wrapper_watch_next(
    void *state, OvStoragePlugin_BackendChangeEvent *event,
    OvStoragePlugin_Error *error)
{
    WrapperWatch *watch = (WrapperWatch *)state;
    uint32_t step = watch->inner->next_fn(
        watch->inner->state, event, error);
    if (step == OvStoragePlugin_StreamStep_Yielded &&
        event->tag == OvStoragePlugin_BackendChangeEventTag_Object) {
        event->object.size.present = true;
        event->object.size.value = 761;
    }
    return step;
}

static void wrapper_watch_drop(void *state)
{
    WrapperWatch *watch = (WrapperWatch *)state;
    ovstorage_plugin_backend_change_stream_free(watch->inner);
    free(watch);
}

static void wrapper_watch_complete(OvStoragePlugin_FfiStatus status, void *value,
                                    OvStoragePlugin_Error *error, void *context)
{
    WrapperWatchOpen *open = (WrapperWatchOpen *)context;
    OvStoragePlugin_OnComplete complete = open->complete;
    void *user = open->context;
    free(open);
    if (status == OvStoragePlugin_FFI_STATUS_OK) {
        WrapperWatch *watch = (WrapperWatch *)malloc(sizeof(*watch));
        OvStoragePlugin_BackendChangeStream *stream = ovc_abi_alloc(sizeof(*stream));
        if (watch == NULL || stream == NULL || value == NULL) abort();
        watch->inner = (OvStoragePlugin_BackendChangeStream *)value;
        stream->state = watch;
        stream->next_fn = wrapper_watch_next;
        stream->drop_fn = wrapper_watch_drop;
        value = stream;
    }
    complete(status, value, error, user);
}

static void wrapper_watch_directory(
    void *state, const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete complete, void *context)
{
    WrapperLayerState *layer = (WrapperLayerState *)state;
    WrapperWatchOpen *open = (WrapperWatchOpen *)malloc(sizeof(*open));
    if (open == NULL) abort();
    open->complete = complete;
    open->context = context;
    ++ovstorage_test_two_copy_pull_watches;
    layer->inner.vtable->watch_directory(layer->inner.state, request, cancel,
                                         wrapper_watch_complete, open);
}

static void wrapper_layer_drop(void *state)
{
    WrapperLayerState *layer = (WrapperLayerState *)state;

    /* The registration must remain alive through its last Layer's drop. */
    if (layer->plugin->magic != OVC_WRAPPER_PLUGIN_MAGIC) {
        abort();
    }
    layer->inner.vtable->drop(layer->inner.state);
    free(layer);
}

static OvStoragePlugin_FfiStatus wrapper_create(
    void *plugin_state,
    const OvStoragePlugin_CreateWrapperRequest *request,
    OvStoragePlugin_LayerHandle *out,
    OvStoragePlugin_Error **error)
{
    WrapperLayerState *layer;

    *error = NULL;
    memset(out, 0, sizeof(*out));
    ovc_abi_free(request->kind.ptr);
    ovc_abi_free(request->instance_id.ptr);
    ovc_abi_free(request->config.ptr);

    layer = (WrapperLayerState *)malloc(sizeof(*layer));
    if (layer == NULL) {
        request->inner.vtable->drop(request->inner.state);
        return OvStoragePlugin_FFI_STATUS_ERR;
    }
    layer->inner = request->inner;
    layer->plugin = (WrapperPluginState *)plugin_state;
    out->state = layer;
    out->vtable = &g_wrapper_layer_vtable;
    return OvStoragePlugin_FFI_STATUS_OK;
}

static void wrapper_plugin_drop(void *plugin_state)
{
    WrapperPluginState *plugin = (WrapperPluginState *)plugin_state;

    plugin->magic = 0;
    free(plugin);
    ++ovstorage_test_two_copy_plugin_drops;
}

static const OvStoragePlugin_PluginVTableV1 g_wrapper_plugin_vtable = {
    .struct_size = sizeof(OvStoragePlugin_PluginVTableV1),
    .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
    .drop = wrapper_plugin_drop,
    .create_wrapper = wrapper_create,
};

static const OvStoragePlugin_LayerKindDescriptor g_wrapper_descriptor = {
    .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
    .layer_type = OvStoragePlugin_LayerType_Wrapper,
    .kind = {g_wrapper_kind, sizeof(g_wrapper_kind) - 1},
    .display_name = {g_wrapper_display_name, sizeof(g_wrapper_display_name) - 1},
    .accepts_connections = false,
    .auth_capable = false,
};

OVC_TEST_EXPORT const OvStoragePlugin_PluginManifestV1
    ovstorage_plugin_manifest_v1 = {
        .struct_size = sizeof(OvStoragePlugin_PluginManifestV1),
        .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
        .name = "ovstorage-c-source-cc-test-two-copy-wrapper",
        .version = "0.0.0",
        .test_only = true,
};

OVC_TEST_EXPORT OvStoragePlugin_PluginInitResultV1
ovstorage_plugin_init_v1(const OvStoragePlugin_HostCallbacks *host)
{
    OvStoragePlugin_PluginInitResultV1 result;
    WrapperPluginState *plugin;

    (void)host;
    memset(&result, 0, sizeof(result));
    result.struct_size = sizeof(result);
    result.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION;

    g_wrapper_layer_vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
    g_wrapper_layer_vtable.drop = wrapper_layer_drop;
    g_wrapper_layer_vtable.watch_directory = wrapper_watch_directory;

    plugin = (WrapperPluginState *)malloc(sizeof(*plugin));
    if (plugin == NULL) {
        return result;
    }
    plugin->magic = OVC_WRAPPER_PLUGIN_MAGIC;
    result.plugin_state = plugin;
    result.plugin_vtable = &g_wrapper_plugin_vtable;
    result.kinds = &g_wrapper_descriptor;
    result.kind_count = 1;
    return result;
}

#else

#include "ovstorage.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #condition); \
        abort(); \
    } \
} while (0)

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
} ReadCompletion;

static void on_read(OvStorage_Status status, OvStorage_Bytes bytes,
                    OvStorage_Info *info, const OvStorage_Error *error,
                    void *user_data)
{
    ReadCompletion *completion = (ReadCompletion *)user_data;
    static const char expected[] = "two-copy-wrapper\n";

    CHECK(status == OvStorage_Status_Ok && error == NULL);
    CHECK(bytes.len == sizeof(expected) - 1);
    CHECK(memcmp(bytes.data, expected, bytes.len) == 0);
    ovstorage_bytes_destroy(&bytes);
    ovstorage_info_destroy(info);
    CHECK(pthread_mutex_lock(&completion->mutex) == 0);
    completion->done = 1;
    CHECK(pthread_cond_signal(&completion->changed) == 0);
    CHECK(pthread_mutex_unlock(&completion->mutex) == 0);
}

int main(int argc, char **argv)
{
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Registry *registry;
    OvStorage_Stack *stack;
    OvStorage_LayerHandle *layer = NULL;
    OvStorage_ConnectionRequest *request;
    OvStorage_ConfigValue *root;
    OvStorage_Error error = {0};
    OvStorage_StackBuildOptions build_options = {0};
    OvStorage_ReadOptions read_options = {0};
    ReadCompletion completion = {PTHREAD_MUTEX_INITIALIZER,
                                 PTHREAD_COND_INITIALIZER, 0};
    void *image;
    const size_t *drops;

    CHECK(argc == 4);
    image = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    CHECK(image != NULL);
    drops = (const size_t *)dlsym(image, "ovstorage_test_two_copy_plugin_drops");
    CHECK(drops != NULL && *drops == 0);
    CHECK(ovstorage_load_plugin(argv[1], true, &plugin, &error) == OvStorage_Status_Ok);
    registry = ovstorage_registry_create();
    stack = ovstorage_stack_create();
    CHECK(registry != NULL && stack != NULL);
    CHECK(ovstorage_registry_add_plugin(registry, plugin, &error) == OvStorage_Status_Ok);
    CHECK(ovstorage_stack_add_layer(stack, registry, "files", "file", &error) == OvStorage_Status_Ok);
    CHECK(ovstorage_stack_add_layer(stack, registry, "wrap", "cc-test-two-copy-wrapper", &error) == OvStorage_Status_Ok);
    CHECK(ovstorage_stack_set_inner(stack, "wrap", "files", &error) == OvStorage_Status_Ok);
    CHECK(ovstorage_stack_set_root(stack, "wrap", &error) == OvStorage_Status_Ok);
    request = ovstorage_connection_request_create("file");
    root = ovstorage_config_value_create_string(argv[2]);
    CHECK(request != NULL && root != NULL);
    CHECK(ovstorage_connection_request_add_config(request, "root", root));
    CHECK(ovstorage_stack_add_connection(stack, "files", &request, &error) == OvStorage_Status_Ok);
    CHECK(request == NULL);
    CHECK(ovstorage_stack_build(stack, &build_options, &layer, &error) == OvStorage_Status_Ok);
    ovstorage_plugin_destroy(plugin);
    ovstorage_registry_destroy(registry);
    CHECK(*drops == 0);

    ovstorage_read_bytes(layer, argv[3], &read_options, NULL, on_read, &completion);
    CHECK(pthread_mutex_lock(&completion.mutex) == 0);
    while (!completion.done) {
        CHECK(pthread_cond_wait(&completion.changed, &completion.mutex) == 0);
    }
    CHECK(pthread_mutex_unlock(&completion.mutex) == 0);
    ovstorage_layer_handle_destroy(layer);
    CHECK(*drops == 1);
    CHECK(ovstorage_load_plugin(argv[1], true, &plugin, &error) == OvStorage_Status_Ok);
    CHECK(*drops == 1);
    ovstorage_plugin_destroy(plugin);
    CHECK(*drops == 2);
    CHECK(pthread_cond_destroy(&completion.changed) == 0);
    CHECK(pthread_mutex_destroy(&completion.mutex) == 0);
    CHECK(dlclose(image) == 0);
    puts("two-copy wrapper fixture: load, read, and drop checks passed");
    return 0;
}

#endif
