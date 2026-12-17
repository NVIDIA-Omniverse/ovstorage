/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. */
/* SPDX-License-Identifier: Apache-2.0 */

/* Raw default-table layers imported by Rust without a C-runtime proxy. */
#include "../../../../ovstorage-c-source/src/internal.h"
#include "ovstorage_defaults.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define OVC_DEFAULT_WATCH_EXPORT __declspec(dllexport)
#else
#define OVC_DEFAULT_WATCH_EXPORT __attribute__((visibility("default")))
#endif

typedef struct {
    OvStoragePlugin_LayerVTableV1 vtable;
    bool passthrough;
} DefaultWatchLayer;

typedef struct {
    bool passthrough;
    bool yielded;
} DefaultWatchStream;

static OvStoragePlugin_Str default_watch_string(const char *value)
{
    OvStoragePlugin_Str result;
    result.len = strlen(value);
    result.ptr = ovc_abi_alloc(result.len);
    if (result.ptr == NULL) abort();
    memcpy(result.ptr, value, result.len);
    return result;
}

static void default_watch_name(void *state, OvStoragePlugin_Str *out)
{
    (void)state;
    *out = default_watch_string("raw-c-default-watch");
}

static void default_watch_drop(void *state)
{
    free(state);
}

static uint32_t default_watch_next(
    void *state, OvStoragePlugin_BackendChangeEvent *event,
    OvStoragePlugin_Error *error)
{
    DefaultWatchStream *stream = (DefaultWatchStream *)state;
    (void)error;
    if (stream->yielded) return OvStoragePlugin_StreamStep_Ended;
    stream->yielded = true;
    memset(event, 0, sizeof(*event));
    event->tag = OvStoragePlugin_BackendChangeEventTag_Object;
    event->object.kind = OvStoragePlugin_ChangeKind_Created;
    event->object.address = default_watch_string(stream->passthrough
        ? "file:///default-watch/passthrough" : "file:///default-watch/unsupported");
    event->object.size.present = true;
    event->object.size.value = 761;
    return OvStoragePlugin_StreamStep_Yielded;
}

static void default_watch_open(
    void *state, const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete complete, void *context)
{
    DefaultWatchLayer *layer = (DefaultWatchLayer *)state;
    DefaultWatchStream *watch = (DefaultWatchStream *)calloc(1, sizeof(*watch));
    OvStoragePlugin_BackendChangeStream *stream = ovc_abi_alloc(sizeof(*stream));
    (void)cancel;
    if (watch == NULL || stream == NULL) abort();
    watch->passthrough = layer->passthrough;
    stream->state = watch;
    stream->next_fn = default_watch_next;
    stream->drop_fn = default_watch_drop;
    ovstorage_plugin_watch_directory_request_release(request);
    complete(OvStoragePlugin_FFI_STATUS_OK, stream, NULL, context);
}

OVC_DEFAULT_WATCH_EXPORT OvStoragePlugin_LayerHandle
ovstorage_c_source_default_watch_layer(int passthrough)
{
    DefaultWatchLayer *layer = (DefaultWatchLayer *)malloc(sizeof(*layer));
    OvStoragePlugin_LayerHandle handle;
    if (layer == NULL) abort();
    layer->vtable = passthrough
        ? OVSTORAGE_PASSTHROUGH_VTABLE : OVSTORAGE_UNSUPPORTED_VTABLE;
    layer->passthrough = passthrough != 0;
    layer->vtable.name = default_watch_name;
    layer->vtable.drop = default_watch_drop;
    layer->vtable.watch_directory = default_watch_open;
    handle.state = layer;
    handle.vtable = &layer->vtable;
    return handle;
}
