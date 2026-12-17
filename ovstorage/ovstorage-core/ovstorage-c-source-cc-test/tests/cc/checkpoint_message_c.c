/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* Carry `OvStorage_WriteOptions::checkpoint_message` from the pure-C host into
 * a loaded plugin. The test backend has no version-message slot, so it keeps
 * the message as `x_ov_message` user metadata, and a full-metadata stat reads
 * back what the plugin received. */
#include "ovstorage.h"

#include <stdio.h>
#include <string.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#else
#include <pthread.h>
#endif

#define CHECKPOINT_MESSAGE_KEY "x_ov_message"

typedef struct Completion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    int had_error;
    int has_message;
    OvStorage_Status status;
    char message[256];
    char error_message[512];
} Completion;

typedef struct ChunkSource {
    int index;
    int drops;
} ChunkSource;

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
    c->has_message = 0;
    c->status = OvStorage_Status_Internal;
    c->message[0] = '\0';
    c->error_message[0] = '\0';
    (void)pthread_mutex_unlock(&c->mutex);
}

static void on_info(OvStorage_Status status,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Completion *c = (Completion *)user_data;
    size_t i;

    (void)pthread_mutex_lock(&c->mutex);
    if (info != NULL) {
        for (i = 0; i < info->user_metadata_len; ++i) {
            if (strcmp(info->user_metadata[i].key, CHECKPOINT_MESSAGE_KEY) == 0) {
                c->has_message = 1;
                (void)snprintf(c->message, sizeof(c->message), "%s",
                               info->user_metadata[i].value);
            }
        }
    }
    ovstorage_info_destroy(info);
    c->status = status;
    c->had_error = error != NULL;
    if (error != NULL && error->message != NULL) {
        (void)snprintf(c->error_message, sizeof(c->error_message), "%s",
                       error->message);
    }
    c->done = 1;
    (void)pthread_cond_signal(&c->changed);
    (void)pthread_mutex_unlock(&c->mutex);
}

static void completion_wait(Completion *c)
{
    (void)pthread_mutex_lock(&c->mutex);
    while (!c->done) {
        (void)pthread_cond_wait(&c->changed, &c->mutex);
    }
    (void)pthread_mutex_unlock(&c->mutex);
}

static int completion_ok(const char *label, Completion *c)
{
    completion_wait(c);
    if (c->status != OvStorage_Status_Ok || c->had_error) {
        fprintf(stderr, "%s: status=%d: %s\n", label, (int)c->status,
                c->error_message);
        return 0;
    }
    return 1;
}

static OvStorage_WriteStreamStep chunk_source_next(void *opaque,
                                                   OvStorage_Bytes *out_chunk,
                                                   OvStorage_Status *out_status,
                                                   const char **out_error_message)
{
    static const uint8_t first[] = "streamed ";
    static const uint8_t second[] = "layer";
    ChunkSource *source = (ChunkSource *)opaque;

    (void)out_status;
    (void)out_error_message;
    memset(out_chunk, 0, sizeof(*out_chunk));
    if (source->index == 0) {
        out_chunk->data = first;
        out_chunk->len = sizeof(first) - 1;
    } else if (source->index == 1) {
        out_chunk->data = second;
        out_chunk->len = sizeof(second) - 1;
    } else {
        return OvStorage_WriteStreamStep_End;
    }
    ++source->index;
    return OvStorage_WriteStreamStep_Chunk;
}

static void chunk_source_drop(void *opaque)
{
    ++((ChunkSource *)opaque)->drops;
}

/* Stat `address` with full metadata and require exactly `expected` as the
 * stored message, or no message at all when `expected` is NULL. */
static int stored_message_is(OvStorage_LayerHandle *handle,
                             const char *address,
                             const char *expected,
                             Completion *c)
{
    OvStorage_StatOptions options = {0};

    options.fields = OVSTORAGE_INFO_FIELDS_ALL;
    completion_prepare(c);
    ovstorage_stat(handle, address, &options, NULL, on_info, c);
    if (!completion_ok("stat", c)) {
        return 0;
    }
    if (expected == NULL) {
        if (c->has_message) {
            fprintf(stderr, "%s carries an unrequested message: %s\n", address,
                    c->message);
            return 0;
        }
        return 1;
    }
    if (!c->has_message || strcmp(c->message, expected) != 0) {
        fprintf(stderr, "%s carries message \"%s\" (present=%d), not \"%s\"\n",
                address, c->message, c->has_message, expected);
        return 0;
    }
    return 1;
}

static int add_string(OvStorage_ConnectionRequest *request,
                      const char *key,
                      const char *value)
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

int ovstorage_c_source_checkpoint_message_c(const char *plugin_path);

int ovstorage_c_source_checkpoint_message_c(const char *plugin_path)
{
    static const uint8_t payload[] = "layer contents";
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_Stack *stack = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_WriteOptions options;
    OvStorage_WriteStream stream;
    ChunkSource source;
    OvStorage_Error error = {0};
    Completion completion;
    int result = 1;

    if (!completion_init(&completion)) {
        return result;
    }
    result = 2;
    registry = ovstorage_registry_create();
    if (registry == NULL ||
        ovstorage_load_plugin(plugin_path, true, &plugin, &error) != OvStorage_Status_Ok ||
        ovstorage_registry_add_plugin(registry, plugin, &error) != OvStorage_Status_Ok) {
        goto cleanup;
    }
    result = 3;
    stack = ovstorage_stack_create();
    request = ovstorage_connection_request_create("test");
    if (stack == NULL || request == NULL ||
        !add_string(request, "test_root", "test://demo/") ||
        ovstorage_stack_add_layer(stack, registry, "test", "test", &error) != OvStorage_Status_Ok ||
        ovstorage_stack_add_connection(stack, "test", &request, &error) != OvStorage_Status_Ok ||
        ovstorage_stack_set_root(stack, "test", &error) != OvStorage_Status_Ok ||
        ovstorage_stack_build(stack, NULL, &handle, &error) != OvStorage_Status_Ok ||
        handle == NULL) {
        goto cleanup;
    }
    stack = NULL; /* A successful build consumes the builder. */

    /* (10) A buffered write carries the message to the plugin. */
    result = 10;
    memset(&options, 0, sizeof(options));
    options.checkpoint_message = "layer saved";
    completion_prepare(&completion);
    ovstorage_write(handle, "test://demo/annotated.bin", payload, sizeof(payload) - 1,
                    &options, NULL, on_info, &completion);
    if (!completion_ok("write with a checkpoint message", &completion) ||
        !stored_message_is(handle, "test://demo/annotated.bin", "layer saved",
                           &completion)) {
        goto cleanup;
    }

    /* (20) Without one, the plugin receives no message. */
    result = 20;
    options.checkpoint_message = NULL;
    completion_prepare(&completion);
    ovstorage_write(handle, "test://demo/plain.bin", payload, sizeof(payload) - 1,
                    &options, NULL, on_info, &completion);
    if (!completion_ok("write without a checkpoint message", &completion) ||
        !stored_message_is(handle, "test://demo/plain.bin", NULL, &completion)) {
        goto cleanup;
    }

    /* (30) A streamed write carries it too. */
    result = 30;
    memset(&source, 0, sizeof(source));
    stream.state = &source;
    stream.next = chunk_source_next;
    stream.drop = chunk_source_drop;
    options.checkpoint_message = "streamed checkpoint";
    completion_prepare(&completion);
    ovstorage_write_stream(handle, "test://demo/streamed.bin", &stream, &options, NULL,
                           on_info, &completion);
    if (!completion_ok("write_stream with a checkpoint message", &completion) ||
        source.drops != 1 ||
        !stored_message_is(handle, "test://demo/streamed.bin",
                           "streamed checkpoint", &completion)) {
        goto cleanup;
    }

    /* (40) A message that is not UTF-8 is refused before anything is written. */
    result = 40;
    options.checkpoint_message = "\xff\xfe";
    completion_prepare(&completion);
    ovstorage_write(handle, "test://demo/refused.bin", payload, sizeof(payload) - 1,
                    &options, NULL, on_info, &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_InvalidArgument ||
        strstr(completion.error_message, "checkpoint_message") == NULL) {
        fprintf(stderr, "a non-UTF-8 checkpoint message completed with %d: %s\n",
                (int)completion.status, completion.error_message);
        goto cleanup;
    }
    completion_prepare(&completion);
    ovstorage_stat(handle, "test://demo/refused.bin", NULL, NULL, on_info, &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_NotFound) {
        fprintf(stderr, "a refused write left an object behind (stat status %d)\n",
                (int)completion.status);
        goto cleanup;
    }
    result = 0;

cleanup:
    if (result != 0) {
        fprintf(stderr, "checkpoint_message C contract failed (%d): %s\n", result,
                error.message == NULL ? "see scenario diagnostics" : error.message);
    }
    ovstorage_connection_request_destroy(request);
    ovstorage_layer_handle_destroy(handle);
    ovstorage_stack_destroy(stack);
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(plugin);
    ovstorage_error_clear(&error);
    (void)pthread_cond_destroy(&completion.changed);
    (void)pthread_mutex_destroy(&completion.mutex);
    return result;
}
