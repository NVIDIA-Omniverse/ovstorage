/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* internal.h must precede every libc header in this translation unit. */
#include "../../../../ovstorage-c-source/src/internal.h"
#include "ovstorage_defaults.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#if defined(NDEBUG)
#error "the C source contract tests require assertions"
#endif

/* Private dispatch hooks keep allocation observations local to this test. */
OvStorage_LayerHandle *ovc_dispatch_layer_handle_create(
    OvStoragePlugin_LayerHandle root,
    ovc_layer_factory *const *factories,
    size_t factory_count,
    const char *product_name,
    const char *product_version,
    const char *persistence_id,
    ovc_connection_schema *connection_schemas,
    size_t connection_schema_count);
size_t ovc_dispatch_payload_buffer_count(OvStorage_LayerHandle *handle);

static const uint8_t payload[] = "plugin-owned bytes";

typedef struct StubLayer {
    OvStoragePlugin_LayerVTableV1 vtable;
    uint8_t *bytes_data;
    int drop_count;
    size_t streams_created;
    size_t streams_dropped;
} StubLayer;

typedef struct StubStream {
    StubLayer *layer;
    const char *const *chunks;
    size_t chunk_count;
    size_t index;
    size_t generated_chunk_size;
} StubStream;

typedef struct StreamFixture {
    const char *address;
    bool has_size;
    uint64_t size;
    bool ranged;
    size_t allocations;
    size_t generated_chunk_size;
    uint64_t max_bytes;
} StreamFixture;

enum { LARGE_STREAM_CHUNK_SIZE = 768 * 1024 };

static const char *const stream_chunks[] = {"ab", "cde"};
static const StreamFixture stream_fixtures[] = {
    {"test://stream-exact", true, 5, false, 1, 0, 0},
    {"test://stream-short", true, 3, false, 2, 0, 0},
    {"test://stream-unknown", false, 0, false, 0, 0, 0},
    {"test://stream-ranged", true, 100, true, 1, 0, 0},
    {"test://stream-oversized-hint", true, UINT64_MAX, false, 1, 0, 5},
    {"test://stream-large", true, 2 * LARGE_STREAM_CHUNK_SIZE, false, 1,
     LARGE_STREAM_CHUNK_SIZE, 0},
    {"test://stream-large-overrun", true, 1024 * 1024, false, 2,
     LARGE_STREAM_CHUNK_SIZE, 0}
};

typedef struct ReadCompletion {
    ovc_mutex mutex;
    ovc_cond changed;
    int done;
    int had_error;
    OvStorage_Status status;
    OvStorage_Bytes bytes;
    OvStorage_Info *info;
} ReadCompletion;

static void read_complete(OvStorage_Status status,
                          OvStorage_Bytes bytes,
                          OvStorage_Info *info,
                          const OvStorage_Error *error,
                          void *user_data)
{
    ReadCompletion *completion = (ReadCompletion *)user_data;

    assert(ovc_mutex_lock(&completion->mutex) == 0);
    assert(!completion->done);
    completion->status = status;
    completion->bytes = bytes;
    completion->info = info;
    completion->had_error = error != NULL;
    completion->done = 1;
    assert(ovc_cond_signal(&completion->changed) == 0);
    assert(ovc_mutex_unlock(&completion->mutex) == 0);
}

static uint32_t stub_stream_next(
    void *opaque,
    OvStoragePlugin_Bytes *out_chunk,
    OvStoragePlugin_Error *out_error)
{
    StubStream *stream = (StubStream *)opaque;
    const char *chunk = NULL;

    (void)out_error;
    if (stream->index == stream->chunk_count) {
        return OvStoragePlugin_StreamStep_Ended;
    }
    if (stream->generated_chunk_size != 0) {
        out_chunk->len = stream->generated_chunk_size;
    } else {
        chunk = stream->chunks[stream->index];
        out_chunk->len = strlen(chunk);
    }
    out_chunk->ptr = (uint8_t *)ovc_abi_alloc(out_chunk->len);
    assert(out_chunk->ptr != NULL);
    if (chunk != NULL) {
        memcpy(out_chunk->ptr, chunk, out_chunk->len);
    } else {
        memset(out_chunk->ptr, 'a' + (int)stream->index, out_chunk->len);
    }
    ++stream->index;
    return OvStoragePlugin_StreamStep_Yielded;
}

static void stub_stream_drop(void *opaque)
{
    StubStream *stream = (StubStream *)opaque;

    ++stream->layer->streams_dropped;
    free(stream);
}

static void stub_read(void *opaque,
                      const OvStoragePlugin_ReadRequest *request,
                      const OvStoragePlugin_CancelTokenFFI *cancel,
                      OvStoragePlugin_OnComplete on_complete,
                      void *user_data)
{
    StubLayer *layer = (StubLayer *)opaque;
    OvStoragePlugin_ReadRequest moved = *request;
    OvStoragePlugin_ReadResult *result;
    static const char bytes_address[] = "test://bytes";
    size_t index;

    (void)cancel;
    assert(moved.struct_size == sizeof(moved));
    assert(moved.address.ptr != NULL);
    if (moved.address.len == sizeof(bytes_address) - 1 &&
        memcmp(moved.address.ptr, bytes_address, sizeof(bytes_address) - 1) == 0) {
        result = (OvStoragePlugin_ReadResult *)ovc_abi_alloc(sizeof(*result));
        assert(result != NULL);
        memset(result, 0, sizeof(*result));
        result->tag = OvStoragePlugin_ReadResultTag_Bytes;
        layer->bytes_data = (uint8_t *)ovc_abi_alloc(sizeof(payload) - 1);
        assert(layer->bytes_data != NULL);
        memcpy(layer->bytes_data, payload, sizeof(payload) - 1);
        result->bytes.bytes.ptr = layer->bytes_data;
        result->bytes.bytes.len = sizeof(payload) - 1;
        result->bytes.info.address = moved.address;
        memset(&moved.address, 0, sizeof(moved.address));
        result->bytes.info.kind = OvStoragePlugin_ObjectKindV1_File;
        result->bytes.info.size.present = true;
        result->bytes.info.size.value = sizeof(payload) - 1;
        ovstorage_plugin_read_request_release(&moved);
        on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
        return;
    }
    for (index = 0;
         index < sizeof(stream_fixtures) / sizeof(stream_fixtures[0]);
         ++index) {
        const StreamFixture *fixture = &stream_fixtures[index];
        StubStream *stream;
        size_t address_len = strlen(fixture->address);

        if (moved.address.len != address_len ||
            memcmp(moved.address.ptr, fixture->address, address_len) != 0) {
            continue;
        }
        assert(moved.options.range.present == fixture->ranged);
        if (fixture->ranged) {
            assert(moved.options.range.value.start == 10);
            assert(moved.options.range.value.end_inclusive.present);
            assert(moved.options.range.value.end_inclusive.value == 14);
        }
        assert(moved.options.max_bytes.present == (fixture->max_bytes != 0));
        if (fixture->max_bytes != 0) {
            assert(moved.options.max_bytes.value == fixture->max_bytes);
        }
        stream = (StubStream *)calloc(1, sizeof(*stream));
        assert(stream != NULL);
        stream->layer = layer;
        stream->chunks = stream_chunks;
        stream->chunk_count = sizeof(stream_chunks) / sizeof(stream_chunks[0]);
        stream->generated_chunk_size = fixture->generated_chunk_size;
        ++layer->streams_created;
        result = (OvStoragePlugin_ReadResult *)ovc_abi_alloc(sizeof(*result));
        assert(result != NULL);
        memset(result, 0, sizeof(*result));
        result->tag = OvStoragePlugin_ReadResultTag_Stream;
        result->stream.stream.state = stream;
        result->stream.stream.next_fn = stub_stream_next;
        result->stream.stream.drop_fn = stub_stream_drop;
        result->stream.info.address = moved.address;
        memset(&moved.address, 0, sizeof(moved.address));
        result->stream.info.kind = OvStoragePlugin_ObjectKindV1_File;
        result->stream.info.size.present = fixture->has_size;
        result->stream.info.size.value = fixture->size;
        ovstorage_plugin_read_request_release(&moved);
        on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
        return;
    }
    ovstorage_plugin_read_request_release(&moved);
    assert(0 && "unexpected bytes ownership fixture address");
}

static void stub_drop(void *opaque)
{
    StubLayer *layer = (StubLayer *)opaque;

    ++layer->drop_count;
}

static void assert_bytes_empty(const OvStorage_Bytes *bytes)
{
    assert(bytes->data == NULL);
    assert(bytes->len == 0);
    assert(bytes->free_ctx == NULL);
    assert(!ovc_bytes_owner_is_abi(bytes));
}

static void assert_stream_read(OvStorage_LayerHandle *handle,
                               const StreamFixture *fixture)
{
    ReadCompletion completion;
    OvStorage_ReadOptions options = {0};
    size_t before;
    size_t after;
    size_t index;

    memset(&completion, 0, sizeof(completion));
    assert(ovc_mutex_init(&completion.mutex) == 0);
    assert(ovc_cond_init(&completion.changed) == 0);
    if (fixture->ranged) {
        options.has_range = true;
        options.range_start = 10;
        options.has_range_end = true;
        options.range_end_inclusive = 14;
    }
    if (fixture->max_bytes != 0) {
        options.has_max_bytes = true;
        options.max_bytes = fixture->max_bytes;
    }
    before = ovc_dispatch_payload_buffer_count(handle);
    ovstorage_read_bytes(handle, fixture->address, &options, NULL,
                         read_complete, &completion);
    assert(ovc_mutex_lock(&completion.mutex) == 0);
    while (!completion.done) {
        assert(ovc_cond_wait(&completion.changed, &completion.mutex) == 0);
    }
    assert(ovc_mutex_unlock(&completion.mutex) == 0);
    after = ovc_dispatch_payload_buffer_count(handle);
    assert(completion.status == OvStorage_Status_Ok);
    assert(!completion.had_error);
    assert(completion.info != NULL);
    assert(completion.info->has_size == fixture->has_size);
    if (fixture->has_size) {
        assert(completion.info->size == fixture->size);
        assert(after - before == fixture->allocations);
    } else {
        assert(after > before);
    }
    assert(completion.bytes.data != NULL);
    if (fixture->generated_chunk_size != 0) {
        assert(completion.bytes.len == 2 * fixture->generated_chunk_size);
        for (index = 0; index < completion.bytes.len; ++index) {
            assert(completion.bytes.data[index] ==
                   (index < fixture->generated_chunk_size ? 'a' : 'b'));
        }
    } else {
        assert(completion.bytes.len == 5);
        assert(memcmp(completion.bytes.data, "abcde", 5) == 0);
    }
    assert(!ovc_bytes_owner_is_abi(&completion.bytes));
    assert(completion.bytes.free_ctx == completion.bytes.data);
    ovstorage_bytes_destroy(&completion.bytes);
    assert_bytes_empty(&completion.bytes);
    ovstorage_bytes_destroy(&completion.bytes);
    assert_bytes_empty(&completion.bytes);
    ovstorage_info_destroy(completion.info);
    assert(ovc_cond_destroy(&completion.changed) == 0);
    assert(ovc_mutex_destroy(&completion.mutex) == 0);
}

int ovstorage_c_source_bytes_ownership_contract(void)
{
    StubLayer layer;
    OvStoragePlugin_LayerHandle root;
    OvStorage_LayerHandle *handle;
    ReadCompletion completion;
    OvStorage_ReadOptions options = {0};
    OvStorage_Bytes host_bytes;
    uint8_t *host_data;
    size_t before;
    size_t index;

    memset(&layer, 0, sizeof(layer));
    layer.vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    layer.vtable.drop = stub_drop;
    layer.vtable.read = stub_read;
    root.state = &layer;
    root.vtable = &layer.vtable;
    handle = ovc_dispatch_layer_handle_create(
        root, NULL, 0, NULL, NULL, NULL, NULL, 0);
    assert(handle != NULL);
    memset(&completion, 0, sizeof(completion));
    assert(ovc_mutex_init(&completion.mutex) == 0);
    assert(ovc_cond_init(&completion.changed) == 0);

    before = ovc_dispatch_payload_buffer_count(handle);
    ovstorage_read_bytes(handle, "test://bytes", &options, NULL,
                         read_complete, &completion);
    assert(ovc_mutex_lock(&completion.mutex) == 0);
    while (!completion.done) {
        assert(ovc_cond_wait(&completion.changed, &completion.mutex) == 0);
    }
    assert(ovc_mutex_unlock(&completion.mutex) == 0);
    assert(completion.status == OvStorage_Status_Ok);
    assert(!completion.had_error);
    assert(completion.info != NULL);
    assert(completion.info->has_size);
    assert(completion.info->size == sizeof(payload) - 1);
    assert(ovc_dispatch_payload_buffer_count(handle) == before);
    assert(completion.bytes.data == layer.bytes_data);
    assert(completion.bytes.len == sizeof(payload) - 1);
    assert(memcmp(completion.bytes.data, payload, sizeof(payload) - 1) == 0);
    assert(ovc_bytes_owner_is_abi(&completion.bytes));
    ovstorage_bytes_destroy(&completion.bytes);
    assert_bytes_empty(&completion.bytes);
    ovstorage_bytes_destroy(&completion.bytes);
    assert_bytes_empty(&completion.bytes);
    assert(ovc_dispatch_payload_buffer_count(handle) == before);

    host_data = (uint8_t *)malloc(sizeof(payload) - 1);
    assert(host_data != NULL);
    memcpy(host_data, payload, sizeof(payload) - 1);
    host_bytes.data = host_data;
    host_bytes.len = sizeof(payload) - 1;
    host_bytes.free_ctx = host_data;
    assert(!ovc_bytes_owner_is_abi(&host_bytes));
    assert(!ovc_bytes_owner_is_mapping(&host_bytes));
    ovstorage_bytes_destroy(&host_bytes);
    assert_bytes_empty(&host_bytes);
    ovstorage_bytes_destroy(&host_bytes);
    assert_bytes_empty(&host_bytes);
    assert(ovc_dispatch_payload_buffer_count(handle) == before);

    for (index = 0;
         index < sizeof(stream_fixtures) / sizeof(stream_fixtures[0]);
         ++index) {
        assert_stream_read(handle, &stream_fixtures[index]);
    }

    ovstorage_layer_handle_destroy(handle);
    assert(layer.drop_count == 1);
    assert(layer.streams_created ==
           sizeof(stream_fixtures) / sizeof(stream_fixtures[0]));
    assert(layer.streams_created == layer.streams_dropped);
    ovstorage_info_destroy(completion.info);
    assert(ovc_cond_destroy(&completion.changed) == 0);
    assert(ovc_mutex_destroy(&completion.mutex) == 0);
    return 0;
}

#if defined(OVC_BYTES_OWNERSHIP_MAIN)
int main(void)
{
    /* The private handle needs the worker pool that a Stack build normally
     * initializes. Match the in-crate runtime contract's two workers. */
    assert(ovc_runtime_ensure(2) == 0);
    return ovstorage_c_source_bytes_ownership_contract();
}
#endif
