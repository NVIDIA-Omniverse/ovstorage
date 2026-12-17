/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Public Layer-handle dispatch and Stack lifetime management.
 */

#include "internal.h"

#include "ovstorage_defaults.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(_WIN32)
#include <io.h>
#else
#include <sys/time.h>
#endif

/* Test-only per-handle count of host-side payload buffers allocated by reads:
 * gather growth and reservation, local-file chunks, public byte copies.
 * Callers must not hold handle->mutex when counting an allocation. */
#if defined(OVC_DISPATCH_TEST_MAIN) || \
    defined(OVC_DISPATCH_TEST_PAYLOAD_BUFFERS)
#define OVC_DISPATCH_TRACK_PAYLOAD_BUFFERS 1
static void ovc_dispatch_count_payload_buffer(ovstorage_layer_handle_t *handle);
#define OVC_DISPATCH_COUNT_PAYLOAD_BUFFER(handle) \
    ovc_dispatch_count_payload_buffer(handle)
#else
#define OVC_DISPATCH_COUNT_PAYLOAD_BUFFER(handle) ((void)(handle))
#endif

typedef struct ovc_dispatch_pump_link ovc_dispatch_pump_link;
typedef struct ovc_dispatch_operation ovc_dispatch_operation;
typedef struct ovc_dispatch_io_task ovc_dispatch_io_task;
typedef struct ovc_dispatch_watch_cell ovc_dispatch_watch_cell;

#define OVC_DISPATCH_WATCH_QUEUE_ENTRIES 4096
#define OVC_DISPATCH_WATCH_QUEUE_INITIAL_ENTRIES 16
#define OVC_DISPATCH_WATCH_QUEUE_BYTES (16 * 1024 * 1024)

static void ovc_dispatch_watch_cancel_all(ovstorage_layer_handle_t *handle);
static void ovc_token_watchers_cancel_handle(ovstorage_layer_handle_t *handle);
static void ovc_dispatch_cancel_drop(OvStoragePlugin_CancelTokenFFI *cancel);
static void ovc_dispatch_watch_open_failed(ovc_dispatch_watch_cell *cell,
                                          ovstorage_error_t error);

static void ovc_dispatch_secret_bundle_clear(
    OvStoragePlugin_SecretBundle *bundle);
static void ovc_dispatch_update_metadata_request_clear(
    OvStoragePlugin_UpdateMetadataRequest *request);
static void ovc_dispatch_update_attributes_request_clear(
    OvStoragePlugin_UpdateConnectionAttributesRequest *request);
/* The v8 list introspection completions decode their result envelopes with
 * these snapshot/updates helpers, all defined below their point of use. */
static void ovc_dispatch_root_snapshot_clear(
    OvStoragePlugin_RootInfoSnapshot *snapshot);
static bool ovc_dispatch_root_updates_discard(
    OvStoragePlugin_RootInfoChangeStream *updates);
typedef struct ovc_dispatch_realms ovc_dispatch_realms;
static void ovc_dispatch_realms_destroy(ovc_dispatch_realms *realms);
static char *ovc_dispatch_sole_owning_target(
    const OvStoragePlugin_LayerHandle *publisher);
static ovstorage_root_info_list_t *ovc_dispatch_root_list_from_plugin(
    const OvStoragePlugin_RootInfoSnapshot *snapshot,
    const ovc_dispatch_realms *realms);
static void ovc_dispatch_connection_snapshot_clear(
    OvStoragePlugin_ConnectionSnapshot *snapshot);
static void ovc_dispatch_connection_updates_clear(
    OvStoragePlugin_ConnectionChangeStream *updates);
static ovstorage_connection_list_t *ovc_dispatch_connection_list_from_plugin(
    const OvStoragePlugin_ConnectionSnapshot *snapshot);
static void ovc_dispatch_retained_clear(ovc_dispatch_operation *operation);
static void ovc_dispatch_retained_upsert(
    ovc_dispatch_operation *operation, const ovstorage_connection_t *connection);
static bool ovc_dispatch_retained_remove(
    ovc_dispatch_operation *operation, const char *id, char **out_target);
static ovstorage_connection_list_t *ovc_dispatch_connection_list_from_rows(
    const OvStoragePlugin_Connection *rows, size_t len);
static void ovc_dispatch_connection_watch_deliver_snapshot(
    ovc_dispatch_operation *operation, ovstorage_connection_list_t *list);
static void ovc_dispatch_cancel_drop(OvStoragePlugin_CancelTokenFFI *cancel);

struct ovc_dispatch_pump_link {
    ovc_stream_pump *pump;
    ovc_dispatch_pump_link *next;
    /* Set while a runtime task reaps this completed pump; the task holds an
     * in-flight reference on it until the pump is joined. */
    ovstorage_layer_handle_t *reaping_for;
};

typedef struct ovc_dispatch_connection_watch_link {
    ovc_dispatch_operation *operation;
    ovc_stream_cancel_scope *scope;
    struct ovc_dispatch_connection_watch_link *next;
} ovc_dispatch_connection_watch_link;

struct OvStorage_LayerHandle {
    OvStoragePlugin_LayerHandle root;
    ovc_layer_factory **factories;
    size_t factory_count;
    ovc_connection_schema *connection_schemas;
    size_t connection_schema_count;
    /* The stack's declared product identity, applied over the reserved keys
     * of every runtime `add_connection` and `probe` request.  NULL when the
     * builder declared none; then caller keys cross verbatim. */
    char *product_name;
    char *product_version;
    char *persistence_id;
    ovc_mutex mutex;
    ovc_cond drained;
    size_t in_flight;
#if defined(OVC_DISPATCH_TRACK_PAYLOAD_BUFFERS)
    size_t payload_buffers;
#endif
    bool closing;
    ovc_dispatch_pump_link *pumps;
    ovc_dispatch_watch_cell *cells;
    ovc_dispatch_connection_watch_link *connection_watches;
    /* The connection realms of the latest listing a services stamp read,
     * guarded by `mutex`; NULL before the first one succeeds and after one
     * fails. A connection's realm is fixed for its id (a replacement gets a
     * fresh id), so a row stays correct for as long as its connection
     * publishes roots, and a cached root-info answer whose owning target and
     * connection id have a row is stamped from it without another listing.
     * A plugin that changes a listed connection's realm under the same id
     * breaks that rule, and cached answers keep the memoized realm until the
     * next listing. */
    ovc_dispatch_realms *realm_memo;
};

typedef enum ovc_dispatch_operation_kind {
    OVC_DISPATCH_INFO_OBJECT = 0,
    OVC_DISPATCH_INFO_WRITE = 1,
    OVC_DISPATCH_INFO_WRITE_STEP = 2,
    OVC_DISPATCH_INFO_BACKEND_ITEM = 3,
    OVC_DISPATCH_READ_BYTES = 4,
    OVC_DISPATCH_READ_STREAM = 5,
    OVC_DISPATCH_LOCAL_DELEGATE = 6,
    OVC_DISPATCH_STATUS = 7,
    OVC_DISPATCH_LIST_STREAM = 8,
    OVC_DISPATCH_ACCESS = 10,
    OVC_DISPATCH_CONNECTION = 11,
    OVC_DISPATCH_AUTH_STREAM = 12,
    OVC_DISPATCH_ROOT_LIST = 13,
    OVC_DISPATCH_CONNECTION_LIST = 14,
    OVC_DISPATCH_WATCH_STREAM = 15,
    OVC_DISPATCH_WRITE_REDIRECT_BATCH = 16,
    OVC_DISPATCH_WRITE_STEP = 17,
    OVC_DISPATCH_ROOT_INFO = 18,
    OVC_DISPATCH_READ_INTO = 19,
    OVC_DISPATCH_CONNECTION_WATCH = 20
} ovc_dispatch_operation_kind;

typedef union ovc_dispatch_callback {
    ovstorage_info_callback_t info;
    ovstorage_read_bytes_callback_t read_bytes;
    ovstorage_read_stream_callback_t read_stream;
    ovstorage_read_into_callback_t read_into;
    ovstorage_read_local_file_callback_t local_delegate;
    ovstorage_status_callback_t status;
    ovstorage_list_entry_callback_t list_entries;
    ovstorage_check_access_callback_t access;
    ovstorage_connection_callback_t connection;
    ovstorage_auth_event_callback_t auth;
    ovstorage_root_info_list_callback_t root_list;
    ovstorage_root_info_callback_t root_info;
    ovstorage_connection_list_callback_t connection_list;
    ovstorage_connection_change_callback_t connection_watch;
    ovstorage_watch_directory_callback_t watch;
    ovstorage_write_redirect_callback_t write_redirect;
    ovstorage_write_step_callback_t write_step;
} ovc_dispatch_callback;

struct ovc_dispatch_operation {
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_operation_kind kind;
    ovc_dispatch_callback callback;
    struct {
        char *id;
        char *target;
    } *retained;
    size_t retained_len;
    size_t retained_capacity;
    bool retained_incomplete;
    ovstorage_connection_list_t *initial_connection_snapshot;
    ovstorage_error_t initial_connection_error;
    bool initial_connection_failed;
    ovc_dispatch_pump_link *connection_watch_pump_link;
    OvStoragePlugin_CancelTokenFFI connection_watch_parent;
    void *user_data;
    char *address;
    ovc_stream_cancel_scope *stream_scope;
    ovc_stream_pump *pump;
    ovc_dispatch_watch_cell *watch_cell;
    uint8_t *collected_bytes;
    size_t collected_len;
    size_t collected_capacity;
    ovstorage_info_t *collected_info;
    bool stream_conversion_failed;
    bool auth_event_kind_set;
    ovstorage_auth_event_kind_t auth_event_kind;
    ovstorage_status_t auth_failed_code;
    OvStoragePlugin_ErrorCode auth_failed_plugin_code;
    char *auth_failed_message;
    bool has_max_bytes;
    uint64_t max_bytes;
    bool has_range;
    uint64_t range_start;
    bool has_range_end;
    uint64_t range_end_inclusive;
    uint64_t delivered_bytes;
    bool max_bytes_exceeded;
    /* ovstorage_read_into: the caller's buffer, the cap (the smaller of
     * dst_len and max_bytes), and the bytes written so far. When dst_direct
     * is set, the stream reads into dst itself and its chunks point there. */
    uint8_t *dst;
    size_t dst_cap;
    size_t dst_written;
    bool dst_direct;
    /* Root-info operations whose roots carry services: the publishing
     * connections' realms, listed once before conversion, and the plugin
     * result held while that listing runs. */
    bool realms_resolved;
    ovc_dispatch_realms *realms;
    void *pending_result;
};

/* The operation reference pins the handle through producer terminal AND
 * user delivery. Only the drain strand retires a cell. The cancellation
 * observer merely posts work, including when invoked by a user callback. */
struct ovc_dispatch_watch_cell {
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_operation *operation;
    ovc_stream_cancel_scope *scope;
    OvStoragePlugin_CancelTokenFFI observer;
    uint64_t observer_subscription;
    ovc_mutex mutex;
    ovc_runtime_task drain_task;
    ovstorage_backend_change_event_t *queue;
    size_t capacity;
    size_t head;
    size_t count;
    size_t bytes;
    bool open_completed;
    bool opened_pending;
    bool lapsed_pending;
    bool has_since;
    uint64_t since;
    bool drain_in_flight;
    bool user_terminal_pending;
    bool user_terminal_delivered;
    bool producer_terminal_seen;
    bool cancel_producer_pending;
    bool teardown_canceled; /* Protected by handle->mutex. */
    size_t cancel_pins;
    ovstorage_error_t terminal_error;
    ovstorage_error_t cancelled_error;
    ovc_dispatch_watch_cell *next;
};

typedef enum ovc_dispatch_io_task_kind {
    OVC_DISPATCH_IO_TASK_ERROR = 0,
    OVC_DISPATCH_IO_TASK_STAT = 1,
    OVC_DISPATCH_IO_TASK_READ = 2,
    OVC_DISPATCH_IO_TASK_MATERIALIZE = 3,
    OVC_DISPATCH_IO_TASK_WRITE = 4,
    OVC_DISPATCH_IO_TASK_LIST = 5,
    OVC_DISPATCH_IO_TASK_LIST_VERSIONS = 6,
    OVC_DISPATCH_IO_TASK_LIST_ADDRESS_ROOTS = 7,
    OVC_DISPATCH_IO_TASK_DELETE = 8,
    OVC_DISPATCH_IO_TASK_COPY = 9,
    OVC_DISPATCH_IO_TASK_RENAME = 10,
    OVC_DISPATCH_IO_TASK_CREATE_DIRECTORY = 11,
    OVC_DISPATCH_IO_TASK_DELETE_DIRECTORY = 12,
    OVC_DISPATCH_IO_TASK_UPDATE_METADATA = 13,
    OVC_DISPATCH_IO_TASK_CHECK_ACCESS = 14,
    OVC_DISPATCH_IO_TASK_LIST_CONNECTIONS = 15,
    OVC_DISPATCH_IO_TASK_GET_LATEST_VERSION = 16,
    OVC_DISPATCH_IO_TASK_PROBE = 17,
    OVC_DISPATCH_IO_TASK_UPDATE_CONNECTION_ATTRIBUTES = 18,
    OVC_DISPATCH_IO_TASK_WRITE_STREAM = 19,
    OVC_DISPATCH_IO_TASK_WATCH_DIRECTORY = 20,
    OVC_DISPATCH_IO_TASK_WRITE_REDIRECT = 21,
    OVC_DISPATCH_IO_TASK_CONTINUE_WRITE = 22,
    OVC_DISPATCH_IO_TASK_ROOT_INFO_FOR = 23,
    OVC_DISPATCH_IO_TASK_INVALIDATE_CACHED_METADATA_SUBTREE = 24,
    OVC_DISPATCH_IO_TASK_UPDATE_LAYER_CONFIG = 25
} ovc_dispatch_io_task_kind;

typedef union ovc_dispatch_io_request {
    OvStoragePlugin_StatRequest stat;
    OvStoragePlugin_ReadRequest read;
    OvStoragePlugin_WriteRequest write;
    OvStoragePlugin_ListRequest list;
    OvStoragePlugin_ListVersionsRequest list_versions;
    OvStoragePlugin_DeleteRequest delete_;
    OvStoragePlugin_CopyRequest copy;
    OvStoragePlugin_RenameRequest rename;
    OvStoragePlugin_CreateDirectoryRequest create_directory;
    OvStoragePlugin_DeleteDirectoryRequest delete_directory;
    OvStoragePlugin_UpdateMetadataRequest update_metadata;
    OvStoragePlugin_CheckAccessRequest check_access;
    OvStoragePlugin_ListAddressRootsRequest list_address_roots;
    OvStoragePlugin_RootInfoForRequest root_info_for;
    OvStoragePlugin_ListConnectionsRequest list_connections;
    OvStoragePlugin_LayerConnectionRequest layer_connection;
    OvStoragePlugin_UpdateConnectionAttributesRequest update_attributes;
    OvStoragePlugin_WatchDirectoryRequest watch_directory;
    OvStoragePlugin_ContinueWriteRequest continue_write;
    OvStoragePlugin_Str invalidate_cached_metadata_subtree;
    OvStoragePlugin_UpdateLayerConfigRequest update_layer_config;
} ovc_dispatch_io_request;

struct ovc_dispatch_io_task {
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task_kind kind;
    ovc_dispatch_io_request request;
    OvStoragePlugin_CancelTokenFFI cancel;
    bool has_cancel;
    ovstorage_status_t error_status;
    const char *error_message;
};

typedef struct ovc_dispatch_write_stream {
    ovstorage_write_stream_t source;
} ovc_dispatch_write_stream;

/* ------------------------------------------------------------------------- */
/* Small ownership and validation helpers. */

static void ovc_dispatch_sync_success(int result)
{
    if (result != 0) {
        abort();
    }
}

#if defined(OVC_DISPATCH_TRACK_PAYLOAD_BUFFERS)
static void ovc_dispatch_count_payload_buffer(ovstorage_layer_handle_t *handle)
{
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    ++handle->payload_buffers;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
}
#endif

static char *ovc_dispatch_cstring_copy(const char *value)
{
    char *copy;
    size_t length;

    if (value == NULL) {
        return NULL;
    }
    length = strlen(value);
    if (length == SIZE_MAX) {
        return NULL;
    }
    copy = (char *)malloc(length + 1);
    if (copy != NULL) {
        memcpy(copy, value, length + 1);
    }
    return copy;
}

static bool ovc_dispatch_utf8_valid(const char *value)
{
    if (value == NULL) {
        return false;
    }
    return ovc_utf8_is_valid(value, strlen(value));
}

static char *ovc_dispatch_slice_copy(const char *bytes, size_t length)
{
    char *copy;

    if ((bytes == NULL && length != 0) ||
        (bytes != NULL && memchr(bytes, '\0', length) != NULL) ||
        length == SIZE_MAX) {
        return NULL;
    }
    copy = (char *)malloc(length + 1);
    if (copy == NULL) {
        return NULL;
    }
    if (length != 0) {
        memcpy(copy, bytes, length);
    }
    copy[length] = '\0';
    return copy;
}

/*
 * The unset/encoded-empty discrimination, over a payload whose `Optional` has
 * already been found present — that is this function's precondition, and the
 * two unwrappers below are the only callers that establish it. It performs no
 * `present` test of its own.
 *
 * `present` can outrun the payload, and the two shapes underneath it say
 * different things. `present` with `ptr == NULL && len == 0` is exactly what a
 * calloc'd struct already holds, so the producer never wrote this field; NULL
 * is the honest answer and it is what the header promises. `present` with a
 * non-NULL pointer and a zero length is a producer that encoded an empty string
 * on purpose, and it is copied through — that shape is reachable by
 * construction from the other side of the boundary, because the Rust
 * `str_to_ffi` allocates a sentinel for the empty string rather than emitting
 * NULL. Testing the decoded length alone cannot separate the two, and it would
 * discard a statement the producer deliberately made.
 *
 * The two shapes differ in reachability, and the difference runs the opposite
 * way from what "empty" suggests. No in-tree producer emits the UNSET shape:
 * the Rust marshalling routes every optional through `str_to_ffi`, and the C
 * file backend allocates a sentinel rather than yielding NULL, so ruling it out
 * is defence-in-depth for a public ABI a third-party plugin also writes
 * against. The ENCODED-EMPTY shape is reachable by construction, so copying it
 * through preserves a statement a producer made rather than tolerating a
 * malformed one.
 *
 * The taxonomy is the one a well-formed producer can emit; a NULL pointer with
 * a non-zero length is malformed, and `ovc_dispatch_slice_copy` refuses it.
 *
 * `*out` is always written. False means the copy itself failed and the caller
 * must abandon the conversion; the unset shape is not a failure and leaves
 * `*out` NULL, as does an absent `Optional` short-circuited by an unwrapper.
 */
static bool ovc_dispatch_readable_str_copy(const char **out,
                                           const OvStoragePlugin_Str *value)
{
    char *copy;

    *out = NULL;
    if (value->ptr == NULL && value->len == 0) {
        return true;
    }
    copy = ovc_dispatch_slice_copy(value->ptr, value->len);
    if (copy == NULL) {
        return false;
    }
    *out = copy;
    return true;
}

/*
 * Optional-string copy for the plugin -> client conversion, where the client
 * contract on every one of these fields is "NULL when absent". The rule is
 * written here once rather than at each field, so a field added later adopts it
 * by calling this instead of by re-deriving the condition.
 *
 * The parameter is the whole `Optional`, not its unpacked payload, and that is
 * load-bearing rather than a matter of taste. `ovstorage_plugin.h` says of
 * every `Optional_*`: "`present == true` means `value` is initialized;
 * otherwise `value` carries unspecified bytes and must not be read." A helper
 * taking `(present, bytes, length)` forces each call site to evaluate
 * `.value.ptr` and `.value.len` to build the argument list, which is a read of
 * the payload before anything has tested `present`. Taking a pointer to the
 * `Optional` keeps the only `value` expression inside the `present` arm, where
 * the ABI permits it, and leaves a call site with no payload expression to
 * evaluate at all — the property is carried by the signature rather than by a
 * rule each site has to remember.
 */
static bool ovc_dispatch_opt_str_copy(
    const char **out,
    const OvStoragePlugin_Optional_Str *optional)
{
    *out = NULL;
    if (!optional->present) {
        return true;
    }
    return ovc_dispatch_readable_str_copy(out, &optional->value);
}

/*
 * The same rule over the connection-id wrapper, whose payload is a `Str` one
 * struct further in. It exists so the `.value.id` read stays behind the
 * `present` test rather than being spelled at the call site.
 */
static bool ovc_dispatch_opt_connection_id_copy(
    const char **out,
    const OvStoragePlugin_Optional_ConnectionId *optional)
{
    *out = NULL;
    if (!optional->present) {
        return true;
    }
    return ovc_dispatch_readable_str_copy(out, &optional->value.id);
}

/*
 * Lossy variant: each interior NUL becomes the two-character escape "\0"
 * instead of failing the conversion, so this fails only when memory is
 * exhausted.  The result is a
 * public app-API string and stays on the plain C allocator.
 */
static char *ovc_dispatch_slice_copy_lossy(const char *bytes, size_t length)
{
    char *copy;
    size_t nul_count;
    size_t index;
    size_t out_index;

    if (bytes == NULL && length != 0) {
        return NULL;
    }
    nul_count = 0;
    for (index = 0; index < length; ++index) {
        if (bytes[index] == '\0') {
            ++nul_count;
        }
    }
    if (length >= SIZE_MAX - 1 || nul_count > SIZE_MAX - 1 - length) {
        return NULL;
    }
    copy = (char *)malloc(length + nul_count + 1);
    if (copy == NULL) {
        return NULL;
    }
    out_index = 0;
    for (index = 0; index < length; ++index) {
        if (bytes[index] == '\0') {
            copy[out_index++] = '\\';
            copy[out_index++] = '0';
        } else {
            copy[out_index++] = bytes[index];
        }
    }
    copy[out_index] = '\0';
    return copy;
}

/*
 * Filtering variant mirroring the connection-local cstring_lossy that
 * ffi/connection.rs shadows the crate-wide escaping helper with: interior
 * NUL bytes are dropped from the copy (not escaped), so this fails only
 * when memory is exhausted.  The result is a public app-API string and
 * stays on the plain C allocator.
 */
static char *ovc_dispatch_slice_copy_filtered(const char *bytes, size_t length)
{
    char *copy;
    size_t index;
    size_t out_index;

    if (bytes == NULL && length != 0) {
        return NULL;
    }
    if (length == SIZE_MAX) {
        return NULL;
    }
    copy = (char *)malloc(length + 1);
    if (copy == NULL) {
        return NULL;
    }
    out_index = 0;
    for (index = 0; index < length; ++index) {
        if (bytes[index] != '\0') {
            copy[out_index++] = bytes[index];
        }
    }
    copy[out_index] = '\0';
    return copy;
}

/*
 * `ovc_dispatch_opt_str_copy` for a field of a value whose other strings
 * FILTER interior NULs rather than refusing them: the `present` gate and the
 * unset-shape test are the same, and the copy that follows is the filtering
 * one, so the conversion this feeds keeps failing only on OOM.
 */
static bool ovc_dispatch_opt_str_copy_filtered(
    const char **out,
    const OvStoragePlugin_Optional_Str *optional)
{
    char *copy;

    *out = NULL;
    if (!optional->present ||
        (optional->value.ptr == NULL && optional->value.len == 0)) {
        return true;
    }
    copy = ovc_dispatch_slice_copy_filtered(optional->value.ptr,
                                            optional->value.len);
    if (copy == NULL) {
        return false;
    }
    *out = copy;
    return true;
}

/*
 * Ownership split for allocations in this file: every buffer that crosses
 * the plugin ABI — nested request payloads the Layer adopts during the
 * vtable prologue, and every plugin-produced result/error/stream payload the
 * host releases — uses the ovc_abi_alloc/ovc_abi_free pair (Rust's System
 * allocator convention: malloc/free on POSIX, the process heap on Win32).
 * Buffers that stay host-internal or are handed to the public app API
 * (OvStorage_* values reclaimed by values.c) remain on plain malloc/free.
 */
static bool ovc_dispatch_abi_str_copy(OvStoragePlugin_Str *out,
                                      const char *bytes,
                                      size_t length)
{
    memset(out, 0, sizeof(*out));
    if (bytes == NULL && length != 0) {
        return false;
    }
    out->ptr = (char *)ovc_abi_copy_bytes(bytes, length);
    if (out->ptr == NULL) {
        return false;
    }
    out->len = length;
    return true;
}

static bool ovc_dispatch_abi_cstring_copy(OvStoragePlugin_Str *out,
                                          const char *value)
{
    return value != NULL &&
           ovc_dispatch_abi_str_copy(out, value, strlen(value));
}

static bool ovc_dispatch_abi_bytes_copy(OvStoragePlugin_Bytes *out,
                                        const uint8_t *bytes,
                                        size_t length)
{
    memset(out, 0, sizeof(*out));
    if (bytes == NULL && length != 0) {
        return false;
    }
    out->ptr = (uint8_t *)ovc_abi_copy_bytes(bytes, length);
    if (out->ptr == NULL) {
        return false;
    }
    out->len = length;
    return true;
}

static void ovc_dispatch_abi_str_clear(OvStoragePlugin_Str *value)
{
    if (value == NULL) {
        return;
    }
    ovc_abi_free(value->ptr);
    value->ptr = NULL;
    value->len = 0;
}

static void ovc_dispatch_abi_bytes_clear(OvStoragePlugin_Bytes *value,
                                         bool secure)
{
    if (value == NULL) {
        return;
    }
    if (secure && value->ptr != NULL) {
        ovc_secure_zero(value->ptr, value->len);
    }
    ovc_abi_free(value->ptr);
    value->ptr = NULL;
    value->len = 0;
}

static void ovc_dispatch_abi_key_values_clear(
    OvStoragePlugin_KeyValueList *values)
{
    size_t index;

    if (values == NULL) {
        return;
    }
    if (values->ptr != NULL) {
        for (index = 0; index < values->len; ++index) {
            ovc_dispatch_abi_str_clear(&values->ptr[index].key);
            ovc_dispatch_abi_str_clear(&values->ptr[index].value);
        }
    }
    ovc_abi_free(values->ptr);
    values->ptr = NULL;
    values->len = 0;
}

static void ovc_dispatch_plugin_error_clear(OvStoragePlugin_Error *error,
                                            bool free_outer)
{
    if (error == NULL) {
        return;
    }
    /* Field teardown is ovc_pval_error_clear's, so this surface cannot fall
     * behind a field added to the struct. The memset that follows clears the
     * scalars it leaves alone; the pointer fields it already nulled. */
    ovc_pval_error_clear(error);
    memset(error, 0, sizeof(*error));
    if (free_outer) {
        ovc_abi_free(error);
    }
}

static ovstorage_error_t ovc_dispatch_public_error(
    ovstorage_status_t status,
    const char *message)
{
    ovstorage_error_t error;

    error.code = status;
    error.message = ovc_dispatch_cstring_copy(
        message == NULL ? "ovstorage operation failed" : message);
    error.code_name = ovc_status_code_name(status);
    return error;
}

static ovstorage_error_t ovc_dispatch_error_from_plugin(
    OvStoragePlugin_Error *plugin_error,
    bool free_outer)
{
    ovstorage_error_t error;

    if (plugin_error == NULL) {
        return ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL,
                                         "plugin returned an invalid result");
    }
    error.code = ovc_status_from_plugin_code(plugin_error->code);
    error.message = plugin_error->message_ptr == NULL
                        ? NULL
                        : ovc_dispatch_slice_copy(
                              plugin_error->message_ptr,
                              plugin_error->message_len);
    if (error.message == NULL) {
        error.message = ovc_dispatch_cstring_copy("plugin operation failed");
    }
    error.code_name = ovc_plugin_error_code_name(plugin_error->code);
    ovc_dispatch_plugin_error_clear(plugin_error, free_outer);
    return error;
}

static void ovc_dispatch_error_done(ovstorage_error_t *error)
{
    ovstorage_clear_error(error);
}

/* ------------------------------------------------------------------------- */
/* Handle ownership and in-flight draining. */

static bool ovc_dispatch_operation_enter(ovstorage_layer_handle_t *handle)
{
    bool entered;

    if (handle == NULL) {
        return false;
    }
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    entered = !handle->closing && handle->in_flight != SIZE_MAX;
    if (entered) {
        ++handle->in_flight;
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    return entered;
}

/*
 * A queued invocation and its eventual completion have independent
 * lifetimes.  In particular, a Layer may invoke on_complete synchronously
 * and then continue using its state before returning from the vtable call.
 * Keep a second in-flight reference for that synchronous prologue so Stack
 * destruction cannot drop the Layer between the callback and slot return.
 */
static bool ovc_dispatch_invocation_retain(ovstorage_layer_handle_t *handle)
{
    bool retained;

    if (handle == NULL) {
        return false;
    }
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    retained = handle->in_flight != SIZE_MAX;
    if (retained) {
        ++handle->in_flight;
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    return retained;
}

static void ovc_dispatch_operation_leave(ovstorage_layer_handle_t *handle)
{
    if (handle == NULL) {
        return;
    }
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    if (handle->in_flight == 0) {
        ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
        abort();
    }
    --handle->in_flight;
    if (handle->closing && handle->in_flight == 0) {
        ovc_dispatch_sync_success(ovc_cond_broadcast(&handle->drained));
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
}

static void ovc_dispatch_pump_reap_task(void *argument)
{
    ovc_dispatch_pump_link *link;
    ovstorage_layer_handle_t *handle;

    link = (ovc_dispatch_pump_link *)argument;
    handle = link->reaping_for;
    ovc_stream_pump_destroy(link->pump);
    free(link);
    ovc_dispatch_operation_leave(handle);
}

static bool ovc_dispatch_register_connection_watch(
    ovc_dispatch_operation *operation)
{
    ovstorage_layer_handle_t *handle = operation->handle;
    ovc_dispatch_connection_watch_link *link =
        (ovc_dispatch_connection_watch_link *)malloc(sizeof(*link));

    if (link == NULL) {
        return false;
    }
    link->operation = operation;
    link->scope = operation->stream_scope;
    ovc_stream_cancel_scope_retain(link->scope);
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    if (handle->closing) {
        ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
        ovc_stream_cancel_scope_cancel(link->scope);
        ovc_stream_cancel_scope_destroy(link->scope);
        free(link);
        return false;
    }
    link->next = handle->connection_watches;
    handle->connection_watches = link;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    return true;
}

static void ovc_dispatch_connection_watch_finish(
    ovc_dispatch_operation *operation, const ovstorage_error_t *error)
{
    ovstorage_layer_handle_t *handle = operation->handle;
    ovc_dispatch_connection_watch_link **cursor;
    ovc_dispatch_connection_watch_link *link = NULL;
    bool ended;

    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    ended = handle->closing;
    for (cursor = &handle->connection_watches; *cursor != NULL;
         cursor = &(*cursor)->next) {
        if ((*cursor)->operation == operation) {
            link = *cursor;
            *cursor = link->next;
            break;
        }
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    if (link != NULL) {
        ovc_stream_cancel_scope_destroy(link->scope);
        free(link);
    }
    /* Explicit caller cancellation observed before terminal delivery wins
     * over teardown, even when destruction starts first. The retained token
     * state outlives the caller's public token wrapper. */
    if (ended && error != NULL && error->code == OVSTORAGE_STATUS_CANCELLED &&
        (operation->connection_watch_parent.state == NULL ||
         !operation->connection_watch_parent.is_canceled(
             operation->connection_watch_parent.state))) {
        error = NULL;
    }
    operation->callback.connection_watch(NULL, error, true,
                                         operation->user_data);
}

static bool ovc_dispatch_register_pump(ovstorage_layer_handle_t *handle,
                                       ovc_stream_pump *pump)
{
    ovc_dispatch_pump_link *link;

    link = (ovc_dispatch_pump_link *)malloc(sizeof(*link));
    if (link == NULL) {
        return false;
    }
    link->pump = pump;
    link->reaping_for = NULL;
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    if (handle->closing) {
        ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
        free(link);
        return false;
    }
    link->next = handle->pumps;
    handle->pumps = link;
    /* Publish and release the start barrier as one handle-locked action.
     * Destroy cannot detach/free the pump between registration and arm. */
    ovc_stream_pump_arm(pump);
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    return true;
}

static void ovc_dispatch_connection_watch_publish(
    ovc_dispatch_operation *operation)
{
    ovstorage_layer_handle_t *handle = operation->handle;
    ovc_dispatch_pump_link *link = operation->connection_watch_pump_link;

    operation->connection_watch_pump_link = NULL;
    ovc_stream_cancel_scope_destroy(operation->stream_scope);
    operation->stream_scope = NULL;
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    /* The pending operation pins the handle through terminal delivery. Its
     * reserved pump is published even during teardown so the completing
     * thread never joins a user callback. The cancellation scope already
     * covers the pending listing and the pump observes that same scope. */
    link->pump = operation->pump;
    link->next = handle->pumps;
    handle->pumps = link;
    ovc_stream_pump_arm(operation->pump);
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
}

static ovc_dispatch_pump_link *ovc_dispatch_detach_pump(
    ovstorage_layer_handle_t *handle,
    ovc_stream_pump *pump)
{
    ovc_dispatch_pump_link **cursor;
    ovc_dispatch_pump_link *found;

    found = NULL;
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    cursor = &handle->pumps;
    while (*cursor != NULL) {
        if ((*cursor)->pump == pump) {
            found = *cursor;
            *cursor = found->next;
            found->next = NULL;
            break;
        }
        cursor = &(*cursor)->next;
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    return found;
}

static void ovc_dispatch_restore_pump(ovstorage_layer_handle_t *handle,
                                      ovc_dispatch_pump_link *link)
{
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    link->next = handle->pumps;
    handle->pumps = link;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
}


static void ovc_dispatch_reap_completed_pump(
    ovc_dispatch_operation *operation)
{
    ovc_dispatch_pump_link *link;
    ovc_stream_pump *pump;

    pump = operation->pump;
    operation->pump = NULL;
    if (pump == NULL) {
        return;
    }
    link = ovc_dispatch_detach_pump(operation->handle, pump);
    if (link == NULL) {
        /* Registration failed; the completing caller owns pump destruction. */
        return;
    }
    /* The reap holds an in-flight reference, so the handle's destroy, which
     * waits for in-flight work to drain, returns only after this pump's
     * thread is joined: a caller that destroyed the handle has no pump of
     * it left running. */
    if (ovc_dispatch_invocation_retain(operation->handle)) {
        link->reaping_for = operation->handle;
        if (ovc_runtime_submit(ovc_dispatch_pump_reap_task, link) == 0) {
            return;
        }
        link->reaping_for = NULL;
        ovc_dispatch_operation_leave(operation->handle);
    }
    /* Preserve teardown ownership if the process-global queue is exhausted. */
    ovc_dispatch_restore_pump(operation->handle, link);
}

/* Deliberately-private introspection twin of ovc_dispatch_layer_handle_create:
 * the cc-test declares it directly to pin that completed streams are reaped
 * from the handle before destroy rather than accumulating until teardown. */
size_t ovc_dispatch_registered_pump_count(ovstorage_layer_handle_t *handle)
{
    size_t count;
    const ovc_dispatch_pump_link *link;

    count = 0;
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    for (link = handle->pumps; link != NULL; link = link->next) {
        ++count;
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    return count;
}

/* The cc-test observes allocated ring slots to keep idle watches small. */
size_t ovc_dispatch_watch_queue_capacity(ovstorage_layer_handle_t *handle)
{
    ovc_dispatch_watch_cell *cell;
    size_t capacity = 0;

    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    for (cell = handle->cells; cell != NULL; cell = cell->next) {
        ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
        capacity += cell->capacity;
        ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    return capacity;
}

#if defined(OVC_DISPATCH_TRACK_PAYLOAD_BUFFERS)
/* Deliberately-private introspection twin of ovc_dispatch_registered_pump_count:
 * the cc-test declares it directly to observe only its own handle's reads. */
size_t ovc_dispatch_payload_buffer_count(ovstorage_layer_handle_t *handle)
{
    size_t count;

    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    count = handle->payload_buffers;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    return count;
}
#endif

/* ------------------------------------------------------------------------- */
/*
 * Refcounted root forwarding proxy (cross-language live handoff).
 *
 * ovc_dispatch_layer_handle_create wraps every root in one of these
 * unconditionally, because handle->root is deliberately read without the
 * handle mutex once dispatch begins (ovc_dispatch_io_task_run copies it on
 * a pool worker; the connection slots call through it directly): re-seating
 * a live handle's root at export time would race those unlocked reads.
 * Wrapping at creation keeps "root is written exactly once" true while
 * still letting ovstorage_export_handle mint additional owned handles over
 * the same inner Layer — each proxy owns one refbox reference, and the
 * inner root is dropped when the last proxy drops, wherever that happens.
 * The refbox retains the stack's factories until after that drop, keeping
 * plugin registrations alive independently of the producing handle.
 * Raw exports and imports share these references, including exports of
 * imported handles. The handle's own factory references serve dispatch
 * metadata lookups and are released independently when that handle dies.
 *
 * The proxy state follows the ovstorage_defaults.h wrapper contract: the
 * inner handle stays the FIRST member so every OVSTORAGE_PASSTHROUGH_VTABLE
 * slot forwards unchanged, and only `drop` is replaced because the proxy
 * has storage of its own to reclaim.  The vtable copy lives in the refbox,
 * which outlives every proxy minted over it.
 */

typedef struct ovc_dispatch_root_refbox {
    OvStoragePlugin_LayerVTableV1 vtable;
    OvStoragePlugin_LayerHandle inner;
    ovc_layer_factory **factories;
    size_t factory_count;
    ovc_ref_count references;
} ovc_dispatch_root_refbox;

typedef struct ovc_dispatch_root_proxy {
    /* Must stay first: the passthrough slots locate the child here. */
    OvStoragePlugin_LayerHandle inner;
    ovc_dispatch_root_refbox *refbox;
} ovc_dispatch_root_proxy;

#if !defined(_WIN32) && !defined(__GNUC__) && !defined(__clang__)
static ovc_mutex g_ovc_dispatch_proxy_reference_lock = OVC_MUTEX_INITIALIZER;
#endif

static bool ovc_dispatch_proxy_reference_retain(volatile long *references)
{
#if defined(_WIN32)
    long current;

    current = InterlockedCompareExchange(references, 0, 0);
    for (;;) {
        long observed;

        if (current <= 0 || current == LONG_MAX) {
            return false;
        }
        observed = InterlockedCompareExchange(references,
                                              current + 1,
                                              current);
        if (observed == current) {
            return true;
        }
        current = observed;
    }
#elif defined(__GNUC__) || defined(__clang__)
    long current;

    current = __sync_val_compare_and_swap(references, 0L, 0L);
    for (;;) {
        if (current <= 0 || current == LONG_MAX) {
            return false;
        }
        if (__sync_bool_compare_and_swap(references,
                                         current,
                                         current + 1)) {
            return true;
        }
        current = __sync_val_compare_and_swap(references, 0L, 0L);
    }
#else
    bool retained;

    (void)ovc_mutex_lock(&g_ovc_dispatch_proxy_reference_lock);
    retained = *references > 0 && *references < LONG_MAX;
    if (retained) {
        ++*references;
    }
    (void)ovc_mutex_unlock(&g_ovc_dispatch_proxy_reference_lock);
    return retained;
#endif
}

static bool ovc_dispatch_proxy_reference_release(volatile long *references)
{
#if defined(_WIN32)
    return InterlockedDecrement(references) == 0;
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_sub_and_fetch(references, 1L) == 0;
#else
    bool last;

    (void)ovc_mutex_lock(&g_ovc_dispatch_proxy_reference_lock);
    --*references;
    last = *references == 0;
    (void)ovc_mutex_unlock(&g_ovc_dispatch_proxy_reference_lock);
    return last;
#endif
}

static void ovc_dispatch_root_proxy_drop(void *state)
{
    ovc_dispatch_root_proxy *proxy;
    ovc_dispatch_root_refbox *refbox;
    size_t index;

    proxy = (ovc_dispatch_root_proxy *)state;
    if (proxy == NULL) {
        return;
    }
    refbox = proxy->refbox;
    free(proxy);
    if (!ovc_dispatch_proxy_reference_release(&refbox->references.value)) {
        return;
    }
    refbox->inner.vtable->drop(refbox->inner.state);
    for (index = 0; index < refbox->factory_count; ++index) {
        ovc_layer_factory_release(refbox->factories[index]);
    }
    free(refbox->factories);
    free(refbox);
}

/* Mint one proxy handle over `refbox` without touching its reference
 * count: the caller transfers exactly one owned reference into `out`. */
static bool ovc_dispatch_root_proxy_mint(ovc_dispatch_root_refbox *refbox,
                                         OvStoragePlugin_LayerHandle *out)
{
    ovc_dispatch_root_proxy *proxy;

    proxy = (ovc_dispatch_root_proxy *)calloc(1, sizeof(*proxy));
    if (proxy == NULL) {
        return false;
    }
    proxy->inner = refbox->inner;
    proxy->refbox = refbox;
    out->state = proxy;
    out->vtable = &refbox->vtable;
    return true;
}

/* Adopt the validated raw root into a fresh refbox and mint its first
 * proxy.  On failure nothing has been adopted: the root stays with the
 * caller, preserving ovc_dispatch_layer_handle_create's failure contract. */
static bool ovc_dispatch_root_proxy_create(OvStoragePlugin_LayerHandle root,
                                           ovc_layer_factory *const *factories,
                                           size_t factory_count,
                                           OvStoragePlugin_LayerHandle *out)
{
    ovc_dispatch_root_refbox *refbox;
    size_t index;

    refbox = (ovc_dispatch_root_refbox *)calloc(1, sizeof(*refbox));
    if (refbox == NULL) {
        return false;
    }
    refbox->vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
    if (root.vtable->root_info_for_cached != NULL) {
        refbox->vtable.root_info_for_cached = ovc_passthrough_root_info_for_cached;
    }
    refbox->vtable.watch_directory_push =
        ovstorage_passthrough_watch_directory_push;
    refbox->vtable.drop = ovc_dispatch_root_proxy_drop;
    refbox->inner = root;
    refbox->references.value = 1L;
    if (factory_count != 0) {
        refbox->factories = (ovc_layer_factory **)calloc(
            factory_count, sizeof(*refbox->factories));
        if (refbox->factories == NULL) {
            free(refbox);
            return false;
        }
    }
    for (index = 0; index < factory_count; ++index) {
        refbox->factories[index] = ovc_layer_factory_retain(factories[index]);
        if (refbox->factories[index] == NULL) {
            break;
        }
        ++refbox->factory_count;
    }
    if (refbox->factory_count != factory_count ||
        !ovc_dispatch_root_proxy_mint(refbox, out)) {
        for (index = 0; index < refbox->factory_count; ++index) {
            ovc_layer_factory_release(refbox->factories[index]);
        }
        free(refbox->factories);
        free(refbox);
        return false;
    }
    return true;
}

/* Every slot the dispatcher (or the passthrough proxy on its behalf) calls
 * unconditionally.  Shared by handle creation and ovstorage_import_handle,
 * which needs the same answer to pick the right typed error. */
static bool ovc_dispatch_root_slots_supported(
    const OvStoragePlugin_LayerVTableV1 *vtable)
{
    return vtable->drop != NULL && vtable->stat != NULL &&
           vtable->read != NULL && vtable->materialize != NULL &&
           vtable->write != NULL && vtable->delete_ != NULL &&
           vtable->list_stream != NULL && vtable->list_versions != NULL &&
           vtable->copy != NULL && vtable->rename != NULL &&
           vtable->update_metadata != NULL &&
           vtable->check_access != NULL &&
           vtable->create_directory != NULL &&
           vtable->delete_directory != NULL &&
           vtable->add_connection != NULL &&
           vtable->list_connections != NULL &&
           vtable->remove_connection != NULL &&
           vtable->update_connection_credentials != NULL &&
           vtable->authenticate_connection != NULL &&
           vtable->invalidate_cached_metadata_subtree != NULL &&
           vtable->replace_connection != NULL &&
           vtable->root_info_for != NULL &&
           vtable->list_address_roots != NULL &&
           vtable->write_stream != NULL &&
           vtable->write_redirect != NULL &&
           vtable->continue_write != NULL &&
           vtable->get_latest_version != NULL &&
           vtable->watch_directory != NULL &&
           vtable->watch_directory_push != NULL &&
           vtable->current_access_token != NULL &&
           vtable->probe != NULL &&
           vtable->update_connection_attributes != NULL;
}

ovstorage_layer_handle_t *ovc_dispatch_layer_handle_create(
    OvStoragePlugin_LayerHandle root,
    ovc_layer_factory *const *factories,
    size_t factory_count,
    const char *product_name,
    const char *product_version,
    const char *persistence_id,
    ovc_connection_schema *connection_schemas,
    size_t connection_schema_count)
{
    ovstorage_layer_handle_t *handle;
    size_t index;

    if (root.vtable == NULL ||
        root.vtable->struct_size < sizeof(*root.vtable) ||
        root.vtable->abi_version !=
            OVSTORAGE_PLUGIN_ABI_VERSION ||
        !ovc_dispatch_root_slots_supported(root.vtable) ||
        (connection_schema_count != 0 && connection_schemas == NULL) ||
        (factory_count != 0 && factories == NULL) ||
        factory_count > SIZE_MAX / sizeof(*handle->factories)) {
        return NULL;
    }
    handle = (ovstorage_layer_handle_t *)calloc(1, sizeof(*handle));
    if (handle == NULL) {
        return NULL;
    }
    if (persistence_id != NULL) {
        handle->persistence_id = ovc_dispatch_slice_copy(
            persistence_id, strlen(persistence_id));
        if (handle->persistence_id == NULL) {
            free(handle);
            return NULL;
        }
    }
    if (product_name != NULL) {
        handle->product_name = ovc_dispatch_slice_copy(product_name,
                                                       strlen(product_name));
        if (handle->product_name == NULL) {
            free(handle->persistence_id);
            free(handle);
            return NULL;
        }
    }
    if (product_version != NULL) {
        handle->product_version = ovc_dispatch_slice_copy(
            product_version, strlen(product_version));
        if (handle->product_version == NULL) {
            free(handle->product_name);
            free(handle->persistence_id);
            free(handle);
            return NULL;
        }
    }
    if (ovc_mutex_init(&handle->mutex) != 0) {
        free(handle->product_version);
        free(handle->product_name);
        free(handle->persistence_id);
        free(handle);
        return NULL;
    }
    if (ovc_cond_init(&handle->drained) != 0) {
        ovc_dispatch_sync_success(ovc_mutex_destroy(&handle->mutex));
        free(handle->product_version);
        free(handle->product_name);
        free(handle->persistence_id);
        free(handle);
        return NULL;
    }
    if (factory_count != 0) {
        handle->factories = (ovc_layer_factory **)calloc(
            factory_count, sizeof(*handle->factories));
        if (handle->factories == NULL) {
            ovc_dispatch_sync_success(ovc_cond_destroy(&handle->drained));
            ovc_dispatch_sync_success(ovc_mutex_destroy(&handle->mutex));
            free(handle->product_version);
            free(handle->product_name);
            free(handle->persistence_id);
            free(handle);
            return NULL;
        }
    }
    for (index = 0; index < factory_count; ++index) {
        handle->factories[index] = ovc_layer_factory_retain(factories[index]);
        if (handle->factories[index] == NULL) {
            size_t release_index;

            for (release_index = 0; release_index < index; ++release_index) {
                ovc_layer_factory_release(handle->factories[release_index]);
            }
            free(handle->factories);
            ovc_dispatch_sync_success(ovc_cond_destroy(&handle->drained));
            ovc_dispatch_sync_success(ovc_mutex_destroy(&handle->mutex));
            free(handle->product_version);
            free(handle->product_name);
            free(handle->persistence_id);
            free(handle);
            return NULL;
        }
    }
    /* Wrap unconditionally (never re-seat a live handle's root): pool
     * workers read handle->root without the mutex, so this write must be
     * the only one the handle ever sees. */
    if (!ovc_dispatch_root_proxy_create(root,
                                        handle->factories,
                                        factory_count,
                                        &handle->root)) {
        for (index = 0; index < factory_count; ++index) {
            ovc_layer_factory_release(handle->factories[index]);
        }
        free(handle->factories);
        ovc_dispatch_sync_success(ovc_cond_destroy(&handle->drained));
        ovc_dispatch_sync_success(ovc_mutex_destroy(&handle->mutex));
        free(handle->product_version);
        free(handle->product_name);
        free(handle->persistence_id);
        free(handle);
        return NULL;
    }
    handle->factory_count = factory_count;
    handle->connection_schemas = connection_schemas;
    handle->connection_schema_count = connection_schema_count;
    return handle;
}

void ovstorage_destroy_layer_handle(ovstorage_layer_handle_t *handle)
{
    ovc_dispatch_pump_link *pumps;
    ovc_dispatch_pump_link *link;
    ovc_dispatch_connection_watch_link *watches;
    size_t index;

    if (handle == NULL) {
        return;
    }
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    handle->closing = true;
    ovc_dispatch_watch_cancel_all(handle);
    ovc_token_watchers_cancel_handle(handle);
    watches = handle->connection_watches;
    handle->connection_watches = NULL;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    /* A pending listing can complete inline from its cancellation callback.
     * Hold a scope reference, not the handle lock, while notifying producers. */
    while (watches != NULL) {
        ovc_dispatch_connection_watch_link *next = watches->next;

        ovc_stream_cancel_scope_cancel(watches->scope);
        ovc_stream_cancel_scope_destroy(watches->scope);
        free(watches);
        watches = next;
    }
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    for (link = handle->pumps; link != NULL; link = link->next) {
        ovc_stream_pump_cancel(link->pump);
    }
    while (handle->in_flight != 0) {
        ovc_dispatch_sync_success(
            ovc_cond_wait(&handle->drained, &handle->mutex));
    }
    pumps = handle->pumps;
    handle->pumps = NULL;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));

    while (pumps != NULL) {
        ovc_dispatch_pump_link *next;

        next = pumps->next;
        ovc_stream_pump_destroy(pumps->pump);
        free(pumps);
        pumps = next;
    }
    if (handle->root.vtable != NULL && handle->root.vtable->drop != NULL) {
        handle->root.vtable->drop(handle->root.state);
    }
    memset(&handle->root, 0, sizeof(handle->root));
    for (index = 0; index < handle->factory_count; ++index) {
        ovc_layer_factory_release(handle->factories[index]);
    }
    free(handle->factories);
    free(handle->product_version);
    free(handle->product_name);
    for (index = 0; index < handle->connection_schema_count; ++index) {
        free(handle->connection_schemas[index].kind.ptr);
    }
    free(handle->connection_schemas);
    ovc_dispatch_realms_destroy(handle->realm_memo);
    ovc_dispatch_sync_success(ovc_cond_destroy(&handle->drained));
    ovc_dispatch_sync_success(ovc_mutex_destroy(&handle->mutex));
    free(handle->persistence_id);
    free(handle);
}

/* ------------------------------------------------------------------------- */
/* Plugin result reclamation and public value conversion. */

static void ovc_dispatch_checksum_list_clear(
    OvStoragePlugin_List_ChecksumEntry *checksums)
{
    size_t index;

    if (checksums == NULL) {
        return;
    }
    if (checksums->ptr != NULL) {
        for (index = 0; index < checksums->len; ++index) {
            ovc_dispatch_abi_str_clear(
                &checksums->ptr[index].algorithm.token);
            ovc_dispatch_abi_bytes_clear(&checksums->ptr[index].bytes, false);
        }
    }
    ovc_abi_free(checksums->ptr);
    checksums->ptr = NULL;
    checksums->len = 0;
}

static void ovc_dispatch_object_info_clear(OvStoragePlugin_ObjectInfo *info,
                                           bool free_outer)
{
    if (info == NULL) {
        return;
    }
    ovc_dispatch_abi_str_clear(&info->address);
    if (info->etag.present) {
        ovc_dispatch_abi_str_clear(&info->etag.value);
    }
    if (info->version.present) {
        ovc_dispatch_abi_str_clear(&info->version.value);
    }
    ovc_dispatch_checksum_list_clear(&info->checksums);
    if (info->system_metadata.present) {
        ovc_dispatch_abi_key_values_clear(&info->system_metadata.value);
    }
    if (info->user_metadata.present) {
        ovc_dispatch_abi_key_values_clear(&info->user_metadata.value);
    }
    if (info->modified_by.present) {
        ovc_dispatch_abi_str_clear(&info->modified_by.value);
    }
    if (info->versioned_address.present) {
        ovc_dispatch_abi_str_clear(&info->versioned_address.value);
    }
    memset(info, 0, sizeof(*info));
    if (free_outer) {
        ovc_abi_free(info);
    }
}

static void ovc_dispatch_backend_item_clear(
    OvStoragePlugin_BackendItemInfo *info,
    bool free_outer)
{
    if (info == NULL) {
        return;
    }
    if (info->etag.present) {
        ovc_dispatch_abi_str_clear(&info->etag.value);
    }
    if (info->version.present) {
        ovc_dispatch_abi_str_clear(&info->version.value);
    }
    ovc_dispatch_checksum_list_clear(&info->checksums);
    if (info->system_metadata.present) {
        ovc_dispatch_abi_key_values_clear(&info->system_metadata.value);
    }
    if (info->user_metadata.present) {
        ovc_dispatch_abi_key_values_clear(&info->user_metadata.value);
    }
    if (info->modified_by.present) {
        ovc_dispatch_abi_str_clear(&info->modified_by.value);
    }
    if (info->versioned_address.present) {
        ovc_dispatch_abi_str_clear(&info->versioned_address.value);
    }
    memset(info, 0, sizeof(*info));
    if (free_outer) {
        ovc_abi_free(info);
    }
}

static void ovc_dispatch_http_request_clear(
    OvStoragePlugin_HttpRequest *request)
{
    ovc_dispatch_abi_str_clear(&request->method);
    ovc_dispatch_abi_str_clear(&request->url);
    ovc_dispatch_abi_key_values_clear(&request->headers);
}

static void ovc_dispatch_list_str_clear(OvStoragePlugin_List_Str *list)
{
    size_t index;

    if (list == NULL) {
        return;
    }
    if (list->ptr != NULL) {
        for (index = 0; index < list->len; ++index) {
            ovc_dispatch_abi_str_clear(&list->ptr[index]);
        }
    }
    ovc_abi_free(list->ptr);
    list->ptr = NULL;
    list->len = 0;
}

static void ovc_dispatch_read_redirect_clear(
    OvStoragePlugin_ReadRedirect *redirect)
{
    size_t index;
    OvStoragePlugin_ResponseParsing *parsing;

    if (redirect == NULL) {
        return;
    }
    ovc_dispatch_http_request_clear(&redirect->request);
    parsing = &redirect->response_parsing;
    if (parsing->etag_header.present) {
        ovc_dispatch_abi_str_clear(&parsing->etag_header.value);
    }
    if (parsing->declared_etag.present) {
        ovc_dispatch_abi_str_clear(&parsing->declared_etag.value);
    }
    if (parsing->version_header.present) {
        ovc_dispatch_abi_str_clear(&parsing->version_header.value);
    }
    if (parsing->size_header.present) {
        ovc_dispatch_abi_str_clear(&parsing->size_header.value);
    }
    if (parsing->mtime_header.present) {
        ovc_dispatch_abi_str_clear(&parsing->mtime_header.value);
    }
    ovc_dispatch_list_str_clear(&parsing->system_metadata_headers);
    ovc_dispatch_list_str_clear(&parsing->user_metadata_header_prefixes);
    if (parsing->content_checksum_header.present) {
        ovc_dispatch_abi_str_clear(
            &parsing->content_checksum_header.value);
    }
    if (parsing->content_checksum_algorithm.present) {
        ovc_dispatch_abi_str_clear(
            &parsing->content_checksum_algorithm.value.token);
    }
    if (parsing->checksum_headers.ptr != NULL) {
        for (index = 0; index < parsing->checksum_headers.len; ++index) {
            ovc_dispatch_abi_str_clear(
                &parsing->checksum_headers.ptr[index].algorithm.token);
            ovc_dispatch_abi_str_clear(
                &parsing->checksum_headers.ptr[index].header);
        }
    }
    ovc_abi_free(parsing->checksum_headers.ptr);
    ovc_dispatch_abi_str_clear(&redirect->scope.physical_url_prefix);
    ovc_dispatch_abi_str_clear(&redirect->audit_id);
    memset(redirect, 0, sizeof(*redirect));
}

static void ovc_dispatch_read_result_clear(OvStoragePlugin_ReadResult *result,
                                           bool free_outer)
{
    if (result == NULL) {
        return;
    }
    switch (result->tag) {
    case OvStoragePlugin_ReadResultTag_Bytes:
        ovc_dispatch_abi_bytes_clear(&result->bytes.bytes, false);
        ovc_dispatch_object_info_clear(&result->bytes.info, false);
        break;
    case OvStoragePlugin_ReadResultTag_LocalDelegate:
        ovc_dispatch_abi_str_clear(&result->local_delegate.path);
        ovc_dispatch_object_info_clear(&result->local_delegate.info, false);
        /* Release the delegate's optional eviction lease; mirrors
         * the Stream case's drop_fn discharge below. */
        if (result->local_delegate.lease.drop_fn != NULL) {
            result->local_delegate.lease.drop_fn(
                result->local_delegate.lease.state);
        }
        break;
    case OvStoragePlugin_ReadResultTag_Redirect:
        ovc_dispatch_read_redirect_clear(&result->redirect);
        break;
    case OvStoragePlugin_ReadResultTag_Stream:
        if (result->stream.stream.drop_fn != NULL) {
            result->stream.stream.drop_fn(result->stream.stream.state);
        }
        memset(&result->stream.stream, 0, sizeof(result->stream.stream));
        ovc_dispatch_object_info_clear(&result->stream.info, false);
        break;
    default:
        break;
    }
    memset(result, 0, sizeof(*result));
    if (free_outer) {
        ovc_abi_free(result);
    }
}

static void ovc_dispatch_write_result_clear(
    OvStoragePlugin_WriteResult *result)
{
    if (result == NULL) {
        return;
    }
    ovc_dispatch_object_info_clear(&result->info, false);
    ovc_abi_free(result);
}

static void ovc_dispatch_write_redirect_clear(
    OvStoragePlugin_WriteRedirect *redirect)
{
    if (redirect == NULL) {
        return;
    }
    ovc_dispatch_http_request_clear(&redirect->request);
    if (redirect->body_source.tag ==
        OvStoragePlugin_RedirectBodySourceTag_Inline) {
        ovc_dispatch_abi_bytes_clear(&redirect->body_source.inline_, false);
    }
    ovc_dispatch_list_str_clear(&redirect->result_capture.headers);
    ovc_dispatch_abi_str_clear(&redirect->scope.physical_url_prefix);
    ovc_dispatch_abi_str_clear(&redirect->audit_id);
    memset(redirect, 0, sizeof(*redirect));
}

static void ovc_dispatch_write_redirect_batch_clear(
    OvStoragePlugin_WriteRedirectBatch *batch)
{
    size_t index;

    if (batch == NULL) {
        return;
    }
    ovc_dispatch_abi_bytes_clear(&batch->continuation, false);
    if (batch->redirects.ptr != NULL) {
        for (index = 0; index < batch->redirects.len; ++index) {
            ovc_dispatch_write_redirect_clear(&batch->redirects.ptr[index]);
        }
    }
    ovc_abi_free(batch->redirects.ptr);
    memset(batch, 0, sizeof(*batch));
}

static void ovc_dispatch_write_step_clear(OvStoragePlugin_WriteStep *step)
{
    if (step == NULL) {
        return;
    }
    if (step->tag == OvStoragePlugin_WriteStepTag_Done) {
        ovc_dispatch_object_info_clear(&step->done.info, false);
    } else if (step->tag == OvStoragePlugin_WriteStepTag_Redirects) {
        ovc_dispatch_write_redirect_batch_clear(&step->redirects);
    }
    ovc_abi_free(step);
}

static void ovc_dispatch_redirect_result_batch_clear(
    OvStoragePlugin_RedirectResultBatch *batch)
{
    size_t index;

    if (batch == NULL) {
        return;
    }
    if (batch->results.ptr != NULL) {
        for (index = 0; index < batch->results.len; ++index) {
            ovc_dispatch_abi_key_values_clear(
                &batch->results.ptr[index].captured_headers);
            ovc_dispatch_abi_bytes_clear(
                &batch->results.ptr[index].captured_body, false);
        }
    }
    ovc_abi_free(batch->results.ptr);
    memset(batch, 0, sizeof(*batch));
}

static void ovc_dispatch_public_redirect_clear(
    ovstorage_write_redirect_t *redirect)
{
    size_t index;

    if (redirect == NULL) {
        return;
    }
    free((char *)redirect->method);
    free((char *)redirect->url);
    if (redirect->headers != NULL) {
        for (index = 0; index < redirect->headers_len; ++index) {
            free((char *)redirect->headers[index].name);
            free((char *)redirect->headers[index].value);
        }
    }
    free((ovstorage_header_t *)redirect->headers);
    free((uint8_t *)redirect->inline_body);
    if (redirect->capture_headers != NULL) {
        for (index = 0; index < redirect->capture_headers_len; ++index) {
            free((char *)redirect->capture_headers[index]);
        }
    }
    free((char **)redirect->capture_headers);
    free((char *)redirect->scope_physical_url_prefix);
    free((char *)redirect->audit_id);
    memset(redirect, 0, sizeof(*redirect));
}

void ovstorage_destroy_write_redirect_batch(ovstorage_write_redirect_batch_t *batch)
{
    size_t index;

    if (batch == NULL) {
        return;
    }
    free((uint8_t *)batch->continuation);
    if (batch->redirects != NULL) {
        for (index = 0; index < batch->redirects_len; ++index) {
            ovc_dispatch_public_redirect_clear(&batch->redirects[index]);
        }
    }
    free(batch->redirects);
    memset(batch, 0, sizeof(*batch));
    free(batch);
}

/*
 * Discriminants a plugin writes cross the ABI as raw integers: a plugin built
 * against another header revision, or a faulty one, can write any value.
 * Every discriminant checked here is declared contiguous from zero, so a
 * value is known when it is at most the enum's last declared value. A
 * conversion that meets an unknown value rejects the value it belongs to and
 * logs the field and the raw value; it never casts an unchecked value into a
 * public enum.
 */
static bool ovc_dispatch_known_discriminant(const char *field,
                                            uint32_t value,
                                            uint32_t last)
{
    char message[192];

    if (value <= last) {
        return true;
    }
    (void)snprintf(message, sizeof(message),
                   "rejected a plugin value whose %s carries the unknown "
                   "discriminant %u",
                   field, (unsigned)value);
    ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_WARN, "ovstorage::plugin_abi",
                      message);
    return false;
}

static bool ovc_dispatch_public_raw_bytes_copy(const uint8_t **out,
                                               const uint8_t *source,
                                               size_t length)
{
    uint8_t *copy;

    *out = NULL;
    if (source == NULL && length != 0) {
        return false;
    }
    if (length == 0) {
        return true;
    }
    copy = (uint8_t *)malloc(length);
    if (copy == NULL) {
        return false;
    }
    memcpy(copy, source, length);
    *out = copy;
    return true;
}

static bool ovc_dispatch_public_redirect_from_plugin(
    ovstorage_write_redirect_t *out,
    const OvStoragePlugin_WriteRedirect *source)
{
    ovstorage_header_t *headers;
    char **capture_headers;
    size_t index;

    memset(out, 0, sizeof(*out));
    if (!ovc_dispatch_known_discriminant(
            "WriteRedirect.body_source.tag",
            (uint32_t)source->body_source.tag,
            OvStoragePlugin_RedirectBodySourceTag_Inline) ||
        !ovc_dispatch_known_discriminant(
            "WriteRedirect.scope.credential",
            (uint32_t)source->scope.credential,
            OvStoragePlugin_RedirectCredential_Connection) ||
        (source->request.headers.ptr == NULL &&
         source->request.headers.len != 0) ||
        (source->result_capture.headers.ptr == NULL &&
         source->result_capture.headers.len != 0) ||
        source->expires_at_unix_ms < 0 ||
        source->scope.expires_at_unix_ms < 0 ||
        (source->body_source.tag ==
             OvStoragePlugin_RedirectBodySourceTag_UserBytes &&
         source->body_source.user_bytes.offset >
             UINT64_MAX - source->body_source.user_bytes.len) ||
        (uint64_t)source->expires_at_unix_ms >
            UINT64_MAX / UINT64_C(1000000) ||
        (uint64_t)source->scope.expires_at_unix_ms >
            UINT64_MAX / UINT64_C(1000000)) {
        return false;
    }
    out->method = ovc_dispatch_slice_copy(source->request.method.ptr,
                                          source->request.method.len);
    out->url = ovc_dispatch_slice_copy(source->request.url.ptr,
                                       source->request.url.len);
    out->scope_physical_url_prefix = ovc_dispatch_slice_copy(
        source->scope.physical_url_prefix.ptr,
        source->scope.physical_url_prefix.len);
    out->audit_id = ovc_dispatch_slice_copy(source->audit_id.ptr,
                                            source->audit_id.len);
    if (out->method == NULL || out->url == NULL ||
        out->scope_physical_url_prefix == NULL ||
        out->audit_id == NULL) {
        ovc_dispatch_public_redirect_clear(out);
        return false;
    }

    if (source->request.headers.len >
        SIZE_MAX / sizeof(*headers)) {
        ovc_dispatch_public_redirect_clear(out);
        return false;
    }
    headers = source->request.headers.len == 0
                  ? NULL
                  : (ovstorage_header_t *)calloc(
                        source->request.headers.len, sizeof(*headers));
    if (source->request.headers.len != 0 && headers == NULL) {
        ovc_dispatch_public_redirect_clear(out);
        return false;
    }
    out->headers = headers;
    out->headers_len = source->request.headers.len;
    for (index = 0; index < out->headers_len; ++index) {
        headers[index].name = ovc_dispatch_slice_copy(
            source->request.headers.ptr[index].key.ptr,
            source->request.headers.ptr[index].key.len);
        headers[index].value = ovc_dispatch_slice_copy(
            source->request.headers.ptr[index].value.ptr,
            source->request.headers.ptr[index].value.len);
        if (headers[index].name == NULL || headers[index].value == NULL) {
            ovc_dispatch_public_redirect_clear(out);
            return false;
        }
    }

    out->body_source_kind =
        (ovstorage_redirect_body_source_kind_t)source->body_source.tag;
    if (source->body_source.tag ==
        OvStoragePlugin_RedirectBodySourceTag_UserBytes) {
        out->body_offset = source->body_source.user_bytes.offset;
        out->body_len = source->body_source.user_bytes.len;
    } else if (source->body_source.tag ==
               OvStoragePlugin_RedirectBodySourceTag_Inline) {
        if (!ovc_dispatch_public_raw_bytes_copy(
                &out->inline_body,
                source->body_source.inline_.ptr,
                source->body_source.inline_.len)) {
            ovc_dispatch_public_redirect_clear(out);
            return false;
        }
        out->inline_body_len = source->body_source.inline_.len;
    }

    if (source->result_capture.headers.len >
        SIZE_MAX / sizeof(*capture_headers)) {
        ovc_dispatch_public_redirect_clear(out);
        return false;
    }
    capture_headers =
        source->result_capture.headers.len == 0
            ? NULL
            : (char **)calloc(source->result_capture.headers.len,
                              sizeof(*capture_headers));
    if (source->result_capture.headers.len != 0 &&
        capture_headers == NULL) {
        ovc_dispatch_public_redirect_clear(out);
        return false;
    }
    out->capture_headers = (const char *const *)capture_headers;
    out->capture_headers_len = source->result_capture.headers.len;
    for (index = 0; index < out->capture_headers_len; ++index) {
        capture_headers[index] = ovc_dispatch_slice_copy(
            source->result_capture.headers.ptr[index].ptr,
            source->result_capture.headers.ptr[index].len);
        if (capture_headers[index] == NULL) {
            ovc_dispatch_public_redirect_clear(out);
            return false;
        }
    }
    out->capture_body_max_bytes =
        source->result_capture.body_max_bytes;
    /* An expiry that is negative or overflows nanoseconds is reported as
     * the epoch — already expired. The header requires a caller to check
     * freshness before using a redirect, so the fail-safe answer for a
     * timestamp we cannot represent is the one that fails that check,
     * not a wrapped value that reads as far in the future. */
    out->expires_at_unix_nanos = 0;
    if (source->expires_at_unix_ms >= 0 &&
        (uint64_t)source->expires_at_unix_ms <=
            UINT64_MAX / UINT64_C(1000000)) {
        out->expires_at_unix_nanos =
            (uint64_t)source->expires_at_unix_ms * UINT64_C(1000000);
    }
    out->scope_operations.read = source->scope.operations.read;
    out->scope_operations.write = source->scope.operations.write;
    out->scope_operations.delete_ = source->scope.operations.delete_;
    out->scope_operations.update_metadata =
        source->scope.operations.update_metadata;
    out->scope_expires_at_unix_nanos = 0;
    if (source->scope.expires_at_unix_ms >= 0 &&
        (uint64_t)source->scope.expires_at_unix_ms <=
            UINT64_MAX / UINT64_C(1000000)) {
        out->scope_expires_at_unix_nanos =
            (uint64_t)source->scope.expires_at_unix_ms * UINT64_C(1000000);
    }
    out->scope_credential =
        (ovstorage_redirect_credential_t)source->scope.credential;
    out->policy_epoch = source->policy_epoch;
    return true;
}

static ovstorage_write_redirect_batch_t *
ovc_dispatch_public_redirect_batch_from_plugin(
    const OvStoragePlugin_WriteRedirectBatch *source)
{
    ovstorage_write_redirect_batch_t *out;
    size_t index;

    if (source == NULL ||
        (source->redirects.ptr == NULL && source->redirects.len != 0) ||
        source->redirects.len > SIZE_MAX / sizeof(*out->redirects)) {
        return NULL;
    }
    out = (ovstorage_write_redirect_batch_t *)calloc(1, sizeof(*out));
    if (out == NULL) {
        return NULL;
    }
    if (!ovc_dispatch_public_raw_bytes_copy(
            &out->continuation,
            source->continuation.ptr,
            source->continuation.len)) {
        ovstorage_destroy_write_redirect_batch(out);
        return NULL;
    }
    out->continuation_len = source->continuation.len;
    if (source->redirects.len != 0) {
        out->redirects = (ovstorage_write_redirect_t *)calloc(
            source->redirects.len, sizeof(*out->redirects));
        if (out->redirects == NULL) {
            ovstorage_destroy_write_redirect_batch(out);
            return NULL;
        }
    }
    out->redirects_len = source->redirects.len;
    for (index = 0; index < out->redirects_len; ++index) {
        if (!ovc_dispatch_public_redirect_from_plugin(
                &out->redirects[index], &source->redirects.ptr[index])) {
            ovstorage_destroy_write_redirect_batch(out);
            return NULL;
        }
    }
    return out;
}

static bool ovc_dispatch_redirect_to_plugin(
    OvStoragePlugin_WriteRedirect *out,
    const ovstorage_write_redirect_t *source)
{
    size_t capacity;
    size_t index;

    memset(out, 0, sizeof(*out));
    if (source == NULL ||
        source->body_source_kind > OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_INLINE ||
        (int)source->scope_credential < 0 ||
        source->scope_credential >
            OVSTORAGE_REDIRECT_CREDENTIAL_CONNECTION ||
        source->method == NULL || source->url == NULL ||
        source->scope_physical_url_prefix == NULL ||
        source->audit_id == NULL ||
        (source->headers == NULL && source->headers_len != 0) ||
        (source->capture_headers == NULL &&
         source->capture_headers_len != 0) ||
        (source->inline_body == NULL && source->inline_body_len != 0) ||
        !ovc_dispatch_utf8_valid(source->method) ||
        !ovc_dispatch_utf8_valid(source->url) ||
        !ovc_dispatch_utf8_valid(source->scope_physical_url_prefix) ||
        !ovc_dispatch_utf8_valid(source->audit_id)) {
        return false;
    }
    if (!ovc_dispatch_abi_cstring_copy(&out->request.method,
                                       source->method) ||
        !ovc_dispatch_abi_cstring_copy(&out->request.url,
                                       source->url) ||
        !ovc_dispatch_abi_cstring_copy(
            &out->scope.physical_url_prefix,
            source->scope_physical_url_prefix) ||
        !ovc_dispatch_abi_cstring_copy(&out->audit_id,
                                       source->audit_id)) {
        ovc_dispatch_write_redirect_clear(out);
        return false;
    }

    capacity = source->headers_len == 0 ? 1 : source->headers_len;
    if (capacity > SIZE_MAX / sizeof(*out->request.headers.ptr)) {
        ovc_dispatch_write_redirect_clear(out);
        return false;
    }
    out->request.headers.ptr =
        (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
            capacity * sizeof(*out->request.headers.ptr));
    if (out->request.headers.ptr == NULL) {
        ovc_dispatch_write_redirect_clear(out);
        return false;
    }
    memset(out->request.headers.ptr,
           0,
           capacity * sizeof(*out->request.headers.ptr));
    for (index = 0; index < source->headers_len; ++index) {
        if (source->headers[index].name == NULL ||
            source->headers[index].value == NULL ||
            !ovc_dispatch_utf8_valid(source->headers[index].name) ||
            !ovc_dispatch_utf8_valid(source->headers[index].value) ||
            !ovc_dispatch_abi_cstring_copy(
                &out->request.headers.ptr[index].key,
                source->headers[index].name) ||
            !ovc_dispatch_abi_cstring_copy(
                &out->request.headers.ptr[index].value,
                source->headers[index].value)) {
            out->request.headers.len = index + 1;
            ovc_dispatch_write_redirect_clear(out);
            return false;
        }
        out->request.headers.len = index + 1;
    }

    out->body_source.tag =
        (OvStoragePlugin_RedirectBodySourceTag)source->body_source_kind;
    if (source->body_source_kind ==
        OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_USER_BYTES) {
        out->body_source.user_bytes.offset = source->body_offset;
        out->body_source.user_bytes.len = source->body_len;
    } else if (source->body_source_kind ==
               OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_INLINE) {
        if (!ovc_dispatch_abi_bytes_copy(&out->body_source.inline_,
                                         source->inline_body,
                                         source->inline_body_len)) {
            ovc_dispatch_write_redirect_clear(out);
            return false;
        }
    }

    capacity = source->capture_headers_len == 0
                   ? 1
                   : source->capture_headers_len;
    if (capacity >
        SIZE_MAX / sizeof(*out->result_capture.headers.ptr)) {
        ovc_dispatch_write_redirect_clear(out);
        return false;
    }
    out->result_capture.headers.ptr =
        (OvStoragePlugin_Str *)ovc_abi_alloc(
            capacity * sizeof(*out->result_capture.headers.ptr));
    if (out->result_capture.headers.ptr == NULL) {
        ovc_dispatch_write_redirect_clear(out);
        return false;
    }
    memset(out->result_capture.headers.ptr,
           0,
           capacity * sizeof(*out->result_capture.headers.ptr));
    for (index = 0; index < source->capture_headers_len; ++index) {
        if (source->capture_headers[index] == NULL ||
            !ovc_dispatch_utf8_valid(source->capture_headers[index]) ||
            !ovc_dispatch_abi_cstring_copy(
                &out->result_capture.headers.ptr[index],
                source->capture_headers[index])) {
            out->result_capture.headers.len = index + 1;
            ovc_dispatch_write_redirect_clear(out);
            return false;
        }
        out->result_capture.headers.len = index + 1;
    }
    out->result_capture.body_max_bytes =
        source->capture_body_max_bytes;
    out->expires_at_unix_ms =
        (int64_t)(source->expires_at_unix_nanos /
                  UINT64_C(1000000));
    out->scope.operations.read = source->scope_operations.read;
    out->scope.operations.write = source->scope_operations.write;
    out->scope.operations.delete_ = source->scope_operations.delete_;
    out->scope.operations.update_metadata =
        source->scope_operations.update_metadata;
    out->scope.expires_at_unix_ms =
        (int64_t)(source->scope_expires_at_unix_nanos /
                  UINT64_C(1000000));
    out->scope.credential =
        (OvStoragePlugin_RedirectCredential)source->scope_credential;
    out->policy_epoch = source->policy_epoch;
    return true;
}

static bool ovc_dispatch_redirect_batch_to_plugin(
    OvStoragePlugin_WriteRedirectBatch *out,
    const ovstorage_write_redirect_batch_t *source)
{
    size_t capacity;
    size_t index;

    memset(out, 0, sizeof(*out));
    if (source == NULL ||
        (source->continuation == NULL && source->continuation_len != 0) ||
        (source->redirects == NULL && source->redirects_len != 0)) {
        return false;
    }
    if (!ovc_dispatch_abi_bytes_copy(&out->continuation,
                                     source->continuation,
                                     source->continuation_len)) {
        return false;
    }
    capacity = source->redirects_len == 0 ? 1 : source->redirects_len;
    if (capacity > SIZE_MAX / sizeof(*out->redirects.ptr)) {
        ovc_dispatch_write_redirect_batch_clear(out);
        return false;
    }
    out->redirects.ptr = (OvStoragePlugin_WriteRedirect *)ovc_abi_alloc(
        capacity * sizeof(*out->redirects.ptr));
    if (out->redirects.ptr == NULL) {
        ovc_dispatch_write_redirect_batch_clear(out);
        return false;
    }
    memset(out->redirects.ptr,
           0,
           capacity * sizeof(*out->redirects.ptr));
    for (index = 0; index < source->redirects_len; ++index) {
        if (!ovc_dispatch_redirect_to_plugin(
                &out->redirects.ptr[index], &source->redirects[index])) {
            out->redirects.len = index + 1;
            ovc_dispatch_write_redirect_batch_clear(out);
            return false;
        }
        out->redirects.len = index + 1;
    }
    return true;
}

static bool ovc_dispatch_redirect_results_to_plugin(
    OvStoragePlugin_RedirectResultBatch *out,
    const ovstorage_redirect_result_batch_t *source,
    const ovstorage_write_redirect_batch_t *redirects)
{
    OvStoragePlugin_RedirectResult *result;
    size_t capacity;
    size_t header_capacity;
    size_t index;
    size_t header_index;

    memset(out, 0, sizeof(*out));
    if (source == NULL || redirects == NULL ||
        source->results_len != redirects->redirects_len ||
        (source->results == NULL && source->results_len != 0)) {
        return false;
    }
    capacity = source->results_len == 0 ? 1 : source->results_len;
    if (capacity > SIZE_MAX / sizeof(*out->results.ptr)) {
        return false;
    }
    out->results.ptr = (OvStoragePlugin_RedirectResult *)ovc_abi_alloc(
        capacity * sizeof(*out->results.ptr));
    if (out->results.ptr == NULL) {
        return false;
    }
    memset(out->results.ptr,
           0,
           capacity * sizeof(*out->results.ptr));
    for (index = 0; index < source->results_len; ++index) {
        const ovstorage_redirect_result_t *public_result;

        public_result = &source->results[index];
        result = &out->results.ptr[index];
        out->results.len = index + 1;
        if ((public_result->captured_headers == NULL &&
             public_result->captured_headers_len != 0) ||
            (public_result->captured_body == NULL &&
             public_result->captured_body_len != 0) ||
            public_result->captured_body_len >
                redirects->redirects[index].capture_body_max_bytes) {
            ovc_dispatch_redirect_result_batch_clear(out);
            return false;
        }
        result->status_code = public_result->status_code;
        header_capacity = public_result->captured_headers_len == 0
                              ? 1
                              : public_result->captured_headers_len;
        if (header_capacity >
            SIZE_MAX / sizeof(*result->captured_headers.ptr)) {
            ovc_dispatch_redirect_result_batch_clear(out);
            return false;
        }
        result->captured_headers.ptr =
            (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
                header_capacity *
                sizeof(*result->captured_headers.ptr));
        if (result->captured_headers.ptr == NULL) {
            ovc_dispatch_redirect_result_batch_clear(out);
            return false;
        }
        memset(result->captured_headers.ptr,
               0,
               header_capacity *
                   sizeof(*result->captured_headers.ptr));
        for (header_index = 0;
             header_index < public_result->captured_headers_len;
             ++header_index) {
            const ovstorage_header_t *header;

            header = &public_result->captured_headers[header_index];
            if (header->name == NULL || header->value == NULL ||
                !ovc_dispatch_utf8_valid(header->name) ||
                !ovc_dispatch_utf8_valid(header->value) ||
                !ovc_dispatch_abi_cstring_copy(
                    &result->captured_headers.ptr[header_index].key,
                    header->name) ||
                !ovc_dispatch_abi_cstring_copy(
                    &result->captured_headers.ptr[header_index].value,
                    header->value)) {
                result->captured_headers.len = header_index + 1;
                ovc_dispatch_redirect_result_batch_clear(out);
                return false;
            }
            result->captured_headers.len = header_index + 1;
        }
        if (!ovc_dispatch_abi_bytes_copy(
                &result->captured_body,
                public_result->captured_body,
                public_result->captured_body_len)) {
            ovc_dispatch_redirect_result_batch_clear(out);
            return false;
        }
    }
    return true;
}

/*
 * When filter_nuls is set, keys and values DROP interior NULs instead of
 * failing (the connection converter needs this); the strict Info/RootInfo
 * callers keep rejecting them. Note this differs from the escaping the
 * auth-event strings use — see ovc_dispatch_slice_copy_lossy.
 */
static bool ovc_dispatch_metadata_copy(ovc_metadata_entry **out_entries,
                                       size_t *out_len,
                                       const OvStoragePlugin_KeyValueList *source,
                                       bool filter_nuls)
{
    char *(*copy_fn)(const char *, size_t);
    ovc_metadata_entry *entries;
    size_t index;

    copy_fn =
        filter_nuls ? ovc_dispatch_slice_copy_filtered : ovc_dispatch_slice_copy;
    *out_entries = NULL;
    *out_len = 0;
    if (source == NULL || source->len == 0) {
        return true;
    }
    if (source->ptr == NULL) {
        return false;
    }
    if (source->ptr == NULL ||
        source->len > SIZE_MAX / sizeof(*entries)) {
        return false;
    }
    entries = (ovc_metadata_entry *)calloc(source->len, sizeof(*entries));
    if (entries == NULL) {
        return false;
    }
    for (index = 0; index < source->len; ++index) {
        if (source->ptr[index].key.ptr == NULL ||
            source->ptr[index].value.ptr == NULL) {
            size_t clear_index;

            for (clear_index = 0; clear_index < index; ++clear_index) {
                free((void *)entries[clear_index].key);
                free((void *)entries[clear_index].value);
            }
            free(entries);
            return false;
        }
        entries[index].key = copy_fn(
            source->ptr[index].key.ptr, source->ptr[index].key.len);
        entries[index].value = copy_fn(
            source->ptr[index].value.ptr, source->ptr[index].value.len);
        if (entries[index].key == NULL || entries[index].value == NULL) {
            size_t clear_index;

            for (clear_index = 0; clear_index <= index; ++clear_index) {
                free((void *)entries[clear_index].key);
                free((void *)entries[clear_index].value);
            }
            free(entries);
            return false;
        }
    }
    *out_entries = entries;
    *out_len = source->len;
    return true;
}

/* Permission bit positions in `OvStoragePlugin_EffectivePermissions`. The
 * plugin ABI documents them as `READ = 1<<0 .. UPDATE_METADATA = 1<<3` and
 * tells consumers to ignore unknown bits, so this decodes the four it knows
 * into the header's own `ovstorage_access_ops_t` rather than republishing a
 * bitset the C surface does not otherwise use. */
#define OVC_DISPATCH_PERMISSION_READ (UINT32_C(1) << 0)
#define OVC_DISPATCH_PERMISSION_WRITE (UINT32_C(1) << 1)
#define OVC_DISPATCH_PERMISSION_DELETE (UINT32_C(1) << 2)
#define OVC_DISPATCH_PERMISSION_UPDATE_METADATA (UINT32_C(1) << 3)

static ovstorage_access_ops_t ovc_dispatch_access_ops_from_bits(uint32_t bits)
{
    ovstorage_access_ops_t ops;

    memset(&ops, 0, sizeof(ops));
    ops.read = (bits & OVC_DISPATCH_PERMISSION_READ) != 0;
    ops.write = (bits & OVC_DISPATCH_PERMISSION_WRITE) != 0;
    ops.delete_ = (bits & OVC_DISPATCH_PERMISSION_DELETE) != 0;
    ops.update_metadata =
        (bits & OVC_DISPATCH_PERMISSION_UPDATE_METADATA) != 0;
    return ops;
}

static bool ovc_dispatch_checksums_copy(
    ovstorage_checksum_entry_t **out_entries,
    size_t *out_len,
    const OvStoragePlugin_List_ChecksumEntry *source)
{
    ovstorage_checksum_entry_t *entries;
    uint8_t *bytes;
    size_t index;

    *out_entries = NULL;
    *out_len = 0;
    if (source == NULL || source->len == 0) {
        return true;
    }
    if (source->ptr == NULL || source->len > SIZE_MAX / sizeof(*entries)) {
        return false;
    }
    entries = (ovstorage_checksum_entry_t *)calloc(source->len, sizeof(*entries));
    if (entries == NULL) {
        return false;
    }
    for (index = 0; index < source->len; ++index) {
        if (source->ptr[index].algorithm.token.ptr == NULL) {
            ovc_checksums_destroy(entries, index);
            return false;
        }
        entries[index].algorithm = ovc_dispatch_slice_copy(
            source->ptr[index].algorithm.token.ptr,
            source->ptr[index].algorithm.token.len);
        if (entries[index].algorithm == NULL) {
            ovc_checksums_destroy(entries, index + 1);
            return false;
        }
        entries[index].bytes_len = source->ptr[index].bytes.len;
        if (source->ptr[index].bytes.len != 0) {
            if (source->ptr[index].bytes.ptr == NULL) {
                ovc_checksums_destroy(entries, index + 1);
                return false;
            }
            bytes = (uint8_t *)malloc(source->ptr[index].bytes.len);
            if (bytes == NULL) {
                ovc_checksums_destroy(entries, index + 1);
                return false;
            }
            memcpy(bytes,
                   source->ptr[index].bytes.ptr,
                   source->ptr[index].bytes.len);
            entries[index].bytes = bytes;
        }
    }
    *out_entries = entries;
    *out_len = source->len;
    return true;
}

static ovstorage_info_t *ovc_dispatch_info_from_object(
    const OvStoragePlugin_ObjectInfo *source)
{
    ovstorage_info_t *info;
    ovc_metadata_entry *metadata;
    ovstorage_checksum_entry_t *checksums;

    if (source == NULL || source->address.ptr == NULL ||
        !ovc_dispatch_known_discriminant(
            "ObjectInfo.kind", (uint32_t)source->kind,
            OvStoragePlugin_ObjectKindV1_DirectoryInferred) ||
        !ovc_dispatch_known_discriminant(
            "ObjectInfo.etag_strength", (uint32_t)source->etag_strength,
            OvStoragePlugin_EtagStrengthV1_Weak)) {
        return NULL;
    }
    info = (ovstorage_info_t *)calloc(1, sizeof(*info));
    if (info == NULL) {
        return NULL;
    }
    info->address = ovc_dispatch_slice_copy(source->address.ptr,
                                            source->address.len);
    info->kind = (ovstorage_object_kind_t)source->kind;
    if (info->address == NULL) {
        ovstorage_destroy_info(info);
        return NULL;
    }
    if (source->size.present) {
        info->has_size = true;
        info->size = source->size.value;
    }
    if (source->mtime_unix_ms.present &&
        source->mtime_unix_ms.value >= 0 &&
        (uint64_t)source->mtime_unix_ms.value <=
            UINT64_MAX / UINT64_C(1000000)) {
        info->has_mtime_unix_nanos = true;
        info->mtime_unix_nanos =
            (uint64_t)source->mtime_unix_ms.value * UINT64_C(1000000);
    }
    if (!ovc_dispatch_opt_str_copy(&info->etag, &source->etag)) {
        ovstorage_destroy_info(info);
        return NULL;
    }
    switch (source->etag_strength) {
    case OvStoragePlugin_EtagStrengthV1_Strong:
        info->etag_strength = OVSTORAGE_ETAG_STRENGTH_STRONG;
        break;
    case OvStoragePlugin_EtagStrengthV1_Weak:
        info->etag_strength = OVSTORAGE_ETAG_STRENGTH_WEAK;
        break;
    case OvStoragePlugin_EtagStrengthV1_Unspecified:
    default:
        info->etag_strength = OVSTORAGE_ETAG_STRENGTH_UNSPECIFIED;
        break;
    }
    if (!ovc_dispatch_opt_str_copy(&info->version, &source->version)) {
        ovstorage_destroy_info(info);
        return NULL;
    }
    if (source->user_metadata.present) {
        metadata = NULL;
        if (!ovc_dispatch_metadata_copy(&metadata,
                                        &info->user_metadata_len,
                                        &source->user_metadata.value,
                                        false)) {
            ovstorage_destroy_info(info);
            return NULL;
        }
        info->user_metadata = metadata;
    }
    if (source->system_metadata.present) {
        metadata = NULL;
        if (!ovc_dispatch_metadata_copy(&metadata,
                                        &info->system_metadata_len,
                                        &source->system_metadata.value,
                                        false)) {
            ovstorage_destroy_info(info);
            return NULL;
        }
        info->system_metadata = metadata;
    }
    if (!ovc_dispatch_opt_str_copy(&info->modified_by,
                                   &source->modified_by)) {
        ovstorage_destroy_info(info);
        return NULL;
    }
    if (!ovc_dispatch_opt_str_copy(&info->versioned_address,
                                   &source->versioned_address)) {
        ovstorage_destroy_info(info);
        return NULL;
    }
    if (source->effective_permissions.present) {
        info->has_effective_permissions = true;
        info->effective_permissions = ovc_dispatch_access_ops_from_bits(
            source->effective_permissions.value.bits);
    }
    checksums = NULL;
    if (!ovc_dispatch_checksums_copy(
            &checksums, &info->checksums_len, &source->checksums)) {
        ovstorage_destroy_info(info);
        return NULL;
    }
    info->checksums = checksums;
    return info;
}

static ovstorage_info_t *ovc_dispatch_info_from_backend_item(
    const OvStoragePlugin_BackendItemInfo *source,
    const char *address)
{
    OvStoragePlugin_ObjectInfo object;

    if (source == NULL || address == NULL) {
        return NULL;
    }
    memset(&object, 0, sizeof(object));
    object.address.ptr = (char *)address;
    object.address.len = strlen(address);
    object.kind = source->kind;
    object.etag = source->etag;
    object.version = source->version;
    object.size = source->size;
    object.mtime_unix_ms = source->mtime_unix_ms;
    object.user_metadata = source->user_metadata;
    object.system_metadata = source->system_metadata;
    object.etag_strength = source->etag_strength;
    object.versioned_address = source->versioned_address;
    object.checksums = source->checksums;
    object.effective_permissions = source->effective_permissions;
    object.modified_by = source->modified_by;
    return ovc_dispatch_info_from_object(&object);
}

static bool ovc_dispatch_public_bytes_copy(ovstorage_layer_handle_t *handle,
                                           ovstorage_bytes_t *out,
                                           const uint8_t *data,
                                           size_t length)
{
    uint8_t *allocation;

    memset(out, 0, sizeof(*out));
    if (data == NULL && length != 0) {
        return false;
    }
    OVC_DISPATCH_COUNT_PAYLOAD_BUFFER(handle);
    allocation = (uint8_t *)malloc(length == 0 ? 1 : length);
    if (allocation == NULL) {
        return false;
    }
    if (length == 0) {
        allocation[0] = 0;
    } else {
        memcpy(allocation, data, length);
    }
    out->data = allocation;
    out->len = length;
    out->free_ctx = allocation;
    return true;
}

/* The plugin-written discriminants of a capabilities value are known. */
static bool ovc_dispatch_capabilities_known(
    const OvStoragePlugin_Capabilities *source)
{
    return !source->version_list_order.present ||
           ovc_dispatch_known_discriminant(
               "Capabilities.version_list_order",
               (uint32_t)source->version_list_order.value,
               OvStoragePlugin_VersionListOrder_Unordered);
}

/* The plugin-written discriminants of a connection are known: its source
 * tag, a static source's layer, its auth-state tag and an awaiting-auth
 * reason tag. */
static bool ovc_dispatch_connection_discriminants_known(
    const OvStoragePlugin_Connection *source)
{
    if (!ovc_dispatch_known_discriminant(
            "Connection.source.tag", (uint32_t)source->source.tag,
            OvStoragePlugin_ConnectionSourceTag_BrokerDelivered) ||
        (source->source.tag == OvStoragePlugin_ConnectionSourceTag_Static &&
         !ovc_dispatch_known_discriminant(
             "Connection.source.static.layer",
             (uint32_t)source->source.static_.layer,
             OvStoragePlugin_ConfigLayer_Machine)) ||
        !ovc_dispatch_known_discriminant(
            "Connection.auth_state.tag", (uint32_t)source->auth_state.tag,
            OvStoragePlugin_ConnectionAuthStateTag_Anonymous)) {
        return false;
    }
    return source->auth_state.tag !=
               OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth ||
           ovc_dispatch_known_discriminant(
               "Connection.auth_state.awaiting_auth.reason.tag",
               (uint32_t)source->auth_state.awaiting_auth.reason.tag,
               OvStoragePlugin_AuthReasonTag_Unknown);
}

/* The plugin-written discriminants of a root are known: visibility, range
 * read strategy, the route source's tag, an alias source's tag, the layer
 * of either source when its tag is Static (the only tag that gives `layer`
 * meaning), and an alias state's tag. Services are checked per entry. */
static bool ovc_dispatch_root_discriminants_known(
    const OvStoragePlugin_RootInfo *source)
{
    return ovc_dispatch_known_discriminant(
               "RootInfo.visibility", (uint32_t)source->visibility,
               OvStoragePlugin_AddressVisibility_Suppressed) &&
           ovc_dispatch_known_discriminant(
               "RootInfo.range_read_strategy",
               (uint32_t)source->range_read_strategy,
               OvStoragePlugin_RangeReadStrategy_Unsupported) &&
           ovc_dispatch_capabilities_known(&source->capabilities) &&
           ovc_dispatch_known_discriminant(
               "RootInfo.source.tag", (uint32_t)source->source.tag,
               OvStoragePlugin_RouteSourceTag_Alias) &&
           (source->source.tag != OvStoragePlugin_RouteSourceTag_Static ||
            ovc_dispatch_known_discriminant(
                "RootInfo.source.layer", (uint32_t)source->source.layer,
                OvStoragePlugin_ConfigLayer_Machine)) &&
           (!source->source.alias_source.present ||
            (ovc_dispatch_known_discriminant(
                 "RootInfo.source.alias_source.tag",
                 (uint32_t)source->source.alias_source.value.tag,
                 OvStoragePlugin_AliasSourceTag_BrokerDelivered) &&
             (source->source.alias_source.value.tag !=
                  OvStoragePlugin_AliasSourceTag_Static ||
              ovc_dispatch_known_discriminant(
                  "RootInfo.source.alias_source.layer",
                  (uint32_t)source->source.alias_source.value.layer,
                  OvStoragePlugin_ConfigLayer_Machine)))) &&
           (!source->alias_state.present ||
            ovc_dispatch_known_discriminant(
                "RootInfo.alias_state.tag",
                (uint32_t)source->alias_state.value.tag,
                OvStoragePlugin_AliasStateTag_ChainTooLong));
}

static void ovc_dispatch_capabilities_copy(
    ovstorage_capabilities_t *out,
    const OvStoragePlugin_Capabilities *source)
{
    memset(out, 0, sizeof(*out));
    out->supports_if_match_write = source->supports_if_match_write;
    out->supports_no_overwrite_write =
        source->supports_no_overwrite_write;
    out->supports_native_metadata_patch =
        source->supports_native_metadata_patch;
    out->supports_metadata_rewrite_emulation =
        source->supports_metadata_rewrite_emulation;
    out->writes_are_atomic = source->writes_are_atomic;
    out->supports_copy = source->supports_copy;
    out->supports_rename = source->supports_rename;
    out->supports_server_side_copy = source->supports_server_side_copy;
    out->supports_server_side_rename = source->supports_server_side_rename;
    out->supports_atomic_rename = source->supports_atomic_rename;
    out->has_real_directories = source->has_real_directories;
    out->supports_write = source->supports_write;
    out->supports_write_stream = source->supports_write_stream;
    out->supports_write_redirect = source->supports_write_redirect;
    out->supports_delete = source->supports_delete;
    out->supports_if_match_delete = source->supports_if_match_delete;
    out->supports_list = source->supports_list;
    out->wants_list_backed_stat = source->wants_list_backed_stat;
    out->supports_recursive_list = source->supports_recursive_list;
    out->populates_subdirectory_metadata =
        source->populates_subdirectory_metadata;
    out->supports_create_directory = source->supports_create_directory;
    out->supports_delete_directory = source->supports_delete_directory;
    out->supports_version_listing = source->supports_version_listing;
    out->has_version_list_order = source->version_list_order.present;
    if (source->version_list_order.present) {
        out->version_list_order =
            (ovstorage_version_list_order_t)source->version_list_order.value;
    }
    out->populates_effective_permissions_on_stat =
        source->populates_effective_permissions_on_stat;
    out->supports_access_check = source->supports_access_check;
    out->supports_watch_directory = source->supports_watch_directory;
    out->watch_directory_kinds.created =
        source->watch_directory_kinds.created;
    out->watch_directory_kinds.modified =
        source->watch_directory_kinds.modified;
    out->watch_directory_kinds.deleted =
        source->watch_directory_kinds.deleted;
    out->watch_directory_kinds.metadata_changed =
        source->watch_directory_kinds.metadata_changed;
    out->has_watch_directory_max_lag =
        source->watch_directory_max_lag_ms.present;
    if (source->watch_directory_max_lag_ms.present &&
        source->watch_directory_max_lag_ms.value <=
            UINT64_MAX / UINT64_C(1000000)) {
        out->watch_directory_max_lag_nanos =
            source->watch_directory_max_lag_ms.value * UINT64_C(1000000);
    }
    out->has_redirect_size_threshold =
        source->redirect_size_threshold.present;
    if (source->redirect_size_threshold.present) {
        out->redirect_size_threshold = source->redirect_size_threshold.value;
    }
}

static void ovc_dispatch_connection_clear(
    OvStoragePlugin_Connection *connection,
    bool free_outer)
{
    size_t index;

    if (connection == NULL) {
        return;
    }
    ovc_dispatch_abi_str_clear(&connection->id.id);
    ovc_dispatch_abi_str_clear(&connection->backend_kind);
    ovc_dispatch_abi_str_clear(&connection->display_name);
    if (connection->source.tag ==
        OvStoragePlugin_ConnectionSourceTag_BrokerDelivered) {
        ovc_dispatch_abi_str_clear(
            &connection->source.broker_delivered.broker_principal);
    }
    if (connection->current_addresses.ptr != NULL) {
        for (index = 0; index < connection->current_addresses.len; ++index) {
            ovc_dispatch_abi_str_clear(
                &connection->current_addresses.ptr[index]);
        }
    }
    ovc_abi_free(connection->current_addresses.ptr);
    if (connection->auth_state.tag ==
        OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth) {
        if (connection->auth_state.awaiting_auth.reason.tag ==
            OvStoragePlugin_AuthReasonTag_Unknown) {
            ovc_dispatch_abi_str_clear(
                &connection->auth_state.awaiting_auth.reason.unknown_details);
        }
        if (connection->auth_state.awaiting_auth.last_attempt.present &&
            connection->auth_state.awaiting_auth.last_attempt.value.error
                .present) {
            ovc_dispatch_abi_str_clear(
                &connection->auth_state.awaiting_auth.last_attempt.value.error
                     .value.message);
        }
    } else if (connection->auth_state.tag ==
               OvStoragePlugin_ConnectionAuthStateTag_AuthFailed) {
        ovc_dispatch_abi_str_clear(
            &connection->auth_state.auth_failed.error_message);
    }
    ovc_dispatch_abi_key_values_clear(&connection->user_metadata);
    if (connection->owning_target.present) {
        ovc_dispatch_abi_str_clear(&connection->owning_target.value);
    }
    if (connection->access_mode.present) {
        ovc_dispatch_abi_str_clear(&connection->access_mode.value);
    }
    if (connection->realm.present) {
        ovc_dispatch_abi_str_clear(&connection->realm.value);
    }
    memset(connection, 0, sizeof(*connection));
    if (free_outer) {
        ovc_abi_free(connection);
    }
}

/*
 * Every string field — id, backend_kind, display_name, addresses,
 * user_metadata keys/values, broker principal, auth-failure message,
 * owning target, access mode — FILTERS interior NULs out (auth-EVENT
 * strings are different — they escape NULs per ffi/mod.rs's cstring_lossy). The
 * conversion never fails on string content, only on OOM, a malformed
 * ABI slice, or a present visibility byte other than 0 or 1.
 */
static ovstorage_connection_t *ovc_dispatch_connection_from_plugin(
    const OvStoragePlugin_Connection *source)
{
    ovstorage_connection_t *connection;
    char **addresses;
    ovc_metadata_entry *metadata;
    size_t index;

    if (source == NULL || source->id.id.ptr == NULL ||
        source->backend_kind.ptr == NULL || source->display_name.ptr == NULL ||
        (source->visible.present && source->visible.value > 1) ||
        !ovc_dispatch_capabilities_known(&source->capabilities) ||
        !ovc_dispatch_connection_discriminants_known(source)) {
        return NULL;
    }
    connection = (ovstorage_connection_t *)calloc(1, sizeof(*connection));
    if (connection == NULL) {
        return NULL;
    }
    connection->id = ovc_dispatch_slice_copy_filtered(source->id.id.ptr,
                                                      source->id.id.len);
    connection->backend_kind = ovc_dispatch_slice_copy_filtered(
        source->backend_kind.ptr, source->backend_kind.len);
    connection->display_name = ovc_dispatch_slice_copy_filtered(
        source->display_name.ptr, source->display_name.len);
    if (connection->id == NULL || connection->backend_kind == NULL ||
        connection->display_name == NULL) {
        ovstorage_destroy_connection(connection);
        return NULL;
    }
    ovc_dispatch_capabilities_copy(&connection->capabilities,
                                   &source->capabilities);
    if (source->current_addresses.len != 0) {
        if (source->current_addresses.ptr == NULL ||
            source->current_addresses.len >
                SIZE_MAX / sizeof(*connection->addresses)) {
            ovstorage_destroy_connection(connection);
            return NULL;
        }
        addresses = (char **)calloc(source->current_addresses.len,
                                    sizeof(*addresses));
        if (addresses == NULL) {
            ovstorage_destroy_connection(connection);
            return NULL;
        }
        connection->addresses = (const char *const *)addresses;
        connection->addresses_len = source->current_addresses.len;
        for (index = 0; index < connection->addresses_len; ++index) {
            addresses[index] = ovc_dispatch_slice_copy_filtered(
                source->current_addresses.ptr[index].ptr,
                source->current_addresses.ptr[index].len);
            if (addresses[index] == NULL) {
                ovstorage_destroy_connection(connection);
                return NULL;
            }
        }
    }
    metadata = NULL;
    if (!ovc_dispatch_metadata_copy(&metadata,
                                    &connection->user_metadata_len,
                                    &source->user_metadata,
                                    /* filter_nuls */ true)) {
        ovstorage_destroy_connection(connection);
        return NULL;
    }
    connection->user_metadata = metadata;
    connection->source_kind =
        (ovstorage_connection_source_kind_t)source->source.tag;
    if (source->source.tag == OvStoragePlugin_ConnectionSourceTag_Static) {
        connection->source_static_layer =
            (ovstorage_config_layer_t)source->source.static_.layer;
    } else if (source->source.tag ==
               OvStoragePlugin_ConnectionSourceTag_Runtime) {
        connection->source_runtime_persisted = source->source.runtime.persisted;
    } else if (source->source.tag ==
               OvStoragePlugin_ConnectionSourceTag_BrokerDelivered) {
        connection->source_broker_principal = ovc_dispatch_slice_copy_filtered(
            source->source.broker_delivered.broker_principal.ptr,
            source->source.broker_delivered.broker_principal.len);
        if (connection->source_broker_principal == NULL) {
            ovstorage_destroy_connection(connection);
            return NULL;
        }
    }
    connection->auth_state_kind =
        (ovstorage_connection_auth_state_kind_t)source->auth_state.tag;
    if (source->auth_state.tag ==
        OvStoragePlugin_ConnectionAuthStateTag_AuthFailed) {
        connection->auth_failed_attempts =
            source->auth_state.auth_failed.attempts;
        connection->auth_failed_code = ovc_status_from_plugin_code(
            source->auth_state.auth_failed.error_code);
        connection->auth_failed_code_name = ovc_plugin_error_code_name(
            source->auth_state.auth_failed.error_code);
        connection->auth_failed_message = ovc_dispatch_slice_copy_filtered(
            source->auth_state.auth_failed.error_message.ptr,
            source->auth_state.auth_failed.error_message.len);
        if (connection->auth_failed_message == NULL) {
            ovstorage_destroy_connection(connection);
            return NULL;
        }
    } else if (source->auth_state.tag ==
               OvStoragePlugin_ConnectionAuthStateTag_Authenticated) {
        if (source->auth_state.authenticated
                    .last_authenticated_at_unix_ms >= 0 &&
            (uint64_t)source->auth_state.authenticated
                    .last_authenticated_at_unix_ms <=
                UINT64_MAX / UINT64_C(1000000)) {
            connection->has_authenticated_at = true;
            connection->authenticated_at_unix_nanos =
                (uint64_t)source->auth_state.authenticated
                    .last_authenticated_at_unix_ms *
                UINT64_C(1000000);
        }
        if (source->auth_state.authenticated.expires_at_unix_ms.present &&
            source->auth_state.authenticated.expires_at_unix_ms.value >= 0 &&
            (uint64_t)source->auth_state.authenticated.expires_at_unix_ms
                    .value <= UINT64_MAX / UINT64_C(1000000)) {
            connection->has_authenticated_expires_at = true;
            connection->authenticated_expires_at_unix_nanos =
                (uint64_t)source->auth_state.authenticated
                    .expires_at_unix_ms.value *
                UINT64_C(1000000);
        }
    } else if (source->auth_state.tag ==
               OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth) {
        connection->awaiting_auth_reason =
            (ovstorage_auth_reason_t)source->auth_state.awaiting_auth.reason.tag;
        if (source->auth_state.awaiting_auth.reason.tag ==
                OvStoragePlugin_AuthReasonTag_Unknown &&
            source->auth_state.awaiting_auth.reason.unknown_details.ptr !=
                NULL) {
            connection->awaiting_auth_unknown_details =
                ovc_dispatch_slice_copy_filtered(
                    source->auth_state.awaiting_auth.reason.unknown_details
                        .ptr,
                    source->auth_state.awaiting_auth.reason.unknown_details
                        .len);
            if (connection->awaiting_auth_unknown_details == NULL) {
                ovstorage_destroy_connection(connection);
                return NULL;
            }
        }
    }
    if (source->last_probed_unix_ms.present &&
        source->last_probed_unix_ms.value >= 0 &&
        (uint64_t)source->last_probed_unix_ms.value <=
            UINT64_MAX / UINT64_C(1000000)) {
        connection->has_last_probed = true;
        connection->last_probed_unix_nanos =
            (uint64_t)source->last_probed_unix_ms.value *
            UINT64_C(1000000);
    }
    /* The same unset-versus-empty rule the root-info field applies: a
     * payload the plugin never wrote is NULL, an empty name it encoded on
     * purpose is kept, because an empty layer instance name routes. */
    if (!ovc_dispatch_opt_str_copy_filtered(&connection->owning_target,
                                            &source->owning_target)) {
        ovstorage_destroy_connection(connection);
        return NULL;
    }
    if (!ovc_dispatch_opt_str_copy_filtered(&connection->access_mode,
                                            &source->access_mode)) {
        ovstorage_destroy_connection(connection);
        return NULL;
    }
    if (!ovc_dispatch_opt_str_copy_filtered(&connection->realm,
                                            &source->realm)) {
        ovstorage_destroy_connection(connection);
        return NULL;
    }
    connection->has_visible = source->visible.present;
    connection->visible = source->visible.present && source->visible.value == 1;
    return connection;
}

static void ovc_dispatch_root_info_clear(OvStoragePlugin_RootInfo *root,
                                         bool free_outer)
{
    size_t struct_size;
    size_t clear_size;

    if (root == NULL) {
        return;
    }
    struct_size = root->struct_size;
#define OVC_DISPATCH_ROOT_HAS(field)                                    \
    (struct_size >= offsetof(OvStoragePlugin_RootInfo, field) +         \
                        sizeof(root->field))
    if (OVC_DISPATCH_ROOT_HAS(root)) {
        ovc_dispatch_abi_str_clear(&root->root);
    }
    if (OVC_DISPATCH_ROOT_HAS(display_name) && root->display_name.present) {
        ovc_dispatch_abi_str_clear(&root->display_name.value);
    }
    if (OVC_DISPATCH_ROOT_HAS(layer_kind)) {
        ovc_dispatch_abi_str_clear(&root->layer_kind);
    }
    if (OVC_DISPATCH_ROOT_HAS(connection_id) && root->connection_id.present) {
        ovc_dispatch_abi_str_clear(&root->connection_id.value.id);
    }
    if (OVC_DISPATCH_ROOT_HAS(source)) {
        if (root->source.connection_id.present) {
            ovc_dispatch_abi_str_clear(
                &root->source.connection_id.value.id);
        }
        if (root->source.broker_principal.present) {
            ovc_dispatch_abi_str_clear(
                &root->source.broker_principal.value);
        }
        if (root->source.alias_to.present) {
            ovc_dispatch_abi_str_clear(&root->source.alias_to.value);
        }
        if (root->source.alias_source.present &&
            root->source.alias_source.value.broker_principal.present) {
            ovc_dispatch_abi_str_clear(
                &root->source.alias_source.value.broker_principal.value);
        }
    }
    if (OVC_DISPATCH_ROOT_HAS(alias_state) && root->alias_state.present &&
        root->alias_state.value.reason.present) {
        ovc_dispatch_abi_str_clear(&root->alias_state.value.reason.value);
    }
    if (OVC_DISPATCH_ROOT_HAS(icon) && root->icon.present) {
        ovc_dispatch_abi_bytes_clear(&root->icon.value, false);
    }
    if (OVC_DISPATCH_ROOT_HAS(user_metadata)) {
        ovc_dispatch_abi_key_values_clear(&root->user_metadata);
    }
    if (OVC_DISPATCH_ROOT_HAS(owning_target) && root->owning_target.present) {
        ovc_dispatch_abi_str_clear(&root->owning_target.value);
    }
    if (OVC_DISPATCH_ROOT_HAS(services)) {
        ovc_plugin_services_clear(&root->services);
    }
    clear_size = struct_size < sizeof(*root) ? struct_size : sizeof(*root);
    if (clear_size < sizeof(root->struct_size)) {
        clear_size = sizeof(root->struct_size);
    }
    memset(root, 0, clear_size);
#undef OVC_DISPATCH_ROOT_HAS
    if (free_outer) {
        ovc_abi_free(root);
    }
}

/* The `auth_realm` of a service that takes no credential. */
#define OVC_DISPATCH_NO_AUTH_REALM "none"

/* The normalized realm of each connection the handle's root lists. */
typedef struct ovc_dispatch_realm_row {
    char *target; /* NULL when the row names no owner. */
    char *id;
    char *realm;  /* NULL when the connection names none. */
} ovc_dispatch_realm_row;

struct ovc_dispatch_realms {
    ovc_dispatch_realm_row *rows;
    size_t len;
};

static void ovc_dispatch_realms_destroy(ovc_dispatch_realms *realms)
{
    size_t index;

    if (realms == NULL) {
        return;
    }
    for (index = 0; index < realms->len; ++index) {
        free(realms->rows[index].target);
        free(realms->rows[index].id);
        free(realms->rows[index].realm);
    }
    free(realms->rows);
    free(realms);
}

/* The row of the connection `(target, id)` names, or NULL when none
 * matches. A root without an owner matches by id alone, and only when one
 * listed connection has that id. The rows hold one entry per `(target, id)`
 * (see `ovc_dispatch_realms_from_snapshot`), so an owned match is unique. */
static const ovc_dispatch_realm_row *ovc_dispatch_realms_row(
    const ovc_dispatch_realms *realms, const char *target, const char *id)
{
    const ovc_dispatch_realm_row *found = NULL;
    size_t index;

    if (realms == NULL || id == NULL) {
        return NULL;
    }
    for (index = 0; index < realms->len; ++index) {
        const ovc_dispatch_realm_row *row = &realms->rows[index];

        if (strcmp(row->id, id) != 0) {
            continue;
        }
        if (target != NULL) {
            if (row->target != NULL && strcmp(row->target, target) == 0) {
                return row;
            }
            continue;
        }
        if (found != NULL) {
            return NULL;
        }
        found = row;
    }
    return found;
}

/* The realm of the connection `(target, id)` names (see
 * `ovc_dispatch_realms_row`); NULL when it reports none or none matches. */
static const char *ovc_dispatch_realms_find(const ovc_dispatch_realms *realms,
                                            const char *target,
                                            const char *id)
{
    const ovc_dispatch_realm_row *row =
        ovc_dispatch_realms_row(realms, target, id);

    return row != NULL ? row->realm : NULL;
}

static char *ovc_dispatch_cstr_copy(const char *text);

/* A copy of `rows[0..len)`, or NULL on allocation failure. */
static ovc_dispatch_realms *ovc_dispatch_realms_copy(
    const ovc_dispatch_realm_row *rows, size_t len)
{
    ovc_dispatch_realms *copy;
    size_t index;

    copy = (ovc_dispatch_realms *)calloc(1, sizeof(*copy));
    if (copy == NULL || len == 0) {
        return copy;
    }
    copy->rows = (ovc_dispatch_realm_row *)calloc(len, sizeof(*copy->rows));
    if (copy->rows == NULL) {
        free(copy);
        return NULL;
    }
    for (index = 0; index < len; ++index) {
        ovc_dispatch_realm_row *to = &copy->rows[index];

        to->id = ovc_dispatch_cstr_copy(rows[index].id);
        to->target = ovc_dispatch_cstr_copy(rows[index].target);
        to->realm = ovc_dispatch_cstr_copy(rows[index].realm);
        ++copy->len;
        if (to->id == NULL || (rows[index].target != NULL && to->target == NULL) ||
            (rows[index].realm != NULL && to->realm == NULL)) {
            ovc_dispatch_realms_destroy(copy);
            return NULL;
        }
    }
    return copy;
}

static char *ovc_dispatch_cstr_copy(const char *text)
{
    return text == NULL ? NULL : ovc_dispatch_slice_copy(text, strlen(text));
}

static bool ovc_dispatch_known_tls(uint32_t value)
{
    return value == OvStoragePlugin_TransportSecurity_Default ||
           value == OvStoragePlugin_TransportSecurity_Required ||
           value == OvStoragePlugin_TransportSecurity_Plaintext;
}

static bool ovc_dispatch_known_service_source(uint32_t value)
{
    return value == OvStoragePlugin_ServiceSource_Discovered ||
           value == OvStoragePlugin_ServiceSource_Declared;
}

/*
 * Copy the plugin-side services of `source` onto `root` and stamp the
 * host-owned fields from the connection that published the root
 * (`root->owning_target`, `root->connection_id`), whose realm is
 * `publishing_realm` (NULL when it reports none, which stamps "none"):
 *
 * - every entry takes that realm; its auth connection is the publishing
 *   connection, or none for "none";
 * - an entry whose `requested_realm` differs, or whose `tls` or `source` is
 *   not a known discriminant, is dropped with a WARN;
 * - `provider` is the root's owning target, else its layer kind.
 *
 * `root->owning_target`, `root->connection_id` and `root->layer_kind` must
 * already be set. Returns false on malformed input or allocation failure,
 * leaving whatever was copied on `root` for `ovstorage_destroy_root_info`.
 */
static bool ovc_dispatch_services_from_plugin(
    ovstorage_root_info_t *root,
    const OvStoragePlugin_RootInfo *source,
    const char *publishing_realm)
{
    const OvStoragePlugin_List_ServiceEntry *list = &source->services;
    const char *stamped =
        publishing_realm != NULL ? publishing_realm : OVC_DISPATCH_NO_AUTH_REALM;
    bool no_auth = strcmp(stamped, OVC_DISPATCH_NO_AUTH_REALM) == 0;
    const char *provider =
        root->owning_target != NULL ? root->owning_target : root->layer_kind;
    ovstorage_service_entry_t *entries;
    size_t index;

    root->services = NULL;
    root->services_len = 0;
    root->services_refreshed_at_unix_nanos =
        source->services_refreshed_at_unix_nanos;
    if (list->len == 0) {
        return true;
    }
    if (list->ptr == NULL || list->len > SIZE_MAX / sizeof(*entries)) {
        return false;
    }
    entries = (ovstorage_service_entry_t *)calloc(list->len, sizeof(*entries));
    if (entries == NULL) {
        return false;
    }
    root->services = entries;
    for (index = 0; index < list->len; ++index) {
        const OvStoragePlugin_ServiceEntry *from = &list->ptr[index];
        ovstorage_service_entry_t *to = &entries[root->services_len];
        ovc_metadata_entry *metadata = NULL;

        if (from->requested_realm.present) {
            const char *requested = NULL;
            bool differs;

            if (!ovc_dispatch_opt_str_copy(&requested,
                                           &from->requested_realm)) {
                return false;
            }
            /* A present-but-unwritten payload is absent, as the Rust
             * decoder reads it. */
            differs = requested != NULL && strcmp(requested, stamped) != 0;
            if (differs) {
                char message[512];
                const char *kind = ovc_dispatch_slice_copy(from->kind.ptr,
                                                           from->kind.len);

                (void)snprintf(message, sizeof(message),
                               "dropped a service entry whose requested realm "
                               "differs from its publishing connection's "
                               "(kind %s, requested %s, stamped %s)",
                               kind != NULL ? kind : "?", requested, stamped);
                ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_WARN,
                                  "ovstorage::services", message);
                free((void *)kind);
                free((void *)requested);
                continue;
            }
            free((void *)requested);
        }
        /* `tls` and `source` are raw discriminants a plugin may fill with
         * any value; an entry carrying one this runtime does not know is
         * dropped, as the Rust host drops it. */
        if (!ovc_dispatch_known_tls(from->tls) ||
            !ovc_dispatch_known_service_source(from->source)) {
            char message[256];
            const char *kind = ovc_dispatch_slice_copy(from->kind.ptr,
                                                       from->kind.len);

            (void)snprintf(message, sizeof(message),
                           "dropped a service entry with an unknown tls or "
                           "source discriminant (kind %s, tls %u, source %u)",
                           kind != NULL ? kind : "?", (unsigned)from->tls,
                           (unsigned)from->source);
            ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_WARN,
                              "ovstorage::services", message);
            free((void *)kind);
            continue;
        }
        to->kind = ovc_dispatch_slice_copy(from->kind.ptr, from->kind.len);
        to->endpoint =
            ovc_dispatch_slice_copy(from->endpoint.ptr, from->endpoint.len);
        to->transport =
            ovc_dispatch_slice_copy(from->transport.ptr, from->transport.len);
        to->auth_realm = ovc_dispatch_cstr_copy(stamped);
        to->provider = ovc_dispatch_cstr_copy(provider);
        /* Counted before the checks so a partial entry is freed with the
         * root. */
        root->services_len += 1;
        if (to->kind == NULL || to->endpoint == NULL ||
            to->transport == NULL || to->auth_realm == NULL ||
            to->provider == NULL) {
            return false;
        }
        if (!no_auth) {
            if ((root->owning_target != NULL &&
                 (to->auth_owning_target =
                      ovc_dispatch_cstr_copy(root->owning_target)) == NULL) ||
                (root->connection_id != NULL &&
                 (to->auth_connection_id =
                      ovc_dispatch_cstr_copy(root->connection_id)) == NULL)) {
                return false;
            }
        }
        to->tls = (ovstorage_transport_security_t)from->tls;
        to->source = (ovstorage_service_source_t)from->source;
        if (!ovc_dispatch_metadata_copy(&metadata, &to->metadata_len,
                                        &from->metadata, false)) {
            return false;
        }
        to->metadata = metadata;
    }
    if (root->services_len == 0) {
        free(entries);
        root->services = NULL;
    }
    return true;
}

/*
 * The one connection target `publisher` owns, or NULL when it owns none or
 * several (or on allocation failure). It attributes a root or a connection
 * row whose plugin named no owner (one built before the field, for example),
 * as the Rust host does for a loaded plugin (`sole_owning_target`), so both
 * hosts match a root's services to the same connection. A handle that owns
 * several targets is a composite: nothing it reports says which of them
 * published the root, so the root stays unattributed and matches its
 * connection by id alone.
 */
static char *ovc_dispatch_sole_owning_target(
    const OvStoragePlugin_LayerHandle *publisher)
{
    OvStoragePlugin_List_Str owned;
    char *target = NULL;
    size_t index;

    if (publisher == NULL || publisher->vtable == NULL ||
        publisher->vtable->owned_targets == NULL) {
        return NULL;
    }
    memset(&owned, 0, sizeof(owned));
    publisher->vtable->owned_targets(publisher->state, &owned);
    if (owned.len == 1 && owned.ptr != NULL && owned.ptr[0].ptr != NULL) {
        target = ovc_dispatch_slice_copy(owned.ptr[0].ptr, owned.ptr[0].len);
    }
    if (owned.ptr != NULL) {
        for (index = 0; index < owned.len; ++index) {
            ovc_dispatch_abi_str_clear(&owned.ptr[index]);
        }
        ovc_abi_free(owned.ptr);
    }
    return target;
}

/* `publisher` is the Layer the root came from, asked for the root's owner
 * when the plugin left it out; NULL converts the root as the plugin wrote
 * it. */
static ovstorage_root_info_t *ovc_dispatch_root_info_from_plugin(
    const OvStoragePlugin_RootInfo *source,
    const ovc_dispatch_realms *realms,
    const OvStoragePlugin_LayerHandle *publisher)
{
    ovstorage_root_info_t *root;
    ovc_metadata_entry *metadata;
    uint8_t *icon;

    if (source == NULL || source->struct_size < sizeof(*source) ||
        source->root.ptr == NULL || source->layer_kind.ptr == NULL ||
        !ovc_dispatch_root_discriminants_known(source)) {
        return NULL;
    }
    root = (ovstorage_root_info_t *)calloc(1, sizeof(*root));
    if (root == NULL) {
        return NULL;
    }
    root->root = ovc_dispatch_slice_copy(source->root.ptr, source->root.len);
    root->layer_kind = ovc_dispatch_slice_copy(source->layer_kind.ptr,
                                               source->layer_kind.len);
    if (root->root == NULL || root->layer_kind == NULL) {
        ovstorage_destroy_root_info(root);
        return NULL;
    }
    if (!ovc_dispatch_opt_str_copy(&root->display_name,
                                   &source->display_name)) {
        ovstorage_destroy_root_info(root);
        return NULL;
    }
    /* The flag follows the copy rather than `present`: a field the producer
     * never wrote is absent, and flagging it would hand the client a
     * positively-marked empty connection id — worse than the empty string
     * alone, because `has_connection_id` is what a client tests before using
     * it. */
    if (!ovc_dispatch_opt_connection_id_copy(&root->connection_id,
                                             &source->connection_id)) {
        ovstorage_destroy_root_info(root);
        return NULL;
    }
    root->has_connection_id = root->connection_id != NULL;
    root->visible = source->visible;
    /* Only bit 0 has a public field to land in: a bit a newer producer set
     * for a property this host cannot express is dropped, which is the same
     * answer an older producer's zero gives. */
    root->reads_in_place =
        (source->flags & OvStoragePlugin_RootInfo_READS_IN_PLACE) != 0;
    root->case_insensitive = source->case_insensitive;
    root->visibility = (ovstorage_address_visibility_t)source->visibility;
    root->range_read_strategy =
        (ovstorage_range_read_strategy_t)source->range_read_strategy;
    ovc_dispatch_capabilities_copy(&root->capabilities,
                                   &source->capabilities);
    /* An empty target is the case that decides the shape of the rule: an
     * unset payload here means the Layer reports no owner, while a target the
     * plugin deliberately encoded as empty is a real attribution — an empty
     * layer instance name is legal and routes — so the two must not collapse.
     * `ovc_dispatch_opt_str_copy` keeps them apart, and the host-side Rust
     * decoder applies the same discrimination to the same field in
     * `root_info_from_ffi`. */
    if (!ovc_dispatch_opt_str_copy(&root->owning_target,
                                   &source->owning_target)) {
        ovstorage_destroy_root_info(root);
        return NULL;
    }
    if (root->owning_target == NULL && root->connection_id != NULL &&
        publisher != NULL) {
        root->owning_target = ovc_dispatch_sole_owning_target(publisher);
    }
    root->source_kind = (ovstorage_route_source_kind_t)source->source.tag;
    /* `layer` carries meaning only for a Static route; it is checked and
     * copied only then, and reads as Programmatic otherwise. */
    root->source_static_layer =
        source->source.tag == OvStoragePlugin_RouteSourceTag_Static
            ? (ovstorage_config_layer_t)source->source.layer
            : OVSTORAGE_CONFIG_LAYER_PROGRAMMATIC;
    if (!ovc_dispatch_opt_connection_id_copy(&root->source_connection_id,
                                             &source->source.connection_id) ||
        !ovc_dispatch_opt_str_copy(&root->source_broker_principal,
                                   &source->source.broker_principal) ||
        !ovc_dispatch_opt_str_copy(&root->source_alias_to,
                                   &source->source.alias_to)) {
        ovstorage_destroy_root_info(root);
        return NULL;
    }
    if (source->source.alias_source.present) {
        root->source_alias_source_kind = (ovstorage_alias_source_kind_t)
            source->source.alias_source.value.tag;
        root->source_alias_source_static_layer =
            source->source.alias_source.value.tag ==
                    OvStoragePlugin_AliasSourceTag_Static
                ? (ovstorage_config_layer_t)source->source.alias_source.value.layer
                : OVSTORAGE_CONFIG_LAYER_PROGRAMMATIC;
        root->source_alias_source_runtime_persisted =
            source->source.alias_source.value.persisted;
        if (!ovc_dispatch_opt_str_copy(
                &root->source_alias_source_broker_principal,
                &source->source.alias_source.value.broker_principal)) {
            ovstorage_destroy_root_info(root);
            return NULL;
        }
    }
    if (source->alias_state.present) {
        root->has_alias_state = true;
        root->alias_state_kind =
            (ovstorage_alias_state_kind_t)source->alias_state.value.tag;
        if (!ovc_dispatch_opt_str_copy(
                &root->alias_state_chain_too_long_reason,
                &source->alias_state.value.reason)) {
            ovstorage_destroy_root_info(root);
            return NULL;
        }
    }
    metadata = NULL;
    if (!ovc_dispatch_metadata_copy(&metadata,
                                    &root->user_metadata_len,
                                    &source->user_metadata,
                                    false)) {
        ovstorage_destroy_root_info(root);
        return NULL;
    }
    root->user_metadata = metadata;
    if (source->icon.present) {
        icon = (uint8_t *)malloc(source->icon.value.len == 0
                                     ? 1
                                     : source->icon.value.len);
        root->icon = icon;
        if (icon == NULL ||
            (source->icon.value.ptr == NULL && source->icon.value.len != 0)) {
            ovstorage_destroy_root_info(root);
            return NULL;
        }
        if (source->icon.value.len != 0) {
            memcpy(icon, source->icon.value.ptr, source->icon.value.len);
        }
        root->has_icon = true;
        root->icon_len = source->icon.value.len;
    }
    /* The connection that published the root names the realm its services
     * are stamped with; without a listing (no services) none is needed. */
    if (!ovc_dispatch_services_from_plugin(
            root,
            source,
            ovc_dispatch_realms_find(realms,
                                     root->owning_target,
                                     root->connection_id))) {
        ovstorage_destroy_root_info(root);
        return NULL;
    }
    return root;
}

/* Convert a plugin-side SecretBundle into an owned, public `ovstorage_secret_bundle_t`
 * -- the direction `ovc_dispatch_secret_bundle_copy` below goes the other way. Built
 * through the same public `ovstorage_create_secret_value_*`/`ovstorage_add_secret_to_secret_bundle`
 * calls a host would use, rather than poking `internal.h`'s private layout
 * directly, so it inherits their existing secret-wipe-on-drop guarantee for
 * free instead of a second implementation of it.
 *
 * Returns NULL only on OOM or malformed input (nothing partial escapes: a
 * bundle that fails part way through is destroyed before returning) --
 * never merely because `source` has no entries. `AuthEvent` distinguishes
 * "no credentials field" (`Optional::present == false`, never reaching
 * this function) from "an explicit, present-but-empty bundle" (`present
 * == true`, `entries.len == 0`): the latter is a real request to
 * replace/clear credentials, and collapsing it to NULL here would make it
 * indistinguishable from the former at
 * `ovstorage_take_succeeded_credentials`, silently dropping
 * the clear. A key's field name uses the same lossy NUL-escaping every
 * other plugin string in this file does; the values themselves are typed
 * payloads, not strings, so nothing about them is lossy. */
/* A malformed plugin `Bytes` slice -- a NULL `ptr` paired with a nonzero
 * `len` -- would otherwise reach `ovc_secret_bytes_copy`, which silently
 * treats `(NULL, len)` as `(NULL, 0)` and drops the length: a plugin bug
 * would alter credential content rather than being rejected. */
static bool ovc_dispatch_plugin_bytes_valid(const OvStoragePlugin_Bytes *bytes)
{
    return bytes->ptr != NULL || bytes->len == 0;
}

static ovstorage_secret_bundle_t *ovc_dispatch_secret_bundle_from_plugin(
    const OvStoragePlugin_SecretBundle *source)
{
    ovstorage_secret_bundle_t *bundle;
    size_t index;

    if (source == NULL) {
        return NULL;
    }
    /* A non-NULL `entries.ptr` is only required when there is at least one
     * entry to read from it: a present-but-empty bundle legitimately pairs
     * `len == 0` with `ptr == NULL`. */
    if (source->entries.len != 0 && source->entries.ptr == NULL) {
        return NULL;
    }
    bundle = ovstorage_create_secret_bundle();
    if (bundle == NULL) {
        return NULL;
    }
    for (index = 0; index < source->entries.len; ++index) {
        OvStoragePlugin_SecretBundleEntry const *entry =
            &source->entries.ptr[index];
        char *key;
        ovstorage_secret_value_t *value;
        bool added;
        bool shape_valid;

        if (!ovc_dispatch_known_discriminant(
                "SecretValue.tag", (uint32_t)entry->value.tag,
                OvStoragePlugin_SecretValueTag_SystemIdentity)) {
            ovstorage_destroy_secret_bundle(bundle);
            return NULL;
        }
        switch (entry->value.tag) {
        case OvStoragePlugin_SecretValueTag_Bytes:
            shape_valid = ovc_dispatch_plugin_bytes_valid(
                &entry->value.bytes.bytes);
            break;
        case OvStoragePlugin_SecretValueTag_File:
            shape_valid = ovc_dispatch_plugin_bytes_valid(
                &entry->value.file.bytes);
            break;
        case OvStoragePlugin_SecretValueTag_OAuthToken:
            shape_valid = ovc_dispatch_plugin_bytes_valid(
                    &entry->value.oauth_token.token.bytes) &&
                (!entry->value.oauth_token.refresh.present ||
                 ovc_dispatch_plugin_bytes_valid(
                     &entry->value.oauth_token.refresh.value.bytes));
            break;
        case OvStoragePlugin_SecretValueTag_MtlsCertPair:
            shape_valid = ovc_dispatch_plugin_bytes_valid(
                    &entry->value.mtls_cert_pair.cert_pem.bytes) &&
                ovc_dispatch_plugin_bytes_valid(
                    &entry->value.mtls_cert_pair.key_pem.bytes);
            break;
        case OvStoragePlugin_SecretValueTag_SystemIdentity:
        default:
            shape_valid = true;
            break;
        }
        if (!shape_valid) {
            ovstorage_destroy_secret_bundle(bundle);
            return NULL;
        }
        key = ovc_dispatch_slice_copy_lossy(entry->field.ptr,
                                            entry->field.len);
        if (key == NULL) {
            ovstorage_destroy_secret_bundle(bundle);
            return NULL;
        }
        switch (entry->value.tag) {
        case OvStoragePlugin_SecretValueTag_Bytes:
            value = ovstorage_create_secret_value_from_bytes(
                (const uint8_t *)entry->value.bytes.bytes.ptr,
                entry->value.bytes.bytes.len);
            break;
        case OvStoragePlugin_SecretValueTag_File:
            value = ovstorage_create_secret_value_from_file(
                (const uint8_t *)entry->value.file.bytes.ptr,
                entry->value.file.bytes.len);
            break;
        case OvStoragePlugin_SecretValueTag_OAuthToken: {
            OvStoragePlugin_SecretValueOAuthToken const *token =
                &entry->value.oauth_token;
            const uint8_t *refresh_data = NULL;
            size_t refresh_len = 0;
            bool has_refresh = token->refresh.present;
            uint64_t expires_at_unix_nanos = 0;
            bool has_expires_at = token->expires_at_unix_ms.present;

            if (has_refresh) {
                refresh_data =
                    (const uint8_t *)token->refresh.value.bytes.ptr;
                refresh_len = token->refresh.value.bytes.len;
            }
            if (has_expires_at) {
                int64_t expires_ms = token->expires_at_unix_ms.value;
                if (expires_ms < 0 ||
                    (uint64_t)expires_ms > UINT64_MAX / UINT64_C(1000000)) {
                    has_expires_at = false;
                } else {
                    expires_at_unix_nanos =
                        (uint64_t)expires_ms * UINT64_C(1000000);
                }
            }
            value = ovstorage_create_secret_value_from_oauth_token(
                (const uint8_t *)token->token.bytes.ptr,
                token->token.bytes.len, refresh_data, refresh_len,
                has_refresh, expires_at_unix_nanos, has_expires_at);
            break;
        }
        case OvStoragePlugin_SecretValueTag_MtlsCertPair:
            value = ovstorage_create_secret_value_from_mtls_cert_pair(
                (const uint8_t *)entry->value.mtls_cert_pair.cert_pem.bytes.ptr,
                entry->value.mtls_cert_pair.cert_pem.bytes.len,
                (const uint8_t *)entry->value.mtls_cert_pair.key_pem.bytes.ptr,
                entry->value.mtls_cert_pair.key_pem.bytes.len);
            break;
        case OvStoragePlugin_SecretValueTag_SystemIdentity:
            value = ovstorage_create_secret_value_for_system_identity();
            break;
        default:
            value = NULL;
            break;
        }
        if (value == NULL) {
            free(key);
            ovstorage_destroy_secret_bundle(bundle);
            return NULL;
        }
        added = ovstorage_add_secret_to_secret_bundle(bundle, key, value);
        free(key);
        if (!added) {
            ovstorage_destroy_secret_value(value);
            ovstorage_destroy_secret_bundle(bundle);
            return NULL;
        }
    }
    return bundle;
}

static void ovc_dispatch_auth_event_clear(OvStoragePlugin_AuthEvent *event)
{
    if (event == NULL) {
        return;
    }
    switch (event->tag) {
    case OvStoragePlugin_AuthEventTag_OpenBrowser:
        ovc_dispatch_abi_str_clear(&event->open_browser.url);
        break;
    case OvStoragePlugin_AuthEventTag_DeviceCode:
        ovc_dispatch_abi_str_clear(&event->device_code.user_code);
        ovc_dispatch_abi_str_clear(&event->device_code.verification_url);
        break;
    case OvStoragePlugin_AuthEventTag_Progress:
        ovc_dispatch_abi_str_clear(&event->progress.message);
        break;
    case OvStoragePlugin_AuthEventTag_Succeeded:
        ovc_dispatch_connection_clear(&event->succeeded.connection, false);
        if (event->succeeded.credentials.present) {
            ovc_dispatch_secret_bundle_clear(
                &event->succeeded.credentials.value);
        }
        break;
    case OvStoragePlugin_AuthEventTag_Failed:
        ovc_dispatch_abi_str_clear(&event->failed.error_message);
        break;
    case OvStoragePlugin_AuthEventTag_Cancelled:
    default:
        break;
    }
    memset(event, 0, sizeof(*event));
}

static ovstorage_auth_event_t *ovc_dispatch_auth_event_from_plugin(
    const OvStoragePlugin_AuthEvent *source)
{
    ovstorage_auth_event_t *event;

    if (source == NULL) {
        return NULL;
    }
    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    if (event == NULL) {
        return NULL;
    }
    event->kind = (ovstorage_auth_event_kind_t)source->tag;
    /* Event strings convert lossily — interior NULs are ESCAPED rather
     * than dropped — so conversion fails only on OOM. */
    switch (source->tag) {
    case OvStoragePlugin_AuthEventTag_OpenBrowser:
        event->as.open_browser.url = ovc_dispatch_slice_copy_lossy(
            source->open_browser.url.ptr, source->open_browser.url.len);
        if (source->open_browser.expires_at_unix_ms >= 0 &&
            (uint64_t)source->open_browser.expires_at_unix_ms <=
                UINT64_MAX / UINT64_C(1000000)) {
            event->as.open_browser.expires_at_unix_nanos =
                (uint64_t)source->open_browser.expires_at_unix_ms *
                UINT64_C(1000000);
        }
        if (event->as.open_browser.url == NULL) {
            ovstorage_destroy_auth_event(event);
            return NULL;
        }
        break;
    case OvStoragePlugin_AuthEventTag_DeviceCode:
        event->as.device_code.user_code = ovc_dispatch_slice_copy_lossy(
            source->device_code.user_code.ptr,
            source->device_code.user_code.len);
        event->as.device_code.verification_url =
            ovc_dispatch_slice_copy_lossy(
            source->device_code.verification_url.ptr,
            source->device_code.verification_url.len);
        if (source->device_code.expires_at_unix_ms >= 0 &&
            (uint64_t)source->device_code.expires_at_unix_ms <=
                UINT64_MAX / UINT64_C(1000000)) {
            event->as.device_code.expires_at_unix_nanos =
                (uint64_t)source->device_code.expires_at_unix_ms *
                UINT64_C(1000000);
        }
        if (source->device_code.interval_ms <=
            UINT64_MAX / UINT64_C(1000000)) {
            event->as.device_code.interval_nanos =
                source->device_code.interval_ms * UINT64_C(1000000);
        }
        if (event->as.device_code.user_code == NULL ||
            event->as.device_code.verification_url == NULL) {
            ovstorage_destroy_auth_event(event);
            return NULL;
        }
        break;
    case OvStoragePlugin_AuthEventTag_Progress:
        event->as.progress.message = ovc_dispatch_slice_copy_lossy(
            source->progress.message.ptr, source->progress.message.len);
        if (event->as.progress.message == NULL) {
            ovstorage_destroy_auth_event(event);
            return NULL;
        }
        break;
    case OvStoragePlugin_AuthEventTag_Succeeded:
        /* The nested connection FILTERS interior NULs out of its string
         * fields (see ovc_dispatch_connection_from_plugin) — unlike the
         * event's own strings above, which escape them — so a Succeeded
         * event fails only on OOM or malformed ABI data. */
        event->as.succeeded.connection = ovc_dispatch_connection_from_plugin(
            &source->succeeded.connection);
        if (event->as.succeeded.connection == NULL) {
            ovstorage_destroy_auth_event(event);
            return NULL;
        }
        if (source->succeeded.credentials.present) {
            /* `ovc_dispatch_secret_bundle_from_plugin` returns NULL only
             * on OOM or malformed input when its argument is non-NULL, so
             * NULL here is unambiguous: unlike the field being absent
             * (`present == false`, which never reaches this branch), a
             * present-but-empty bundle converts to a real, non-NULL,
             * zero-entry bundle -- the explicit "clear credentials"
             * request it is. */
            event->as.succeeded.credentials =
                ovc_dispatch_secret_bundle_from_plugin(
                    &source->succeeded.credentials.value);
            if (event->as.succeeded.credentials == NULL) {
                ovstorage_destroy_auth_event(event);
                return NULL;
            }
        }
        break;
    case OvStoragePlugin_AuthEventTag_Failed:
        event->as.failed.code =
            ovc_status_from_plugin_code(source->failed.error_code);
        event->as.failed.code_name =
            ovc_plugin_error_code_name(source->failed.error_code);
        event->as.failed.message = ovc_dispatch_slice_copy_lossy(
            source->failed.error_message.ptr,
            source->failed.error_message.len);
        if (event->as.failed.message == NULL) {
            ovstorage_destroy_auth_event(event);
            return NULL;
        }
        break;
    case OvStoragePlugin_AuthEventTag_Cancelled:
        break;
    default:
        ovstorage_destroy_auth_event(event);
        return NULL;
    }
    return event;
}

/* ------------------------------------------------------------------------- */
/* Public-request to plugin-ABI marshalling. */

static void ovc_dispatch_config_value_clear(
    OvStoragePlugin_ConfigValue *value)
{
    if (value == NULL) {
        return;
    }
    if (value->tag == OvStoragePlugin_ConfigValueTag_String) {
        ovc_dispatch_abi_str_clear(&value->string_value);
    } else if (value->tag == OvStoragePlugin_ConfigValueTag_Toml) {
        ovc_dispatch_abi_str_clear(&value->toml_value);
    }
    memset(value, 0, sizeof(*value));
}

static bool ovc_dispatch_config_value_copy(
    OvStoragePlugin_ConfigValue *out,
    const ovstorage_config_value_t *source)
{
    memset(out, 0, sizeof(*out));
    if (source == NULL) {
        return false;
    }
    switch (source->kind) {
    case OVSTORAGE_CONFIG_VALUE_KIND_STRING:
        out->tag = OvStoragePlugin_ConfigValueTag_String;
        return ovc_dispatch_abi_cstring_copy(&out->string_value,
                                             source->payload.string);
    case OVSTORAGE_CONFIG_VALUE_KIND_INT:
        out->tag = OvStoragePlugin_ConfigValueTag_Int;
        out->int_value = source->payload.integer;
        return true;
    case OVSTORAGE_CONFIG_VALUE_KIND_BOOL:
        out->tag = OvStoragePlugin_ConfigValueTag_Bool;
        out->bool_value = source->payload.boolean;
        return true;
    case OVSTORAGE_CONFIG_VALUE_KIND_TOML:
        out->tag = OvStoragePlugin_ConfigValueTag_Toml;
        return ovc_dispatch_abi_cstring_copy(&out->toml_value,
                                             source->payload.string);
    default:
        return false;
    }
}

static void ovc_dispatch_config_list_clear(
    OvStoragePlugin_List_ConnectionConfigEntry *list)
{
    size_t index;

    if (list == NULL) {
        return;
    }
    if (list->ptr != NULL) {
        for (index = 0; index < list->len; ++index) {
            ovc_dispatch_abi_str_clear(&list->ptr[index].key);
            ovc_dispatch_config_value_clear(&list->ptr[index].value);
        }
    }
    ovc_abi_free(list->ptr);
    list->ptr = NULL;
    list->len = 0;
}

/* Append one reserved string entry to a list sized for it. */
static bool ovc_dispatch_config_list_push_string(
    OvStoragePlugin_List_ConnectionConfigEntry *out,
    const char *key,
    const char *value)
{
    OvStoragePlugin_ConnectionConfigEntry *entry;

    entry = &out->ptr[out->len];
    out->len += 1;
    entry->value.tag = OvStoragePlugin_ConfigValueTag_String;
    return ovc_dispatch_abi_cstring_copy(&entry->key, key) &&
           ovc_dispatch_abi_cstring_copy(&entry->value.string_value, value);
}

/* Serialize a caller's connection config with the stack's product identity
 * applied: a declared name or version replaces the reserved keys the caller
 * supplied, while an undeclared identity (both NULL) copies the caller's
 * table verbatim. A declared persistence ID fills only an absent key for
 * kinds whose schema declares it. */
static bool ovc_dispatch_config_list_copy(
    OvStoragePlugin_List_ConnectionConfigEntry *out,
    const ovstorage_connection_request_t *source,
    const char *product_name,
    const char *product_version,
    const char *persistence_id,
    bool kind_declares)
{
    size_t allocation_count;
    size_t index;
    bool declared;
    bool inject_persistence_id;

    memset(out, 0, sizeof(*out));
    declared = product_name != NULL || product_version != NULL;
    inject_persistence_id = persistence_id != NULL && kind_declares;
    if (source->config_len > SIZE_MAX / sizeof(*out->ptr) - 3) {
        return false;
    }
    allocation_count = source->config_len + (declared ? 2 : 0) +
                       (inject_persistence_id ? 1 : 0);
    if (allocation_count == 0) {
        allocation_count = 1;
    }
    out->ptr = (OvStoragePlugin_ConnectionConfigEntry *)ovc_abi_alloc(
        allocation_count * sizeof(*out->ptr));
    if (out->ptr == NULL) {
        return false;
    }
    memset(out->ptr, 0, allocation_count * sizeof(*out->ptr));
    for (index = 0; index < source->config_len; ++index) {
        if (strcmp(source->config[index].key, "persistence_id") == 0) {
            inject_persistence_id = false;
        }
        if (declared &&
            ovc_config_key_is_product_identity(
                source->config[index].key)) {
            continue;
        }
        out->len += 1;
        if (!ovc_dispatch_abi_cstring_copy(&out->ptr[out->len - 1].key,
                                           source->config[index].key) ||
            !ovc_dispatch_config_value_copy(&out->ptr[out->len - 1].value,
                                            source->config[index].value)) {
            ovc_dispatch_config_list_clear(out);
            return false;
        }
    }
    if ((inject_persistence_id &&
         !ovc_dispatch_config_list_push_string(
             out, "persistence_id", persistence_id)) ||
        (product_name != NULL &&
         !ovc_dispatch_config_list_push_string(
             out, "ovstorage_product_name", product_name)) ||
        (product_version != NULL &&
         !ovc_dispatch_config_list_push_string(
             out, "ovstorage_product_version", product_version))) {
        ovc_dispatch_config_list_clear(out);
        return false;
    }
    return true;
}

static void ovc_dispatch_secret_value_clear(
    OvStoragePlugin_SecretValue *value)
{
    if (value == NULL) {
        return;
    }
    switch (value->tag) {
    case OvStoragePlugin_SecretValueTag_Bytes:
        ovc_dispatch_abi_bytes_clear(&value->bytes.bytes, true);
        break;
    case OvStoragePlugin_SecretValueTag_OAuthToken:
        ovc_dispatch_abi_bytes_clear(&value->oauth_token.token.bytes, true);
        if (value->oauth_token.refresh.present) {
            ovc_dispatch_abi_bytes_clear(
                &value->oauth_token.refresh.value.bytes, true);
        }
        break;
    case OvStoragePlugin_SecretValueTag_File:
        ovc_dispatch_abi_bytes_clear(&value->file.bytes, true);
        break;
    case OvStoragePlugin_SecretValueTag_MtlsCertPair:
        ovc_dispatch_abi_bytes_clear(
            &value->mtls_cert_pair.cert_pem.bytes, true);
        ovc_dispatch_abi_bytes_clear(
            &value->mtls_cert_pair.key_pem.bytes, true);
        break;
    case OvStoragePlugin_SecretValueTag_SystemIdentity:
    default:
        break;
    }
    memset(value, 0, sizeof(*value));
}

static bool ovc_dispatch_secret_value_copy(
    OvStoragePlugin_SecretValue *out,
    const ovstorage_secret_value_t *source)
{
    uint64_t expires_ms;

    memset(out, 0, sizeof(*out));
    if (source == NULL) {
        return false;
    }
    switch (source->kind) {
    case OVC_SECRET_VALUE_BYTES:
        out->tag = OvStoragePlugin_SecretValueTag_Bytes;
        return ovc_dispatch_abi_bytes_copy(&out->bytes.bytes,
                                           source->payload.bytes.data,
                                           source->payload.bytes.len);
    case OVC_SECRET_VALUE_FILE:
        out->tag = OvStoragePlugin_SecretValueTag_File;
        return ovc_dispatch_abi_bytes_copy(&out->file.bytes,
                                           source->payload.bytes.data,
                                           source->payload.bytes.len);
    case OVC_SECRET_VALUE_OAUTH_TOKEN:
        out->tag = OvStoragePlugin_SecretValueTag_OAuthToken;
        if (!ovc_dispatch_abi_bytes_copy(
                &out->oauth_token.token.bytes,
                source->payload.oauth_token.token.data,
                source->payload.oauth_token.token.len)) {
            return false;
        }
        if (source->payload.oauth_token.has_refresh) {
            out->oauth_token.refresh.present = true;
            if (!ovc_dispatch_abi_bytes_copy(
                    &out->oauth_token.refresh.value.bytes,
                    source->payload.oauth_token.refresh.data,
                    source->payload.oauth_token.refresh.len)) {
                ovc_dispatch_secret_value_clear(out);
                return false;
            }
        }
        if (source->payload.oauth_token.has_expires_at) {
            expires_ms = source->payload.oauth_token.expires_at_unix_nanos /
                         UINT64_C(1000000);
            if (expires_ms > (uint64_t)INT64_MAX) {
                ovc_dispatch_secret_value_clear(out);
                return false;
            }
            out->oauth_token.expires_at_unix_ms.present = true;
            out->oauth_token.expires_at_unix_ms.value = (int64_t)expires_ms;
        }
        return true;
    case OVC_SECRET_VALUE_MTLS_CERT_PAIR:
        out->tag = OvStoragePlugin_SecretValueTag_MtlsCertPair;
        if (!ovc_dispatch_abi_bytes_copy(
                &out->mtls_cert_pair.cert_pem.bytes,
                source->payload.mtls_cert_pair.cert_pem.data,
                source->payload.mtls_cert_pair.cert_pem.len) ||
            !ovc_dispatch_abi_bytes_copy(
                &out->mtls_cert_pair.key_pem.bytes,
                source->payload.mtls_cert_pair.key_pem.data,
                source->payload.mtls_cert_pair.key_pem.len)) {
            ovc_dispatch_secret_value_clear(out);
            return false;
        }
        return true;
    case OVC_SECRET_VALUE_SYSTEM_IDENTITY:
        out->tag = OvStoragePlugin_SecretValueTag_SystemIdentity;
        return true;
    default:
        return false;
    }
}

static void ovc_dispatch_secret_bundle_clear(
    OvStoragePlugin_SecretBundle *bundle)
{
    size_t index;

    if (bundle == NULL) {
        return;
    }
    if (bundle->entries.ptr != NULL) {
        for (index = 0; index < bundle->entries.len; ++index) {
            ovc_dispatch_abi_str_clear(&bundle->entries.ptr[index].field);
            ovc_dispatch_secret_value_clear(
                &bundle->entries.ptr[index].value);
        }
    }
    ovc_abi_free(bundle->entries.ptr);
    memset(bundle, 0, sizeof(*bundle));
}

static bool ovc_dispatch_secret_bundle_copy(
    OvStoragePlugin_SecretBundle *out,
    const ovstorage_secret_bundle_t *source)
{
    size_t allocation_count;
    size_t index;

    memset(out, 0, sizeof(*out));
    allocation_count = source->len == 0 ? 1 : source->len;
    if (allocation_count > SIZE_MAX / sizeof(*out->entries.ptr)) {
        return false;
    }
    out->entries.ptr = (OvStoragePlugin_SecretBundleEntry *)ovc_abi_alloc(
        allocation_count * sizeof(*out->entries.ptr));
    if (out->entries.ptr == NULL) {
        return false;
    }
    memset(out->entries.ptr, 0, allocation_count * sizeof(*out->entries.ptr));
    for (index = 0; index < source->len; ++index) {
        out->entries.len = index + 1;
        if (!ovc_dispatch_abi_cstring_copy(
                &out->entries.ptr[index].field,
                source->entries[index].key) ||
            !ovc_dispatch_secret_value_copy(
                &out->entries.ptr[index].value,
                source->entries[index].value)) {
            ovc_dispatch_secret_bundle_clear(out);
            return false;
        }
    }
    return true;
}

static void ovc_dispatch_connection_request_clear(
    OvStoragePlugin_ConnectionRequest *request)
{
    if (request == NULL) {
        return;
    }
    ovc_dispatch_abi_str_clear(&request->backend_kind);
    ovc_dispatch_config_list_clear(&request->config);
    ovc_dispatch_secret_bundle_clear(&request->credentials);
    if (request->display_name.present) {
        ovc_dispatch_abi_str_clear(&request->display_name.value);
    }
    memset(request, 0, sizeof(*request));
}

static bool ovc_dispatch_connection_request_copy(
    OvStoragePlugin_ConnectionRequest *out,
    const ovstorage_connection_request_t *source,
    const ovstorage_layer_handle_t *handle)
{
    size_t index;
    size_t kind_len;
    bool kind_declares = false;

    memset(out, 0, sizeof(*out));
    if (source == NULL || source->backend_kind == NULL) {
        return false;
    }
    kind_len = strlen(source->backend_kind);
    for (index = 0; index < handle->factory_count; ++index) {
        const ovc_layer_factory *factory = handle->factories[index];

        if (factory != NULL && factory->kind.len == kind_len &&
            factory->kind.ptr != NULL &&
            memcmp(factory->kind.ptr, source->backend_kind, kind_len) == 0) {
            kind_declares = ovc_factory_declares_config_key(
                factory, "persistence_id");
            break;
        }
    }
    if (index == handle->factory_count) {
        for (index = 0; index < handle->connection_schema_count; ++index) {
            const ovc_connection_schema *schema = &handle->connection_schemas[index];

            if (schema->kind.len == kind_len &&
                memcmp(schema->kind.ptr, source->backend_kind, kind_len) == 0) {
                kind_declares = schema->declares_persistence_id;
                break;
            }
        }
    }
    if (!ovc_dispatch_abi_cstring_copy(&out->backend_kind,
                                       source->backend_kind) ||
        !ovc_dispatch_config_list_copy(&out->config,
                                       source,
                                       handle->product_name,
                                       handle->product_version,
                                       handle->persistence_id,
                                       kind_declares) ||
        !ovc_dispatch_secret_bundle_copy(&out->credentials,
                                         &source->credentials)) {
        ovc_dispatch_connection_request_clear(out);
        return false;
    }
    out->persist = source->persist;
    if (source->display_name != NULL) {
        out->display_name.present = true;
        if (!ovc_dispatch_abi_cstring_copy(&out->display_name.value,
                                           source->display_name)) {
            ovc_dispatch_connection_request_clear(out);
            return false;
        }
    }
    return true;
}

static bool ovc_dispatch_read_options(
    OvStoragePlugin_ReadOptions *out,
    const ovstorage_read_options_t *options)
{
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    if (options == NULL) {
        return true;
    }
    if (options->has_range) {
        out->range.present = true;
        out->range.value.start = options->range_start;
        out->range.value.end_inclusive.present = options->has_range_end;
        out->range.value.end_inclusive.value = options->range_end_inclusive;
        if (options->has_range_end &&
            options->range_end_inclusive < options->range_start) {
            return false;
        }
    }
    if (options->if_match_etag != NULL) {
        if (options->if_match_etag[0] == '\0' ||
            !ovc_dispatch_utf8_valid(options->if_match_etag) ||
            !ovc_dispatch_abi_cstring_copy(&out->if_match.value, options->if_match_etag)) {
            return false;
        }
        out->if_match.present = true;
    }
    if (options->has_max_bytes) {
        out->max_bytes.present = true;
        out->max_bytes.value = options->max_bytes;
    }
    return true;
}

/* The dispatcher copies these masks verbatim. Check each value at compile
 * time using a typedef so the assertions also work in C99. */
#define OVC_ASSERT_INFO_FIELD(public_mask, field) \
    typedef char ovc_info_field_check_##field[ \
        (public_mask == OvStoragePlugin_InfoFields_##field##_BITS) ? 1 : -1]
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_SIZE, SIZE);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_MTIME, MTIME);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_ETAG, ETAG);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_VERSION, VERSION);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_CONTENT_TYPE, CONTENT_TYPE);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_PERMISSIONS, PERMISSIONS);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_USER_METADATA, USER_METADATA);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_SYSTEM_METADATA, SYSTEM_METADATA);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_CHECKSUMS, CHECKSUMS);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELD_MODIFIED_BY, MODIFIED_BY);
OVC_ASSERT_INFO_FIELD(OVSTORAGE_INFO_FIELDS_ALL, ALL);
#undef OVC_ASSERT_INFO_FIELD

static bool ovc_dispatch_stat_options(
    OvStoragePlugin_StatOptions *out,
    const ovstorage_stat_options_t *options)
{
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    if (options == NULL) {
        return true;
    }
    out->fields = options->fields;
    out->versioned_address = options->versioned_address;
    return true;
}

/* Marshal a no_overwrite/if_match_etag precondition pair -- the shape every
 * app-facing options struct with a destination precondition spells the same
 * way (`ovstorage_write_options_t`, `ovstorage_copy_options_t`) -- into a plugin
 * `IfDestExistsV1` tagged union. `*out` must already be zeroed; only the
 * `tag` and, when it becomes `MatchEtag`, `match_etag.etag` are written.
 *
 * `*out_reason` is written only on failure, and names the option that is
 * wrong rather than leaving the caller with the entry point's catch-all
 * "arguments are invalid" — an if-match etag is usually computed from a
 * prior stat, so a caller who gets it wrong needs to be told which of the
 * two preconditions the host refused. */
static bool ovc_dispatch_if_dest_from_precondition(
    OvStoragePlugin_IfDestExistsV1 *out,
    bool no_overwrite,
    const char *if_match_etag,
    const char **out_reason)
{
    out->tag = OvStoragePlugin_IfDestExistsTag_Overwrite;
    if (no_overwrite && if_match_etag != NULL) {
        *out_reason =
            "set both no_overwrite and if_match_etag; a destination "
            "precondition is one or the other";
        return false;
    }
    if (no_overwrite) {
        out->tag = OvStoragePlugin_IfDestExistsTag_Fail;
        return true;
    }
    if (if_match_etag != NULL) {
        if (if_match_etag[0] == '\0') {
            *out_reason =
                "carries an empty if_match_etag; pass NULL for no "
                "precondition";
            return false;
        }
        if (!ovc_dispatch_utf8_valid(if_match_etag)) {
            *out_reason = "carries a non-UTF-8 if_match_etag";
            return false;
        }
        if (!ovc_dispatch_abi_cstring_copy(&out->match_etag.etag,
                                           if_match_etag)) {
            *out_reason = "could not allocate the if_match_etag precondition";
            return false;
        }
        out->tag = OvStoragePlugin_IfDestExistsTag_MatchEtag;
    }
    return true;
}

/* Release what `ovc_dispatch_if_dest_from_precondition` allocated, for the
 * paths that abandon the request before it becomes a task (a task's own
 * teardown covers it). Safe on a zeroed struct: the zero tag is
 * `Overwrite`, which owns nothing. */
static void ovc_dispatch_if_dest_clear(OvStoragePlugin_IfDestExistsV1 *if_dest)
{
    if (if_dest->tag == OvStoragePlugin_IfDestExistsTag_MatchEtag) {
        ovc_dispatch_abi_str_clear(&if_dest->match_etag.etag);
        if_dest->tag = OvStoragePlugin_IfDestExistsTag_Overwrite;
    }
}

/* Marshal caller write options into the plugin request. See
 * `ovc_dispatch_if_dest_from_precondition` for the precondition half. */
static bool ovc_dispatch_write_options(
    OvStoragePlugin_WriteOptions *out,
    const ovstorage_write_options_t *options,
    const char **out_reason)
{
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->if_dest.tag = OvStoragePlugin_IfDestExistsTag_Overwrite;
    if (options == NULL) {
        return true;
    }
    if (!ovc_dispatch_if_dest_from_precondition(
            &out->if_dest, options->no_overwrite, options->if_match_etag,
            out_reason)) {
        return false;
    }
    out->size_hint.present = options->has_size_hint;
    out->size_hint.value = options->size_hint;
    if (options->checkpoint_message != NULL) {
        if (!ovc_dispatch_utf8_valid(options->checkpoint_message)) {
            *out_reason = "carries a non-UTF-8 checkpoint_message";
            return false;
        }
        if (!ovc_dispatch_abi_cstring_copy(&out->message.value,
                                           options->checkpoint_message)) {
            *out_reason = "could not allocate the checkpoint_message";
            return false;
        }
        out->message.present = true;
    }
    return true;
}

/* Release what `ovc_dispatch_write_options` allocated, for the paths that
 * abandon the request before it becomes a task (a task's own teardown
 * covers it). Safe on a zeroed struct: the zero tag is `Overwrite`. */
static void ovc_dispatch_write_options_clear(
    OvStoragePlugin_WriteOptions *options)
{
    ovc_dispatch_if_dest_clear(&options->if_dest);
    if (options->message.present) {
        ovc_dispatch_abi_str_clear(&options->message.value);
        options->message.present = false;
    }
}

static void ovc_dispatch_list_options(
    OvStoragePlugin_ListOptions *out,
    const ovstorage_list_options_t *options)
{
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    if (options == NULL) {
        return;
    }
    out->recursive = options->recursive;
    out->fields = options->fields;
    out->versioned_address = options->versioned_address;
}

static void ovc_dispatch_list_versions_options(
    OvStoragePlugin_ListVersionsOptions *out)
{
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
}

/* ------------------------------------------------------------------------- */
/* Async completion conversion. */

static void ovc_dispatch_access_clear(
    OvStoragePlugin_AccessDecision *decision)
{
    if (decision == NULL) {
        return;
    }
    if (decision->reason.present) {
        ovc_dispatch_abi_str_clear(&decision->reason.value);
    }
    ovc_abi_free(decision);
}

static bool ovc_dispatch_access_from_plugin(
    ovstorage_access_decision_t *out,
    const OvStoragePlugin_AccessDecision *source)
{
    const char *reason;

    memset(out, 0, sizeof(*out));
    if (source == NULL) {
        return false;
    }
    out->allowed = source->allowed;
    out->denied_ops.read = source->denied_ops.read;
    out->denied_ops.write = source->denied_ops.write;
    out->denied_ops.delete_ = source->denied_ops.delete_;
    out->denied_ops.update_metadata = source->denied_ops.update_metadata;
    /* The public field is `char *` because the client frees it in place;
     * the helper writes through `const char **`. */
    if (!ovc_dispatch_opt_str_copy(&reason, &source->reason)) {
        return false;
    }
    out->reason = (char *)reason;
    return true;
}

/* Release a delegate's optional eviction lease: a non-NULL
 * drop_fn is driven exactly once with the opaque state, releasing the
 * producer-side pin.  NULL-safe on both fields; zeroed after the call so
 * a re-tagged delegate (see local_delegate_to_stream) cannot double-drop. */
static void ovc_dispatch_lease_drop(OvStoragePlugin_LeaseHandle *lease)
{
    if (lease != NULL && lease->drop_fn != NULL) {
        lease->drop_fn(lease->state);
        lease->state = NULL;
        lease->drop_fn = NULL;
    }
}

static void ovc_dispatch_local_delegate_clear(
    OvStoragePlugin_LocalDelegate *delegate)
{
    if (delegate == NULL) {
        return;
    }
    ovc_dispatch_abi_str_clear(&delegate->path);
    ovc_dispatch_object_info_clear(&delegate->info, false);
    ovc_dispatch_lease_drop(&delegate->lease);
    ovc_abi_free(delegate);
}

static ovstorage_local_delegate_t *ovc_dispatch_local_delegate_from_plugin(
    OvStoragePlugin_LocalDelegate *source)
{
    ovstorage_local_delegate_t *delegate;

    if (source == NULL) {
        return NULL;
    }
    delegate = (ovstorage_local_delegate_t *)calloc(1, sizeof(*delegate));
    if (delegate == NULL) {
        return NULL;
    }
    delegate->path = ovc_dispatch_slice_copy(source->path.ptr,
                                             source->path.len);
    delegate->info = ovc_dispatch_info_from_object(&source->info);
    if (delegate->path == NULL || delegate->info == NULL) {
        ovstorage_destroy_local_delegate(delegate);
        return NULL;
    }
    delegate->release = source->lease.drop_fn;
    delegate->release_context = source->lease.state;
    source->lease.drop_fn = NULL;
    source->lease.state = NULL;
    return delegate;
}

static void ovc_dispatch_fire_callback_error(
    ovc_dispatch_operation_kind kind,
    ovc_dispatch_callback callback,
    void *user_data,
    ovstorage_error_t *error)
{
    ovstorage_bytes_t empty_bytes;
    ovstorage_access_decision_t empty_decision;

    memset(&empty_bytes, 0, sizeof(empty_bytes));
    memset(&empty_decision, 0, sizeof(empty_decision));
    switch (kind) {
    case OVC_DISPATCH_INFO_OBJECT:
    case OVC_DISPATCH_INFO_WRITE:
    case OVC_DISPATCH_INFO_WRITE_STEP:
    case OVC_DISPATCH_INFO_BACKEND_ITEM:
        callback.info(error->code, NULL, error, user_data);
        break;
    case OVC_DISPATCH_READ_BYTES:
        callback.read_bytes(error->code,
                            empty_bytes,
                            NULL,
                            error,
                            user_data);
        break;
    case OVC_DISPATCH_READ_STREAM:
        callback.read_stream(empty_bytes, error, true, user_data);
        break;
    case OVC_DISPATCH_READ_INTO:
        callback.read_into(error->code, 0, NULL, error, user_data);
        break;
    case OVC_DISPATCH_LOCAL_DELEGATE:
        callback.local_delegate(error->code, NULL, error, user_data);
        break;
    case OVC_DISPATCH_STATUS:
        callback.status(error->code, error, user_data);
        break;
    case OVC_DISPATCH_LIST_STREAM:
        callback.list_entries(NULL, error, true, user_data);
        break;
    case OVC_DISPATCH_ACCESS:
        callback.access(error->code, empty_decision, error, user_data);
        break;
    case OVC_DISPATCH_CONNECTION:
        callback.connection(error->code, NULL, error, user_data);
        break;
    case OVC_DISPATCH_AUTH_STREAM:
        callback.auth(NULL, error, true, user_data);
        break;
    case OVC_DISPATCH_ROOT_LIST:
        callback.root_list(error->code, NULL, error, user_data);
        break;
    case OVC_DISPATCH_ROOT_INFO:
        callback.root_info(error->code, NULL, error, user_data);
        break;
    case OVC_DISPATCH_CONNECTION_LIST:
        callback.connection_list(error->code, NULL, error, user_data);
        break;
    case OVC_DISPATCH_CONNECTION_WATCH:
        callback.connection_watch(NULL, error, true, user_data);
        break;
    case OVC_DISPATCH_WATCH_STREAM:
        callback.watch(NULL, error, true, user_data);
        break;
    case OVC_DISPATCH_WRITE_REDIRECT_BATCH:
        callback.write_redirect(error->code, NULL, error, user_data);
        break;
    case OVC_DISPATCH_WRITE_STEP:
        callback.write_step(error->code, NULL, NULL, error, user_data);
        break;
    default:
        break;
    }
}

static void ovc_dispatch_fire_inline_error(
    ovc_dispatch_operation_kind kind,
    ovc_dispatch_callback callback,
    void *user_data,
    ovstorage_status_t status,
    const char *message)
{
    ovstorage_error_t error;

    error = ovc_dispatch_public_error(status, message);
    ovc_dispatch_fire_callback_error(kind, callback, user_data, &error);
    ovc_dispatch_error_done(&error);
}

static ovc_dispatch_operation *ovc_dispatch_operation_create(
    ovstorage_layer_handle_t *handle,
    ovc_dispatch_operation_kind kind,
    ovc_dispatch_callback callback,
    void *user_data,
    const char *address)
{
    ovc_dispatch_operation *operation;

    if (!ovc_dispatch_operation_enter(handle)) {
        return NULL;
    }
    operation = (ovc_dispatch_operation *)calloc(1, sizeof(*operation));
    if (operation == NULL) {
        ovc_dispatch_operation_leave(handle);
        return NULL;
    }
    operation->handle = handle;
    operation->kind = kind;
    operation->callback = callback;
    operation->user_data = user_data;
    if (address != NULL) {
        operation->address = ovc_dispatch_cstring_copy(address);
        if (operation->address == NULL) {
            ovc_dispatch_operation_leave(handle);
            free(operation);
            return NULL;
        }
    }
    return operation;
}

static void ovc_dispatch_operation_free(ovc_dispatch_operation *operation)
{
    if (operation == NULL) {
        return;
    }
    ovc_stream_cancel_scope_destroy(operation->stream_scope);
    ovc_dispatch_realms_destroy(operation->realms);
    ovc_dispatch_cancel_drop(&operation->connection_watch_parent);
    ovc_dispatch_retained_clear(operation);
    ovstorage_destroy_connection_list(operation->initial_connection_snapshot);
    ovc_dispatch_error_done(&operation->initial_connection_error);
    free(operation->connection_watch_pump_link);
    free(operation->collected_bytes);
    free(operation->auth_failed_message);
    ovstorage_destroy_info(operation->collected_info);
    free(operation->address);
    free(operation);
}

static void ovc_dispatch_operation_fail(
    ovc_dispatch_operation *operation,
    OvStoragePlugin_Error *plugin_error,
    bool free_plugin_error,
    const char *fallback)
{
    ovstorage_error_t error;
    ovstorage_layer_handle_t *handle;

    handle = operation->handle;
    if (plugin_error != NULL) {
        error = ovc_dispatch_error_from_plugin(plugin_error,
                                               free_plugin_error);
    } else {
        error = ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL,
                                         fallback);
    }
    if (operation->watch_cell != NULL) {
        ovc_dispatch_watch_open_failed(operation->watch_cell, error);
        return;
    }
    if (operation->kind == OVC_DISPATCH_CONNECTION_WATCH) {
        if (operation->pump != NULL) {
            operation->initial_connection_error = error;
            operation->initial_connection_failed = true;
            ovc_dispatch_connection_watch_publish(operation);
            return;
        }
        ovc_dispatch_connection_watch_finish(operation, &error);
    } else {
        ovc_dispatch_fire_callback_error(operation->kind,
                                         operation->callback,
                                         operation->user_data,
                                         &error);
    }
    ovc_dispatch_error_done(&error);
    ovc_dispatch_operation_leave(handle);
    ovc_dispatch_operation_free(operation);
}

static void ovc_dispatch_operation_fail_status(
    ovc_dispatch_operation *operation,
    ovstorage_status_t status,
    const char *message)
{
    ovstorage_error_t error;
    ovstorage_layer_handle_t *handle;

    handle = operation->handle;
    error = ovc_dispatch_public_error(status, message);
    if (operation->watch_cell != NULL) {
        ovc_dispatch_watch_open_failed(operation->watch_cell, error);
        return;
    }
    if (operation->kind == OVC_DISPATCH_CONNECTION_WATCH) {
        if (operation->pump != NULL) {
            operation->initial_connection_error = error;
            operation->initial_connection_failed = true;
            ovc_dispatch_connection_watch_publish(operation);
            return;
        }
        ovc_dispatch_connection_watch_finish(operation, &error);
    } else {
        ovc_dispatch_fire_callback_error(operation->kind,
                                         operation->callback,
                                         operation->user_data,
                                         &error);
    }
    ovc_dispatch_error_done(&error);
    ovc_dispatch_operation_leave(handle);
    ovc_dispatch_operation_free(operation);
}

/* Identity of a just-opened local delegate file, re-checked once the stream
 * reaches EOF (see `ovc_dispatch_local_file_next`) and against
 * `materialize`'s own, earlier stat (see
 * `ovc_dispatch_local_file_identity_matches_info`) right after opening.
 * The EOF re-check deliberately does not compare bytes actually read
 * against `materialize`'s size: that size is not always a byte count
 * (e.g. a procfs-style regular file reporting `st_size == 0` while
 * streaming real content), so comparing bytes read against it produces
 * false `ObjectModified` failures on such files. Comparing this struct's
 * own open-time fstat against a second fstat of the *same* open handle at
 * EOF instead catches a concurrent truncation or rewrite (same or
 * different length) without depending on `st_size` meaning "how many bytes
 * this stream will yield" for every filesystem. */
typedef struct ovc_dispatch_local_file_identity {
    bool valid;
    uint64_t size;
    int64_t mtime_seconds;
    long mtime_nanoseconds;
} ovc_dispatch_local_file_identity;

typedef struct ovc_dispatch_local_file_stream {
    ovstorage_layer_handle_t *handle;
    FILE *file;
    ovc_dispatch_local_file_identity opened_identity;
    /* Set for ovstorage_read_into: each step freads into dst at dst_filled
     * and yields a chunk that points there. Once dst_cap bytes are read, one
     * more byte lands in `probe`, so a longer file is reported as a one-byte
     * chunk past the cap rather than ending as a truncated success. */
    uint8_t *dst;
    size_t dst_cap;
    size_t dst_filled;
    uint8_t probe;
    /* The delegate's lease, held until the read ends (EOF or error) so a
     * pinned file stays pinned while it is read, then released by
     * ovc_dispatch_local_file_finish, or by the drop when the read is
     * abandoned first. */
    OvStoragePlugin_LeaseHandle lease;
} ovc_dispatch_local_file_stream;

#if defined(_WIN32)
/* `_fstat64`'s `st_mtime` is a `time_t` -- whole seconds only -- while
 * `materialize`'s own Windows stat (`ovc_file_win32_filetime_nanos` in
 * file_backend.c) reads the file's FILETIME directly, which carries
 * 100ns resolution. Comparing a second-truncated mtime against that
 * sub-second value mismatches on nearly every file, not just a raced
 * one, so this reads the same handle's FILETIME to match materialize's
 * precision instead of going through `_fstat64`. */
static int64_t ovc_dispatch_win32_filetime_nanos(FILETIME value)
{
    ULARGE_INTEGER ticks;
    const uint64_t unix_epoch_ticks = UINT64_C(116444736000000000);
    uint64_t unix_ticks;

    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    if (ticks.QuadPart < unix_epoch_ticks) {
        return 0;
    }
    unix_ticks = ticks.QuadPart - unix_epoch_ticks;
    if (unix_ticks > (uint64_t)INT64_MAX / UINT64_C(100)) {
        return INT64_MAX;
    }
    return (int64_t)(unix_ticks * UINT64_C(100));
}
#endif

static ovc_dispatch_local_file_identity ovc_dispatch_local_file_identity_get(
    FILE *file)
{
    ovc_dispatch_local_file_identity identity;

    memset(&identity, 0, sizeof(identity));
#if defined(_WIN32)
    {
        struct _stat64 st;
        HANDLE handle;
        FILETIME creation_time;
        FILETIME access_time;
        FILETIME write_time;
        int64_t nanos;

        if (_fstat64(_fileno(file), &st) != 0) {
            return identity;
        }
        identity.valid = true;
        identity.size = (uint64_t)st.st_size;
        identity.mtime_seconds = (int64_t)st.st_mtime;
        identity.mtime_nanoseconds = 0;

        handle = (HANDLE)_get_osfhandle(_fileno(file));
        if (handle != INVALID_HANDLE_VALUE &&
            GetFileTime(handle, &creation_time, &access_time, &write_time)) {
            nanos = ovc_dispatch_win32_filetime_nanos(write_time);
            identity.mtime_seconds = nanos / INT64_C(1000000000);
            identity.mtime_nanoseconds = (long)(nanos % INT64_C(1000000000));
        }
    }
#else
    {
        struct stat st;

        if (fstat(fileno(file), &st) != 0) {
            return identity;
        }
        identity.valid = true;
        identity.size = (uint64_t)st.st_size;
#if defined(__APPLE__)
        identity.mtime_seconds = (int64_t)st.st_mtimespec.tv_sec;
        identity.mtime_nanoseconds = st.st_mtimespec.tv_nsec;
#else
        identity.mtime_seconds = (int64_t)st.st_mtim.tv_sec;
        identity.mtime_nanoseconds = st.st_mtim.tv_nsec;
#endif
    }
#endif
    return identity;
}

static bool ovc_dispatch_local_file_identity_equal(
    const ovc_dispatch_local_file_identity *left,
    const ovc_dispatch_local_file_identity *right)
{
    return left->valid && right->valid && left->size == right->size &&
           left->mtime_seconds == right->mtime_seconds &&
           left->mtime_nanoseconds == right->mtime_nanoseconds;
}

/* `materialize`'s own stat, recorded in `ObjectInfo` before this file is
 * opened, catches a replace-or-truncate race that the open-to-EOF check in
 * `ovc_dispatch_local_file_next` cannot see: that check only compares two
 * fstats of the *same* open handle, so a replacement already in place by
 * the time this `fopen` runs is invisible to it -- both fstats describe
 * the replacement and agree with each other. Comparing the freshly opened
 * handle's identity against the materialize-time identity closes that gap.
 * A field the delegate never populated (e.g. a pseudo-file backend that
 * leaves `size` absent, since `st_size` is not a byte count there) is
 * skipped rather than treated as a mismatch.
 *
 * `pinned` says the producing layer attached a lease. A pinned delegate's
 * file is a copy ovstorage never modifies while the lease is held, and its
 * info describes the object the copy holds: its modification time is the
 * object's, not the copy's, so only the size is compared. An unpinned
 * delegate's file is the live source its info was taken from, so its
 * modification time is compared as well. */
static bool ovc_dispatch_local_file_identity_matches_info(
    const ovc_dispatch_local_file_identity *identity,
    const OvStoragePlugin_ObjectInfo *info,
    bool pinned)
{
    if (!identity->valid) {
        return true;
    }
    if (info->size.present && info->size.value != identity->size) {
        return false;
    }
    if (!pinned && info->mtime_unix_ms.present) {
        int64_t identity_mtime_ms;

        identity_mtime_ms = identity->mtime_seconds * INT64_C(1000) +
                            identity->mtime_nanoseconds / 1000000;
        if (info->mtime_unix_ms.value != identity_mtime_ms) {
            return false;
        }
    }
    return true;
}

static OvStoragePlugin_ErrorCode ovc_dispatch_native_error_code(
    int native_error)
{
    switch (native_error) {
#ifdef ENOENT
    case ENOENT:
        return OvStoragePlugin_ErrorCode_NotFound;
#endif
#ifdef EACCES
    case EACCES:
        return OvStoragePlugin_ErrorCode_PermissionDenied;
#endif
#if defined(EPERM) && (!defined(EACCES) || EPERM != EACCES)
    case EPERM:
        return OvStoragePlugin_ErrorCode_PermissionDenied;
#endif
    default:
        return OvStoragePlugin_ErrorCode_Transient;
    }
}

/*
 * These errors take the plugin-ABI Error shape and are reclaimed by
 * ovc_dispatch_plugin_error_clear, so they are minted on the ABI allocator
 * even though the host produces them.
 */
static void ovc_dispatch_plugin_error_init(
    OvStoragePlugin_Error *error,
    OvStoragePlugin_ErrorCode code,
    const char *message)
{
    size_t length;

    memset(error, 0, sizeof(*error));
    error->code = code;
    if (message == NULL) {
        message = "local delegate I/O failed";
    }
    length = strlen(message);
    error->message_ptr = (char *)ovc_abi_copy_bytes(message, length);
    if (error->message_ptr == NULL) {
        error->code = OvStoragePlugin_ErrorCode_Internal;
        return;
    }
    error->message_len = length;
}

static OvStoragePlugin_Error *ovc_dispatch_plugin_error_create(
    OvStoragePlugin_ErrorCode code,
    const char *message)
{
    OvStoragePlugin_Error *error;

    error = (OvStoragePlugin_Error *)ovc_abi_alloc(sizeof(*error));
    if (error != NULL) {
        ovc_dispatch_plugin_error_init(error, code, message);
    }
    return error;
}

static OvStoragePlugin_ErrorCode ovc_dispatch_plugin_code_from_status(
    ovstorage_status_t status)
{
    switch (status) {
    case OVSTORAGE_STATUS_NOT_FOUND:
        return OvStoragePlugin_ErrorCode_NotFound;
    case OVSTORAGE_STATUS_ALREADY_EXISTS:
        return OvStoragePlugin_ErrorCode_AlreadyExists;
    case OVSTORAGE_STATUS_PERMISSION_DENIED:
        return OvStoragePlugin_ErrorCode_PermissionDenied;
    case OVSTORAGE_STATUS_PRECONDITION_FAILED:
        return OvStoragePlugin_ErrorCode_PreconditionFailed;
    case OVSTORAGE_STATUS_CONFLICT:
        return OvStoragePlugin_ErrorCode_Conflict;
    case OVSTORAGE_STATUS_DIRECTORY_NOT_EMPTY:
        return OvStoragePlugin_ErrorCode_DirectoryNotEmpty;
    case OVSTORAGE_STATUS_UNSUPPORTED:
        return OvStoragePlugin_ErrorCode_Unsupported;
    case OVSTORAGE_STATUS_INVALID_ARGUMENT:
        return OvStoragePlugin_ErrorCode_InvalidArgument;
    case OVSTORAGE_STATUS_INCOMPATIBLE_TYPE:
        return OvStoragePlugin_ErrorCode_IncompatibleType;
    case OVSTORAGE_STATUS_CANCELLED:
        return OvStoragePlugin_ErrorCode_Cancelled;
    case OVSTORAGE_STATUS_TRANSIENT:
        return OvStoragePlugin_ErrorCode_Transient;
    case OVSTORAGE_STATUS_RESOURCE_EXHAUSTED:
        return OvStoragePlugin_ErrorCode_ResourceExhausted;
    /* Without this arm a write-stream producer reporting a half-completed
     * operation falls to the default and is re-coded Internal, losing the one
     * distinction the code exists to make. */
    case OVSTORAGE_STATUS_PARTIAL_COMPLETION:
        return OvStoragePlugin_ErrorCode_PartialCompletion;
    case OVSTORAGE_STATUS_READ_CAP_EXCEEDED:
        return OvStoragePlugin_ErrorCode_ReadCapExceeded;
    case OVSTORAGE_STATUS_OBJECT_MODIFIED:
        return OvStoragePlugin_ErrorCode_ObjectModified;
    case OVSTORAGE_STATUS_NO_ROUTE:
        return OvStoragePlugin_ErrorCode_NoRoute;
    case OVSTORAGE_STATUS_OK:
    case OVSTORAGE_STATUS_INTERNAL:
    default:
        return OvStoragePlugin_ErrorCode_Internal;
    }
}

static uint32_t ovc_dispatch_write_stream_next(
    void *opaque,
    OvStoragePlugin_Bytes *out_chunk,
    OvStoragePlugin_Error *out_error)
{
    ovc_dispatch_write_stream *stream;
    ovstorage_bytes_t chunk;
    ovstorage_status_t status;
    const char *message;
    ovstorage_write_stream_step_t step;

    stream = (ovc_dispatch_write_stream *)opaque;
    memset(out_chunk, 0, sizeof(*out_chunk));
    memset(out_error, 0, sizeof(*out_error));
    memset(&chunk, 0, sizeof(chunk));
    status = OVSTORAGE_STATUS_INTERNAL;
    message = NULL;
    ovc_runtime_thread_enter();
    step = stream->source.next(stream->source.state,
                               &chunk,
                               &status,
                               &message);
    ovc_runtime_thread_leave();
    if (step == OVSTORAGE_WRITE_STREAM_STEP_CHUNK) {
        if (chunk.data == NULL && chunk.len != 0) {
            ovstorage_destroy_bytes(&chunk);
            ovc_dispatch_plugin_error_init(
                out_error,
                OvStoragePlugin_ErrorCode_InvalidArgument,
                "write stream returned an invalid chunk");
            return OvStoragePlugin_StreamStep_Failed;
        }
        if (!ovc_dispatch_abi_bytes_copy(out_chunk,
                                         chunk.data,
                                         chunk.len)) {
            ovstorage_destroy_bytes(&chunk);
            ovc_dispatch_plugin_error_init(
                out_error,
                OvStoragePlugin_ErrorCode_ResourceExhausted,
                "could not copy a write stream chunk");
            return OvStoragePlugin_StreamStep_Failed;
        }
        ovstorage_destroy_bytes(&chunk);
        return OvStoragePlugin_StreamStep_Yielded;
    }
    ovstorage_destroy_bytes(&chunk);
    if (step == OVSTORAGE_WRITE_STREAM_STEP_END) {
        return OvStoragePlugin_StreamStep_Ended;
    }
    ovc_dispatch_plugin_error_init(
        out_error,
        ovc_dispatch_plugin_code_from_status(status),
        message == NULL ? "write stream producer failed" : message);
    return OvStoragePlugin_StreamStep_Failed;
}

static void ovc_dispatch_write_stream_drop(void *opaque)
{
    ovc_dispatch_write_stream *stream;

    stream = (ovc_dispatch_write_stream *)opaque;
    if (stream == NULL) {
        return;
    }
    ovc_runtime_thread_enter();
    stream->source.drop(stream->source.state);
    ovc_runtime_thread_leave();
    free(stream);
}

static FILE *ovc_dispatch_open_local_delegate(const char *path)
{
    if (path == NULL) {
        errno = EINVAL;
        return NULL;
    }
    return ovc_file_open_read_stream(path);
}

/* The step after a local delegate read returns no bytes: Ended at EOF once the
 * file's identity is unchanged, Failed otherwise. */
static uint32_t ovc_dispatch_local_file_finish(
    ovc_dispatch_local_file_stream *stream,
    OvStoragePlugin_Error *out_error)
{
    uint32_t step;
    int native_error;

    /* The read failed or ended; classify it before the lease goes, since a
     * producer's release (an index transaction, an unlink) may set errno,
     * and the EOF identity re-check below is still part of the read. */
    native_error = errno == 0 ? EIO : errno;
    step = OvStoragePlugin_StreamStep_Ended;
    if (feof(stream->file)) {
        /* Ask #5: a whole-object read has no identity re-check on this
         * path (that exists only for the buffered/ranged read below) --
         * re-fstat`ing the same open handle at EOF and comparing against
         * the identity captured when it was opened is what stands in for
         * one. A file truncated or rewritten (same or different length)
         * between open and this read completing yields short or mixed
         * content with no other signal; failing here turns that into a
         * reported error instead of a silent, wrong `Ok`. */
        if (stream->opened_identity.valid) {
            ovc_dispatch_local_file_identity eof_identity;

            eof_identity = ovc_dispatch_local_file_identity_get(stream->file);
            if (eof_identity.valid &&
                !ovc_dispatch_local_file_identity_equal(
                    &stream->opened_identity, &eof_identity)) {
                ovc_dispatch_plugin_error_init(
                    out_error,
                    OvStoragePlugin_ErrorCode_ObjectModified,
                    "local delegate file identity changed during the "
                    "read; the file was truncated or rewritten during "
                    "the read");
                step = OvStoragePlugin_StreamStep_Failed;
            }
        }
    } else {
        ovc_dispatch_plugin_error_init(
            out_error,
            ovc_dispatch_native_error_code(native_error),
            "could not read a local delegate file");
        step = OvStoragePlugin_StreamStep_Failed;
    }
    /* The read is over either way; the file needs no pin past this step. */
    ovc_dispatch_lease_drop(&stream->lease);
    return step;
}

static uint32_t ovc_dispatch_local_file_next(
    void *opaque,
    OvStoragePlugin_Bytes *out_chunk,
    OvStoragePlugin_Error *out_error)
{
    enum { OVC_DISPATCH_LOCAL_FILE_CHUNK_SIZE = 64 * 1024 };
    ovc_dispatch_local_file_stream *stream;
    uint8_t *bytes;
    size_t count;

    stream = (ovc_dispatch_local_file_stream *)opaque;
    /* Chunks are reclaimed by the pump's ABI bytes clear. */
    OVC_DISPATCH_COUNT_PAYLOAD_BUFFER(stream->handle);
    bytes = (uint8_t *)ovc_abi_alloc(OVC_DISPATCH_LOCAL_FILE_CHUNK_SIZE);
    if (bytes == NULL) {
        ovc_dispatch_plugin_error_init(
            out_error,
            OvStoragePlugin_ErrorCode_ResourceExhausted,
            "could not allocate a local delegate read chunk");
        return OvStoragePlugin_StreamStep_Failed;
    }
    errno = 0;
    count = fread(bytes,
                  1,
                  OVC_DISPATCH_LOCAL_FILE_CHUNK_SIZE,
                  stream->file);
    if (count != 0) {
        out_chunk->ptr = bytes;
        out_chunk->len = count;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    ovc_abi_free(bytes);
    return ovc_dispatch_local_file_finish(stream, out_error);
}

/* ovstorage_read_into's local delegate step: fread straight into the caller's
 * buffer. A step reads at most OVC_DISPATCH_LOCAL_FILE_INTO_STEP bytes so the
 * pump observes cancellation between steps of a large file. The yielded chunk
 * borrows dst (or `probe`); the read-into item callback never frees it. */
static uint32_t ovc_dispatch_local_file_next_into(
    void *opaque,
    OvStoragePlugin_Bytes *out_chunk,
    OvStoragePlugin_Error *out_error)
{
    enum { OVC_DISPATCH_LOCAL_FILE_INTO_STEP = 8 * 1024 * 1024 };
    ovc_dispatch_local_file_stream *stream;
    uint8_t *target;
    size_t want;
    size_t count;

    stream = (ovc_dispatch_local_file_stream *)opaque;
    want = stream->dst_cap - stream->dst_filled;
    if (want == 0) {
        target = &stream->probe;
        want = 1;
    } else {
        target = stream->dst + stream->dst_filled;
        if (want > OVC_DISPATCH_LOCAL_FILE_INTO_STEP) {
            want = OVC_DISPATCH_LOCAL_FILE_INTO_STEP;
        }
    }
    errno = 0;
    count = fread(target, 1, want, stream->file);
    if (count != 0) {
        if (target != &stream->probe) {
            stream->dst_filled += count;
        }
        out_chunk->ptr = target;
        out_chunk->len = count;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    return ovc_dispatch_local_file_finish(stream, out_error);
}

static void ovc_dispatch_local_file_drop(void *opaque)
{
    ovc_dispatch_local_file_stream *stream;

    stream = (ovc_dispatch_local_file_stream *)opaque;
    if (stream != NULL) {
        if (stream->file != NULL) {
            (void)fclose(stream->file);
        }
        ovc_dispatch_lease_drop(&stream->lease);
        free(stream);
    }
}

/* Re-tag a LocalDelegate read result as a Stream over the opened file. With
 * `into` set, the stream reads into `dst` (`dst_cap` bytes; NULL only when
 * `dst_cap` is 0) instead of minting chunks; see
 * ovc_dispatch_local_file_next_into. */
static bool ovc_dispatch_local_delegate_to_stream(
    ovstorage_layer_handle_t *handle,
    OvStoragePlugin_ReadResult *result,
    bool into,
    uint8_t *dst,
    size_t dst_cap,
    OvStoragePlugin_Error **out_error)
{
    ovc_dispatch_local_file_stream *state;
    char *path;
    FILE *file;
    int native_error;

    *out_error = NULL;
    if (result == NULL ||
        result->tag != OvStoragePlugin_ReadResultTag_LocalDelegate) {
        return false;
    }
    path = ovc_dispatch_slice_copy(result->local_delegate.path.ptr,
                                   result->local_delegate.path.len);
    if (path == NULL) {
        *out_error = ovc_dispatch_plugin_error_create(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "local delegate path is not valid UTF-8 path data");
        return false;
    }
    errno = 0;
    file = ovc_dispatch_open_local_delegate(path);
    native_error = errno;
    free(path);
    if (file == NULL) {
        *out_error = ovc_dispatch_plugin_error_create(
            ovc_dispatch_native_error_code(native_error),
            "could not open a local delegate file");
        return false;
    }
    state = (ovc_dispatch_local_file_stream *)calloc(1, sizeof(*state));
    if (state == NULL) {
        (void)fclose(file);
        *out_error = ovc_dispatch_plugin_error_create(
            OvStoragePlugin_ErrorCode_ResourceExhausted,
            "could not allocate local delegate stream state");
        return false;
    }
    state->handle = handle;
    state->file = file;
    state->dst = dst;
    state->dst_cap = dst_cap;
    state->opened_identity = ovc_dispatch_local_file_identity_get(file);
    if (!ovc_dispatch_local_file_identity_matches_info(
            &state->opened_identity,
            &result->local_delegate.info,
            result->local_delegate.lease.drop_fn != NULL)) {
        (void)fclose(file);
        free(state);
        *out_error = ovc_dispatch_plugin_error_create(
            OvStoragePlugin_ErrorCode_ObjectModified,
            "local delegate file identity did not match the materialized "
            "object; the file was replaced or truncated before it could "
            "be opened");
        return false;
    }

    result->stream.info = result->local_delegate.info;
    memset(&result->local_delegate.info,
           0,
           sizeof(result->local_delegate.info));
    ovc_dispatch_abi_str_clear(&result->local_delegate.path);
    /* Move the delegate's optional lease into the stream before the result
     * is re-tagged as a Stream, which orphans the local_delegate field. The
     * open handle alone does not stop a cache from evicting or replacing
     * the file mid-read, so the lease lasts until the read ends. */
    state->lease = result->local_delegate.lease;
    result->local_delegate.lease.state = NULL;
    result->local_delegate.lease.drop_fn = NULL;
    result->stream.stream.state = state;
    result->stream.stream.next_fn = into ? ovc_dispatch_local_file_next_into
                                         : ovc_dispatch_local_file_next;
    result->stream.stream.drop_fn = ovc_dispatch_local_file_drop;
    result->tag = OvStoragePlugin_ReadResultTag_Stream;
    return true;
}

#if defined(OVC_MAPPED_READ_TEST_HOOKS)
/* Test-only seam supplied by the mapped-read driver: called with the
 * delegate's path before it is opened and before it is mapped. A nonzero
 * return before the map stands in for a map failure. */
enum {
    OVC_MAPPED_READ_HOOK_BEFORE_OPEN = 0,
    OVC_MAPPED_READ_HOOK_BEFORE_MAP = 1
};
int ovc_test_mapped_read_hook(int stage, const char *path);
#define OVC_DISPATCH_MAPPED_READ_HOOK(stage, path) \
    ovc_test_mapped_read_hook((stage), (path))
#else
#define OVC_DISPATCH_MAPPED_READ_HOOK(stage, path) ((void)(path), 0)
#endif

typedef enum ovc_dispatch_map_outcome {
    /* Not mapped; the copying path serves the read and reports its errors. */
    OVC_DISPATCH_MAP_DECLINED,
    OVC_DISPATCH_MAP_DELIVERED,
    OVC_DISPATCH_MAP_FAILED
} ovc_dispatch_map_outcome;

/* ovstorage_read_bytes's whole-object local delegate step: map the file
 * read-only into `out_bytes`, which then owns the delegate's lease. The file
 * must still be the one the delegate's info describes, before and after the
 * map; a changed file fails the read with ObjectModified, as the copying
 * path does. Anything that only rules out a mapping declines. */
static ovc_dispatch_map_outcome ovc_dispatch_local_delegate_map(
    ovc_dispatch_operation *operation,
    OvStoragePlugin_ReadResult *result,
    ovstorage_bytes_t *out_bytes,
    OvStoragePlugin_Error **out_error)
{
    const OvStoragePlugin_ObjectInfo *info;
    ovc_dispatch_local_file_identity opened;
    ovc_dispatch_local_file_identity mapped;
    char *path;
    FILE *file;
    int forced_failure;

    *out_error = NULL;
    memset(out_bytes, 0, sizeof(*out_bytes));
    info = &result->local_delegate.info;
    if (operation->has_range || !info->size.present ||
        (operation->has_max_bytes && info->size.value > operation->max_bytes) ||
        !ovc_mapped_bytes_wanted(info->size.value) ||
        ovc_stream_cancel_scope_is_canceled(operation->stream_scope)) {
        return OVC_DISPATCH_MAP_DECLINED;
    }
    path = ovc_dispatch_slice_copy(result->local_delegate.path.ptr,
                                   result->local_delegate.path.len);
    if (path == NULL) {
        return OVC_DISPATCH_MAP_DECLINED;
    }
    (void)OVC_DISPATCH_MAPPED_READ_HOOK(OVC_MAPPED_READ_HOOK_BEFORE_OPEN,
                                        path);
    file = ovc_mapped_bytes_open(path);
    if (file == NULL) {
        free(path);
        return OVC_DISPATCH_MAP_DECLINED;
    }
    opened = ovc_dispatch_local_file_identity_get(file);
    if (opened.valid &&
        !ovc_dispatch_local_file_identity_matches_info(
            &opened, info, result->local_delegate.lease.drop_fn != NULL)) {
        (void)fclose(file);
        free(path);
        *out_error = ovc_dispatch_plugin_error_create(
            OvStoragePlugin_ErrorCode_ObjectModified,
            "local delegate file identity did not match the materialized "
            "object; the file was replaced or truncated before it could "
            "be opened");
        return OVC_DISPATCH_MAP_FAILED;
    }
    forced_failure = OVC_DISPATCH_MAPPED_READ_HOOK(
        OVC_MAPPED_READ_HOOK_BEFORE_MAP, path);
    free(path);
    if (!opened.valid || forced_failure != 0 ||
        ovc_mapped_bytes_map(file,
                             (size_t)info->size.value,
                             &result->local_delegate.lease,
                             out_bytes) != 0) {
        (void)fclose(file);
        return OVC_DISPATCH_MAP_DECLINED;
    }
    mapped = ovc_dispatch_local_file_identity_get(file);
    (void)fclose(file);
    if (!ovc_dispatch_local_file_identity_equal(&opened, &mapped)) {
        ovstorage_destroy_bytes(out_bytes);
        *out_error = ovc_dispatch_plugin_error_create(
            OvStoragePlugin_ErrorCode_ObjectModified,
            "local delegate file identity changed while it was mapped; "
            "the file was truncated or rewritten during the read");
        return OVC_DISPATCH_MAP_FAILED;
    }
    return OVC_DISPATCH_MAP_DELIVERED;
}

static void ovc_dispatch_result_discard(ovc_dispatch_operation_kind kind,
                                        void *result)
{
    if (result == NULL) {
        return;
    }
    switch (kind) {
    case OVC_DISPATCH_INFO_OBJECT:
        ovc_dispatch_object_info_clear((OvStoragePlugin_ObjectInfo *)result,
                                       true);
        break;
    case OVC_DISPATCH_INFO_WRITE:
        ovc_dispatch_write_result_clear(
            (OvStoragePlugin_WriteResult *)result);
        break;
    case OVC_DISPATCH_INFO_WRITE_STEP:
        ovc_dispatch_write_step_clear((OvStoragePlugin_WriteStep *)result);
        break;
    case OVC_DISPATCH_INFO_BACKEND_ITEM:
        ovc_dispatch_backend_item_clear(
            (OvStoragePlugin_BackendItemInfo *)result, true);
        break;
    case OVC_DISPATCH_READ_BYTES:
    case OVC_DISPATCH_READ_STREAM:
    case OVC_DISPATCH_READ_INTO:
        ovc_dispatch_read_result_clear(
            (OvStoragePlugin_ReadResult *)result, true);
        break;
    case OVC_DISPATCH_LOCAL_DELEGATE:
        ovc_dispatch_local_delegate_clear(
            (OvStoragePlugin_LocalDelegate *)result);
        break;
    case OVC_DISPATCH_LIST_STREAM:
        ovstorage_plugin_list_entry_stream_free(
            (OvStoragePlugin_ListEntryStream *)result);
        break;
    case OVC_DISPATCH_ACCESS:
        ovc_dispatch_access_clear(
            (OvStoragePlugin_AccessDecision *)result);
        break;
    case OVC_DISPATCH_CONNECTION:
        ovc_dispatch_connection_clear(
            (OvStoragePlugin_Connection *)result, true);
        break;
    case OVC_DISPATCH_AUTH_STREAM: {
        OvStoragePlugin_AuthEventStream *stream;

        stream = (OvStoragePlugin_AuthEventStream *)result;
        if (stream->drop_fn != NULL) {
            stream->drop_fn(stream->state);
        }
        ovc_abi_free(stream);
        break;
    }
    case OVC_DISPATCH_WATCH_STREAM: {
        OvStoragePlugin_BackendChangeStream *stream;

        stream = (OvStoragePlugin_BackendChangeStream *)result;
        if (stream->drop_fn != NULL) {
            stream->drop_fn(stream->state);
        }
        ovc_abi_free(stream);
        break;
    }
    case OVC_DISPATCH_WRITE_REDIRECT_BATCH: {
        OvStoragePlugin_WriteRedirectBatch *batch;

        batch = (OvStoragePlugin_WriteRedirectBatch *)result;
        ovc_dispatch_write_redirect_batch_clear(batch);
        ovc_abi_free(batch);
        break;
    }
    case OVC_DISPATCH_WRITE_STEP:
        ovc_dispatch_write_step_clear((OvStoragePlugin_WriteStep *)result);
        break;
    case OVC_DISPATCH_ROOT_LIST: {
        OvStoragePlugin_ListAddressRootsResult *envelope;

        envelope = (OvStoragePlugin_ListAddressRootsResult *)result;
        (void)ovc_dispatch_root_updates_discard(envelope->updates);
        ovc_dispatch_root_snapshot_clear(&envelope->snapshot);
        ovc_abi_free(envelope);
        break;
    }
    case OVC_DISPATCH_ROOT_INFO:
        ovc_dispatch_root_info_clear(
            (OvStoragePlugin_RootInfo *)result, true);
        break;
    case OVC_DISPATCH_CONNECTION_LIST:
    case OVC_DISPATCH_CONNECTION_WATCH: {
        OvStoragePlugin_ListConnectionsResult *envelope;

        envelope = (OvStoragePlugin_ListConnectionsResult *)result;
        ovc_dispatch_connection_updates_clear(envelope->updates);
        ovc_dispatch_connection_snapshot_clear(&envelope->snapshot);
        ovc_abi_free(envelope);
        break;
    }
    case OVC_DISPATCH_STATUS:
    default:
        ovc_abi_free(result);
        break;
    }
}

static void ovc_dispatch_read_result_reclaim(void *owner)
{
    ovc_dispatch_read_result_clear((OvStoragePlugin_ReadResult *)owner,
                                   true);
}

static void ovc_dispatch_auth_stream_reclaim(void *owner)
{
    OvStoragePlugin_AuthEventStream *stream;

    stream = (OvStoragePlugin_AuthEventStream *)owner;
    if (stream != NULL) {
        if (stream->drop_fn != NULL) {
            stream->drop_fn(stream->state);
        }
        ovc_abi_free(stream);
    }
}

static void ovc_dispatch_gather_reserve(
    ovc_dispatch_operation *operation,
    const OvStoragePlugin_ObjectInfo *info)
{
    uint64_t expected;
    uint8_t *bytes;

    if (!info->size.present || operation->collected_bytes != NULL) {
        return;
    }
    expected = info->size.value;
    if (operation->has_range) {
        if (operation->range_start >= info->size.value ||
            (operation->has_range_end &&
             operation->range_end_inclusive < operation->range_start)) {
            return;
        }
        expected -= operation->range_start;
        if (operation->has_range_end &&
            operation->range_end_inclusive != UINT64_MAX) {
            uint64_t window = operation->range_end_inclusive -
                              operation->range_start + 1;

            if (expected > window) {
                expected = window;
            }
        }
    }
    if ((operation->has_max_bytes && expected > operation->max_bytes) ||
        expected > SIZE_MAX || expected == 0) {
        return;
    }
    bytes = (uint8_t *)malloc((size_t)expected);
    if (bytes == NULL) {
        return;
    }
    operation->collected_bytes = bytes;
    operation->collected_capacity = (size_t)expected;
    OVC_DISPATCH_COUNT_PAYLOAD_BUFFER(operation->handle);
}

static void ovc_dispatch_byte_collect_item(
    OvStoragePlugin_Bytes *chunk,
    bool deliver,
    void *user_data)
{
    ovc_dispatch_operation *operation;

    operation = (ovc_dispatch_operation *)user_data;
    if (deliver && !operation->stream_conversion_failed &&
        !operation->max_bytes_exceeded) {
        if ((chunk->ptr == NULL && chunk->len != 0) ||
            chunk->len > SIZE_MAX - operation->collected_len) {
            /* The terminal is already bound to report this failure;
             * stop collecting and cancel the pump's scope so the
             * producer winds down instead of draining the rest of the
             * stream. */
            operation->stream_conversion_failed = true;
            ovc_stream_pump_cancel(operation->pump);
        } else if (operation->has_max_bytes &&
                   (uint64_t)operation->collected_len + chunk->len >
                       operation->max_bytes) {
            operation->max_bytes_exceeded = true;
            ovc_stream_pump_cancel(operation->pump);
        } else if (operation->collected_len + chunk->len >
                   operation->collected_capacity) {
            size_t needed;
            size_t next_capacity;
            uint8_t *next;

            needed = operation->collected_len + chunk->len;
            next_capacity = operation->collected_capacity == 0
                                ? 4096
                                : operation->collected_capacity;
            while (next_capacity < needed) {
                if (next_capacity > SIZE_MAX / 2) {
                    next_capacity = needed;
                    break;
                }
                next_capacity *= 2;
            }
            OVC_DISPATCH_COUNT_PAYLOAD_BUFFER(operation->handle);
            next = (uint8_t *)realloc(operation->collected_bytes,
                                      next_capacity);
            if (next == NULL) {
                operation->stream_conversion_failed = true;
                ovc_stream_pump_cancel(operation->pump);
            } else {
                operation->collected_bytes = next;
                operation->collected_capacity = next_capacity;
            }
        }
        if (!operation->stream_conversion_failed &&
            !operation->max_bytes_exceeded && chunk->len != 0) {
            memcpy(operation->collected_bytes + operation->collected_len,
                   chunk->ptr,
                   chunk->len);
            operation->collected_len += chunk->len;
        }
    }
    ovc_dispatch_abi_bytes_clear(chunk, false);
}

static void ovc_dispatch_byte_pump_item(OvStoragePlugin_Bytes *chunk,
                                        bool deliver,
                                        void *user_data)
{
    ovc_dispatch_operation *operation;
    ovstorage_bytes_t public_chunk;

    operation = (ovc_dispatch_operation *)user_data;
    memset(&public_chunk, 0, sizeof(public_chunk));
    if (deliver && !operation->stream_conversion_failed &&
        !operation->max_bytes_exceeded) {
        if (operation->has_max_bytes &&
            chunk->len > operation->max_bytes - operation->delivered_bytes) {
            operation->max_bytes_exceeded = true;
            ovc_stream_pump_cancel(operation->pump);
        } else if (ovc_dispatch_public_bytes_copy(operation->handle,
                                                  &public_chunk,
                                                  chunk->ptr,
                                                  chunk->len)) {
            operation->callback.read_stream(public_chunk,
                                            NULL,
                                            false,
                                            operation->user_data);
            operation->delivered_bytes += chunk->len;
        } else {
            /* Delivering later chunks would hand the caller a byte
             * sequence with a hole; stop deliveries and cancel the pump's
             * scope so the producer winds down instead of draining. */
            operation->stream_conversion_failed = true;
            ovc_stream_pump_cancel(operation->pump);
        }
    }
    ovc_dispatch_abi_bytes_clear(chunk, false);
}

/* ovstorage_read_into's stream item: copy each chunk into the caller's buffer
 * at the write offset (a direct local-file chunk is already there), and stop
 * the pump at the first chunk that would cross the cap. */
static void ovc_dispatch_read_into_item(OvStoragePlugin_Bytes *chunk,
                                        bool deliver,
                                        void *user_data)
{
    ovc_dispatch_operation *operation;

    operation = (ovc_dispatch_operation *)user_data;
    if (deliver && !operation->stream_conversion_failed &&
        !operation->max_bytes_exceeded) {
        if (chunk->ptr == NULL && chunk->len != 0) {
            operation->stream_conversion_failed = true;
            ovc_stream_pump_cancel(operation->pump);
        } else if (chunk->len >
                   operation->dst_cap - operation->dst_written) {
            operation->max_bytes_exceeded = true;
            ovc_stream_pump_cancel(operation->pump);
        } else {
            if (!operation->dst_direct && chunk->len != 0) {
                memcpy(operation->dst + operation->dst_written,
                       chunk->ptr,
                       chunk->len);
            }
            operation->dst_written += chunk->len;
        }
    }
    if (operation->dst_direct) {
        /* The chunk borrows the caller's buffer or the stream's probe. */
        chunk->ptr = NULL;
        chunk->len = 0;
    } else {
        ovc_dispatch_abi_bytes_clear(chunk, false);
    }
}

static void ovc_dispatch_stream_terminal(
    ovc_stream_terminal_reason reason,
    OvStoragePlugin_Error *plugin_error,
    void *user_data)
{
    ovc_dispatch_operation *operation;
    ovstorage_error_t error;
    ovstorage_bytes_t empty;
    bool buffered;
    bool into;
    bool success;

    operation = (ovc_dispatch_operation *)user_data;
    memset(&empty, 0, sizeof(empty));
    buffered = operation->kind == OVC_DISPATCH_READ_BYTES;
    into = operation->kind == OVC_DISPATCH_READ_INTO;
    success = reason == OVC_STREAM_TERMINAL_ENDED &&
              !operation->stream_conversion_failed &&
              !operation->max_bytes_exceeded;
    if (success && (buffered || into) &&
        operation->collected_info == NULL) {
        operation->stream_conversion_failed = true;
        success = false;
    }
    if (success && buffered && operation->collected_bytes == NULL) {
        operation->collected_bytes = (uint8_t *)malloc(1);
        if (operation->collected_bytes == NULL) {
            operation->stream_conversion_failed = true;
            success = false;
        } else {
            operation->collected_bytes[0] = 0;
        }
    }
    if (!success) {
        if (operation->max_bytes_exceeded) {
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                into ? "read exceeded dst_len or the max_bytes cap"
                     : "read exceeded the max_bytes cap");
        } else if (operation->stream_conversion_failed) {
            /* A conversion failure cancels the pump itself to stop the
             * producer; report that first failure, not the wind-down
             * cancellation or a later producer error. */
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "could not convert a streamed byte chunk");
        } else if (reason == OVC_STREAM_TERMINAL_CANCELED) {
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(OVSTORAGE_STATUS_CANCELLED,
                                              "stream was cancelled");
        } else if (plugin_error != NULL) {
            error = ovc_dispatch_error_from_plugin(plugin_error, false);
        } else {
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "stream ended with an invalid protocol result");
        }
    } else {
        memset(&error, 0, sizeof(error));
    }
    if (success) {
        if (into) {
            ovstorage_info_t *info;

            info = operation->collected_info;
            operation->collected_info = NULL;
            operation->callback.read_into(OVSTORAGE_STATUS_OK,
                                          operation->dst_written,
                                          info,
                                          NULL,
                                          operation->user_data);
        } else if (buffered) {
            ovstorage_bytes_t bytes;
            ovstorage_info_t *info;

            bytes.data = operation->collected_bytes;
            bytes.len = operation->collected_len;
            bytes.free_ctx = operation->collected_bytes;
            operation->collected_bytes = NULL;
            operation->collected_len = 0;
            operation->collected_capacity = 0;
            info = operation->collected_info;
            operation->collected_info = NULL;
            operation->callback.read_bytes(OVSTORAGE_STATUS_OK,
                                           bytes,
                                           info,
                                           NULL,
                                           operation->user_data);
        } else {
            operation->callback.read_stream(empty,
                                            NULL,
                                            true,
                                            operation->user_data);
        }
    } else {
        if (into) {
            operation->callback.read_into(error.code,
                                          0,
                                          NULL,
                                          &error,
                                          operation->user_data);
        } else if (buffered) {
            operation->callback.read_bytes(error.code,
                                           empty,
                                           NULL,
                                           &error,
                                           operation->user_data);
        } else {
            operation->callback.read_stream(empty,
                                            &error,
                                            true,
                                            operation->user_data);
        }
        ovc_dispatch_error_done(&error);
    }
    ovc_dispatch_reap_completed_pump(operation);
    ovc_dispatch_operation_leave(operation->handle);
    ovc_dispatch_operation_free(operation);
}

static void ovc_dispatch_auth_pump_item(OvStoragePlugin_AuthEvent *event,
                                        bool deliver,
                                        void *user_data)
{
    ovc_dispatch_operation *operation;
    ovstorage_auth_event_t *public_event;

    operation = (ovc_dispatch_operation *)user_data;
    public_event = NULL;
    /* After a conversion failure (OOM), deliver no further events so the
     * event sequence agrees with the terminal-error fire. */
    if (deliver && !operation->stream_conversion_failed) {
        public_event = ovc_dispatch_auth_event_from_plugin(event);
        if (public_event != NULL) {
            operation->auth_event_kind_set = true;
            operation->auth_event_kind = public_event->kind;
            free(operation->auth_failed_message);
            operation->auth_failed_message = NULL;
            operation->auth_failed_code = OVSTORAGE_STATUS_OK;
            operation->auth_failed_plugin_code = OvStoragePlugin_ErrorCode_Internal;
            if (public_event->kind == OVSTORAGE_AUTH_EVENT_KIND_FAILED) {
                /* The callback owns the event and may destroy it immediately. */
                operation->auth_failed_code = public_event->as.failed.code;
                operation->auth_failed_plugin_code = event->failed.error_code;
                operation->auth_failed_message = ovc_dispatch_cstring_copy(
                    public_event->as.failed.message);
            }
            operation->callback.auth(public_event,
                                     NULL,
                                     false,
                                     operation->user_data);
        } else {
            /* Delivering later events would hand the caller an event
             * sequence with a hole; stop deliveries and cancel the pump's
             * scope so the producer winds down instead of running the
             * interactive flow to completion with every event discarded. */
            operation->stream_conversion_failed = true;
            ovc_stream_pump_cancel(operation->pump);
        }
    }
    ovc_dispatch_auth_event_clear(event);
}

static void ovc_dispatch_auth_terminal(
    ovc_stream_terminal_reason reason,
    OvStoragePlugin_Error *plugin_error,
    void *user_data)
{
    ovc_dispatch_operation *operation;
    ovstorage_error_t error;
    bool success;

    operation = (ovc_dispatch_operation *)user_data;
    success = reason == OVC_STREAM_TERMINAL_ENDED &&
              !operation->stream_conversion_failed;
    if (!success) {
        if (operation->stream_conversion_failed) {
            /* A conversion failure cancels the pump itself to stop the
             * producer; report that first failure, not the wind-down
             * cancellation or a later producer error. */
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "could not convert an authentication event");
        } else if (reason == OVC_STREAM_TERMINAL_CANCELED) {
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(OVSTORAGE_STATUS_CANCELLED,
                                              "authentication was cancelled");
        } else if (plugin_error != NULL) {
            error = ovc_dispatch_error_from_plugin(plugin_error, false);
        } else {
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "authentication stream returned an invalid protocol result");
        }
    } else if (operation->auth_event_kind_set &&
               operation->auth_event_kind == OVSTORAGE_AUTH_EVENT_KIND_FAILED) {
        success = false;
        if (operation->auth_failed_message != NULL) {
            error.code = operation->auth_failed_code;
            error.message = operation->auth_failed_message;
            operation->auth_failed_message = NULL;
        } else {
            error = ovc_dispatch_public_error(operation->auth_failed_code,
                                              "authentication failed");
        }
        /* Resolve the static name from the copied code, independent of the event. */
        error.code_name = ovc_plugin_error_code_name(operation->auth_failed_plugin_code);
    } else if (operation->auth_event_kind_set &&
               operation->auth_event_kind == OVSTORAGE_AUTH_EVENT_KIND_CANCELLED) {
        success = false;
        error = ovc_dispatch_public_error(OVSTORAGE_STATUS_CANCELLED,
                                          "authentication was cancelled");
    } else {
        memset(&error, 0, sizeof(error));
    }
    operation->callback.auth(NULL,
                             success ? NULL : &error,
                             true,
                             operation->user_data);
    if (!success) {
        ovc_dispatch_error_done(&error);
    }
    ovc_dispatch_reap_completed_pump(operation);
    ovc_dispatch_operation_leave(operation->handle);
    ovc_dispatch_operation_free(operation);
}

static bool ovc_dispatch_millis_to_nanos(int64_t millis,
                                         uint64_t *out_nanos)
{
    if (millis < 0 ||
        (uint64_t)millis > UINT64_MAX / UINT64_C(1000000)) {
        return false;
    }
    *out_nanos = (uint64_t)millis * UINT64_C(1000000);
    return true;
}

static void ovc_dispatch_public_change_clear(
    ovstorage_backend_change_event_t *event)
{
    if (event == NULL) {
        return;
    }
    free((char *)event->address);
    free((char *)event->etag);
    free((char *)event->version);
    memset(event, 0, sizeof(*event));
}

static bool ovc_dispatch_change_from_plugin(
    ovstorage_backend_change_event_t *out,
    const OvStoragePlugin_BackendChangeEvent *source)
{
    memset(out, 0, sizeof(*out));
    if (source->tag == OvStoragePlugin_BackendChangeEventTag_Object) {
        const OvStoragePlugin_BackendChangeEventObject *object;

        object = &source->object;
        if (object->kind > OvStoragePlugin_ChangeKind_MetadataChanged ||
            !ovc_dispatch_millis_to_nanos(object->at_unix_ms,
                                          &out->at_unix_nanos)) {
            return false;
        }
        out->kind = OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OBJECT;
        out->change_kind = (ovstorage_change_kind_t)object->kind;
        out->address = ovc_dispatch_slice_copy(object->address.ptr,
                                               object->address.len);
        if (out->address == NULL) {
            return false;
        }
        if (!ovc_dispatch_opt_str_copy(&out->etag, &object->etag) ||
            !ovc_dispatch_opt_str_copy(&out->version, &object->version)) {
            ovc_dispatch_public_change_clear(out);
            return false;
        }
        out->has_size = object->size.present;
        if (out->has_size) {
            out->size = object->size.value;
        }
        if (object->mtime_unix_ms.present) {
            out->has_mtime_unix_nanos = ovc_dispatch_millis_to_nanos(
                object->mtime_unix_ms.value,
                &out->mtime_unix_nanos);
        }
        return true;
    }
    if (source->tag == OvStoragePlugin_BackendChangeEventTag_Lapsed) {
        out->kind = OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_LAPSED;
        if (source->lapsed.since_unix_ms.present) {
            out->has_since_unix_nanos = ovc_dispatch_millis_to_nanos(
                source->lapsed.since_unix_ms.value,
                &out->since_unix_nanos);
        }
        return true;
    }
    return false;
}

static void ovc_dispatch_list_stream_reclaim(void *owner)
{
    ovstorage_plugin_list_entry_stream_free(
        (OvStoragePlugin_ListEntryStream *)owner);
}

/* One streamed listing entry: convert to the public `Info`, hand it to the
 * caller borrowed for the duration of the fire, and release both shapes.
 * `list` and `list_versions` share this path; the entry type is the same. */
static void ovc_dispatch_list_pump_item(
    OvStoragePlugin_ObjectInfo *item,
    bool deliver,
    void *user_data)
{
    ovc_dispatch_operation *operation;
    ovstorage_info_t *entry;

    operation = (ovc_dispatch_operation *)user_data;
    if (deliver && !operation->stream_conversion_failed) {
        entry = ovc_dispatch_info_from_object(item);
        if (entry != NULL) {
            operation->callback.list_entries(entry,
                                             NULL,
                                             false,
                                             operation->user_data);
            ovstorage_destroy_info(entry);
        } else {
            /* Delivering later entries would hand the caller a listing with
             * a hole it cannot see; stop deliveries and cancel the pump's
             * scope so the producer winds down instead of draining. */
            operation->stream_conversion_failed = true;
            ovc_stream_pump_cancel(operation->pump);
        }
    }
    ovc_dispatch_object_info_clear(item, false);
}

static void ovc_dispatch_list_terminal(
    ovc_stream_terminal_reason reason,
    OvStoragePlugin_Error *plugin_error,
    void *user_data)
{
    ovc_dispatch_operation *operation;
    ovstorage_error_t error;
    bool success;

    operation = (ovc_dispatch_operation *)user_data;
    success = reason == OVC_STREAM_TERMINAL_ENDED &&
              !operation->stream_conversion_failed;
    if (!success) {
        if (operation->stream_conversion_failed) {
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "could not convert a listing entry");
        } else if (reason == OVC_STREAM_TERMINAL_CANCELED) {
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(OVSTORAGE_STATUS_CANCELLED,
                                              "listing was cancelled");
        } else if (plugin_error != NULL) {
            error = ovc_dispatch_error_from_plugin(plugin_error, false);
        } else {
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "listing returned an invalid protocol result");
        }
    } else {
        memset(&error, 0, sizeof(error));
    }
    operation->callback.list_entries(NULL,
                                     success ? NULL : &error,
                                     true,
                                     operation->user_data);
    if (!success) {
        ovc_dispatch_error_done(&error);
    }
    ovc_dispatch_reap_completed_pump(operation);
    ovc_dispatch_operation_leave(operation->handle);
    ovc_dispatch_operation_free(operation);
}

static void ovc_dispatch_watch_drain(void *argument);

/* Called with the cell mutex held. Submission cannot allocate or invoke the
 * task inline; the handle's initialized runtime outlives every cell. */
static void ovc_dispatch_watch_schedule(ovc_dispatch_watch_cell *cell)
{
    if (!cell->drain_in_flight) {
        cell->drain_in_flight = true;
        ovc_dispatch_sync_success(ovc_runtime_submit_reserved(
            &cell->drain_task, ovc_dispatch_watch_drain, cell));
    }
}

static size_t ovc_dispatch_watch_event_bytes(
    const ovstorage_backend_change_event_t *event)
{
    const char *strings[3];
    size_t bytes = sizeof(*event);
    size_t index;

    strings[0] = event->address;
    strings[1] = event->etag;
    strings[2] = event->version;
    for (index = 0; index < 3; ++index) {
        if (strings[index] != NULL) {
            size_t length = strlen(strings[index]);
            if (length >= OVC_DISPATCH_WATCH_QUEUE_BYTES - bytes) {
                return OVC_DISPATCH_WATCH_QUEUE_BYTES + 1;
            }
            bytes += length + 1;
        }
    }
    return bytes;
}

static void ovc_dispatch_watch_clear_queue(ovc_dispatch_watch_cell *cell)
{
    while (cell->count != 0) {
        ovc_dispatch_public_change_clear(&cell->queue[cell->head]);
        cell->head = (cell->head + 1) % cell->capacity;
        --cell->count;
    }
    cell->bytes = 0;
}

/* Called with the cell mutex held. A failed allocation takes the same Lapsed
 * path as a full queue; cancellation and terminal delivery never allocate. */
static bool ovc_dispatch_watch_reserve_queue(ovc_dispatch_watch_cell *cell)
{
    ovstorage_backend_change_event_t *queue;
    size_t capacity;
    size_t index;

    if (cell->count < cell->capacity) {
        return true;
    }
    if (cell->capacity == OVC_DISPATCH_WATCH_QUEUE_ENTRIES) {
        return false;
    }
    capacity = cell->capacity == 0 ? OVC_DISPATCH_WATCH_QUEUE_INITIAL_ENTRIES
                                   : cell->capacity * 2;
    queue = (ovstorage_backend_change_event_t *)calloc(capacity, sizeof(*queue));
    if (queue == NULL) {
        return false;
    }
    for (index = 0; index < cell->count; ++index) {
        queue[index] = cell->queue[(cell->head + index) % cell->capacity];
    }
    free(cell->queue);
    cell->queue = queue;
    cell->capacity = capacity;
    cell->head = 0;
    return true;
}

static void ovc_dispatch_watch_mark_canceled(ovc_dispatch_watch_cell *cell)
{
    if (!cell->user_terminal_delivered &&
        cell->terminal_error.code != OVSTORAGE_STATUS_CANCELLED) {
        ovc_dispatch_watch_clear_queue(cell);
        cell->lapsed_pending = false;
        ovc_dispatch_error_done(&cell->terminal_error);
        cell->terminal_error = cell->cancelled_error;
        memset(&cell->cancelled_error, 0, sizeof(cell->cancelled_error));
        cell->user_terminal_pending = true;
    }
}

static void ovc_dispatch_watch_canceled(void *argument)
{
    ovc_dispatch_watch_cell *cell = (ovc_dispatch_watch_cell *)argument;

    ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
    ovc_dispatch_watch_mark_canceled(cell);
    ovc_dispatch_watch_schedule(cell);
    ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
}

/* Enter and leave with handle->mutex held. Pin each cell while invoking the
 * producer cancellation callbacks without either dispatcher lock held. */
static void ovc_dispatch_watch_cancel_all(ovstorage_layer_handle_t *handle)
{
    for (;;) {
        ovc_dispatch_watch_cell *cell;

        for (cell = handle->cells; cell != NULL; cell = cell->next) {
            if (!cell->teardown_canceled) {
                break;
            }
        }
        if (cell == NULL) {
            return;
        }
        cell->teardown_canceled = true;
        ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
        ++cell->cancel_pins;
        ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
        ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
        ovc_stream_cancel_scope_cancel(cell->scope);
        ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
        --cell->cancel_pins;
        ovc_dispatch_watch_schedule(cell);
        ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
        ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    }
}

static bool ovc_dispatch_watch_has_work(const ovc_dispatch_watch_cell *cell)
{
    return cell->opened_pending || cell->lapsed_pending || cell->count != 0 ||
           cell->user_terminal_pending || cell->cancel_producer_pending;
}

/* Finish a drain only after checking again under the handle/cell lock order.
 * Keeping the strand claimed until then prevents a second drain from freeing
 * this cell while the first is returning. Cancellation unregister joins only
 * the short notification callback, never another runtime task. */
static bool ovc_dispatch_watch_finish_drain(ovc_dispatch_watch_cell *cell)
{
    ovstorage_layer_handle_t *handle = cell->handle;
    ovc_dispatch_watch_cell **cursor;
    bool retire;

    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
    if (ovc_dispatch_watch_has_work(cell)) {
        ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
        ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
        return false;
    }
    retire = cell->open_completed && cell->producer_terminal_seen &&
             cell->user_terminal_delivered && cell->cancel_pins == 0;
    if (retire) {
        cursor = &handle->cells;
        while (*cursor != cell) {
            cursor = &(*cursor)->next;
        }
        *cursor = cell->next;
    } else {
        cell->drain_in_flight = false;
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    if (retire) {
        cell->observer.unregister_callback(cell->observer.state,
                                           cell->observer_subscription);
        cell->observer.drop(cell->observer.state);
        ovc_dispatch_error_done(&cell->terminal_error);
        ovc_dispatch_error_done(&cell->cancelled_error);
        ovc_dispatch_operation_free(cell->operation);
        ovc_dispatch_sync_success(ovc_mutex_destroy(&cell->mutex));
        free(cell->queue);
        free(cell);
        ovc_dispatch_operation_leave(handle);
    }
    return true;
}

static void ovc_dispatch_watch_drain(void *argument)
{
    ovc_dispatch_watch_cell *cell = (ovc_dispatch_watch_cell *)argument;
    size_t delivered = 0;

    for (;;) {
        ovstorage_backend_change_event_t event;
        ovstorage_error_t error;
        bool terminal = false;

        memset(&event, 0, sizeof(event));
        memset(&error, 0, sizeof(error));
        ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
        /* A producer's cancellation callback can send its terminal before
         * our observer runs. The token bit already records that cancel. */
        if (ovc_stream_cancel_scope_is_canceled(cell->scope)) {
            ovc_dispatch_watch_mark_canceled(cell);
        }
        if (cell->opened_pending) {
            cell->opened_pending = false;
            event.kind = OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OPENED;
        } else if (cell->lapsed_pending) {
            cell->lapsed_pending = false;
            event.kind = OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_LAPSED;
            event.has_since_unix_nanos = cell->has_since;
            event.since_unix_nanos = cell->since;
        } else if (cell->count != 0) {
            event = cell->queue[cell->head];
            memset(&cell->queue[cell->head], 0, sizeof(event));
            cell->head = (cell->head + 1) % cell->capacity;
            --cell->count;
            cell->bytes -= ovc_dispatch_watch_event_bytes(&event);
        } else if (cell->user_terminal_pending) {
            cell->user_terminal_pending = false;
            cell->user_terminal_delivered = true;
            error = cell->terminal_error;
            memset(&cell->terminal_error, 0, sizeof(cell->terminal_error));
            terminal = true;
        } else if (cell->cancel_producer_pending) {
            cell->cancel_producer_pending = false;
            ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
            ovc_stream_cancel_scope_cancel(cell->scope);
            continue;
        } else {
            ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
            if (ovc_dispatch_watch_finish_drain(cell)) {
                return;
            }
            continue;
        }
        ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
        cell->operation->callback.watch(terminal ? NULL : &event,
            error.code == OVSTORAGE_STATUS_OK ? NULL : &error,
            terminal, cell->operation->user_data);
        ovc_dispatch_public_change_clear(&event);
        ovc_dispatch_error_done(&error);
        /* Yield a hot subscription's worker to other runtime work. The task
         * storage is already dequeued and can be reused without allocation. */
        if (++delivered == 64) {
            ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
            ovc_dispatch_sync_success(ovc_runtime_submit_reserved(
                &cell->drain_task, ovc_dispatch_watch_drain, cell));
            ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
            return;
        }
    }
}

static ovc_dispatch_watch_cell *ovc_dispatch_watch_cell_create(
    ovc_dispatch_operation *operation)
{
    ovc_dispatch_watch_cell *cell;
    bool closing;

    cell = (ovc_dispatch_watch_cell *)calloc(1, sizeof(*cell));
    if (cell == NULL) {
        return NULL;
    }
    if (ovc_mutex_init(&cell->mutex) != 0) {
        free(cell);
        return NULL;
    }
    cell->cancelled_error = ovc_dispatch_public_error(
        OVSTORAGE_STATUS_CANCELLED, "directory watch was cancelled");
    if (cell->cancelled_error.message == NULL) {
        ovc_dispatch_sync_success(ovc_mutex_destroy(&cell->mutex));
        free(cell);
        return NULL;
    }
    cell->handle = operation->handle;
    cell->operation = operation;
    cell->scope = operation->stream_scope;
    operation->watch_cell = cell;
    cell->observer = ovc_stream_cancel_scope_mint_producer(cell->scope);
    cell->observer_subscription = cell->observer.register_callback(
        cell->observer.state, ovc_dispatch_watch_canceled, cell);
    ovc_dispatch_sync_success(ovc_mutex_lock(&cell->handle->mutex));
    cell->next = cell->handle->cells;
    cell->handle->cells = cell;
    closing = cell->handle->closing;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->handle->mutex));
    /* An operation admitted before closing can publish after the destroyer
     * has visited its cells. It must cancel itself in that case. */
    if (closing) {
        ovc_stream_cancel_scope_cancel(cell->scope);
    }
    return cell;
}

static void ovc_dispatch_watch_open_failed(ovc_dispatch_watch_cell *cell,
                                          ovstorage_error_t error)
{
    ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
    cell->open_completed = true;
    cell->producer_terminal_seen = true; /* Failed opens have no sink calls. */
    if (!cell->user_terminal_pending && !cell->user_terminal_delivered) {
        cell->terminal_error = error;
        memset(&error, 0, sizeof(error));
        cell->user_terminal_pending = true;
    }
    ovc_dispatch_error_done(&error);
    ovc_dispatch_watch_schedule(cell);
    ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
}

static void ovc_dispatch_watch_sink_event(
    void *context, OvStoragePlugin_BackendChangeEvent event)
{
    ovc_dispatch_watch_cell *cell = (ovc_dispatch_watch_cell *)context;
    ovstorage_backend_change_event_t converted;
    bool valid;
    size_t bytes;

    ovc_runtime_thread_enter();
    valid = ovc_dispatch_change_from_plugin(&converted, &event);
    bytes = valid ? ovc_dispatch_watch_event_bytes(&converted) : 0;
    ovstorage_plugin_backend_change_event_free(&event);
    ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
    if (!cell->user_terminal_pending && !cell->user_terminal_delivered) {
        if (!valid) {
            ovc_dispatch_watch_clear_queue(cell);
            cell->lapsed_pending = false;
            cell->terminal_error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "could not convert a directory change event");
            cell->user_terminal_pending = true;
            cell->cancel_producer_pending = true;
        } else if (cell->count == OVC_DISPATCH_WATCH_QUEUE_ENTRIES ||
                   bytes > OVC_DISPATCH_WATCH_QUEUE_BYTES - cell->bytes ||
                   !ovc_dispatch_watch_reserve_queue(cell)) {
            const ovstorage_backend_change_event_t *first = cell->count == 0
                ? &converted : &cell->queue[cell->head];
            if (!cell->lapsed_pending) {
                cell->has_since = first->kind == OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OBJECT ||
                                  first->has_since_unix_nanos;
                cell->since = first->kind == OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OBJECT
                    ? first->at_unix_nanos : first->since_unix_nanos;
            }
            ovc_dispatch_watch_clear_queue(cell);
            cell->lapsed_pending = true;
        } else {
            size_t tail = (cell->head + cell->count) %
                          cell->capacity;
            cell->queue[tail] = converted;
            memset(&converted, 0, sizeof(converted));
            ++cell->count;
            cell->bytes += bytes;
        }
        ovc_dispatch_watch_schedule(cell);
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
    ovc_dispatch_public_change_clear(&converted);
    ovc_runtime_thread_leave();
}

/*
 * The public error a push watch's terminal callback reports. The step is
 * validated before `plugin_error` is touched: for a step no StreamStep
 * variant carries, the pointer is not known to be an owned error, so it is
 * neither read nor freed and the watch ends with an Internal error. For a
 * known step, a non-NULL `plugin_error` is consumed.
 */
static ovstorage_error_t ovc_dispatch_watch_terminal_error(
    uint32_t step, OvStoragePlugin_Error *plugin_error)
{
    ovstorage_error_t error;

    memset(&error, 0, sizeof(error));
    if (!ovc_dispatch_known_discriminant(
            "ChangeSink terminal step", step,
            OvStoragePlugin_StreamStep_TransientError)) {
        error = ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL,
            "directory watch returned an unknown terminal step");
    } else if (plugin_error != NULL) {
        error = ovc_dispatch_error_from_plugin(plugin_error, true);
    } else if (step != OvStoragePlugin_StreamStep_Ended) {
        error = ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL,
            "directory watch returned an invalid terminal result");
    }
    return error;
}

static void ovc_dispatch_watch_sink_terminal(
    void *context, uint32_t step,
    OvStoragePlugin_Error *plugin_error)
{
    ovc_dispatch_watch_cell *cell = (ovc_dispatch_watch_cell *)context;
    ovstorage_error_t error;

    ovc_runtime_thread_enter();
    error = ovc_dispatch_watch_terminal_error(step, plugin_error);
    ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
    cell->producer_terminal_seen = true;
    if (!cell->user_terminal_pending && !cell->user_terminal_delivered) {
        cell->terminal_error = error;
        memset(&error, 0, sizeof(error));
        cell->user_terminal_pending = true;
    }
    ovc_dispatch_error_done(&error);
    ovc_dispatch_watch_schedule(cell);
    ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
    ovc_runtime_thread_leave();
}

static void ovc_dispatch_connection_watch_stream_reclaim(void *owner)
{
    ovstorage_plugin_connection_change_stream_free(
        (OvStoragePlugin_ConnectionChangeStream *)owner);
}

static void ovc_dispatch_connection_watch_start(bool deliver, void *user_data)
{
    ovc_dispatch_operation *operation = (ovc_dispatch_operation *)user_data;
    ovstorage_connection_list_t *list = operation->initial_connection_snapshot;

    operation->initial_connection_snapshot = NULL;
    if (deliver && !operation->initial_connection_failed) {
        ovc_dispatch_connection_watch_deliver_snapshot(operation, list);
    } else {
        ovstorage_destroy_connection_list(list);
    }
}

static void ovc_dispatch_connection_watch_deliver_stream_snapshot(
    ovc_dispatch_operation *operation, ovstorage_connection_list_t *list)
{
    size_t index;

    /* A Router preserves child provenance by applying an ambiguous removal
     * to its retained rows and publishing that commit as a merged Snapshot.
     * Unlike a later re-list, this frame cannot absorb a subsequent re-add.
     * Publish every missing (target, id) before replacing retained rows. */
    for (index = 0; !operation->retained_incomplete &&
                    index < operation->retained_len; ++index) {
        const char *id = operation->retained[index].id;
        const char *target = operation->retained[index].target;
        size_t other;
        bool present = false;

        for (other = 0; other < list->len; ++other) {
            const ovstorage_connection_t *row = &list->items[other];

            if (strcmp(row->id, id) == 0 &&
                (row->owning_target == target ||
                 (row->owning_target != NULL && target != NULL &&
                  strcmp(row->owning_target, target) == 0))) {
                present = true;
                break;
            }
        }
        if (!present && !ovc_stream_pump_is_canceled(operation->pump)) {
            ovstorage_connection_change_event_t event;

            memset(&event, 0, sizeof(event));
            event.kind = OVSTORAGE_CONNECTION_CHANGE_KIND_REMOVED;
            event.removed_id = id;
            event.removed_owning_target = target;
            operation->callback.connection_watch(&event, NULL, false,
                                                 operation->user_data);
        }
    }
    if (ovc_stream_pump_is_canceled(operation->pump)) {
        ovstorage_destroy_connection_list(list);
    } else {
        ovc_dispatch_connection_watch_deliver_snapshot(operation, list);
    }
}

static bool ovc_dispatch_connection_watch_pump_item(
    OvStoragePlugin_ConnectionChange *item, bool deliver, void *user_data)
{
    ovc_dispatch_operation *operation = (ovc_dispatch_operation *)user_data;
    ovstorage_connection_change_event_t event;
    bool converted = false;
    bool resync = false;

    memset(&event, 0, sizeof(event));
    if (deliver && !operation->stream_conversion_failed) {
        switch (item->tag) {
        case OvStoragePlugin_ConnectionChangeTag_Added:
        case OvStoragePlugin_ConnectionChangeTag_Updated:
            if (!item->connection.present) {
                break;
            }
            event.connection = ovc_dispatch_connection_from_plugin(
                &item->connection.value);
            if (event.connection == NULL) {
                break;
            }
            event.kind = item->tag == OvStoragePlugin_ConnectionChangeTag_Added
                             ? OVSTORAGE_CONNECTION_CHANGE_KIND_ADDED
                             : OVSTORAGE_CONNECTION_CHANGE_KIND_UPDATED;
            ovc_dispatch_retained_upsert(operation, event.connection);
            operation->callback.connection_watch(&event, NULL, false,
                                                 operation->user_data);
            converted = true;
            break;
        case OvStoragePlugin_ConnectionChangeTag_Removed: {
            char *id;
            char *target;

            if (!item->removed_id.present) {
                break;
            }
            id = ovc_dispatch_slice_copy_filtered(item->removed_id.value.id.ptr,
                                                   item->removed_id.value.id.len);
            if (id == NULL) {
                break;
            }
            if (!ovc_dispatch_retained_remove(operation, id, &target)) {
                /* The id-only frame cannot select a target. Deliver it with
                 * NULL, then refresh the rows before attributing more events.
                 * Relisting cannot recover the frame's target: intervening
                 * remove/re-add commits can leave a different target absent. */
                resync = true;
            }
            event.kind = OVSTORAGE_CONNECTION_CHANGE_KIND_REMOVED;
            event.removed_id = id;
            event.removed_owning_target = target;
            operation->callback.connection_watch(&event, NULL, false,
                                                 operation->user_data);
            free(id);
            free(target);
            converted = true;
            break;
        }
        case OvStoragePlugin_ConnectionChangeTag_Snapshot: {
            ovstorage_connection_list_t *list;

            list = ovc_dispatch_connection_list_from_rows(
                item->connections.ptr, item->connections.len);
            if (list != NULL) {
                ovc_dispatch_connection_watch_deliver_stream_snapshot(operation, list);
                converted = true;
            }
            break;
        }
        default:
            break;
        }
        if (!converted) {
            operation->stream_conversion_failed = true;
            ovc_stream_pump_cancel(operation->pump);
        }
    }
    ovstorage_plugin_connection_change_free(item);
    return resync;
}

static void ovc_dispatch_connection_watch_terminal(
    ovc_stream_terminal_reason reason,
    OvStoragePlugin_Error *plugin_error,
    void *user_data)
{
    ovc_dispatch_operation *operation = (ovc_dispatch_operation *)user_data;
    ovstorage_error_t error;
    bool success = reason == OVC_STREAM_TERMINAL_ENDED &&
                   !operation->stream_conversion_failed &&
                   !operation->initial_connection_failed;

    if (!success) {
        if (operation->initial_connection_failed) {
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = operation->initial_connection_error;
            memset(&operation->initial_connection_error, 0,
                   sizeof(operation->initial_connection_error));
        } else if (operation->stream_conversion_failed) {
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "could not convert a connection change event");
        } else if (reason == OVC_STREAM_TERMINAL_CANCELED) {
            ovc_dispatch_plugin_error_clear(plugin_error, false);
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_CANCELLED, "connection watch was cancelled");
        } else if (plugin_error != NULL) {
            error = ovc_dispatch_error_from_plugin(plugin_error, false);
        } else {
            error = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_INTERNAL,
                "connection watch returned an invalid protocol result");
        }
    }
    ovc_dispatch_connection_watch_finish(operation, success ? NULL : &error);
    if (!success) {
        ovc_dispatch_error_done(&error);
    }
    ovc_dispatch_reap_completed_pump(operation);
    ovc_dispatch_operation_leave(operation->handle);
    ovc_dispatch_operation_free(operation);
}

typedef struct ovc_dispatch_connection_watch_resync_context {
    ovc_completion_latch completed;
    void *result;
    OvStoragePlugin_Error *error;
} ovc_dispatch_connection_watch_resync_context;

static void ovc_dispatch_connection_watch_resync_complete(
    int32_t status, void *result, OvStoragePlugin_Error *error, void *user_data)
{
    ovc_dispatch_connection_watch_resync_context *ctx =
        (ovc_dispatch_connection_watch_resync_context *)user_data;

    /* Completion outcome is defined by pointer presence, as in dispatch. */
    (void)status;
    ctx->result = result;
    ctx->error = error;
    ovc_dispatch_sync_success(ovc_completion_latch_complete(&ctx->completed));
}

static ovc_stream_resync_outcome ovc_dispatch_connection_watch_resync(
    OvStoragePlugin_Error *transient_error,
    ovc_stream_cancel_scope *scope,
    OvStoragePlugin_ConnectionChangeStream **out_replacement,
    OvStoragePlugin_Error *out_terminal_error,
    void *user_data)
{
    ovc_dispatch_operation *operation = (ovc_dispatch_operation *)user_data;
    ovc_dispatch_connection_watch_resync_context ctx;
    OvStoragePlugin_ListConnectionsRequest request;
    OvStoragePlugin_CancelTokenFFI token;
    OvStoragePlugin_ListConnectionsResult *envelope;
    ovstorage_connection_list_t *list;

    ovc_dispatch_plugin_error_clear(transient_error, false);
    *out_replacement = NULL;
    if (ovc_stream_cancel_scope_is_canceled(scope) ||
        !ovc_dispatch_invocation_retain(operation->handle)) {
        return OVC_STREAM_RESYNC_CANCELED;
    }
    memset(&ctx, 0, sizeof(ctx));
    if (ovc_completion_latch_init(&ctx.completed) != 0) {
        ovc_dispatch_operation_leave(operation->handle);
        ovc_dispatch_plugin_error_init(out_terminal_error,
                                      OvStoragePlugin_ErrorCode_Internal,
                                      "connection watch resync failed");
        return OVC_STREAM_RESYNC_FAILED;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = (uint32_t)sizeof(request);
    token = ovc_stream_cancel_scope_mint_producer(scope);
    /* The pump thread waits, leaving runtime workers free and delivery
     * single-threaded and ordered. Relisting supplies a coherent snapshot
     * and stream pair; keeping the lagged stream would replay stale frames.
     * The scope's producer token lets handle teardown cancel this wait. */
    operation->handle->root.vtable->list_connections(
        operation->handle->root.state, &request, &token,
        ovc_dispatch_connection_watch_resync_complete, &ctx);
    ovc_dispatch_sync_success(ovc_completion_latch_wait(&ctx.completed));
    ovc_dispatch_cancel_drop(&token);
    ovc_dispatch_operation_leave(operation->handle);
    ovc_dispatch_sync_success(ovc_completion_latch_destroy(&ctx.completed));

    if (ovc_stream_cancel_scope_is_canceled(scope)) {
        ovc_dispatch_result_discard(operation->kind, ctx.result);
        ovc_dispatch_plugin_error_clear(ctx.error, true);
        return OVC_STREAM_RESYNC_CANCELED;
    }
    if (ctx.error != NULL) {
        ovc_dispatch_result_discard(operation->kind, ctx.result);
        *out_terminal_error = *ctx.error;
        ovc_abi_free(ctx.error);
        return OVC_STREAM_RESYNC_FAILED;
    }

    envelope = (OvStoragePlugin_ListConnectionsResult *)ctx.result;
    list = NULL;
    if (envelope != NULL &&
        envelope->snapshot.updates == (envelope->updates != NULL) &&
        (envelope->updates == NULL ||
         (envelope->updates->next_fn != NULL &&
          envelope->updates->drop_fn != NULL))) {
        list = ovc_dispatch_connection_list_from_plugin(&envelope->snapshot);
    }
    if (list == NULL) {
        operation->stream_conversion_failed = true;
        ovc_dispatch_result_discard(operation->kind, ctx.result);
        ovc_dispatch_plugin_error_init(out_terminal_error,
                                      OvStoragePlugin_ErrorCode_Internal,
                                      "could not convert a connection change event");
        return OVC_STREAM_RESYNC_FAILED;
    }
    ovc_dispatch_connection_snapshot_clear(&envelope->snapshot);
    if (ovc_stream_cancel_scope_is_canceled(scope)) {
        ovstorage_destroy_connection_list(list);
        ovc_dispatch_connection_updates_clear(envelope->updates);
        ovc_abi_free(envelope);
        return OVC_STREAM_RESYNC_CANCELED;
    }
    ovc_dispatch_connection_watch_deliver_snapshot(operation, list);
    *out_replacement = envelope->updates;
    ovc_abi_free(envelope);
    return OVC_STREAM_RESYNC_REPLACE;
}

static void ovc_dispatch_deliver(int32_t status,
                                 void *result,
                                 OvStoragePlugin_Error *plugin_error,
                                 void *user_data);

static bool ovc_dispatch_root_has_services(const OvStoragePlugin_RootInfo *root)
{
    return root != NULL && root->struct_size >= sizeof(*root) &&
           root->services.len != 0;
}

/* Whether the host has to name the root's owner: a connection published it
 * and the plugin named none. Naming it asks the Layer for its owned targets,
 * a call into the producer that the cached lookup leaves to the async path,
 * as the Rust host's cached lookup for an imported Layer does. */
/* An optional is read as the conversion reads it (see
 * `ovc_dispatch_readable_str_copy`): present with an unset payload is
 * absent, and a payload encoded as empty is a value. A result too small to
 * hold the fields is not inspected; the conversion refuses it. */
static bool ovc_dispatch_root_needs_owner(const OvStoragePlugin_RootInfo *root)
{
    bool has_connection;
    bool has_owner;

    if (root == NULL || root->struct_size < sizeof(*root)) {
        return false;
    }
    has_connection = root->connection_id.present &&
                     !(root->connection_id.value.id.ptr == NULL &&
                       root->connection_id.value.id.len == 0);
    has_owner = root->owning_target.present &&
                !(root->owning_target.value.ptr == NULL &&
                  root->owning_target.value.len == 0);
    return has_connection && !has_owner;
}

/* Whether a root-info result carries services, whose stamping needs the
 * publishing connections' realms. Roots without services convert at once. */
static bool ovc_dispatch_roots_need_realms(ovc_dispatch_operation_kind kind,
                                           const void *result)
{
    size_t index;

    if (kind == OVC_DISPATCH_ROOT_INFO) {
        return ovc_dispatch_root_has_services(
            (const OvStoragePlugin_RootInfo *)result);
    }
    if (kind == OVC_DISPATCH_ROOT_LIST) {
        const OvStoragePlugin_RootInfoSnapshot *snapshot =
            &((const OvStoragePlugin_ListAddressRootsResult *)result)->snapshot;

        if (snapshot->roots.ptr == NULL) {
            return false;
        }
        for (index = 0; index < snapshot->roots.len; ++index) {
            if (ovc_dispatch_root_has_services(&snapshot->roots.ptr[index])) {
                return true;
            }
        }
    }
    return false;
}

/* Whether `row` is the listing's entry for `(target, id)`. A row with no
 * target is no pair's entry: two connections of different targets can share
 * an id, and with neither target named nothing says the rows are one
 * connection. An empty target is a real attribution. */
static bool ovc_dispatch_realm_row_is(const ovc_dispatch_realm_row *row,
                                      const char *target,
                                      const char *id)
{
    if (row->target == NULL || target == NULL) {
        return false;
    }
    return strcmp(row->id, id) == 0 && strcmp(row->target, target) == 0;
}

/* The realms of a connection listing, one row per `(target, id)`. A listing
 * that repeats a pair keeps its last row, as the Rust host's map does, so
 * both hosts stamp the same realm from the same listing. A row whose plugin
 * named no owner takes `publisher`'s sole target, as a root does (see
 * `ovc_dispatch_sole_owning_target`), so the two still meet under one key;
 * NULL reads the rows as the plugin wrote them. Rows left with no target
 * are all kept: an id two of them share then matches no root by id alone
 * (see `ovc_dispatch_realms_row`), which stamps "none". */
static ovc_dispatch_realms *ovc_dispatch_realms_from_snapshot(
    const OvStoragePlugin_ConnectionSnapshot *snapshot,
    const OvStoragePlugin_LayerHandle *publisher)
{
    ovc_dispatch_realms *realms;
    size_t index;
    char *raw;
    char *sole = NULL;
    bool sole_asked = false;

    realms = (ovc_dispatch_realms *)calloc(1, sizeof(*realms));
    if (realms == NULL || snapshot->connections.len == 0 ||
        snapshot->connections.ptr == NULL) {
        return realms;
    }
    realms->rows = (ovc_dispatch_realm_row *)calloc(
        snapshot->connections.len, sizeof(*realms->rows));
    if (realms->rows == NULL) {
        return realms;
    }
    for (index = 0; index < snapshot->connections.len; ++index) {
        const OvStoragePlugin_Connection *row = &snapshot->connections.ptr[index];
        ovc_dispatch_realm_row listed;
        size_t existing;

        if (row->id.id.ptr == NULL) {
            continue;
        }
        memset(&listed, 0, sizeof(listed));
        listed.id = ovc_dispatch_slice_copy(row->id.id.ptr, row->id.id.len);
        if (listed.id == NULL) {
            continue;
        }
        if (row->owning_target.present && row->owning_target.value.ptr != NULL) {
            listed.target = ovc_dispatch_slice_copy(row->owning_target.value.ptr,
                                                    row->owning_target.value.len);
        } else {
            if (!sole_asked) {
                sole = ovc_dispatch_sole_owning_target(publisher);
                sole_asked = true;
            }
            listed.target =
                sole != NULL ? ovc_dispatch_slice_copy(sole, strlen(sole)) : NULL;
        }
        if (row->realm.present && row->realm.value.ptr != NULL) {
            raw = ovc_dispatch_slice_copy(row->realm.value.ptr,
                                          row->realm.value.len);
            listed.realm = raw != NULL ? ovc_realm_normalize(raw) : NULL;
            free(raw);
        }
        for (existing = 0; existing < realms->len; ++existing) {
            if (ovc_dispatch_realm_row_is(&realms->rows[existing],
                                          listed.target, listed.id)) {
                break;
            }
        }
        if (existing < realms->len) {
            free(realms->rows[existing].target);
            free(realms->rows[existing].id);
            free(realms->rows[existing].realm);
        } else {
            ++realms->len;
        }
        realms->rows[existing] = listed;
    }
    free(sole);
    return realms;
}

/* Replace the handle's realm memo with a copy of the latest listing's
 * `realms`, so the memo never answers for more than that listing showed.
 * A failed listing (`realms` NULL) or a copy that cannot be allocated
 * clears the memo: cached answers then decline until a listing succeeds,
 * and the async path stamps "none" as it does after a failed listing. */
static void ovc_dispatch_realm_memo_store(ovstorage_layer_handle_t *handle,
                                         const ovc_dispatch_realms *realms)
{
    ovc_dispatch_realms *copy = NULL;
    ovc_dispatch_realms *previous;

    if (realms != NULL) {
        copy = ovc_dispatch_realms_copy(realms->rows, realms->len);
    }
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    previous = handle->realm_memo;
    handle->realm_memo = copy;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    ovc_dispatch_realms_destroy(previous);
}

/* Resolve, from the handle's realm memo, the realm a synchronous root-info
 * answer's services are stamped with. True when `operation` is ready to
 * convert `root` without a listing: `root` names no publishing connection
 * (which stamps "none", as a listing would), or the memo has the row for
 * its owning target and connection id. A connection's realm is fixed for
 * its id, but an id is unique only within its owning target, so a memo row
 * is reused only for the target it was learned for: a root with no owning
 * target is left to the async path, which names its owner where the Layer
 * has a sole target (as the Rust host does, also off its cached path) and
 * otherwise matches by id alone, which only a fresh listing can show is
 * unambiguous. False when the async path must list. */
static bool ovc_dispatch_realms_from_memo(ovc_dispatch_operation *operation,
                                          const OvStoragePlugin_RootInfo *root)
{
    ovstorage_layer_handle_t *handle = operation->handle;
    const ovc_dispatch_realm_row *row;
    const char *target = NULL;
    const char *id = NULL;
    ovc_dispatch_realms *realms = NULL;
    bool hit = false;

    if (!ovc_dispatch_opt_str_copy(&target, &root->owning_target) ||
        !ovc_dispatch_opt_connection_id_copy(&id, &root->connection_id)) {
        free((void *)target);
        return false;
    }
    if (id == NULL) {
        free((void *)target);
        operation->realms_resolved = true;
        return true;
    }
    if (target == NULL) {
        free((void *)id);
        return false;
    }
    ovc_dispatch_sync_success(ovc_mutex_lock(&handle->mutex));
    row = ovc_dispatch_realms_row(handle->realm_memo, target, id);
    if (row != NULL) {
        realms = ovc_dispatch_realms_copy(row, 1);
        hit = realms != NULL;
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&handle->mutex));
    free((void *)target);
    free((void *)id);
    if (hit) {
        operation->realms = realms;
        operation->realms_resolved = true;
    }
    return hit;
}

/* The connection listing behind a services stamp has completed: record the
 * realms (none when the listing failed, which stamps "none") and convert the
 * held root-info result. */
static void ovc_dispatch_realms_listed(int32_t status,
                                       void *result,
                                       OvStoragePlugin_Error *plugin_error,
                                       void *user_data)
{
    ovc_dispatch_operation *operation;
    OvStoragePlugin_ListConnectionsResult *envelope;
    void *pending;

    (void)status;
    ovc_runtime_thread_enter();
    operation = (ovc_dispatch_operation *)user_data;
    envelope = (OvStoragePlugin_ListConnectionsResult *)result;
    if (plugin_error != NULL) {
        ovc_dispatch_plugin_error_clear(plugin_error, true);
    }
    if (envelope != NULL) {
        operation->realms = ovc_dispatch_realms_from_snapshot(
            &envelope->snapshot, &operation->handle->root);
        ovc_dispatch_connection_snapshot_clear(&envelope->snapshot);
        ovc_dispatch_connection_updates_clear(envelope->updates);
        ovc_abi_free(envelope);
    }
    ovc_dispatch_realm_memo_store(operation->handle, operation->realms);
    pending = operation->pending_result;
    operation->pending_result = NULL;
    ovc_dispatch_deliver(OvStoragePlugin_FFI_STATUS_OK, pending, NULL,
                         operation);
    ovc_runtime_thread_leave();
}

/* Hold `result` and list the handle's connections once, so the conversion
 * can stamp each root's services with its publishing connection's realm. */
static void ovc_dispatch_resolve_realms(ovc_dispatch_operation *operation,
                                        void *result)
{
    OvStoragePlugin_ListConnectionsRequest request;
    OvStoragePlugin_CancelTokenFFI cancel;
    ovstorage_layer_handle_t *handle;

    operation->realms_resolved = true;
    operation->pending_result = result;
    handle = operation->handle;
    if (!ovc_dispatch_invocation_retain(handle)) {
        operation->pending_result = NULL;
        ovc_dispatch_deliver(OvStoragePlugin_FFI_STATUS_OK, result, NULL,
                             operation);
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    cancel = ovc_cancel_token_mint(NULL);
    handle->root.vtable->list_connections(handle->root.state,
                                          &request,
                                          &cancel,
                                          ovc_dispatch_realms_listed,
                                          operation);
    ovc_dispatch_cancel_drop(&cancel);
    ovc_dispatch_operation_leave(handle);
}

static void ovc_dispatch_deliver(int32_t status,
                                 void *result,
                                 OvStoragePlugin_Error *plugin_error,
                                 void *user_data)
{
    ovc_dispatch_operation *operation;
    operation = (ovc_dispatch_operation *)user_data;
    /* The frozen ABI defines pointer presence as the outcome discriminator. */
    (void)status;
    if (plugin_error != NULL) {
        ovc_dispatch_result_discard(operation->kind, result);
        ovc_dispatch_operation_fail(operation,
                                    plugin_error,
                                    true,
                                    "plugin operation failed without an error");
        return;
    }
    if (operation->kind != OVC_DISPATCH_STATUS &&
        operation->kind != OVC_DISPATCH_WATCH_STREAM && result == NULL) {
        ovc_dispatch_operation_fail(
            operation,
            NULL,
            false,
            "plugin completed without an error or required result");
        return;
    }

    if (!operation->realms_resolved &&
        ovc_dispatch_roots_need_realms(operation->kind, result)) {
        ovc_dispatch_resolve_realms(operation, result);
        return;
    }

    switch (operation->kind) {
    case OVC_DISPATCH_INFO_OBJECT: {
        ovstorage_info_t *info;

        info = ovc_dispatch_info_from_object(
            (OvStoragePlugin_ObjectInfo *)result);
        ovc_dispatch_object_info_clear(
            (OvStoragePlugin_ObjectInfo *)result, true);
        if (info == NULL) {
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert object metadata");
            return;
        }
        operation->callback.info(OVSTORAGE_STATUS_OK,
                                 info,
                                 NULL,
                                 operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_INFO_WRITE: {
        OvStoragePlugin_WriteResult *write_result;
        ovstorage_info_t *info;

        write_result = (OvStoragePlugin_WriteResult *)result;
        info = write_result == NULL
                   ? NULL
                   : ovc_dispatch_info_from_object(&write_result->info);
        ovc_dispatch_write_result_clear(write_result);
        if (info == NULL) {
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert write metadata");
            return;
        }
        operation->callback.info(OVSTORAGE_STATUS_OK,
                                 info,
                                 NULL,
                                 operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_INFO_WRITE_STEP: {
        OvStoragePlugin_WriteStep *step;
        ovstorage_info_t *info;
        bool redirects;

        step = (OvStoragePlugin_WriteStep *)result;
        redirects = step != NULL &&
                    step->tag == OvStoragePlugin_WriteStepTag_Redirects;
        info = step != NULL && step->tag == OvStoragePlugin_WriteStepTag_Done
                   ? ovc_dispatch_info_from_object(&step->done.info)
                   : NULL;
        ovc_dispatch_write_step_clear(step);
        if (info == NULL) {
            if (redirects) {
                ovc_dispatch_operation_fail_status(
                    operation,
                    OVSTORAGE_STATUS_UNSUPPORTED,
                    "copy returned redirects but this Stack has no redirect follower");
            } else {
                ovc_dispatch_operation_fail(
                    operation,
                    NULL,
                    false,
                    "could not convert copy metadata");
            }
            return;
        }
        operation->callback.info(OVSTORAGE_STATUS_OK,
                                 info,
                                 NULL,
                                 operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_WRITE_REDIRECT_BATCH: {
        OvStoragePlugin_WriteRedirectBatch *plugin_batch;
        ovstorage_write_redirect_batch_t *batch;

        plugin_batch = (OvStoragePlugin_WriteRedirectBatch *)result;
        batch = ovc_dispatch_public_redirect_batch_from_plugin(
            plugin_batch);
        ovc_dispatch_write_redirect_batch_clear(plugin_batch);
        ovc_abi_free(plugin_batch);
        if (batch == NULL) {
            ovc_dispatch_operation_fail(
                operation,
                NULL,
                false,
                "could not convert write redirects");
            return;
        }
        operation->callback.write_redirect(OVSTORAGE_STATUS_OK,
                                           batch,
                                           NULL,
                                           operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_WRITE_STEP: {
        OvStoragePlugin_WriteStep *step;
        ovstorage_info_t *info;
        ovstorage_write_redirect_batch_t *batch;

        step = (OvStoragePlugin_WriteStep *)result;
        info = NULL;
        batch = NULL;
        if (step != NULL &&
            step->tag == OvStoragePlugin_WriteStepTag_Done) {
            info = ovc_dispatch_info_from_object(&step->done.info);
        } else if (step != NULL &&
                   step->tag ==
                       OvStoragePlugin_WriteStepTag_Redirects) {
            batch = ovc_dispatch_public_redirect_batch_from_plugin(
                &step->redirects);
        }
        ovc_dispatch_write_step_clear(step);
        if (info == NULL && batch == NULL) {
            ovc_dispatch_operation_fail(
                operation,
                NULL,
                false,
                "could not convert continued write result");
            return;
        }
        operation->callback.write_step(OVSTORAGE_STATUS_OK,
                                       info,
                                       batch,
                                       NULL,
                                       operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_INFO_BACKEND_ITEM: {
        OvStoragePlugin_BackendItemInfo *item;
        ovstorage_info_t *info;

        item = (OvStoragePlugin_BackendItemInfo *)result;
        info = ovc_dispatch_info_from_backend_item(item, operation->address);
        ovc_dispatch_backend_item_clear(item, true);
        if (info == NULL) {
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert object metadata");
            return;
        }
        operation->callback.info(OVSTORAGE_STATUS_OK,
                                 info,
                                 NULL,
                                 operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_READ_BYTES: {
        OvStoragePlugin_ReadResult *read_result;
        OvStoragePlugin_Error *local_error;

        read_result = (OvStoragePlugin_ReadResult *)result;
        local_error = NULL;
        if (read_result != NULL &&
            read_result->tag ==
                OvStoragePlugin_ReadResultTag_LocalDelegate) {
            ovstorage_bytes_t mapped;
            ovstorage_info_t *info;

            switch (ovc_dispatch_local_delegate_map(operation,
                                                    read_result,
                                                    &mapped,
                                                    &local_error)) {
            case OVC_DISPATCH_MAP_FAILED:
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail(
                    operation,
                    local_error,
                    true,
                    "could not map a local delegate returned by read");
                return;
            case OVC_DISPATCH_MAP_DELIVERED:
                if (ovc_stream_cancel_scope_is_canceled(
                        operation->stream_scope)) {
                    /* Cancelled while opening or mapping, as the copying
                     * path reports a cancel after its open. */
                    ovstorage_destroy_bytes(&mapped);
                    ovc_dispatch_read_result_clear(read_result, true);
                    ovc_dispatch_operation_fail_status(
                        operation,
                        OVSTORAGE_STATUS_CANCELLED,
                        "read was cancelled");
                    return;
                }
                info = ovc_dispatch_info_from_object(
                    &read_result->local_delegate.info);
                ovc_dispatch_read_result_clear(read_result, true);
                if (info == NULL) {
                    ovstorage_destroy_bytes(&mapped);
                    ovc_dispatch_operation_fail(
                        operation,
                        NULL,
                        false,
                        "could not convert buffered read bytes");
                    return;
                }
                operation->callback.read_bytes(OVSTORAGE_STATUS_OK,
                                               mapped,
                                               info,
                                               NULL,
                                               operation->user_data);
                ovc_dispatch_operation_leave(operation->handle);
                ovc_dispatch_operation_free(operation);
                return;
            case OVC_DISPATCH_MAP_DECLINED:
            default:
                break;
            }
        }
        if (read_result != NULL &&
            read_result->tag ==
                OvStoragePlugin_ReadResultTag_LocalDelegate &&
            !ovc_dispatch_local_delegate_to_stream(operation->handle,
                                                   read_result,
                                                   false,
                                                   NULL,
                                                   0,
                                                   &local_error)) {
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_dispatch_operation_fail(
                operation,
                local_error,
                true,
                "could not open a local delegate returned by read");
            return;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Redirect) {
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_dispatch_operation_fail_status(
                operation,
                OVSTORAGE_STATUS_UNSUPPORTED,
                "read returned a redirect but this Stack has no redirect follower");
            return;
        }
        if (ovc_stream_cancel_scope_is_canceled(
                operation->stream_scope)) {
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_dispatch_operation_fail_status(
                operation,
                OVSTORAGE_STATUS_CANCELLED,
                "read was cancelled");
            return;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Bytes) {
            ovstorage_bytes_t bytes;
            ovstorage_info_t *info;
            bool converted;

            if (operation->has_max_bytes &&
                read_result->bytes.bytes.len > operation->max_bytes) {
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail_status(
                    operation,
                    OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                    "read exceeded the max_bytes cap");
                return;
            }
            memset(&bytes, 0, sizeof(bytes));
            if (read_result->bytes.bytes.ptr != NULL) {
                ovc_bytes_adopt_abi(&bytes,
                                    read_result->bytes.bytes.ptr,
                                    read_result->bytes.bytes.len);
                read_result->bytes.bytes.ptr = NULL;
                read_result->bytes.bytes.len = 0;
                converted = true;
            } else {
                converted = ovc_dispatch_public_bytes_copy(
                    operation->handle,
                    &bytes,
                    NULL,
                    read_result->bytes.bytes.len);
            }
            info = ovc_dispatch_info_from_object(&read_result->bytes.info);
            ovc_dispatch_read_result_clear(read_result, true);
            if (!converted || info == NULL) {
                ovstorage_destroy_bytes(&bytes);
                ovstorage_destroy_info(info);
                ovc_dispatch_operation_fail(
                    operation,
                    NULL,
                    false,
                    "could not convert buffered read bytes");
                return;
            }
            operation->callback.read_bytes(OVSTORAGE_STATUS_OK,
                                           bytes,
                                           info,
                                           NULL,
                                           operation->user_data);
            ovc_dispatch_operation_leave(operation->handle);
            break;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Stream) {
            ovc_stream_pump *pump;

            operation->collected_info = ovc_dispatch_info_from_object(
                &read_result->stream.info);
            if (operation->collected_info != NULL) {
                ovc_dispatch_gather_reserve(operation,
                                            &read_result->stream.info);
            }
            pump = NULL;
            if (operation->collected_info != NULL &&
                ovc_byte_stream_pump_start(
                    &pump,
                    &read_result->stream.stream,
                    read_result,
                    ovc_dispatch_read_result_reclaim,
                    operation->stream_scope,
                    ovc_dispatch_byte_collect_item,
                    ovc_dispatch_stream_terminal,
                    operation) == 0) {
                operation->stream_scope = NULL;
                operation->pump = pump;
                if (!ovc_dispatch_register_pump(operation->handle, pump)) {
                    ovc_stream_pump_destroy(pump);
                    return;
                }
                return;
            }
        }
        ovc_dispatch_read_result_clear(read_result, true);
        ovc_dispatch_operation_fail(
            operation,
            NULL,
            false,
            "read result is not available as buffered bytes");
        return;
    }
    case OVC_DISPATCH_READ_INTO: {
        OvStoragePlugin_ReadResult *read_result;
        OvStoragePlugin_Error *local_error;

        read_result = (OvStoragePlugin_ReadResult *)result;
        local_error = NULL;
        if (read_result != NULL &&
            read_result->tag ==
                OvStoragePlugin_ReadResultTag_LocalDelegate) {
            if (!ovc_dispatch_local_delegate_to_stream(operation->handle,
                                                       read_result,
                                                       true,
                                                       operation->dst,
                                                       operation->dst_cap,
                                                       &local_error)) {
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail(
                    operation,
                    local_error,
                    true,
                    "could not open a local delegate returned by read");
                return;
            }
            operation->dst_direct = true;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Redirect) {
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_dispatch_operation_fail_status(
                operation,
                OVSTORAGE_STATUS_UNSUPPORTED,
                "read returned a redirect but this Stack has no redirect follower");
            return;
        }
        if (ovc_stream_cancel_scope_is_canceled(
                operation->stream_scope)) {
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_dispatch_operation_fail_status(
                operation,
                OVSTORAGE_STATUS_CANCELLED,
                "read was cancelled");
            return;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Bytes) {
            ovstorage_info_t *info;
            size_t length;

            /* The plugin's buffer is copied once, into dst, then freed. */
            length = read_result->bytes.bytes.len;
            if (length > operation->dst_cap) {
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail_status(
                    operation,
                    OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                    "read exceeded dst_len or the max_bytes cap");
                return;
            }
            if (read_result->bytes.bytes.ptr == NULL && length != 0) {
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail(operation,
                                            NULL,
                                            false,
                                            "could not convert read bytes");
                return;
            }
            info = ovc_dispatch_info_from_object(&read_result->bytes.info);
            if (info == NULL) {
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail(operation,
                                            NULL,
                                            false,
                                            "could not convert read metadata");
                return;
            }
            if (length != 0) {
                memcpy(operation->dst, read_result->bytes.bytes.ptr, length);
            }
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_stream_cancel_scope_destroy(operation->stream_scope);
            operation->stream_scope = NULL;
            operation->callback.read_into(OVSTORAGE_STATUS_OK,
                                          length,
                                          info,
                                          NULL,
                                          operation->user_data);
            ovc_dispatch_operation_leave(operation->handle);
            break;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Stream) {
            ovc_stream_pump *pump;

            operation->collected_info = ovc_dispatch_info_from_object(
                &read_result->stream.info);
            pump = NULL;
            if (operation->collected_info != NULL &&
                ovc_byte_stream_pump_start(
                    &pump,
                    &read_result->stream.stream,
                    read_result,
                    ovc_dispatch_read_result_reclaim,
                    operation->stream_scope,
                    ovc_dispatch_read_into_item,
                    ovc_dispatch_stream_terminal,
                    operation) == 0) {
                operation->stream_scope = NULL;
                operation->pump = pump;
                if (!ovc_dispatch_register_pump(operation->handle, pump)) {
                    ovc_stream_pump_destroy(pump);
                    return;
                }
                return;
            }
        }
        ovc_dispatch_read_result_clear(read_result, true);
        ovc_dispatch_operation_fail(
            operation,
            NULL,
            false,
            "read result is not available as bytes");
        return;
    }
    case OVC_DISPATCH_READ_STREAM: {
        OvStoragePlugin_ReadResult *read_result;
        OvStoragePlugin_Error *local_error;

        read_result = (OvStoragePlugin_ReadResult *)result;
        local_error = NULL;
        if (read_result != NULL &&
            read_result->tag ==
                OvStoragePlugin_ReadResultTag_LocalDelegate &&
            !ovc_dispatch_local_delegate_to_stream(operation->handle,
                                                   read_result,
                                                   false,
                                                   NULL,
                                                   0,
                                                   &local_error)) {
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_dispatch_operation_fail(
                operation,
                local_error,
                true,
                "could not open a local delegate returned by read");
            return;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Redirect) {
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_dispatch_operation_fail_status(
                operation,
                OVSTORAGE_STATUS_UNSUPPORTED,
                "read returned a redirect but this Stack has no redirect follower");
            return;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Bytes) {
            ovstorage_bytes_t bytes;
            ovstorage_bytes_t empty;

            memset(&bytes, 0, sizeof(bytes));
            memset(&empty, 0, sizeof(empty));
            if (ovc_stream_cancel_scope_is_canceled(
                    operation->stream_scope)) {
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail_status(
                    operation,
                    OVSTORAGE_STATUS_CANCELLED,
                    "read stream was cancelled");
                return;
            }
            if (operation->has_max_bytes &&
                read_result->bytes.bytes.len > operation->max_bytes) {
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail_status(
                    operation,
                    OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                    "read exceeded the max_bytes cap");
                return;
            }
            if (!ovc_dispatch_public_bytes_copy(
                    operation->handle,
                    &bytes,
                    read_result->bytes.bytes.ptr,
                    read_result->bytes.bytes.len)) {
                ovc_dispatch_read_result_clear(read_result, true);
                ovc_dispatch_operation_fail(operation,
                                            NULL,
                                            false,
                                            "could not convert read bytes");
                return;
            }
            ovc_dispatch_read_result_clear(read_result, true);
            ovc_stream_cancel_scope_destroy(operation->stream_scope);
            operation->stream_scope = NULL;
            operation->callback.read_stream(bytes,
                                            NULL,
                                            false,
                                            operation->user_data);
            operation->callback.read_stream(empty,
                                            NULL,
                                            true,
                                            operation->user_data);
            ovc_dispatch_operation_leave(operation->handle);
            break;
        }
        if (read_result != NULL &&
            read_result->tag == OvStoragePlugin_ReadResultTag_Stream) {
            ovc_stream_pump *pump;

            pump = NULL;
            if (ovc_byte_stream_pump_start(
                    &pump,
                    &read_result->stream.stream,
                    read_result,
                    ovc_dispatch_read_result_reclaim,
                    operation->stream_scope,
                    ovc_dispatch_byte_pump_item,
                    ovc_dispatch_stream_terminal,
                    operation) == 0) {
                operation->stream_scope = NULL;
                operation->pump = pump;
                if (!ovc_dispatch_register_pump(operation->handle, pump)) {
                    ovc_stream_pump_destroy(pump);
                    return;
                }
                return;
            }
        }
        ovc_dispatch_read_result_clear(read_result, true);
        ovc_dispatch_operation_fail(
            operation,
            NULL,
            false,
            "read result is not available as a byte stream");
        return;
    }
    case OVC_DISPATCH_LOCAL_DELEGATE: {
        OvStoragePlugin_LocalDelegate *plugin_delegate;
        ovstorage_local_delegate_t *delegate;

        plugin_delegate = (OvStoragePlugin_LocalDelegate *)result;
        delegate = ovc_dispatch_local_delegate_from_plugin(plugin_delegate);
        ovc_dispatch_local_delegate_clear(plugin_delegate);
        if (delegate == NULL) {
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert local delegate");
            return;
        }
        operation->callback.local_delegate(OVSTORAGE_STATUS_OK,
                                           delegate,
                                           NULL,
                                           operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_STATUS:
        if (result != NULL) {
            ovc_abi_free(result);
        }
        operation->callback.status(OVSTORAGE_STATUS_OK,
                                   NULL,
                                   operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    case OVC_DISPATCH_LIST_STREAM: {
        OvStoragePlugin_ListEntryStream *stream;
        ovc_stream_pump *pump;

        stream = (OvStoragePlugin_ListEntryStream *)result;
        pump = NULL;
        if (stream != NULL && stream->next_fn != NULL &&
            stream->drop_fn != NULL &&
            ovc_list_entry_stream_pump_start(
                &pump,
                stream,
                stream,
                ovc_dispatch_list_stream_reclaim,
                operation->stream_scope,
                ovc_dispatch_list_pump_item,
                ovc_dispatch_list_terminal,
                operation) == 0) {
            operation->stream_scope = NULL;
            operation->pump = pump;
            if (!ovc_dispatch_register_pump(operation->handle, pump)) {
                ovc_stream_pump_destroy(pump);
                return;
            }
            return;
        }
        ovc_dispatch_list_stream_reclaim(stream);
        ovc_dispatch_operation_fail(operation,
                                    NULL,
                                    false,
                                    "could not start listing stream");
        return;
    }
    case OVC_DISPATCH_ACCESS: {
        OvStoragePlugin_AccessDecision *plugin_decision;
        ovstorage_access_decision_t decision;

        plugin_decision = (OvStoragePlugin_AccessDecision *)result;
        if (!ovc_dispatch_access_from_plugin(&decision, plugin_decision)) {
            ovc_dispatch_access_clear(plugin_decision);
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert access decision");
            return;
        }
        ovc_dispatch_access_clear(plugin_decision);
        operation->callback.access(OVSTORAGE_STATUS_OK,
                                   decision,
                                   NULL,
                                   operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_CONNECTION: {
        OvStoragePlugin_Connection *plugin_connection;
        ovstorage_connection_t *connection;

        plugin_connection = (OvStoragePlugin_Connection *)result;
        connection = ovc_dispatch_connection_from_plugin(plugin_connection);
        ovc_dispatch_connection_clear(plugin_connection, true);
        if (connection == NULL) {
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert connection");
            return;
        }
        operation->callback.connection(OVSTORAGE_STATUS_OK,
                                       connection,
                                       NULL,
                                       operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_AUTH_STREAM: {
        OvStoragePlugin_AuthEventStream *stream;
        ovc_stream_pump *pump;

        stream = (OvStoragePlugin_AuthEventStream *)result;
        pump = NULL;
        if (stream != NULL && stream->next_fn != NULL &&
            stream->drop_fn != NULL &&
            ovc_auth_stream_pump_start(
                &pump,
                stream,
                stream,
                ovc_dispatch_auth_stream_reclaim,
                operation->stream_scope,
                ovc_dispatch_auth_pump_item,
                ovc_dispatch_auth_terminal,
                operation) == 0) {
            operation->stream_scope = NULL;
            operation->pump = pump;
            if (!ovc_dispatch_register_pump(operation->handle, pump)) {
                ovc_stream_pump_destroy(pump);
                return;
            }
            return;
        }
        ovc_dispatch_auth_stream_reclaim(stream);
        ovc_dispatch_operation_fail(operation,
                                    NULL,
                                    false,
                                    "could not start authentication stream");
        return;
    }
    case OVC_DISPATCH_WATCH_STREAM: {
        ovc_dispatch_watch_cell *cell = operation->watch_cell;

        if (result != NULL) {
            ovc_dispatch_result_discard(operation->kind, result);
            ovc_dispatch_operation_fail(operation, NULL, false,
                "push watch completed with an unexpected result");
            return;
        }
        ovc_dispatch_sync_success(ovc_mutex_lock(&cell->mutex));
        cell->open_completed = true;
        cell->opened_pending = ovc_stream_cancel_scope_claim_readiness(
            cell->scope);
        ovc_dispatch_watch_schedule(cell);
        ovc_dispatch_sync_success(ovc_mutex_unlock(&cell->mutex));
        return;
    }
    case OVC_DISPATCH_ROOT_LIST: {
        OvStoragePlugin_ListAddressRootsResult *envelope;
        ovstorage_root_info_list_t *list;
        bool update_shape_valid;
        bool update_discarded;

        envelope = (OvStoragePlugin_ListAddressRootsResult *)result;
        /* The snapshot's `updates` flag must agree with the presence of the
         * change-stream pointer; drive the (always-NULL here) stream's
         * destructor before converting the snapshot. */
        update_shape_valid =
            envelope->snapshot.updates == (envelope->updates != NULL);
        update_discarded =
            ovc_dispatch_root_updates_discard(envelope->updates);
        list = update_shape_valid && update_discarded
                   ? ovc_dispatch_root_list_from_plugin(&envelope->snapshot,
                                                        operation->realms)
                   : NULL;
        ovc_dispatch_root_snapshot_clear(&envelope->snapshot);
        ovc_abi_free(envelope);
        if (list == NULL) {
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert address roots");
            return;
        }
        operation->callback.root_list(OVSTORAGE_STATUS_OK,
                                      list,
                                      NULL,
                                      operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_ROOT_INFO: {
        OvStoragePlugin_RootInfo *plugin_root;
        ovstorage_root_info_t *root;

        plugin_root = (OvStoragePlugin_RootInfo *)result;
        root = ovc_dispatch_root_info_from_plugin(plugin_root,
                                                  operation->realms,
                                                  &operation->handle->root);
        ovc_dispatch_root_info_clear(plugin_root, true);
        if (root == NULL) {
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert address root");
            return;
        }
        operation->callback.root_info(OVSTORAGE_STATUS_OK,
                                      root,
                                      NULL,
                                      operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_CONNECTION_LIST: {
        OvStoragePlugin_ListConnectionsResult *envelope;
        ovstorage_connection_list_t *list;
        bool update_shape_valid;

        envelope = (OvStoragePlugin_ListConnectionsResult *)result;
        update_shape_valid =
            envelope->snapshot.updates == (envelope->updates != NULL);
        list = update_shape_valid
                   ? ovc_dispatch_connection_list_from_plugin(
                         &envelope->snapshot)
                   : NULL;
        ovc_dispatch_connection_snapshot_clear(&envelope->snapshot);
        ovc_dispatch_connection_updates_clear(envelope->updates);
        ovc_abi_free(envelope);
        if (list == NULL) {
            ovc_dispatch_operation_fail(operation,
                                        NULL,
                                        false,
                                        "could not convert connection list");
            return;
        }
        operation->callback.connection_list(OVSTORAGE_STATUS_OK,
                                            list,
                                            NULL,
                                            operation->user_data);
        ovc_dispatch_operation_leave(operation->handle);
        break;
    }
    case OVC_DISPATCH_CONNECTION_WATCH: {
        OvStoragePlugin_ListConnectionsResult *envelope;
        ovstorage_connection_list_t *list;

        envelope = (OvStoragePlugin_ListConnectionsResult *)result;
        if (envelope->snapshot.updates != (envelope->updates != NULL)) {
            ovc_dispatch_result_discard(operation->kind, result);
            ovc_dispatch_operation_fail(
                operation, NULL, false,
                "connection update stream disagrees with snapshot");
            return;
        }
        list = ovc_dispatch_connection_list_from_plugin(&envelope->snapshot);
        ovc_dispatch_connection_snapshot_clear(&envelope->snapshot);
        if (list == NULL) {
            ovc_dispatch_connection_updates_clear(envelope->updates);
            ovc_abi_free(envelope);
            ovc_dispatch_operation_fail(operation, NULL, false,
                                        "could not convert connection list");
            return;
        }
        operation->initial_connection_snapshot = list;
        ovc_connection_change_stream_pump_set_stream(
            operation->pump, envelope->updates, envelope->updates);
        ovc_abi_free(envelope);
        ovc_dispatch_connection_watch_publish(operation);
        return;
    }
    default:
        ovc_dispatch_result_discard(operation->kind, result);
        ovc_dispatch_operation_fail(operation,
                                    NULL,
                                    false,
                                    "unknown dispatch operation");
        return;
    }
    ovc_dispatch_operation_free(operation);
}

/* The completion entry point a Layer calls, on whichever thread it chooses. */
static void ovc_dispatch_complete(int32_t status,
                                  void *result,
                                  OvStoragePlugin_Error *plugin_error,
                                  void *user_data)
{
    ovc_runtime_thread_enter();
    ovc_dispatch_deliver(status, result, plugin_error, user_data);
    ovc_runtime_thread_leave();
}

static void ovc_dispatch_cancel_drop(OvStoragePlugin_CancelTokenFFI *cancel)
{
    if (cancel != NULL && cancel->state != NULL && cancel->drop != NULL) {
        cancel->drop(cancel->state);
    }
    if (cancel != NULL) {
        memset(cancel, 0, sizeof(*cancel));
    }
}

static void ovc_dispatch_transfer_options_clear(
    OvStoragePlugin_Optional_Str *if_source,
    OvStoragePlugin_IfDestExistsV1 *if_dest,
    OvStoragePlugin_Optional_Str *message)
{
    if (if_source->present) {
        ovc_dispatch_abi_str_clear(&if_source->value);
    }
    if (if_dest->tag == OvStoragePlugin_IfDestExistsTag_MatchEtag) {
        ovc_dispatch_abi_str_clear(&if_dest->match_etag.etag);
    }
    if (message->present) {
        ovc_dispatch_abi_str_clear(&message->value);
    }
}

static void ovc_dispatch_io_request_clear(ovc_dispatch_io_task *task)
{
    OvStoragePlugin_ReadRequest *read;
    OvStoragePlugin_WriteRequest *write;

    if (task == NULL) {
        return;
    }
    switch (task->kind) {
    case OVC_DISPATCH_IO_TASK_STAT:
        ovc_dispatch_abi_str_clear(&task->request.stat.address);
        break;
    case OVC_DISPATCH_IO_TASK_READ:
    case OVC_DISPATCH_IO_TASK_MATERIALIZE:
    case OVC_DISPATCH_IO_TASK_GET_LATEST_VERSION:
        read = &task->request.read;
        ovc_dispatch_abi_str_clear(&read->address);
        if (read->options.if_match.present) {
            ovc_dispatch_abi_str_clear(&read->options.if_match.value);
        }
        break;
    case OVC_DISPATCH_IO_TASK_PROBE:
        ovc_dispatch_abi_str_clear(
            &task->request.layer_connection.target);
        ovc_dispatch_connection_request_clear(
            &task->request.layer_connection.connection);
        break;
    case OVC_DISPATCH_IO_TASK_UPDATE_CONNECTION_ATTRIBUTES:
        ovc_dispatch_update_attributes_request_clear(
            &task->request.update_attributes);
        break;
    case OVC_DISPATCH_IO_TASK_WATCH_DIRECTORY:
        ovc_dispatch_abi_str_clear(
            &task->request.watch_directory.prefix);
        break;
    case OVC_DISPATCH_IO_TASK_WRITE:
    case OVC_DISPATCH_IO_TASK_WRITE_STREAM:
    case OVC_DISPATCH_IO_TASK_WRITE_REDIRECT:
        write = &task->request.write;
        ovc_dispatch_abi_str_clear(&write->address);
        switch (write->body.tag) {
        case OvStoragePlugin_BodyTag_Bytes:
            ovc_dispatch_abi_bytes_clear(&write->body.bytes, false);
            break;
        case OvStoragePlugin_BodyTag_LocalFile:
            ovc_dispatch_abi_str_clear(&write->body.local_file);
            break;
        case OvStoragePlugin_BodyTag_Stream:
            if (write->body.stream.drop_fn != NULL) {
                write->body.stream.drop_fn(write->body.stream.state);
            }
            break;
        default:
            break;
        }
        if (write->options.if_dest.tag ==
            OvStoragePlugin_IfDestExistsTag_MatchEtag) {
            ovc_dispatch_abi_str_clear(
                &write->options.if_dest.match_etag.etag);
        }
        if (write->options.user_metadata.present) {
            ovc_dispatch_abi_key_values_clear(
                &write->options.user_metadata.value);
        }
        if (write->options.message.present) {
            ovc_dispatch_abi_str_clear(&write->options.message.value);
        }
        break;
    case OVC_DISPATCH_IO_TASK_CONTINUE_WRITE:
        ovc_dispatch_abi_str_clear(
            &task->request.continue_write.address);
        ovc_dispatch_write_redirect_batch_clear(
            &task->request.continue_write.redirects);
        ovc_dispatch_redirect_result_batch_clear(
            &task->request.continue_write.results);
        break;
    case OVC_DISPATCH_IO_TASK_LIST:
        ovc_dispatch_abi_str_clear(&task->request.list.prefix);
        break;
    case OVC_DISPATCH_IO_TASK_LIST_VERSIONS:
        ovc_dispatch_abi_str_clear(
            &task->request.list_versions.address);
        break;
    case OVC_DISPATCH_IO_TASK_DELETE:
        ovc_dispatch_abi_str_clear(&task->request.delete_.address);
        if (task->request.delete_.options.if_match.present) {
            ovc_dispatch_abi_str_clear(
                &task->request.delete_.options.if_match.value);
        }
        break;
    case OVC_DISPATCH_IO_TASK_COPY:
        ovc_dispatch_abi_str_clear(&task->request.copy.source);
        ovc_dispatch_abi_str_clear(&task->request.copy.destination);
        ovc_dispatch_transfer_options_clear(
            &task->request.copy.options.if_source,
            &task->request.copy.options.if_dest,
            &task->request.copy.options.message);
        break;
    case OVC_DISPATCH_IO_TASK_RENAME:
        ovc_dispatch_abi_str_clear(&task->request.rename.source);
        ovc_dispatch_abi_str_clear(&task->request.rename.destination);
        ovc_dispatch_transfer_options_clear(
            &task->request.rename.options.if_source,
            &task->request.rename.options.if_dest,
            &task->request.rename.options.message);
        break;
    case OVC_DISPATCH_IO_TASK_CREATE_DIRECTORY:
        ovc_dispatch_abi_str_clear(
            &task->request.create_directory.address);
        break;
    case OVC_DISPATCH_IO_TASK_DELETE_DIRECTORY:
        ovc_dispatch_abi_str_clear(
            &task->request.delete_directory.address);
        break;
    case OVC_DISPATCH_IO_TASK_UPDATE_METADATA:
        ovc_dispatch_update_metadata_request_clear(
            &task->request.update_metadata);
        break;
    case OVC_DISPATCH_IO_TASK_CHECK_ACCESS:
        ovc_dispatch_abi_str_clear(&task->request.check_access.address);
        break;
    case OVC_DISPATCH_IO_TASK_ROOT_INFO_FOR:
        ovc_dispatch_abi_str_clear(&task->request.root_info_for.url);
        break;
    case OVC_DISPATCH_IO_TASK_INVALIDATE_CACHED_METADATA_SUBTREE:
        ovc_dispatch_abi_str_clear(&task->request.invalidate_cached_metadata_subtree);
        break;
    case OVC_DISPATCH_IO_TASK_UPDATE_LAYER_CONFIG:
        ovc_dispatch_abi_str_clear(&task->request.update_layer_config.target);
        ovc_dispatch_abi_str_clear(&task->request.update_layer_config.key);
        ovc_dispatch_config_value_clear(&task->request.update_layer_config.value);
        break;
    case OVC_DISPATCH_IO_TASK_ERROR:
    case OVC_DISPATCH_IO_TASK_LIST_ADDRESS_ROOTS:
    case OVC_DISPATCH_IO_TASK_LIST_CONNECTIONS:
    default:
        /* The two list requests carry only struct_size + a borrowed
         * extensions pointer, so there is nothing owned to release. */
        break;
    }
    memset(&task->request, 0, sizeof(task->request));
}

static ovc_dispatch_io_task *ovc_dispatch_io_task_create(
    ovc_dispatch_operation *operation,
    ovc_dispatch_io_task_kind kind)
{
    ovc_dispatch_io_task *task;

    task = (ovc_dispatch_io_task *)calloc(1, sizeof(*task));
    if (task == NULL) {
        return NULL;
    }
    if (!ovc_dispatch_invocation_retain(operation->handle)) {
        free(task);
        return NULL;
    }
    task->handle = operation->handle;
    task->operation = operation;
    task->kind = kind;
    return task;
}

static bool ovc_dispatch_io_task_is_canceled(
    const ovc_dispatch_io_task *task)
{
    return task->has_cancel && task->cancel.state != NULL &&
           task->cancel.is_canceled != NULL &&
           task->cancel.is_canceled(task->cancel.state);
}

static void ovc_dispatch_io_task_abort(ovc_dispatch_io_task *task,
                                       ovstorage_status_t status,
                                       const char *message)
{
    ovc_dispatch_operation *operation;
    ovstorage_layer_handle_t *handle;

    operation = task->operation;
    handle = task->handle;
    ovc_dispatch_io_request_clear(task);
    if (task->has_cancel) {
        ovc_dispatch_cancel_drop(&task->cancel);
    }
    free(task);
    /* Release the vtable-call lifetime before firing the public callback. */
    ovc_dispatch_operation_leave(handle);
    ovc_dispatch_operation_fail_status(operation, status, message);
}

static void ovc_dispatch_io_task_run(void *argument)
{
    ovc_dispatch_io_task *task;
    OvStoragePlugin_LayerHandle root;
    ovstorage_layer_handle_t *handle;

    task = (ovc_dispatch_io_task *)argument;
    if (task->kind == OVC_DISPATCH_IO_TASK_ERROR) {
        ovc_dispatch_io_task_abort(task,
                                   task->error_status,
                                   task->error_message);
        return;
    }
    if (ovc_dispatch_io_task_is_canceled(task)) {
        ovc_dispatch_io_task_abort(task,
                                   OVSTORAGE_STATUS_CANCELLED,
                                   "operation was cancelled before dispatch");
        return;
    }

    root = task->handle->root;
    switch (task->kind) {
    case OVC_DISPATCH_IO_TASK_STAT:
        root.vtable->stat(root.state,
                          &task->request.stat,
                          &task->cancel,
                          ovc_dispatch_complete,
                          task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_READ:
        root.vtable->read(root.state,
                          &task->request.read,
                          &task->cancel,
                          ovc_dispatch_complete,
                          task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_MATERIALIZE:
        root.vtable->materialize(root.state,
                                 &task->request.read,
                                 &task->cancel,
                                 ovc_dispatch_complete,
                                 task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_GET_LATEST_VERSION:
        root.vtable->get_latest_version(root.state,
                                        &task->request.read,
                                        &task->cancel,
                                        ovc_dispatch_complete,
                                        task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_WRITE:
        root.vtable->write(root.state,
                           &task->request.write,
                           &task->cancel,
                           ovc_dispatch_complete,
                           task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_WRITE_STREAM:
        root.vtable->write_stream(root.state,
                                  &task->request.write,
                                  &task->cancel,
                                  ovc_dispatch_complete,
                                  task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_WRITE_REDIRECT:
        root.vtable->write_redirect(root.state,
                                    &task->request.write,
                                    &task->cancel,
                                    ovc_dispatch_complete,
                                    task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_CONTINUE_WRITE:
        root.vtable->continue_write(
            root.state,
            &task->request.continue_write,
            &task->cancel,
            ovc_dispatch_complete,
            task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_LIST:
        root.vtable->list_stream(root.state,
                                 &task->request.list,
                                 &task->cancel,
                                 ovc_dispatch_complete,
                                 task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_LIST_VERSIONS:
        root.vtable->list_versions(root.state,
                                   &task->request.list_versions,
                                   &task->cancel,
                                   ovc_dispatch_complete,
                                   task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_DELETE:
        root.vtable->delete_(root.state,
                             &task->request.delete_,
                             &task->cancel,
                             ovc_dispatch_complete,
                             task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_COPY:
        root.vtable->copy(root.state,
                          &task->request.copy,
                          &task->cancel,
                          ovc_dispatch_complete,
                          task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_RENAME:
        root.vtable->rename(root.state,
                            &task->request.rename,
                            &task->cancel,
                            ovc_dispatch_complete,
                            task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_CREATE_DIRECTORY:
        root.vtable->create_directory(
            root.state,
            &task->request.create_directory,
            &task->cancel,
            ovc_dispatch_complete,
            task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_DELETE_DIRECTORY:
        root.vtable->delete_directory(
            root.state,
            &task->request.delete_directory,
            &task->cancel,
            ovc_dispatch_complete,
            task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_UPDATE_METADATA:
        root.vtable->update_metadata(
            root.state,
            &task->request.update_metadata,
            &task->cancel,
            ovc_dispatch_complete,
            task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_CHECK_ACCESS:
        root.vtable->check_access(root.state,
                                  &task->request.check_access,
                                  &task->cancel,
                                  ovc_dispatch_complete,
                                  task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_LIST_ADDRESS_ROOTS:
        root.vtable->list_address_roots(root.state,
                                        &task->request.list_address_roots,
                                        &task->cancel,
                                        ovc_dispatch_complete,
                                        task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_ROOT_INFO_FOR:
        root.vtable->root_info_for(root.state,
                                   &task->request.root_info_for,
                                   &task->cancel,
                                   ovc_dispatch_complete,
                                   task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_INVALIDATE_CACHED_METADATA_SUBTREE: {
        OvStoragePlugin_Error *error;

        error = root.vtable->invalidate_cached_metadata_subtree(
            root.state,
            &task->request.invalidate_cached_metadata_subtree);
        /* The synchronous slot borrows its address for the duration of the call. */
        ovc_dispatch_abi_str_clear(&task->request.invalidate_cached_metadata_subtree);
        /* The slot takes no token, so a cancel that lands mid-sweep is
         * observed here: the sweep has run, but the caller asked to stop. */
        if (error == NULL && ovc_dispatch_io_task_is_canceled(task)) {
            ovc_dispatch_io_task_abort(task,
                                       OVSTORAGE_STATUS_CANCELLED,
                                       "operation was cancelled during the sweep");
            return;
        }
        ovc_dispatch_complete(error == NULL ? OvStoragePlugin_FFI_STATUS_OK
                                            : OvStoragePlugin_FFI_STATUS_ERR,
                              NULL,
                              error,
                              task->operation);
        break;
    }
    case OVC_DISPATCH_IO_TASK_UPDATE_LAYER_CONFIG:
        /* The root proxy's passthrough declines a NULL inner slot itself;
         * this guards a root that is not wrapped in that proxy. */
        if (root.vtable->update_layer_config == NULL) {
            ovc_dispatch_io_task_abort(
                task,
                OVSTORAGE_STATUS_UNSUPPORTED,
                "the Layer does not support update_layer_config");
            return;
        }
        root.vtable->update_layer_config(
            root.state,
            &task->request.update_layer_config,
            &task->cancel,
            ovc_dispatch_complete,
            task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_LIST_CONNECTIONS:
        root.vtable->list_connections(root.state,
                                      &task->request.list_connections,
                                      &task->cancel,
                                      ovc_dispatch_complete,
                                      task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_PROBE:
        root.vtable->probe(root.state,
                           &task->request.layer_connection,
                           &task->cancel,
                           ovc_dispatch_complete,
                           task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_UPDATE_CONNECTION_ATTRIBUTES:
        root.vtable->update_connection_attributes(
            root.state,
            &task->request.update_attributes,
            &task->cancel,
            ovc_dispatch_complete,
            task->operation);
        break;
    case OVC_DISPATCH_IO_TASK_WATCH_DIRECTORY: {
        OvStoragePlugin_ChangeSink sink;

        memset(&sink, 0, sizeof(sink));
        sink.struct_size = sizeof(sink);
        sink.context = task->operation->watch_cell;
        sink.on_event = ovc_dispatch_watch_sink_event;
        sink.on_terminal = ovc_dispatch_watch_sink_terminal;
        root.vtable->watch_directory_push(
            &root,
            &task->request.watch_directory,
            &task->cancel,
            &sink,
            ovc_dispatch_complete,
            task->operation);
        break;
    }
    case OVC_DISPATCH_IO_TASK_ERROR:
    default:
        abort();
    }

    /* The v2 handshake moves nested request allocations into the Layer. */
    memset(&task->request, 0, sizeof(task->request));
    ovc_dispatch_cancel_drop(&task->cancel);
    task->has_cancel = false;
    handle = task->handle;
    free(task);
    ovc_dispatch_operation_leave(handle);
}

static void ovc_dispatch_io_task_submit(ovc_dispatch_io_task *task)
{
    if (ovc_runtime_submit(ovc_dispatch_io_task_run, task) != 0) {
        ovc_dispatch_io_task_abort(task,
                                   OVSTORAGE_STATUS_INTERNAL,
                                   "operation could not be queued");
    }
}

static bool ovc_dispatch_address_valid(const char *address)
{
    return address != NULL && ovc_dispatch_utf8_valid(address);
}

/* ------------------------------------------------------------------------- */
/* Object operations. */

void ovstorage_stat(const ovstorage_layer_handle_t *handle,
                    const char *address,
                    const ovstorage_stat_options_t *options,
                    const ovstorage_cancel_token_t *cancel,
                    ovstorage_info_callback_t on_complete,
                    void *user_data)
{
    OvStoragePlugin_StatRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.info = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_OBJECT,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "stat needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    valid = ovc_dispatch_address_valid(address) &&
            ovc_dispatch_stat_options(&request.options, options);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_INFO_OBJECT,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_OBJECT,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(operation,
                                       OVC_DISPATCH_IO_TASK_STAT);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a stat dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "stat arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.stat = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

static void ovc_dispatch_read_start(const ovstorage_layer_handle_t *handle,
                                    const char *address,
                                    const ovstorage_read_options_t *options,
                                    const ovstorage_cancel_token_t *cancel,
                                    ovc_dispatch_operation_kind kind,
                                    ovc_dispatch_callback callback,
                                    void *user_data,
                                    void *dst,
                                    size_t dst_len)
{
    OvStoragePlugin_ReadRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    ovc_dispatch_io_task_kind task_kind;
    bool valid;

    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(kind,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "read needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    valid = ovc_dispatch_address_valid(address) &&
            ovc_dispatch_read_options(&request.options, options) &&
            (dst != NULL || dst_len == 0);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        kind,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovstorage_plugin_read_request_release(&request);
        ovc_dispatch_fire_inline_error(kind,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    if (options != NULL &&
        (kind == OVC_DISPATCH_READ_BYTES || kind == OVC_DISPATCH_READ_STREAM)) {
        operation->has_max_bytes = options->has_max_bytes;
        operation->max_bytes = options->max_bytes;
        operation->has_range = options->has_range;
        operation->range_start = options->range_start;
        operation->has_range_end = options->has_range_end;
        operation->range_end_inclusive = options->range_end_inclusive;
    }
    if (kind == OVC_DISPATCH_READ_INTO) {
        operation->dst = (uint8_t *)dst;
        operation->dst_cap = dst_len;
        if (options != NULL && options->has_max_bytes &&
            options->max_bytes < (uint64_t)dst_len) {
            operation->dst_cap = (size_t)options->max_bytes;
        }
        /* The Layer sees the cap as a max_bytes, so a backend that can
         * refuse an oversized payload before transferring it does. */
        request.options.max_bytes.present = true;
        request.options.max_bytes.value = (uint64_t)operation->dst_cap;
    }
    task_kind = kind == OVC_DISPATCH_LOCAL_DELEGATE
                    ? OVC_DISPATCH_IO_TASK_MATERIALIZE
                    : OVC_DISPATCH_IO_TASK_READ;
    task = ovc_dispatch_io_task_create(operation, task_kind);
    if (task == NULL) {
        ovstorage_plugin_read_request_release(&request);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a read dispatch task");
        return;
    }
    if (!valid) {
        ovstorage_plugin_read_request_release(&request);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "read arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    if (kind == OVC_DISPATCH_READ_BYTES ||
        kind == OVC_DISPATCH_READ_STREAM ||
        kind == OVC_DISPATCH_READ_INTO) {
        operation->stream_scope = ovc_stream_cancel_scope_create(cancel);
        if (operation->stream_scope == NULL) {
            ovstorage_plugin_read_request_release(&request);
            task->kind = OVC_DISPATCH_IO_TASK_ERROR;
            task->error_status = OVSTORAGE_STATUS_INTERNAL;
            task->error_message =
                "could not create stream cancellation state";
            ovc_dispatch_io_task_submit(task);
            return;
        }
        ffi_cancel = ovc_stream_cancel_scope_mint_producer(
            operation->stream_scope);
    } else {
        ffi_cancel = ovc_cancel_token_mint(cancel);
    }
    task->request.read = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_read_bytes(const ovstorage_layer_handle_t *handle,
                          const char *address,
                          const ovstorage_read_options_t *options,
                          const ovstorage_cancel_token_t *cancel,
                          ovstorage_read_bytes_callback_t on_complete,
                          void *user_data)
{
    ovc_dispatch_callback callback;

    if (on_complete == NULL) {
        return;
    }
    callback.read_bytes = on_complete;
    ovc_dispatch_read_start(handle,
                            address,
                            options,
                            cancel,
                            OVC_DISPATCH_READ_BYTES,
                            callback,
                            user_data,
                            NULL,
                            0);
}

void ovstorage_read_stream(const ovstorage_layer_handle_t *handle,
                           const char *address,
                           const ovstorage_read_options_t *options,
                           const ovstorage_cancel_token_t *cancel,
                           ovstorage_read_stream_callback_t on_complete,
                           void *user_data)
{
    ovc_dispatch_callback callback;

    if (on_complete == NULL) {
        return;
    }
    callback.read_stream = on_complete;
    ovc_dispatch_read_start(handle,
                            address,
                            options,
                            cancel,
                            OVC_DISPATCH_READ_STREAM,
                            callback,
                            user_data,
                            NULL,
                            0);
}

void ovstorage_read_into(const ovstorage_layer_handle_t *handle,
                         const char *address,
                         const ovstorage_read_options_t *options,
                         const ovstorage_cancel_token_t *cancel,
                         void *dst,
                         size_t dst_len,
                         ovstorage_read_into_callback_t on_complete,
                         void *user_data)
{
    ovc_dispatch_callback callback;

    if (on_complete == NULL) {
        return;
    }
    callback.read_into = on_complete;
    ovc_dispatch_read_start(handle,
                            address,
                            options,
                            cancel,
                            OVC_DISPATCH_READ_INTO,
                            callback,
                            user_data,
                            dst,
                            dst_len);
}

void ovstorage_read_local_file(const ovstorage_layer_handle_t *handle,
                               const char *address,
                               const ovstorage_read_options_t *options,
                               const ovstorage_cancel_token_t *cancel,
                               ovstorage_read_local_file_callback_t on_complete,
                               void *user_data)
{
    ovc_dispatch_callback callback;

    if (on_complete == NULL) {
        return;
    }
    callback.local_delegate = on_complete;
    ovc_dispatch_read_start(handle,
                            address,
                            options,
                            cancel,
                            OVC_DISPATCH_LOCAL_DELEGATE,
                            callback,
                            user_data,
                            NULL,
                            0);
}

void ovstorage_write(const ovstorage_layer_handle_t *handle,
                     const char *address,
                     const uint8_t *data,
                     size_t len,
                     const ovstorage_write_options_t *options,
                     const ovstorage_cancel_token_t *cancel,
                     ovstorage_info_callback_t on_complete,
                     void *user_data)
{
    OvStoragePlugin_WriteRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    const char *reason;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.info = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_WRITE,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "write needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.body.tag = OvStoragePlugin_BodyTag_Bytes;
    reason = "write arguments are invalid";
    valid = ovc_dispatch_address_valid(address) &&
            !(data == NULL && len != 0) &&
            ovc_dispatch_write_options(&request.options, options, &reason);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address) &&
                ovc_dispatch_abi_bytes_copy(&request.body.bytes, data, len);
    }
    request.options.size_hint.present = true;
    request.options.size_hint.value = (uint64_t)len;
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_INFO_WRITE,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_abi_bytes_clear(&request.body.bytes, false);
        ovc_dispatch_write_options_clear(&request.options);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_WRITE,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(operation,
                                       OVC_DISPATCH_IO_TASK_WRITE);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_abi_bytes_clear(&request.body.bytes, false);
        ovc_dispatch_write_options_clear(&request.options);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a write dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_abi_bytes_clear(&request.body.bytes, false);
        ovc_dispatch_write_options_clear(&request.options);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = reason;
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.write = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_write_stream(const ovstorage_layer_handle_t *handle,
                            const char *address,
                            ovstorage_write_stream_t *stream_slot,
                            const ovstorage_write_options_t *options,
                            const ovstorage_cancel_token_t *cancel,
                            ovstorage_info_callback_t on_complete,
                            void *user_data)
{
    OvStoragePlugin_WriteRequest request;
    ovc_dispatch_write_stream *stream;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    const char *reason;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.info = on_complete;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    reason = "write_stream arguments are invalid";
    valid = handle != NULL &&
            ovc_dispatch_address_valid(address) &&
            stream_slot != NULL &&
            stream_slot->next != NULL &&
            stream_slot->drop != NULL &&
            ovc_dispatch_write_options(&request.options, options, &reason);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address);
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_write_options_clear(&request.options);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_WRITE,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       reason);
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_INFO_WRITE,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_write_options_clear(&request.options);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_WRITE,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_WRITE_STREAM);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_write_options_clear(&request.options);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a write_stream dispatch task");
        return;
    }
    stream = (ovc_dispatch_write_stream *)calloc(1, sizeof(*stream));
    if (stream == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_write_options_clear(&request.options);
        ovc_dispatch_io_task_abort(
            task,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a write_stream adapter");
        return;
    }

    stream->source = *stream_slot;
    memset(stream_slot, 0, sizeof(*stream_slot));
    request.body.tag = OvStoragePlugin_BodyTag_Stream;
    request.body.stream.state = stream;
    request.body.stream.next_fn = ovc_dispatch_write_stream_next;
    request.body.stream.drop_fn = ovc_dispatch_write_stream_drop;
    task->request.write = request;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_write_redirect(const ovstorage_layer_handle_t *handle,
                              const char *address,
                              const ovstorage_write_options_t *options,
                              const ovstorage_cancel_token_t *cancel,
                              ovstorage_write_redirect_callback_t on_complete,
                              void *user_data)
{
    OvStoragePlugin_WriteRequest request;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    const char *reason;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.write_redirect = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_WRITE_REDIRECT_BATCH,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "write_redirect needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.body.tag = OvStoragePlugin_BodyTag_Bytes;
    reason = "write_redirect arguments are invalid";
    valid = ovc_dispatch_address_valid(address) &&
            ovc_dispatch_write_options(&request.options, options, &reason);
    if (valid) {
        valid =
            ovc_dispatch_abi_cstring_copy(&request.address, address) &&
            ovc_dispatch_abi_bytes_copy(&request.body.bytes, NULL, 0);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_WRITE_REDIRECT_BATCH,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_abi_bytes_clear(&request.body.bytes, false);
        ovc_dispatch_write_options_clear(&request.options);
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_WRITE_REDIRECT_BATCH,
            callback,
            user_data,
            OVSTORAGE_STATUS_INTERNAL,
            "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_WRITE_REDIRECT);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_abi_bytes_clear(&request.body.bytes, false);
        ovc_dispatch_write_options_clear(&request.options);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a write_redirect dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_abi_bytes_clear(&request.body.bytes, false);
        ovc_dispatch_write_options_clear(&request.options);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = reason;
        ovc_dispatch_io_task_submit(task);
        return;
    }
    task->request.write = request;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_continue_write(const ovstorage_layer_handle_t *handle,
                              const char *address,
                              const ovstorage_write_redirect_batch_t *redirects,
                              const ovstorage_redirect_result_batch_t *results,
                              const ovstorage_cancel_token_t *cancel,
                              ovstorage_write_step_callback_t on_complete,
                              void *user_data)
{
    OvStoragePlugin_ContinueWriteRequest request;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.write_step = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_WRITE_STEP,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "continue_write needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    valid = ovc_dispatch_address_valid(address) &&
            redirects != NULL &&
            results != NULL;
    if (valid) {
        valid =
            ovc_dispatch_abi_cstring_copy(&request.address, address) &&
            ovc_dispatch_redirect_batch_to_plugin(
                &request.redirects, redirects) &&
            ovc_dispatch_redirect_results_to_plugin(
                &request.results, results, redirects);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_WRITE_STEP,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_write_redirect_batch_clear(&request.redirects);
        ovc_dispatch_redirect_result_batch_clear(&request.results);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_WRITE_STEP,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_CONTINUE_WRITE);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_write_redirect_batch_clear(&request.redirects);
        ovc_dispatch_redirect_result_batch_clear(&request.results);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a continue_write dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_write_redirect_batch_clear(&request.redirects);
        ovc_dispatch_redirect_result_batch_clear(&request.results);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "continue_write arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    task->request.continue_write = request;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_delete(const ovstorage_layer_handle_t *handle,
                      const char *address,
                      const ovstorage_cancel_token_t *cancel,
                      ovstorage_status_callback_t on_complete,
                      void *user_data)
{
    OvStoragePlugin_DeleteRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.status = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "delete needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.options.struct_size = sizeof(request.options);
    valid = ovc_dispatch_address_valid(address);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_STATUS,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(operation,
                                       OVC_DISPATCH_IO_TASK_DELETE);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a delete dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "delete arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.delete_ = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

/* Completion sink for a fire-and-forget invalidation: the sweep's effect is
 * the point of the call, so a NULL `on_complete` discards the status instead
 * of discarding the request. */
static void ovc_dispatch_status_discard(ovstorage_status_t status,
                                        const ovstorage_error_t *error,
                                        void *user_data)
{
    (void)status;
    (void)error;
    (void)user_data;
}

void ovstorage_invalidate_cached_metadata_subtree(
    const ovstorage_layer_handle_t *handle,
    const char *address,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_status_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_Str request;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        on_complete = ovc_dispatch_status_discard;
        user_data = NULL;
    }
    callback.status = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_STATUS,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "invalidate_cached_metadata_subtree needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    valid = ovc_dispatch_address_valid(address);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request, address);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_STATUS,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request);
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_STATUS,
            callback,
            user_data,
            OVSTORAGE_STATUS_INTERNAL,
            "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_INVALIDATE_CACHED_METADATA_SUBTREE);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate an invalidate_cached_metadata_subtree dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "invalidate_cached_metadata_subtree arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    task->request.invalidate_cached_metadata_subtree = request;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

/* Shared tail of the two streamed listing entry points: the request is
 * marshalled by the caller, the operation is a LIST_STREAM whose cancel
 * scope stays live for the whole walk, and the task carries the producer
 * token minted from that scope. */
static void ovc_dispatch_submit_list_stream(
    ovstorage_layer_handle_t *handle,
    ovc_dispatch_io_task_kind kind,
    ovc_dispatch_io_request *request,
    OvStoragePlugin_Str *owned_string,
    bool valid,
    const char *invalid_reason,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_list_entry_callback_t on_event,
    void *user_data)
{
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;

    callback.list_entries = on_event;
    operation = ovc_dispatch_operation_create(
        handle, OVC_DISPATCH_LIST_STREAM, callback, user_data, NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(owned_string);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_LIST_STREAM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(operation, kind);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(owned_string);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a listing dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(owned_string);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = invalid_reason;
        ovc_dispatch_io_task_submit(task);
        return;
    }
    operation->stream_scope = ovc_stream_cancel_scope_create(cancel);
    if (operation->stream_scope == NULL) {
        ovc_dispatch_abi_str_clear(owned_string);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INTERNAL;
        task->error_message = "could not create listing cancellation state";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    task->request = *request;
    task->cancel = ovc_stream_cancel_scope_mint_producer(
        operation->stream_scope);
    task->has_cancel = true;
    memset(request, 0, sizeof(*request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_list(const ovstorage_layer_handle_t *handle,
                    const char *prefix,
                    const ovstorage_list_options_t *options,
                    const ovstorage_cancel_token_t *cancel,
                    ovstorage_list_entry_callback_t on_event,
                    void *user_data)
{
    ovc_dispatch_io_request request;
    ovc_dispatch_callback callback;
    bool valid;

    if (on_event == NULL) {
        return;
    }
    if (handle == NULL) {
        callback.list_entries = on_event;
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_LIST_STREAM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "list needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.list.struct_size = sizeof(request.list);
    ovc_dispatch_list_options(&request.list.options, options);
    valid = ovc_dispatch_address_valid(prefix) &&
            ovc_dispatch_abi_cstring_copy(&request.list.prefix, prefix);
    ovc_dispatch_submit_list_stream((ovstorage_layer_handle_t *)handle,
                                    OVC_DISPATCH_IO_TASK_LIST,
                                    &request,
                                    &request.list.prefix,
                                    valid,
                                    "list arguments are invalid",
                                    cancel,
                                    on_event,
                                    user_data);
}

void ovstorage_list_versions(const ovstorage_layer_handle_t *handle,
                             const char *address,
                             const ovstorage_cancel_token_t *cancel,
                             ovstorage_list_entry_callback_t on_event,
                             void *user_data)
{
    ovc_dispatch_io_request request;
    ovc_dispatch_callback callback;
    bool valid;

    if (on_event == NULL) {
        return;
    }
    if (handle == NULL) {
        callback.list_entries = on_event;
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_LIST_STREAM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "list_versions needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.list_versions.struct_size = sizeof(request.list_versions);
    ovc_dispatch_list_versions_options(&request.list_versions.options);
    valid = ovc_dispatch_address_valid(address) &&
            ovc_dispatch_abi_cstring_copy(&request.list_versions.address,
                                          address);
    ovc_dispatch_submit_list_stream((ovstorage_layer_handle_t *)handle,
                                    OVC_DISPATCH_IO_TASK_LIST_VERSIONS,
                                    &request,
                                    &request.list_versions.address,
                                    valid,
                                    "list_versions arguments are invalid",
                                    cancel,
                                    on_event,
                                    user_data);
}

void ovstorage_get_latest_version(
    const ovstorage_layer_handle_t *handle,
    const char *address,
    const ovstorage_read_options_t *options,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_info_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_ReadRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.info = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_OBJECT,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "get_latest_version needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    valid = ovc_dispatch_address_valid(address) &&
            ovc_dispatch_read_options(&request.options, options);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_INFO_OBJECT,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovstorage_plugin_read_request_release(&request);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_OBJECT,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_GET_LATEST_VERSION);
    if (task == NULL) {
        ovstorage_plugin_read_request_release(&request);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a get_latest_version dispatch task");
        return;
    }
    if (!valid) {
        ovstorage_plugin_read_request_release(&request);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "get_latest_version arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.read = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_watch_directory(
    const ovstorage_layer_handle_t *handle,
    const char *prefix,
    const ovstorage_watch_directory_options_t *options,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_watch_directory_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_WatchDirectoryRequest request;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.watch = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_WATCH_STREAM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "watch_directory needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.options.struct_size = sizeof(request.options);
    request.options.include_metadata_changes = true;
    request.options.poll_interval_ms = 1000;
    valid = ovc_dispatch_address_valid(prefix);
    if (options != NULL) {
        request.options.recursive = options->recursive;
        request.options.include_metadata_changes =
            options->include_metadata_changes;
        if (options->poll_interval_ms != 0) {
            request.options.poll_interval_ms =
                options->poll_interval_ms;
        }
    }
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.prefix, prefix);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_WATCH_STREAM,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.prefix);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_WATCH_STREAM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_WATCH_DIRECTORY);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.prefix);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a watch_directory dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.prefix);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "watch_directory arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    operation->stream_scope = ovc_stream_cancel_scope_create(cancel);
    if (operation->stream_scope == NULL) {
        ovc_dispatch_abi_str_clear(&request.prefix);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INTERNAL;
        task->error_message =
            "could not create directory watch cancellation state";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    if (ovc_dispatch_watch_cell_create(operation) == NULL) {
        ovc_dispatch_abi_str_clear(&request.prefix);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INTERNAL;
        task->error_message = "could not allocate directory watch delivery state";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    task->request.watch_directory = request;
    task->cancel = ovc_stream_cancel_scope_mint_producer(
        operation->stream_scope);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_copy(const ovstorage_layer_handle_t *handle,
                    const char *src,
                    const char *dest,
                    const ovstorage_copy_options_t *options,
                    const ovstorage_cancel_token_t *cancel,
                    ovstorage_info_callback_t on_complete,
                    void *user_data)
{
    OvStoragePlugin_CopyRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    const char *reason;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.info = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_WRITE_STEP,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "copy needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.options.struct_size = sizeof(request.options);
    reason = "copy arguments are invalid";
    valid = ovc_dispatch_address_valid(src) &&
            ovc_dispatch_address_valid(dest) &&
            ovc_dispatch_if_dest_from_precondition(
                &request.options.if_dest,
                options != NULL && options->no_overwrite,
                options != NULL ? options->if_match_etag : NULL,
                &reason);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.source, src) &&
                ovc_dispatch_abi_cstring_copy(&request.destination, dest);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_INFO_WRITE_STEP,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.source);
        ovc_dispatch_abi_str_clear(&request.destination);
        ovc_dispatch_if_dest_clear(&request.options.if_dest);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_WRITE_STEP,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(operation,
                                       OVC_DISPATCH_IO_TASK_COPY);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.source);
        ovc_dispatch_abi_str_clear(&request.destination);
        ovc_dispatch_if_dest_clear(&request.options.if_dest);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a copy dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.source);
        ovc_dispatch_abi_str_clear(&request.destination);
        ovc_dispatch_if_dest_clear(&request.options.if_dest);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = reason;
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.copy = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_rename(const ovstorage_layer_handle_t *handle,
                      const char *src,
                      const char *dest,
                      const ovstorage_copy_options_t *options,
                      const ovstorage_cancel_token_t *cancel,
                      ovstorage_status_callback_t on_complete,
                      void *user_data)
{
    OvStoragePlugin_RenameRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    const char *reason;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.status = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "rename needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.options.struct_size = sizeof(request.options);
    reason = "rename arguments are invalid";
    valid = ovc_dispatch_address_valid(src) &&
            ovc_dispatch_address_valid(dest) &&
            ovc_dispatch_if_dest_from_precondition(
                &request.options.if_dest,
                options != NULL && options->no_overwrite,
                options != NULL ? options->if_match_etag : NULL,
                &reason);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.source, src) &&
                ovc_dispatch_abi_cstring_copy(&request.destination, dest);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_STATUS,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.source);
        ovc_dispatch_abi_str_clear(&request.destination);
        ovc_dispatch_if_dest_clear(&request.options.if_dest);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(operation,
                                       OVC_DISPATCH_IO_TASK_RENAME);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.source);
        ovc_dispatch_abi_str_clear(&request.destination);
        ovc_dispatch_if_dest_clear(&request.options.if_dest);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a rename dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.source);
        ovc_dispatch_abi_str_clear(&request.destination);
        ovc_dispatch_if_dest_clear(&request.options.if_dest);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = reason;
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.rename = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_create_directory(
    const ovstorage_layer_handle_t *handle,
    const char *address,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_info_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_CreateDirectoryRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.info = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_BACKEND_ITEM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "create_directory needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.options.struct_size = sizeof(request.options);
    valid = ovc_dispatch_address_valid(address);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_INFO_BACKEND_ITEM,
        callback,
        user_data,
        valid ? address : NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_BACKEND_ITEM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_CREATE_DIRECTORY);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a create_directory dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "create_directory arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.create_directory = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_delete_directory(
    const ovstorage_layer_handle_t *handle,
    const char *address,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_status_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_DeleteDirectoryRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.status = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "delete_directory needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.options.struct_size = sizeof(request.options);
    valid = ovc_dispatch_address_valid(address);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_STATUS,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_DELETE_DIRECTORY);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a delete_directory dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "delete_directory arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.delete_directory = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

static void ovc_dispatch_update_metadata_request_clear(
    OvStoragePlugin_UpdateMetadataRequest *request)
{
    ovc_dispatch_abi_str_clear(&request->address);
    ovc_dispatch_abi_key_values_clear(&request->options.user_metadata_set);
    ovc_dispatch_list_str_clear(&request->options.user_metadata_remove);
    memset(request, 0, sizeof(*request));
}

static bool ovc_dispatch_metadata_patch_copy(
    OvStoragePlugin_KeyValueList *set_entries,
    OvStoragePlugin_List_Str *remove_keys,
    const ovstorage_update_metadata_options_t *options)
{
    size_t index;
    size_t set_len;
    size_t remove_len;
    size_t set_capacity;
    size_t remove_capacity;

    set_len = options == NULL ? 0 : options->set_len;
    remove_len = options == NULL ? 0 : options->remove_len;
    set_capacity = set_len == 0 ? 1 : set_len;
    remove_capacity = remove_len == 0 ? 1 : remove_len;
    if (set_capacity > SIZE_MAX / sizeof(*set_entries->ptr) ||
        remove_capacity > SIZE_MAX / sizeof(*remove_keys->ptr)) {
        return false;
    }
    set_entries->ptr = (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
        set_capacity * sizeof(*set_entries->ptr));
    remove_keys->ptr = (OvStoragePlugin_Str *)ovc_abi_alloc(
        remove_capacity * sizeof(*remove_keys->ptr));
    if (set_entries->ptr == NULL || remove_keys->ptr == NULL) {
        ovc_dispatch_abi_key_values_clear(set_entries);
        ovc_dispatch_list_str_clear(remove_keys);
        return false;
    }
    memset(set_entries->ptr,
           0,
           set_capacity * sizeof(*set_entries->ptr));
    memset(remove_keys->ptr,
           0,
           remove_capacity * sizeof(*remove_keys->ptr));
    for (index = 0; index < set_len; ++index) {
        set_entries->len = index + 1;
        if (!ovc_dispatch_abi_cstring_copy(
                &set_entries->ptr[index].key,
                options->set_entries[index].key) ||
            !ovc_dispatch_abi_cstring_copy(
                &set_entries->ptr[index].value,
                options->set_entries[index].value)) {
            ovc_dispatch_abi_key_values_clear(set_entries);
            ovc_dispatch_list_str_clear(remove_keys);
            return false;
        }
    }
    for (index = 0; index < remove_len; ++index) {
        remove_keys->len = index + 1;
        if (!ovc_dispatch_abi_cstring_copy(&remove_keys->ptr[index],
                                           options->remove_keys[index])) {
            ovc_dispatch_abi_key_values_clear(set_entries);
            ovc_dispatch_list_str_clear(remove_keys);
            return false;
        }
    }
    return true;
}

static bool ovc_dispatch_update_metadata_request_init(
    OvStoragePlugin_UpdateMetadataRequest *request,
    const char *address,
    const ovstorage_update_metadata_options_t *options)
{
    memset(request, 0, sizeof(*request));
    request->struct_size = sizeof(*request);
    request->options.struct_size = sizeof(request->options);
    if (options == NULL || !ovc_dispatch_abi_cstring_copy(&request->address,
                                                          address)) {
        return false;
    }
    if (!ovc_dispatch_metadata_patch_copy(
            &request->options.user_metadata_set,
            &request->options.user_metadata_remove,
            options)) {
        ovc_dispatch_update_metadata_request_clear(request);
        return false;
    }
    return true;
}

void ovstorage_update_metadata(
    const ovstorage_layer_handle_t *handle,
    const char *address,
    const ovstorage_update_metadata_options_t *options,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_info_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_UpdateMetadataRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.info = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_BACKEND_ITEM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "update_metadata needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    valid = ovc_dispatch_address_valid(address) &&
            ovc_dispatch_update_metadata_request_init(&request,
                                                      address,
                                                      options);
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_INFO_BACKEND_ITEM,
        callback,
        user_data,
        valid ? address : NULL);
    if (operation == NULL) {
        ovc_dispatch_update_metadata_request_clear(&request);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_INFO_BACKEND_ITEM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_UPDATE_METADATA);
    if (task == NULL) {
        ovc_dispatch_update_metadata_request_clear(&request);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate an update_metadata dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_update_metadata_request_clear(&request);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "update_metadata arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.update_metadata = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_check_access(const ovstorage_layer_handle_t *handle,
                            const char *address,
                            ovstorage_access_ops_t ops,
                            const ovstorage_cancel_token_t *cancel,
                            ovstorage_check_access_callback_t on_complete,
                            void *user_data)
{
    OvStoragePlugin_CheckAccessRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.access = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_ACCESS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "check_access needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.operations.read = ops.read;
    request.operations.write = ops.write;
    request.operations.delete_ = ops.delete_;
    request.operations.update_metadata = ops.update_metadata;
    valid = ovc_dispatch_address_valid(address);
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.address, address);
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_ACCESS,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_ACCESS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_CHECK_ACCESS);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.address);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a check_access dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.address);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "check_access arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    task->request.check_access = request;
    task->cancel = ffi_cancel;
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

/* ------------------------------------------------------------------------- */
/* Connection management and synchronous snapshots. */

static void ovc_dispatch_layer_connection_request_clear(
    OvStoragePlugin_LayerConnectionRequest *request)
{
    ovc_dispatch_abi_str_clear(&request->target);
    ovc_dispatch_connection_request_clear(&request->connection);
    memset(request, 0, sizeof(*request));
}

static void ovc_dispatch_replace_connection_request_clear(
    OvStoragePlugin_ReplaceConnectionRequest *request)
{
    ovc_dispatch_abi_str_clear(&request->key.target);
    ovc_dispatch_abi_str_clear(&request->key.id);
    ovc_dispatch_connection_request_clear(&request->connection);
    memset(request, 0, sizeof(*request));
}

/* Reject a connection-result operation before it is submitted.
 *
 * The prologue below checks each argument separately rather than as one
 * disjunction so that this message can distinguish a null handle from a
 * malformed target from a request the caller has already handed to an earlier
 * call. Those are different mistakes with different fixes, and the C++ wrapper
 * surfaces this string verbatim, so it is the only diagnostic a caller in
 * either language gets. */
static void ovc_dispatch_reject_connection(ovc_dispatch_callback callback,
                                           void *user_data,
                                           ovstorage_status_t status,
                                           const char *message)
{
    ovc_dispatch_fire_inline_error(OVC_DISPATCH_CONNECTION,
                                   callback,
                                   user_data,
                                   status,
                                   message);
}

void ovstorage_probe(const ovstorage_layer_handle_t *handle,
                     const char *target,
                     const ovstorage_connection_request_t *request_value,
                     const ovstorage_cancel_token_t *cancel,
                     ovstorage_connection_callback_t on_complete,
                     void *user_data)
{
    OvStoragePlugin_LayerConnectionRequest request;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;

    if (on_complete == NULL) {
        return;
    }
    callback.connection = on_complete;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    if (handle == NULL) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "probe: handle is null");
        return;
    }
    if (!ovc_dispatch_address_valid(target)) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "probe: target is null or not a valid address");
        return;
    }
    if (request_value == NULL || request_value->consumed) {
        ovc_dispatch_reject_connection(
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            request_value == NULL
                ? "probe: connection request is null"
                : "probe: connection request was already consumed");
        return;
    }
    if (!ovc_dispatch_abi_cstring_copy(&request.target, target) ||
        !ovc_dispatch_connection_request_copy(&request.connection,
                                              request_value,
                                              handle)) {
        ovc_dispatch_layer_connection_request_clear(&request);
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "probe: out of memory copying its arguments");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_CONNECTION,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_layer_connection_request_clear(&request);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_CONNECTION,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(operation,
                                       OVC_DISPATCH_IO_TASK_PROBE);
    if (task == NULL) {
        ovc_dispatch_layer_connection_request_clear(&request);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a probe dispatch task");
        return;
    }
    task->request.layer_connection = request;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_add_connection(const ovstorage_layer_handle_t *handle,
                              const char *target,
                              ovstorage_connection_request_t **request_slot,
                              const ovstorage_cancel_token_t *cancel,
                              ovstorage_connection_callback_t on_complete,
                              void *user_data)
{
    OvStoragePlugin_LayerConnectionRequest request;
    ovstorage_connection_request_t *request_value;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;

    if (on_complete == NULL) {
        return;
    }
    callback.connection = on_complete;
    /* A caller who passes no slot at all is folded into the null-request case
     * below, which is what keeps the `*request_slot = NULL` commit further
     * down safe to write unconditionally: the only way past that check is a
     * non-NULL `request_slot`. Reordering the checks so the commit becomes
     * reachable with a NULL slot would dereference NULL. */
    request_value = (request_slot == NULL) ? NULL : *request_slot;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    if (handle == NULL) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "add_connection: handle is null");
        return;
    }
    if (!ovc_dispatch_address_valid(target)) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "add_connection: target is null or not "
                                       "a valid address");
        return;
    }
    if (request_value == NULL) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "add_connection: connection request is "
                                       "null");
        return;
    }
    if (request_value->consumed) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "add_connection: connection request was "
                                       "already consumed by an earlier call");
        return;
    }
    if (!ovc_dispatch_abi_cstring_copy(&request.target, target) ||
        !ovc_dispatch_connection_request_copy(&request.connection,
                                              request_value,
                                              handle)) {
        ovc_dispatch_layer_connection_request_clear(&request);
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "add_connection: out of memory copying "
                                       "its arguments");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_CONNECTION,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_layer_connection_request_clear(&request);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_CONNECTION,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    if (!ovc_connection_request_mark_consumed(request_value)) {
        ovc_dispatch_layer_connection_request_clear(&request);
        ovc_dispatch_operation_fail(operation,
                                    NULL,
                                    false,
                                    "connection request was already consumed");
        return;
    }
    /*
     * This is the ownership commit point.  Clearing the caller's slot is the
     * signal that the transfer happened: every exit above leaves the slot
     * holding the request, and every exit below disposes of it here.  The
     * caller's cleanup is an unconditional destroy of whatever the slot
     * still holds, which is a no-op once it is NULL.
     */
    *request_slot = NULL;
    /* Hold a second in-flight reference across the vtable call: the Layer
     * may complete synchronously and keep using its state before the slot
     * returns (see ovc_dispatch_invocation_retain). */
    if (!ovc_dispatch_invocation_retain((ovstorage_layer_handle_t *)handle)) {
        ovc_dispatch_layer_connection_request_clear(&request);
        ovstorage_destroy_connection_request(request_value);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not retain the Stack for add_connection");
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    handle->root.vtable->add_connection(handle->root.state,
                                         &request,
                                         &ffi_cancel,
                                         ovc_dispatch_complete,
                                         operation);
    ovc_dispatch_cancel_drop(&ffi_cancel);
    memset(&request, 0, sizeof(request));
    ovc_dispatch_operation_leave((ovstorage_layer_handle_t *)handle);
    ovstorage_destroy_connection_request(request_value);
}

void ovstorage_replace_connection(const ovstorage_layer_handle_t *handle,
                                  const char *target,
                                  const char *connection_id,
                                  ovstorage_connection_request_t **request_slot,
                                  const ovstorage_cancel_token_t *cancel,
                                  ovstorage_connection_callback_t on_complete,
                                  void *user_data)
{
    OvStoragePlugin_ReplaceConnectionRequest request;
    ovstorage_connection_request_t *request_value;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;

    if (on_complete == NULL) {
        return;
    }
    callback.connection = on_complete;
    /* A caller who passes no slot at all is folded into the null-request case
     * below, which is what keeps the `*request_slot = NULL` commit further
     * down safe to write unconditionally: the only way past that check is a
     * non-NULL `request_slot`. Reordering the checks so the commit becomes
     * reachable with a NULL slot would dereference NULL. */
    request_value = (request_slot == NULL) ? NULL : *request_slot;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    if (handle == NULL) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "replace_connection: handle is null");
        return;
    }
    if (!ovc_dispatch_address_valid(target)) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "replace_connection: target is null or not "
                                       "a valid address");
        return;
    }
    if (!ovc_dispatch_address_valid(connection_id)) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "replace_connection: connection id is "
                                       "null or not a valid address");
        return;
    }
    if (request_value == NULL) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "replace_connection: connection request is "
                                       "null");
        return;
    }
    if (request_value->consumed) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "replace_connection: connection request was "
                                       "already consumed by an earlier call");
        return;
    }
    if (!ovc_dispatch_abi_cstring_copy(&request.key.target, target) ||
        !ovc_dispatch_abi_cstring_copy(&request.key.id, connection_id) ||
        !ovc_dispatch_connection_request_copy(&request.connection,
                                              request_value,
                                              handle)) {
        ovc_dispatch_replace_connection_request_clear(&request);
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "replace_connection: out of memory copying "
                                       "its arguments");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_CONNECTION,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_replace_connection_request_clear(&request);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_CONNECTION,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "replace_connection: Stack is closing "
                                       "or out of memory");
        return;
    }
    if (!ovc_connection_request_mark_consumed(request_value)) {
        ovc_dispatch_replace_connection_request_clear(&request);
        ovc_dispatch_operation_fail(operation,
                                    NULL,
                                    false,
                                    "replace_connection: connection request "
                                    "was already consumed");
        return;
    }
    /*
     * This is the ownership commit point.  Clearing the caller's slot is the
     * signal that the transfer happened: every exit above leaves the slot
     * holding the request, and every exit below disposes of it here.  The
     * caller's cleanup is an unconditional destroy of whatever the slot
     * still holds, which is a no-op once it is NULL.
     */
    *request_slot = NULL;
    /* Hold a second in-flight reference across the vtable call: the Layer
     * may complete synchronously and keep using its state before the slot
     * returns (see ovc_dispatch_invocation_retain). */
    if (!ovc_dispatch_invocation_retain((ovstorage_layer_handle_t *)handle)) {
        ovc_dispatch_replace_connection_request_clear(&request);
        ovstorage_destroy_connection_request(request_value);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "replace_connection: could not retain the Stack");
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    handle->root.vtable->replace_connection(handle->root.state,
                                             &request,
                                             &ffi_cancel,
                                             ovc_dispatch_complete,
                                             operation);
    ovc_dispatch_cancel_drop(&ffi_cancel);
    memset(&request, 0, sizeof(request));
    ovc_dispatch_operation_leave((ovstorage_layer_handle_t *)handle);
    ovstorage_destroy_connection_request(request_value);
}

static void ovc_dispatch_connection_snapshot_clear(
    OvStoragePlugin_ConnectionSnapshot *snapshot)
{
    size_t index;

    if (snapshot == NULL) {
        return;
    }
    if (snapshot->connections.ptr != NULL) {
        for (index = 0; index < snapshot->connections.len; ++index) {
            ovc_dispatch_connection_clear(
                &snapshot->connections.ptr[index], false);
        }
    }
    ovc_abi_free(snapshot->connections.ptr);
    memset(snapshot, 0, sizeof(*snapshot));
}

static ovstorage_connection_list_t *ovc_dispatch_connection_list_from_rows(
    const OvStoragePlugin_Connection *rows, size_t len)
{
    ovstorage_connection_list_t *list;
    ovstorage_connection_t *converted;
    ovstorage_connection_t *items = NULL;
    size_t index;

    if ((len != 0 && rows == NULL) ||
        len > SIZE_MAX / sizeof(*list->items)) {
        return NULL;
    }
    list = (ovstorage_connection_list_t *)calloc(1, sizeof(*list));
    if (list == NULL) {
        return NULL;
    }
    if (len != 0) {
        items = (ovstorage_connection_t *)calloc(len, sizeof(*items));
        if (items == NULL) {
            ovstorage_destroy_connection_list(list);
            return NULL;
        }
        list->items = items;
    }
    list->len = len;
    for (index = 0; index < list->len; ++index) {
        converted = ovc_dispatch_connection_from_plugin(
            &rows[index]);
        if (converted == NULL) {
            ovstorage_destroy_connection_list(list);
            return NULL;
        }
        items[index] = *converted;
        free(converted);
    }
    return list;
}

static ovstorage_connection_list_t *ovc_dispatch_connection_list_from_plugin(
    const OvStoragePlugin_ConnectionSnapshot *snapshot)
{
    return snapshot == NULL
               ? NULL
               : ovc_dispatch_connection_list_from_rows(
                     snapshot->connections.ptr, snapshot->connections.len);
}

static void ovc_dispatch_retained_clear(ovc_dispatch_operation *operation)
{
    size_t index;

    for (index = 0; index < operation->retained_len; ++index) {
        free(operation->retained[index].id);
        free(operation->retained[index].target);
    }
    free(operation->retained);
    operation->retained = NULL;
    operation->retained_len = 0;
    operation->retained_capacity = 0;
}

static void ovc_dispatch_retained_upsert(
    ovc_dispatch_operation *operation, const ovstorage_connection_t *connection)
{
    size_t index;
    char *id;
    char *target;

    if (operation->retained_incomplete) {
        return;
    }
    for (index = 0; index < operation->retained_len; ++index) {
        const char *existing = operation->retained[index].target;
        const char *incoming = connection->owning_target;

        if (strcmp(operation->retained[index].id, connection->id) == 0 &&
            (existing == incoming ||
             (existing != NULL && incoming != NULL &&
              strcmp(existing, incoming) == 0))) {
            return;
        }
    }
    id = ovc_dispatch_cstring_copy(connection->id);
    target = connection->owning_target == NULL
                 ? NULL : ovc_dispatch_cstring_copy(connection->owning_target);
    if (id == NULL || (connection->owning_target != NULL && target == NULL)) {
        goto allocation_failed;
    }
    if (operation->retained_len == operation->retained_capacity) {
        size_t capacity = operation->retained_capacity;
        void *rows;

        if (capacity > SIZE_MAX / 2 / sizeof(*operation->retained)) {
            goto allocation_failed;
        }
        capacity = capacity == 0 ? 8 : capacity * 2;
        rows = realloc(operation->retained, capacity * sizeof(*operation->retained));
        if (rows == NULL) {
            goto allocation_failed;
        }
        operation->retained = rows;
        operation->retained_capacity = capacity;
    }
    operation->retained[operation->retained_len].id = id;
    operation->retained[operation->retained_len].target = target;
    ++operation->retained_len;
    return;

allocation_failed:
    free(id);
    free(target);
    /* A partial table could attribute an ambiguous id to the wrong target. */
    ovc_dispatch_retained_clear(operation);
    operation->retained_incomplete = true;
}

/* False requests a fresh listing when the id alone cannot identify a row. */
static bool ovc_dispatch_retained_remove(
    ovc_dispatch_operation *operation, const char *id, char **out_target)
{
    size_t index;
    size_t match = operation->retained_len;

    *out_target = NULL;
    if (operation->retained_incomplete) {
        return false;
    }
    for (index = 0; index < operation->retained_len; ++index) {
        if (strcmp(operation->retained[index].id, id) == 0) {
            if (match != operation->retained_len) {
                return false;
            }
            match = index;
        }
    }
    if (match != operation->retained_len) {
        *out_target = operation->retained[match].target;
        free(operation->retained[match].id);
        --operation->retained_len;
        memmove(&operation->retained[match], &operation->retained[match + 1],
                (operation->retained_len - match) * sizeof(*operation->retained));
    }
    return true;
}

static void ovc_dispatch_retained_seed_from_list(
    ovc_dispatch_operation *operation, const ovstorage_connection_list_t *list)
{
    size_t index;

    ovc_dispatch_retained_clear(operation);
    operation->retained_incomplete = false;
    if (list->len == 0 ||
        list->len > SIZE_MAX / sizeof(*operation->retained)) {
        return;
    }
    operation->retained = calloc(list->len, sizeof(*operation->retained));
    if (operation->retained == NULL) {
        operation->retained_incomplete = true;
        return;
    }
    operation->retained_capacity = list->len;
    for (index = 0; index < list->len; ++index) {
        const ovstorage_connection_t *row = &list->items[index];

        operation->retained_len = index + 1;
        operation->retained[index].id = ovc_dispatch_cstring_copy(row->id);
        if (row->owning_target != NULL) {
            operation->retained[index].target =
                ovc_dispatch_cstring_copy(row->owning_target);
        }
        if (operation->retained[index].id == NULL ||
            (row->owning_target != NULL &&
             operation->retained[index].target == NULL)) {
            ovc_dispatch_retained_clear(operation);
            operation->retained_incomplete = true;
            return;
        }
    }
}

static void ovc_dispatch_connection_watch_deliver_snapshot(
    ovc_dispatch_operation *operation, ovstorage_connection_list_t *list)
{
    ovstorage_connection_change_event_t event;

    ovc_dispatch_retained_seed_from_list(operation, list);
    memset(&event, 0, sizeof(event));
    event.kind = OVSTORAGE_CONNECTION_CHANGE_KIND_SNAPSHOT;
    event.snapshot = list;
    operation->callback.connection_watch(&event, NULL, false,
                                         operation->user_data);
}

static void ovc_dispatch_connection_updates_clear(
    OvStoragePlugin_ConnectionChangeStream *updates)
{
    if (updates == NULL) {
        return;
    }
    if (updates->drop_fn != NULL) {
        updates->drop_fn(updates->state);
    }
    ovc_abi_free(updates);
}

void ovstorage_list_connections(
    const ovstorage_layer_handle_t *handle,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_connection_list_callback_t on_complete,
    void *user_data)
{
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;

    if (on_complete == NULL) {
        return;
    }
    callback.connection_list = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_CONNECTION_LIST,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "list_connections needs a live Stack");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_CONNECTION_LIST,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_CONNECTION_LIST,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_LIST_CONNECTIONS);
    if (task == NULL) {
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a list_connections dispatch task");
        return;
    }
    task->request.list_connections.struct_size =
        sizeof(task->request.list_connections);
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_watch_connections(
    const ovstorage_layer_handle_t *handle,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_connection_change_callback_t on_change,
    void *user_data)
{
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    ovstorage_error_t error;

    if (on_change == NULL) {
        return;
    }
    if (handle == NULL) {
        error = ovc_dispatch_public_error(
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "watch_connections needs a live Stack and change callback");
        on_change(NULL, &error, true, user_data);
        ovc_dispatch_error_done(&error);
        return;
    }
    callback.connection_watch = on_change;
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle, OVC_DISPATCH_CONNECTION_WATCH,
        callback, user_data, NULL);
    if (operation == NULL) {
        error = ovc_dispatch_public_error(
            OVSTORAGE_STATUS_INTERNAL, "Stack is closing or out of memory");
        on_change(NULL, &error, true, user_data);
        ovc_dispatch_error_done(&error);
        return;
    }
    if (cancel != NULL) {
        operation->connection_watch_parent = ovc_cancel_token_mint(cancel);
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_LIST_CONNECTIONS);
    if (task == NULL) {
        ovc_dispatch_operation_fail_status(
            operation, OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a watch_connections dispatch task");
        return;
    }
    operation->stream_scope = ovc_stream_cancel_scope_create(cancel);
    if (operation->stream_scope == NULL) {
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INTERNAL;
        task->error_message =
            "could not create connection watch cancellation state";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    /* Reserve isolated callback delivery before the producer can complete,
     * including inline from cancellation. The pump waits for publication of
     * either the initial snapshot or an owned initial-list failure. */
    operation->connection_watch_pump_link =
        (ovc_dispatch_pump_link *)malloc(sizeof(ovc_dispatch_pump_link));
    if (operation->connection_watch_pump_link == NULL) {
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INTERNAL;
        task->error_message = "could not allocate connection watch delivery";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    ovc_stream_cancel_scope_retain(operation->stream_scope);
    if (ovc_connection_change_stream_pump_start(
            &operation->pump, NULL, NULL,
            ovc_dispatch_connection_watch_stream_reclaim,
            operation->stream_scope,
            ovc_dispatch_connection_watch_start,
            ovc_dispatch_connection_watch_pump_item,
            ovc_dispatch_connection_watch_resync,
            ovc_dispatch_connection_watch_terminal, operation) != 0) {
        ovc_stream_cancel_scope_destroy(operation->stream_scope);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INTERNAL;
        task->error_message = "could not start connection watch delivery";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    if (!ovc_dispatch_register_connection_watch(operation)) {
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INTERNAL;
        task->error_message = "could not register connection watch cancellation";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    task->request.list_connections.struct_size =
        sizeof(task->request.list_connections);
    task->cancel = ovc_stream_cancel_scope_mint_producer(operation->stream_scope);
    task->has_cancel = true;
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_remove_connection(const ovstorage_layer_handle_t *handle,
                                 const char *target,
                                 const char *connection_id,
                                 const ovstorage_cancel_token_t *cancel,
                                 ovstorage_status_callback_t on_complete,
                                 void *user_data)
{
    OvStoragePlugin_RemoveConnectionRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;

    if (on_complete == NULL) {
        return;
    }
    callback.status = on_complete;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "remove_connection: handle is null");
        return;
    }
    if (!ovc_dispatch_address_valid(target)) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_STATUS,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "remove_connection: target is null or not a valid address");
        return;
    }
    if (!ovc_dispatch_address_valid(connection_id)) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_STATUS,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "remove_connection: connection id is null or not valid UTF-8");
        return;
    }
    if (!ovc_dispatch_abi_cstring_copy(&request.key.target, target) ||
        !ovc_dispatch_abi_cstring_copy(&request.key.id, connection_id)) {
        ovc_dispatch_abi_str_clear(&request.key.target);
        ovc_dispatch_abi_str_clear(&request.key.id);
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_STATUS,
            callback,
            user_data,
            OVSTORAGE_STATUS_INTERNAL,
            "remove_connection: out of memory copying its arguments");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_STATUS,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.key.target);
        ovc_dispatch_abi_str_clear(&request.key.id);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    /* Hold a second in-flight reference across the vtable call; a
     * synchronous completion must not let a concurrent destroy drop the
     * Layer before the slot returns. */
    if (!ovc_dispatch_invocation_retain((ovstorage_layer_handle_t *)handle)) {
        ovc_dispatch_abi_str_clear(&request.key.target);
        ovc_dispatch_abi_str_clear(&request.key.id);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not retain the Stack for remove_connection");
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    handle->root.vtable->remove_connection(handle->root.state,
                                           &request,
                                           &ffi_cancel,
                                           ovc_dispatch_complete,
                                           operation);
    ovc_dispatch_cancel_drop(&ffi_cancel);
    memset(&request, 0, sizeof(request));
    ovc_dispatch_operation_leave((ovstorage_layer_handle_t *)handle);
}

static void ovc_dispatch_update_credentials_request_clear(
    OvStoragePlugin_UpdateConnectionCredentialsRequest *request)
{
    ovc_dispatch_abi_str_clear(&request->key.target);
    ovc_dispatch_abi_str_clear(&request->key.id);
    ovc_dispatch_secret_bundle_clear(&request->credentials);
    memset(request, 0, sizeof(*request));
}

static void ovc_dispatch_update_attributes_request_clear(
    OvStoragePlugin_UpdateConnectionAttributesRequest *request)
{
    if (request == NULL) {
        return;
    }
    ovc_dispatch_abi_str_clear(&request->key.target);
    ovc_dispatch_abi_str_clear(&request->key.id);
    if (request->patch.display_name.present) {
        ovc_dispatch_abi_str_clear(&request->patch.display_name.value);
    }
    if (request->patch.access_mode.present) {
        ovc_dispatch_abi_str_clear(&request->patch.access_mode.value);
    }
    ovc_dispatch_abi_key_values_clear(&request->patch.set_user_metadata);
    ovc_dispatch_list_str_clear(&request->patch.remove_user_metadata);
    memset(request, 0, sizeof(*request));
}

void ovstorage_update_connection_credentials(
    const ovstorage_layer_handle_t *handle,
    const char *target,
    const char *connection_id,
    ovstorage_secret_bundle_t **credentials_slot,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_connection_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_UpdateConnectionCredentialsRequest request;
    ovstorage_secret_bundle_t *credentials;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;

    if (on_complete == NULL) {
        return;
    }
    callback.connection = on_complete;
    /* As in `ovstorage_add_connection`: no slot is folded into the null-bundle
     * case, which is what makes the `*credentials_slot = NULL` commit below
     * safe to write unconditionally. */
    credentials = (credentials_slot == NULL) ? NULL : *credentials_slot;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    if (handle == NULL) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "update_connection_credentials: handle "
                                       "is null");
        return;
    }
    if (!ovc_dispatch_address_valid(target)) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "update_connection_credentials: target "
                                       "is null or not a valid address");
        return;
    }
    if (!ovc_dispatch_address_valid(connection_id)) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "update_connection_credentials: "
                                       "connection id is null or empty");
        return;
    }
    if (credentials == NULL) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "update_connection_credentials: "
                                       "credential bundle is null");
        return;
    }
    if (credentials->consumed) {
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "update_connection_credentials: "
                                       "credential bundle was already consumed "
                                       "by an earlier call");
        return;
    }
    if (!ovc_dispatch_abi_cstring_copy(&request.key.target, target) ||
        !ovc_dispatch_abi_cstring_copy(&request.key.id, connection_id) ||
        !ovc_dispatch_secret_bundle_copy(&request.credentials, credentials)) {
        ovc_dispatch_update_credentials_request_clear(&request);
        ovc_dispatch_reject_connection(callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "update_connection_credentials: out of "
                                       "memory copying its arguments");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_CONNECTION,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_update_credentials_request_clear(&request);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_CONNECTION,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    if (!ovc_secret_bundle_mark_consumed(credentials)) {
        ovc_dispatch_update_credentials_request_clear(&request);
        ovc_dispatch_operation_fail(operation,
                                    NULL,
                                    false,
                                    "credential bundle was already consumed");
        return;
    }
    /*
     * This is the ownership commit point.  Clearing the caller's slot is the
     * signal that the transfer happened: every exit above leaves the slot
     * holding the bundle, and every exit below disposes of it here.  The
     * caller's cleanup is an unconditional destroy of whatever the slot
     * still holds, which is a no-op once it is NULL.
     */
    *credentials_slot = NULL;
    /* Hold a second in-flight reference across the vtable call (see
     * ovc_dispatch_invocation_retain). */
    if (!ovc_dispatch_invocation_retain((ovstorage_layer_handle_t *)handle)) {
        ovc_dispatch_update_credentials_request_clear(&request);
        ovstorage_destroy_secret_bundle(credentials);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not retain the Stack for update_connection_credentials");
        return;
    }
    ffi_cancel = ovc_cancel_token_mint(cancel);
    handle->root.vtable->update_connection_credentials(
        handle->root.state,
        &request,
        &ffi_cancel,
        ovc_dispatch_complete,
        operation);
    ovc_dispatch_cancel_drop(&ffi_cancel);
    memset(&request, 0, sizeof(request));
    ovc_dispatch_operation_leave((ovstorage_layer_handle_t *)handle);
    ovstorage_destroy_secret_bundle(credentials);
}

void ovstorage_update_connection_attributes(
    const ovstorage_layer_handle_t *handle,
    const char *target,
    const char *connection_id,
    const ovstorage_attribute_patch_t *patch,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_connection_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_UpdateConnectionAttributesRequest request;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.connection = on_complete;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    valid = handle != NULL &&
            ovc_dispatch_address_valid(target) &&
            ovc_dispatch_address_valid(connection_id) &&
            (patch == NULL ||
             ((!patch->has_display_name ||
               ovc_dispatch_utf8_valid(patch->display_name)) &&
              (!patch->has_access_mode ||
               ovc_dispatch_utf8_valid(patch->access_mode))));
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.key.target, target) &&
                ovc_dispatch_abi_cstring_copy(&request.key.id,
                                              connection_id);
    }
    if (valid && patch != NULL && patch->has_display_name) {
        request.patch.display_name.present = true;
        valid = ovc_dispatch_abi_cstring_copy(
            &request.patch.display_name.value, patch->display_name);
    }
    if (valid && patch != NULL && patch->has_access_mode) {
        request.patch.access_mode.present = true;
        valid = ovc_dispatch_abi_cstring_copy(
            &request.patch.access_mode.value, patch->access_mode);
    }
    if (patch != NULL && patch->has_visible) {
        request.patch.visible.present = true;
        request.patch.visible.value = patch->visible;
    }
    if (valid) {
        valid = ovc_dispatch_metadata_patch_copy(
            &request.patch.set_user_metadata,
            &request.patch.remove_user_metadata,
            patch == NULL ? NULL : patch->user_metadata);
    }
    if (!valid) {
        ovc_dispatch_update_attributes_request_clear(&request);
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_CONNECTION,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "update_connection_attributes arguments are invalid");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_CONNECTION,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_update_attributes_request_clear(&request);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_CONNECTION,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_UPDATE_CONNECTION_ATTRIBUTES);
    if (task == NULL) {
        ovc_dispatch_update_attributes_request_clear(&request);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate an update_connection_attributes dispatch task");
        return;
    }
    task->request.update_attributes = request;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_update_layer_config(
    const ovstorage_layer_handle_t *handle,
    const char *target,
    const char *key,
    const ovstorage_config_value_t *value,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_status_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_UpdateLayerConfigRequest request;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;
    bool copied;

    if (on_complete == NULL) {
        return;
    }
    callback.status = on_complete;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    valid = handle != NULL &&
            ovc_dispatch_utf8_valid(target) &&
            ovc_dispatch_utf8_valid(key) &&
            value != NULL;
    if (valid) {
        switch (value->kind) {
        case OVSTORAGE_CONFIG_VALUE_KIND_STRING:
        case OVSTORAGE_CONFIG_VALUE_KIND_TOML:
            valid = value->payload.string != NULL;
            break;
        case OVSTORAGE_CONFIG_VALUE_KIND_INT:
        case OVSTORAGE_CONFIG_VALUE_KIND_BOOL:
            break;
        default:
            valid = false;
            break;
        }
    }
    if (valid) {
        copied = ovc_dispatch_abi_cstring_copy(&request.target, target) &&
                 ovc_dispatch_abi_cstring_copy(&request.key, key) &&
                 ovc_dispatch_config_value_copy(&request.value, value);
        if (!copied) {
            ovc_dispatch_abi_str_clear(&request.target);
            ovc_dispatch_abi_str_clear(&request.key);
            ovc_dispatch_config_value_clear(&request.value);
            ovc_dispatch_fire_inline_error(
                OVC_DISPATCH_STATUS,
                callback,
                user_data,
                OVSTORAGE_STATUS_INTERNAL,
                "update_layer_config: out of memory copying its arguments");
            return;
        }
    }
    if (!valid) {
        ovc_dispatch_config_value_clear(&request.value);
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_STATUS,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "update_layer_config arguments are invalid");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_STATUS,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.target);
        ovc_dispatch_abi_str_clear(&request.key);
        ovc_dispatch_config_value_clear(&request.value);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_STATUS,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_UPDATE_LAYER_CONFIG);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.target);
        ovc_dispatch_abi_str_clear(&request.key);
        ovc_dispatch_config_value_clear(&request.value);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate an update_layer_config dispatch task");
        return;
    }
    task->request.update_layer_config = request;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_authenticate_connection(
    const ovstorage_layer_handle_t *handle,
    const char *target,
    const char *connection_id,
    ovstorage_interactive_auth_capability_t capability,
    bool auto_open_browser,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_auth_event_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_AuthenticateRequest request;
    OvStoragePlugin_CancelTokenFFI ffi_cancel;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;

    if (on_complete == NULL) {
        return;
    }
    callback.auth = on_complete;
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_AUTH_STREAM,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "authenticate_connection: handle is null");
        return;
    }
    if (!ovc_dispatch_address_valid(target)) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_AUTH_STREAM,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "authenticate_connection: target is null or not a valid address");
        return;
    }
    if (!ovc_dispatch_address_valid(connection_id)) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_AUTH_STREAM,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "authenticate_connection: connection id is null or not valid "
            "UTF-8");
        return;
    }
    if ((unsigned int)capability >
        (unsigned int)OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_BROWSER) {
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_AUTH_STREAM,
            callback,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "authenticate_connection: capability is not recognized");
        return;
    }
    if (!ovc_dispatch_abi_cstring_copy(&request.key.target, target) ||
        !ovc_dispatch_abi_cstring_copy(&request.key.id, connection_id)) {
        ovc_dispatch_abi_str_clear(&request.key.target);
        ovc_dispatch_abi_str_clear(&request.key.id);
        ovc_dispatch_fire_inline_error(
            OVC_DISPATCH_AUTH_STREAM,
            callback,
            user_data,
            OVSTORAGE_STATUS_INTERNAL,
            "authenticate_connection: out of memory copying its arguments");
        return;
    }
    request.capability = (OvStoragePlugin_InteractiveAuthCapabilityV1)capability;
    request.auto_open_browser = auto_open_browser;
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_AUTH_STREAM,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.key.target);
        ovc_dispatch_abi_str_clear(&request.key.id);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_AUTH_STREAM,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    operation->stream_scope = ovc_stream_cancel_scope_create(cancel);
    if (operation->stream_scope == NULL) {
        ovc_dispatch_abi_str_clear(&request.key.target);
        ovc_dispatch_abi_str_clear(&request.key.id);
        ovc_dispatch_operation_fail(operation,
                                    NULL,
                                    false,
                                    "could not create authentication cancellation state");
        return;
    }
    /* Hold a second in-flight reference across the vtable call (see
     * ovc_dispatch_invocation_retain). */
    if (!ovc_dispatch_invocation_retain((ovstorage_layer_handle_t *)handle)) {
        ovc_dispatch_abi_str_clear(&request.key.target);
        ovc_dispatch_abi_str_clear(&request.key.id);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not retain the Stack for authenticate_connection");
        return;
    }
    ffi_cancel = ovc_stream_cancel_scope_mint_producer(
        operation->stream_scope);
    handle->root.vtable->authenticate_connection(handle->root.state,
                                                  &request,
                                                  &ffi_cancel,
                                                  ovc_dispatch_complete,
                                                  operation);
    ovc_dispatch_cancel_drop(&ffi_cancel);
    memset(&request, 0, sizeof(request));
    ovc_dispatch_operation_leave((ovstorage_layer_handle_t *)handle);
}

static void ovc_dispatch_root_snapshot_clear(
    OvStoragePlugin_RootInfoSnapshot *snapshot)
{
    size_t index;

    if (snapshot == NULL) {
        return;
    }
    if (snapshot->roots.ptr != NULL) {
        for (index = 0; index < snapshot->roots.len; ++index) {
            ovc_dispatch_root_info_clear(&snapshot->roots.ptr[index], false);
        }
    }
    ovc_abi_free(snapshot->roots.ptr);
    memset(snapshot, 0, sizeof(*snapshot));
}

static void ovc_dispatch_root_updates_reclaim(void *owner)
{
    OvStoragePlugin_RootInfoChangeStream *updates;

    updates = (OvStoragePlugin_RootInfoChangeStream *)owner;
    if (updates == NULL) {
        return;
    }
    if (updates->drop_fn != NULL) {
        updates->drop_fn(updates->state);
    }
    ovc_abi_free(updates);
}

static bool ovc_dispatch_root_updates_discard(
    OvStoragePlugin_RootInfoChangeStream *updates)
{
    if (updates == NULL) {
        return true;
    }
    if (ovc_root_updates_discard(updates,
                                 updates,
                                 ovc_dispatch_root_updates_reclaim) == 0) {
        return true;
    }
    /* A malformed stream has no safe state destructor. */
    ovc_abi_free(updates);
    return false;
}

/* A listed root is converted as the plugin wrote it. The Rust host fills a
 * missing owner on a single lookup only, so a listing names none on either
 * host, and the root matches its connection by id alone. */
static ovstorage_root_info_list_t *ovc_dispatch_root_list_from_plugin(
    const OvStoragePlugin_RootInfoSnapshot *snapshot,
    const ovc_dispatch_realms *realms)
{
    ovstorage_root_info_list_t *list;
    ovstorage_root_info_t *converted;
    ovstorage_root_info_t *items = NULL;
    size_t index;

    if (snapshot == NULL ||
        (snapshot->roots.len != 0 && snapshot->roots.ptr == NULL) ||
        snapshot->roots.len > SIZE_MAX / sizeof(*list->items)) {
        return NULL;
    }
    list = (ovstorage_root_info_list_t *)calloc(1, sizeof(*list));
    if (list == NULL) {
        return NULL;
    }
    if (snapshot->roots.len != 0) {
        items = (ovstorage_root_info_t *)calloc(snapshot->roots.len,
                                             sizeof(*items));
        if (items == NULL) {
            ovstorage_destroy_root_info_list(list);
            return NULL;
        }
        list->items = items;
    }
    list->len = snapshot->roots.len;
    for (index = 0; index < list->len; ++index) {
        converted = ovc_dispatch_root_info_from_plugin(
            &snapshot->roots.ptr[index], realms, NULL);
        if (converted == NULL) {
            ovstorage_destroy_root_info_list(list);
            return NULL;
        }
        items[index] = *converted;
        free(converted);
    }
    return list;
}

static void ovc_dispatch_root_probe_cancelled(ovc_dispatch_operation *operation,
                                               const char *message)
{
    /* The callback runs before releasing the in-flight reference, just as in
     * ovc_dispatch_complete. Mark it so it cannot wait on its own operation. */
    ovc_runtime_thread_enter();
    ovc_dispatch_operation_fail_status(operation, OVSTORAGE_STATUS_CANCELLED,
                                       message);
    ovc_runtime_thread_leave();
}

/*
 * The request context of this host's root lookups and root listings: one
 * rider, with an empty value, saying that this host stamps the services of
 * the roots it receives from the connections it lists. A Rust `Stack` behind
 * the handle (one a Python application exported, for example) then returns
 * its roots unstamped instead of listing the connections a second time, and
 * an entry is kept or dropped by this host's one listing. A request lends
 * its context for the call and a Layer copies what it keeps, so the one
 * static bag serves every request.
 */
static char ovc_dispatch_host_stamps_key[] =
    "ovstorage.root_info.host_stamps_services";
static uint8_t ovc_dispatch_host_stamps_value[1];
static OvStoragePlugin_ExtensionEntry ovc_dispatch_host_stamps_entry = {
    {ovc_dispatch_host_stamps_key, sizeof(ovc_dispatch_host_stamps_key) - 1},
    {ovc_dispatch_host_stamps_value, 0}};
static const OvStoragePlugin_Extensions ovc_dispatch_root_query_extensions = {
    {&ovc_dispatch_host_stamps_entry, 1}};

void ovstorage_get_root_info(
    const ovstorage_layer_handle_t *handle,
    const char *address,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_root_info_callback_t on_complete,
    void *user_data)
{
    OvStoragePlugin_RootInfoForRequest request;
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;
    bool valid;

    if (on_complete == NULL) {
        return;
    }
    callback.root_info = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_ROOT_INFO,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "root_info_for needs a live Stack");
        return;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.extensions = &ovc_dispatch_root_query_extensions;
    valid = ovc_dispatch_address_valid(address);
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_ROOT_INFO,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_abi_str_clear(&request.url);
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_ROOT_INFO,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    if (valid && handle->root.vtable->root_info_for_cached != NULL) {
        const OvStoragePlugin_LayerHandle root = handle->root;
        OvStoragePlugin_RootInfo *result = NULL;
        OvStoragePlugin_Error *error = NULL;

        if (ovstorage_is_cancellation_requested(cancel)) {
            ovc_dispatch_root_probe_cancelled(
                operation, "operation was cancelled before dispatch");
            return;
        }
        request.url.ptr = (char *)address;
        request.url.len = strlen(address);
        if (root.vtable->root_info_for_cached(root.state, &request, &result, &error)) {
            if (ovstorage_is_cancellation_requested(cancel)) {
                ovc_dispatch_root_info_clear(result, true);
                ovc_dispatch_plugin_error_clear(error, true);
                ovc_dispatch_root_probe_cancelled(
                    operation, "operation was cancelled before completion");
                return;
            }
            /* A root with services is stamped with its publishing
             * connection's realm. Without that realm in the memo, the async
             * path lists the connections and handles the result end to end;
             * so it does for a root whose owner the host has to name. */
            if (error != NULL ||
                (!ovc_dispatch_root_needs_owner(result) &&
                 (!ovc_dispatch_root_has_services(result) ||
                  ovc_dispatch_realms_from_memo(operation, result)))) {
                ovc_dispatch_complete(0, result, error, operation);
                return;
            }
            ovc_dispatch_root_info_clear(result, true);
        }
        memset(&request.url, 0, sizeof(request.url));
    }
    if (valid) {
        valid = ovc_dispatch_abi_cstring_copy(&request.url, address);
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_ROOT_INFO_FOR);
    if (task == NULL) {
        ovc_dispatch_abi_str_clear(&request.url);
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a root_info_for dispatch task");
        return;
    }
    if (!valid) {
        ovc_dispatch_abi_str_clear(&request.url);
        task->kind = OVC_DISPATCH_IO_TASK_ERROR;
        task->error_status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        task->error_message = "root_info_for arguments are invalid";
        ovc_dispatch_io_task_submit(task);
        return;
    }
    task->request.root_info_for = request;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    memset(&request, 0, sizeof(request));
    ovc_dispatch_io_task_submit(task);
}

void ovstorage_list_address_roots(
    const ovstorage_layer_handle_t *handle,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_root_info_list_callback_t on_complete,
    void *user_data)
{
    ovc_dispatch_callback callback;
    ovc_dispatch_operation *operation;
    ovc_dispatch_io_task *task;

    if (on_complete == NULL) {
        return;
    }
    callback.root_list = on_complete;
    if (handle == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_ROOT_LIST,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                       "list_address_roots needs a live Stack");
        return;
    }
    operation = ovc_dispatch_operation_create(
        (ovstorage_layer_handle_t *)handle,
        OVC_DISPATCH_ROOT_LIST,
        callback,
        user_data,
        NULL);
    if (operation == NULL) {
        ovc_dispatch_fire_inline_error(OVC_DISPATCH_ROOT_LIST,
                                       callback,
                                       user_data,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "Stack is closing or out of memory");
        return;
    }
    task = ovc_dispatch_io_task_create(
        operation, OVC_DISPATCH_IO_TASK_LIST_ADDRESS_ROOTS);
    if (task == NULL) {
        ovc_dispatch_operation_fail_status(
            operation,
            OVSTORAGE_STATUS_INTERNAL,
            "could not allocate a list_address_roots dispatch task");
        return;
    }
    task->request.list_address_roots.struct_size =
        sizeof(task->request.list_address_roots);
    task->request.list_address_roots.extensions =
        &ovc_dispatch_root_query_extensions;
    task->cancel = ovc_cancel_token_mint(cancel);
    task->has_cancel = true;
    ovc_dispatch_io_task_submit(task);
}

/* ------------------------------------------------------------------------- */
/* Cross-language live handoff (RFC-0066): export/import the root Layer. */

static ovstorage_status_t ovc_dispatch_handoff_error(ovstorage_error_t *out_error,
                                                   ovstorage_status_t status,
                                                   const char *message)
{
    if (out_error == NULL) {
        return status;
    }
    ovstorage_clear_error(out_error);
    out_error->code = status;
    out_error->message = ovc_dispatch_cstring_copy(message);
    out_error->code_name = ovc_status_code_name(status);
    return status;
}

ovstorage_status_t ovstorage_export_handle(const ovstorage_layer_handle_t *handle,
                                         OvStoragePlugin_LayerHandle *out_handle,
                                         ovstorage_error_t *out_error)
{
    ovstorage_layer_handle_t *mutable_handle;
    ovc_dispatch_root_refbox *refbox;
    ovstorage_status_t status;

    if (handle == NULL || out_handle == NULL) {
        return ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "export_handle needs a live Stack handle and an out_handle");
    }
    memset(out_handle, 0, sizeof(*out_handle));
    /* Hold an in-flight reference so a destroy racing this export drains
     * behind it instead of dropping the root mid-mint. */
    mutable_handle = (ovstorage_layer_handle_t *)handle;
    if (!ovc_dispatch_operation_enter(mutable_handle)) {
        return ovc_dispatch_handoff_error(out_error,
                                          OVSTORAGE_STATUS_INTERNAL,
                                          "Stack is closing");
    }
    /* Every built root is a forwarding proxy (wrapped at handle creation),
     * so exporting only bumps the shared refbox and mints one more owned
     * proxy handle over the same inner Layer. */
    refbox = ((ovc_dispatch_root_proxy *)handle->root.state)->refbox;
    if (!ovc_dispatch_proxy_reference_retain(&refbox->references.value)) {
        status = ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INTERNAL,
            "exported-handle reference count overflow");
    } else if (!ovc_dispatch_root_proxy_mint(refbox, out_handle)) {
        /* The handle's own reference keeps the count above zero here. */
        (void)ovc_dispatch_proxy_reference_release(&refbox->references.value);
        status = ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INTERNAL,
            "out of memory exporting the Stack root");
    } else {
        ovstorage_clear_error(out_error);
        status = OVSTORAGE_STATUS_OK;
    }
    ovc_dispatch_operation_leave(mutable_handle);
    return status;
}

ovstorage_status_t ovstorage_import_handle(OvStoragePlugin_LayerHandle handle,
                                         ovstorage_layer_handle_t **out_handle,
                                         ovstorage_error_t *out_error)
{
    ovstorage_layer_handle_t *created;

    if (out_handle == NULL) {
        /* The handle has not been touched: the caller retains it. */
        return ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "import_handle needs an out_handle");
    }
    *out_handle = NULL;
    /* Failure disposal below follows the ownership-transfer handshake
     * contract: a handle that fails before its vtable header is trusted
     * is returned undisposed; once {struct_size, abi_version} check out,
     * the drop slot immediately after them is trustworthy and the handle
     * is consumed. */
    if (handle.state == NULL || handle.vtable == NULL) {
        return ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "import_handle needs a non-null {state, vtable} pair");
    }
    if (handle.vtable->struct_size < sizeof(*handle.vtable)) {
        return ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INCOMPATIBLE_TYPE,
            "foreign Layer vtable is smaller than the ABI-v2 table");
    }
    if (handle.vtable->abi_version !=
        OVSTORAGE_PLUGIN_ABI_VERSION) {
        if (handle.vtable->drop != NULL) {
            handle.vtable->drop(handle.state);
        }
        return ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INCOMPATIBLE_TYPE,
            "foreign Layer handle has an unsupported abi_version");
    }
    if (!ovc_dispatch_root_slots_supported(handle.vtable)) {
        if (handle.vtable->drop != NULL) {
            handle.vtable->drop(handle.state);
        }
        return ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INCOMPATIBLE_TYPE,
            "foreign Layer handle does not implement the required "
            "ABI-v2 slots");
    }
    /* An imported root dispatches on the same process-global runtime a
     * built Stack uses; initialize it if no build has run here yet. */
    if (ovc_runtime_ensure(0) != 0) {
        handle.vtable->drop(handle.state);
        return ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INTERNAL,
            "could not initialize the process-global runtime");
    }
    created = ovc_dispatch_layer_handle_create(
        handle, NULL, 0, NULL, NULL, NULL, NULL, 0);
    if (created == NULL) {
        /* Validation passed above, so this is an allocation failure; the
         * handshake held and the handle is consumed. */
        handle.vtable->drop(handle.state);
        return ovc_dispatch_handoff_error(
            out_error,
            OVSTORAGE_STATUS_INTERNAL,
            "out of memory importing the Layer handle");
    }
    *out_handle = created;
    ovstorage_clear_error(out_error);
    return OVSTORAGE_STATUS_OK;
}

/* ------------------------------------------------------------------------- */
/*
 * Credential authority: token reads and token watches.
 *
 * `ovstorage_get_access_token` lists the stack's connections (for the realm the
 * answer reports, and for realm selection), then asks the owning Layer
 * through the `current_access_token` slot. Watches are per handle and live in
 * one process-wide registry that `ovc_token_watchers_publish` feeds from the
 * host's `token_rotated` callback. Each watcher drains its own queue on the
 * runtime, one event at a time, so events reach a watcher in report order and
 * never on the reporting plugin's thread.
 */

static char g_ovc_ambiguous_realm_code_name[] = "AmbiguousRealm";

/* Read the fields a selector's struct_size covers; uncovered ones read NULL. */
static bool ovc_token_selector_read(const ovstorage_token_selector_t *selector,
                                    const char **out_target,
                                    const char **out_id,
                                    const char **out_realm)
{
    *out_target = NULL;
    *out_id = NULL;
    *out_realm = NULL;
    if (selector == NULL) {
        return true;
    }
    if (selector->struct_size < sizeof(size_t)) {
        return false;
    }
    if (selector->struct_size >=
        offsetof(ovstorage_token_selector_t, owning_target) +
            sizeof(selector->owning_target)) {
        *out_target = selector->owning_target;
    }
    if (selector->struct_size >=
        offsetof(ovstorage_token_selector_t, connection_id) +
            sizeof(selector->connection_id)) {
        *out_id = selector->connection_id;
    }
    if (selector->struct_size >=
        offsetof(ovstorage_token_selector_t, realm) + sizeof(selector->realm)) {
        *out_realm = selector->realm;
    }
    return (*out_target == NULL || ovc_dispatch_utf8_valid(*out_target)) &&
           (*out_id == NULL || ovc_dispatch_utf8_valid(*out_id));
}

static bool ovc_token_string_equal(const char *left, const char *right)
{
    return left != NULL && right != NULL && strcmp(left, right) == 0;
}

/* The normalized realm of a listed connection, or NULL. */
static char *ovc_token_connection_realm(const ovstorage_connection_t *connection)
{
    return connection->realm == NULL ? NULL
                                     : ovc_realm_normalize(connection->realm);
}

static ovstorage_error_t ovc_token_error_copy(const ovstorage_error_t *error)
{
    ovstorage_error_t copy;

    if (error == NULL) {
        return ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL, NULL);
    }
    copy.code = error->code;
    copy.message = ovc_dispatch_cstring_copy(
        error->message != NULL ? error->message : "ovstorage operation failed");
    copy.code_name = error->code_name;
    return copy;
}

typedef struct ovc_token_request {
    ovstorage_layer_handle_t *handle;
    char *target;
    char *id;
    char *wanted_realm;
    char *realm;
    OvStoragePlugin_CancelTokenFFI cancel;
    ovstorage_access_token_callback_t on_complete;
    void *user_data;
} ovc_token_request;

/* Release a token request after its callback fired, then the Stack
 * reference it held. */
static void ovc_token_request_free(ovc_token_request *request)
{
    ovstorage_layer_handle_t *handle;

    handle = request->handle;
    ovc_dispatch_cancel_drop(&request->cancel);
    free(request->target);
    free(request->id);
    free(request->wanted_realm);
    free(request->realm);
    free(request);
    ovc_dispatch_operation_leave(handle);
}

static void ovc_token_request_finish(ovc_token_request *request,
                                     ovstorage_error_t *error)
{
    request->on_complete(error->code, NULL, error, request->user_data);
    ovc_dispatch_error_done(error);
    ovc_token_request_free(request);
}

static void ovc_token_request_fail(ovc_token_request *request,
                                   ovstorage_status_t status,
                                   const char *message)
{
    ovstorage_error_t error;

    error = ovc_dispatch_public_error(status, message);
    ovc_token_request_finish(request, &error);
}

static void ovc_token_slot_complete_inner(int32_t status,
                                          void *result,
                                          OvStoragePlugin_Error *plugin_error,
                                          void *user_data)
{
    ovc_token_request *request;
    OvStoragePlugin_AccessToken *token;
    ovstorage_access_token_t answer;
    ovstorage_error_t error;
    char *bytes;

    request = (ovc_token_request *)user_data;
    token = (OvStoragePlugin_AccessToken *)result;
    if (status != OvStoragePlugin_FFI_STATUS_OK || token == NULL) {
        if (token != NULL) {
            ovstorage_plugin_access_token_free(token);
        }
        error = plugin_error != NULL
                    ? ovc_dispatch_error_from_plugin(plugin_error, true)
                    : ovc_dispatch_public_error(
                          OVSTORAGE_STATUS_INTERNAL,
                          "current_access_token returned no result");
        ovc_token_request_finish(request, &error);
        return;
    }
    if (plugin_error != NULL) {
        ovc_dispatch_plugin_error_clear(plugin_error, true);
    }
    if (token->struct_size < offsetof(OvStoragePlugin_AccessToken, generation) +
                                 sizeof(token->generation) ||
        (token->access_token.ptr == NULL && token->access_token.len != 0) ||
        token->access_token.len == SIZE_MAX) {
        ovstorage_plugin_access_token_free(token);
        ovc_token_request_fail(request,
                               OVSTORAGE_STATUS_INTERNAL,
                               "current_access_token returned a malformed token");
        return;
    }
    bytes = (char *)malloc(token->access_token.len + 1);
    if (bytes == NULL) {
        ovstorage_plugin_access_token_free(token);
        ovc_token_request_fail(request,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory copying an access token");
        return;
    }
    if (token->access_token.len != 0) {
        memcpy(bytes, token->access_token.ptr, token->access_token.len);
    }
    bytes[token->access_token.len] = '\0';
    memset(&answer, 0, sizeof(answer));
    answer.struct_size = sizeof(answer);
    answer.realm = request->realm;
    answer.owning_target = request->target;
    answer.connection_id = request->id;
    answer.access_token = bytes;
    answer.expires_at_unix_nanos = token->expires_at_unix_nanos;
    answer.generation = token->generation;
    request->on_complete(OVSTORAGE_STATUS_OK,
                         &answer,
                         NULL,
                         request->user_data);
    ovc_secure_zero(bytes, token->access_token.len + 1);
    free(bytes);
    ovstorage_plugin_access_token_free(token);
    ovc_token_request_free(request);
}

static void ovc_token_slot_complete(int32_t status,
                                    void *result,
                                    OvStoragePlugin_Error *plugin_error,
                                    void *user_data)
{
    ovc_runtime_thread_enter();
    ovc_token_slot_complete_inner(status, result, plugin_error, user_data);
    ovc_runtime_thread_leave();
}

static void ovc_token_request_ask_slot(ovc_token_request *request)
{
    OvStoragePlugin_CurrentAccessTokenRequest slot_request;
    ovstorage_layer_handle_t *handle;

    handle = request->handle;
    memset(&slot_request, 0, sizeof(slot_request));
    slot_request.struct_size = sizeof(slot_request);
    if (!ovc_dispatch_abi_cstring_copy(&slot_request.key.target,
                                       request->target) ||
        !ovc_dispatch_abi_cstring_copy(&slot_request.key.id, request->id)) {
        ovc_dispatch_abi_str_clear(&slot_request.key.target);
        ovc_dispatch_abi_str_clear(&slot_request.key.id);
        ovc_token_request_fail(request,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory copying a connection key");
        return;
    }
    /* Keep the Layer alive through the slot's synchronous prologue, which a
     * synchronous completion would otherwise outlive. */
    if (!ovc_dispatch_invocation_retain(handle)) {
        ovc_dispatch_abi_str_clear(&slot_request.key.target);
        ovc_dispatch_abi_str_clear(&slot_request.key.id);
        ovc_token_request_fail(request,
                               OVSTORAGE_STATUS_INTERNAL,
                               "could not retain the Stack for token_for");
        return;
    }
    handle->root.vtable->current_access_token(handle->root.state,
                                              &slot_request,
                                              &request->cancel,
                                              ovc_token_slot_complete,
                                              request);
    ovc_dispatch_operation_leave(handle);
}

static void ovc_token_request_listed(ovstorage_status_t status,
                                     ovstorage_connection_list_t *list,
                                     const ovstorage_error_t *error,
                                     void *user_data)
{
    ovc_token_request *request;
    ovstorage_error_t copy;
    const ovstorage_connection_t *chosen;
    char *realm;
    size_t index;
    size_t matches;

    request = (ovc_token_request *)user_data;
    if (status != OVSTORAGE_STATUS_OK || list == NULL) {
        ovstorage_destroy_connection_list(list);
        copy = ovc_token_error_copy(error);
        ovc_token_request_finish(request, &copy);
        return;
    }
    chosen = NULL;
    matches = 0;
    for (index = 0; index < list->len; ++index) {
        const ovstorage_connection_t *row = &list->items[index];

        if (request->target != NULL) {
            if (ovc_token_string_equal(row->owning_target, request->target) &&
                ovc_token_string_equal(row->id, request->id)) {
                chosen = row;
                break;
            }
            continue;
        }
        realm = ovc_token_connection_realm(row);
        if (realm != NULL && row->owning_target != NULL &&
            strcmp(realm, request->wanted_realm) == 0) {
            if (matches++ == 0) {
                chosen = row;
            }
        }
        free(realm);
    }
    if (request->target == NULL) {
        if (matches == 0) {
            ovstorage_destroy_connection_list(list);
            ovc_token_request_fail(request,
                                   OVSTORAGE_STATUS_NOT_FOUND,
                                   "no connection serves the requested realm");
            return;
        }
        if (matches > 1) {
            ovstorage_destroy_connection_list(list);
            copy = ovc_dispatch_public_error(
                OVSTORAGE_STATUS_CONFLICT,
                "several connections serve the requested realm");
            copy.code_name = g_ovc_ambiguous_realm_code_name;
            ovc_token_request_finish(request, &copy);
            return;
        }
        request->target = ovc_dispatch_cstring_copy(chosen->owning_target);
        request->id = ovc_dispatch_cstring_copy(chosen->id);
        if (request->target == NULL || request->id == NULL) {
            ovstorage_destroy_connection_list(list);
            ovc_token_request_fail(request,
                                   OVSTORAGE_STATUS_INTERNAL,
                                   "out of memory copying a connection key");
            return;
        }
    }
    request->realm = chosen != NULL ? ovc_token_connection_realm(chosen) : NULL;
    ovstorage_destroy_connection_list(list);
    if (request->wanted_realm != NULL &&
        !ovc_token_string_equal(request->realm, request->wanted_realm)) {
        ovc_token_request_fail(
            request,
            OVSTORAGE_STATUS_NOT_FOUND,
            "the selected connection does not serve the requested realm");
        return;
    }
    /* A connection the listing does not show is still asked: its owning
     * Layer gives the authoritative NotFound. */
    ovc_token_request_ask_slot(request);
}

void ovstorage_get_access_token(const ovstorage_credential_authority_t *authority,
                                const ovstorage_layer_handle_t *handle,
                                const ovstorage_token_selector_t *selector,
                                const ovstorage_cancel_token_t *cancel,
                                ovstorage_access_token_callback_t on_complete,
                                void *user_data)
{
    ovc_token_request *request;
    const char *target;
    const char *id;
    const char *realm;
    ovstorage_error_t error;
    char *wanted_realm;

    if (on_complete == NULL) {
        return;
    }
    wanted_realm = NULL;
    if (!ovc_credential_authority_is_valid(authority) || handle == NULL ||
        selector == NULL ||
        !ovc_token_selector_read(selector, &target, &id, &realm) ||
        (target == NULL) != (id == NULL) ||
        (target == NULL && realm == NULL) ||
        (realm != NULL &&
         (wanted_realm = ovc_realm_normalize(realm)) == NULL)) {
        free(wanted_realm);
        error = ovc_dispatch_public_error(
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "token_for needs this copy's credential authority, a live Stack, "
            "and a selector naming a connection (owning_target and "
            "connection_id) or a well-formed realm");
        on_complete(error.code, NULL, &error, user_data);
        ovc_dispatch_error_done(&error);
        return;
    }
    request = (ovc_token_request *)calloc(1, sizeof(*request));
    if (request == NULL ||
        (target != NULL &&
         ((request->target = ovc_dispatch_cstring_copy(target)) == NULL ||
          (request->id = ovc_dispatch_cstring_copy(id)) == NULL))) {
        if (request != NULL) {
            free(request->target);
        }
        free(request);
        free(wanted_realm);
        error = ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL,
                                         "out of memory starting token_for");
        on_complete(error.code, NULL, &error, user_data);
        ovc_dispatch_error_done(&error);
        return;
    }
    request->wanted_realm = wanted_realm;
    request->on_complete = on_complete;
    request->user_data = user_data;
    if (!ovc_dispatch_operation_enter((ovstorage_layer_handle_t *)handle)) {
        free(request->target);
        free(request->id);
        free(request->wanted_realm);
        free(request);
        error = ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL,
                                         "Stack is closing");
        on_complete(error.code, NULL, &error, user_data);
        ovc_dispatch_error_done(&error);
        return;
    }
    request->handle = (ovstorage_layer_handle_t *)handle;
    request->cancel = ovc_cancel_token_mint(cancel);
    ovstorage_list_connections(handle, cancel, ovc_token_request_listed, request);
}

/* ---- Token watches. ---- */

typedef struct ovc_token_event {
    struct ovc_token_event *next;
    char *target;
    char *id;
    /* The reporting connection instance's realm, normalized; NULL when it
     * names none. */
    char *realm;
    uint64_t generation;
    uint64_t expires_at_unix_nanos;
    uint32_t reason;
    bool relisted;
} ovc_token_event;

/* A connection key of the watched handle: membership only. Each report
 * carries its own realm, so no realm is cached here. */
typedef struct ovc_token_row {
    char *target;
    char *id;
} ovc_token_row;

typedef struct ovc_token_watcher ovc_token_watcher;

struct ovc_token_watcher {
    ovc_token_watcher *next; /* Protected by g_ovc_token_watchers_mutex. */
    ovstorage_layer_handle_t *handle;
    ovc_mutex mutex;
    /* Reserved so scheduling a drain, including the terminal one after a
     * cancel or handle destroy, never needs an allocation. */
    ovc_runtime_task drain_task;
    ovc_token_event *head;
    ovc_token_event *tail;
    ovc_token_row *rows;
    size_t row_count;
    size_t row_capacity;
    char *selector_target;
    char *selector_id;
    char *selector_realm;
    ovstorage_auth_event_callback_t on_complete;
    void *user_data;
    OvStoragePlugin_CancelTokenFFI cancel;
    uint64_t cancel_subscription;
    bool subscribed;
    bool snapshot_done;
    bool listing;
    bool draining;
    bool canceled;
    bool terminal_delivered;
    bool has_failure;
    ovstorage_error_t failure;
};

static ovc_mutex g_ovc_token_watchers_mutex = OVC_MUTEX_INITIALIZER;
static ovc_token_watcher *g_ovc_token_watchers;

static void ovc_token_watch_drain(void *argument);

/* Call with the watcher's mutex held. */
static void ovc_token_watch_schedule(ovc_token_watcher *watcher)
{
    if (watcher->draining || watcher->listing || !watcher->snapshot_done ||
        watcher->terminal_delivered) {
        return;
    }
    /* `draining` keeps one submission of the reserved task in flight. */
    watcher->draining = true;
    ovc_dispatch_sync_success(ovc_runtime_submit_reserved(
        &watcher->drain_task, ovc_token_watch_drain, watcher));
}

static ovc_token_row *ovc_token_watch_row(ovc_token_watcher *watcher,
                                          const char *target,
                                          const char *id)
{
    size_t index;

    for (index = 0; index < watcher->row_count; ++index) {
        if (strcmp(watcher->rows[index].target, target) == 0 &&
            strcmp(watcher->rows[index].id, id) == 0) {
            return &watcher->rows[index];
        }
    }
    return NULL;
}

/* Record every listed key as a member. Keys the listing no longer shows
 * stay members, so a removed connection's revocation still reaches the
 * watch. Call with the mutex held. */
static void ovc_token_watch_merge(ovc_token_watcher *watcher,
                                  const ovstorage_connection_list_t *list)
{
    size_t index;
    ovc_token_row *row;
    ovc_token_row *grown;

    for (index = 0; index < list->len; ++index) {
        const ovstorage_connection_t *connection = &list->items[index];

        if (connection->owning_target == NULL || connection->id == NULL ||
            ovc_token_watch_row(watcher, connection->owning_target,
                                connection->id) != NULL) {
            continue;
        }
        if (watcher->row_count == watcher->row_capacity) {
            size_t capacity = watcher->row_capacity == 0
                                  ? 8
                                  : watcher->row_capacity * 2;

            grown = (ovc_token_row *)realloc(watcher->rows,
                                             capacity * sizeof(*grown));
            if (grown == NULL) {
                return;
            }
            watcher->rows = grown;
            watcher->row_capacity = capacity;
        }
        row = &watcher->rows[watcher->row_count];
        row->target = ovc_dispatch_cstring_copy(connection->owning_target);
        row->id = ovc_dispatch_cstring_copy(connection->id);
        if (row->target == NULL || row->id == NULL) {
            free(row->target);
            free(row->id);
            return;
        }
        ++watcher->row_count;
    }
}

static void ovc_token_watch_listed(ovstorage_status_t status,
                                   ovstorage_connection_list_t *list,
                                   const ovstorage_error_t *error,
                                   void *user_data)
{
    ovc_token_watcher *watcher;

    watcher = (ovc_token_watcher *)user_data;
    ovc_dispatch_sync_success(ovc_mutex_lock(&watcher->mutex));
    if (status == OVSTORAGE_STATUS_OK && list != NULL) {
        ovc_token_watch_merge(watcher, list);
    } else if (!watcher->snapshot_done && !watcher->canceled) {
        /* The watch could not start: report why and end. */
        watcher->has_failure = true;
        watcher->failure = ovc_token_error_copy(error);
        watcher->canceled = true;
    }
    watcher->snapshot_done = true;
    watcher->listing = false;
    ovc_token_watch_schedule(watcher);
    ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
    ovstorage_destroy_connection_list(list);
}

static bool ovc_token_watch_matches(const ovc_token_watcher *watcher,
                                    const ovc_token_event *event)
{
    return (watcher->selector_target == NULL ||
            strcmp(watcher->selector_target, event->target) == 0) &&
           (watcher->selector_id == NULL ||
            strcmp(watcher->selector_id, event->id) == 0) &&
           (watcher->selector_realm == NULL ||
            ovc_token_string_equal(event->realm, watcher->selector_realm));
}

static void ovc_token_event_free(ovc_token_event *event)
{
    if (event != NULL) {
        free(event->target);
        free(event->id);
        free(event->realm);
        free(event);
    }
}

static void ovc_token_watch_retire(ovc_token_watcher *watcher)
{
    ovc_token_watcher **cursor;
    ovc_token_event *event;
    size_t index;

    ovc_dispatch_sync_success(ovc_mutex_lock(&g_ovc_token_watchers_mutex));
    for (cursor = &g_ovc_token_watchers; *cursor != NULL;
         cursor = &(*cursor)->next) {
        if (*cursor == watcher) {
            *cursor = watcher->next;
            break;
        }
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&g_ovc_token_watchers_mutex));
    if (watcher->subscribed) {
        watcher->cancel.unregister_callback(watcher->cancel.state,
                                            watcher->cancel_subscription);
    }
    ovc_dispatch_cancel_drop(&watcher->cancel);
    while ((event = watcher->head) != NULL) {
        watcher->head = event->next;
        ovc_token_event_free(event);
    }
    for (index = 0; index < watcher->row_count; ++index) {
        free(watcher->rows[index].target);
        free(watcher->rows[index].id);
    }
    free(watcher->rows);
    free(watcher->selector_target);
    free(watcher->selector_id);
    free(watcher->selector_realm);
    ovc_dispatch_sync_success(ovc_mutex_destroy(&watcher->mutex));
    ovc_dispatch_operation_leave(watcher->handle);
    free(watcher);
}

static void ovc_token_watch_deliver(ovc_token_watcher *watcher,
                                    const ovc_token_event *event)
{
    const char *realm = event->realm;

    ovstorage_auth_event_t *public_event;

    public_event = (ovstorage_auth_event_t *)calloc(1, sizeof(*public_event));
    if (public_event == NULL) {
        return;
    }
    public_event->kind = OVSTORAGE_AUTH_EVENT_KIND_TOKEN_CHANGED;
    public_event->as.token_changed.realm =
        realm != NULL ? ovc_dispatch_cstring_copy(realm) : NULL;
    public_event->as.token_changed.owning_target =
        ovc_dispatch_cstring_copy(event->target);
    public_event->as.token_changed.connection_id =
        ovc_dispatch_cstring_copy(event->id);
    if ((realm != NULL && public_event->as.token_changed.realm == NULL) ||
        public_event->as.token_changed.owning_target == NULL ||
        public_event->as.token_changed.connection_id == NULL) {
        ovstorage_destroy_auth_event(public_event);
        return;
    }
    public_event->as.token_changed.expires_at_unix_nanos =
        event->expires_at_unix_nanos;
    public_event->as.token_changed.generation = event->generation;
    public_event->as.token_changed.reason =
        event->reason == (uint32_t)OvStoragePlugin_TokenChangeReasonV1_Rotated
            ? OVSTORAGE_TOKEN_CHANGE_REASON_ROTATED
            : OVSTORAGE_TOKEN_CHANGE_REASON_REVOKED;
    watcher->on_complete(public_event, NULL, false, watcher->user_data);
}

static void ovc_token_watch_drain(void *argument)
{
    ovc_token_watcher *watcher;
    ovc_token_event *event;
    ovc_token_row *row;
    bool matched;
    ovstorage_error_t terminal;

    watcher = (ovc_token_watcher *)argument;
    for (;;) {
        ovc_dispatch_sync_success(ovc_mutex_lock(&watcher->mutex));
        if (watcher->listing) {
            /* The listing's completion schedules the next drain. */
            watcher->draining = false;
            ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
            return;
        }
        if (watcher->canceled) {
            watcher->terminal_delivered = true;
            ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
            if (watcher->has_failure) {
                terminal = watcher->failure;
                memset(&watcher->failure, 0, sizeof(watcher->failure));
            } else {
                terminal = ovc_dispatch_public_error(
                    OVSTORAGE_STATUS_CANCELLED, "token watch was cancelled");
            }
            watcher->on_complete(NULL, &terminal, true, watcher->user_data);
            ovc_dispatch_error_done(&terminal);
            ovc_token_watch_retire(watcher);
            return;
        }
        event = watcher->head;
        if (event == NULL) {
            watcher->draining = false;
            ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
            return;
        }
        row = ovc_token_watch_row(watcher, event->target, event->id);
        if (row == NULL && !event->relisted) {
            /* A report can arrive before the connection's row reaches this
             * handle's listing; list once more before treating the key as
             * another stack's. */
            event->relisted = true;
            watcher->listing = true;
            watcher->draining = false;
            ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
            ovstorage_list_connections(watcher->handle,
                                       NULL,
                                       ovc_token_watch_listed,
                                       watcher);
            return;
        }
        watcher->head = event->next;
        if (watcher->head == NULL) {
            watcher->tail = NULL;
        }
        matched = row != NULL && ovc_token_watch_matches(watcher, event);
        ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
        if (matched) {
            ovc_token_watch_deliver(watcher, event);
        }
        ovc_token_event_free(event);
    }
}

static void ovc_token_watch_on_cancel(void *argument)
{
    ovc_token_watcher *watcher;

    watcher = (ovc_token_watcher *)argument;
    ovc_dispatch_sync_success(ovc_mutex_lock(&watcher->mutex));
    watcher->canceled = true;
    ovc_token_watch_schedule(watcher);
    ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
}

/* Called by handle destruction with the handle closing: every watcher on it
 * ends with Cancelled, releasing the in-flight reference destroy waits on. */
static void ovc_token_watchers_cancel_handle(ovstorage_layer_handle_t *handle)
{
    ovc_token_watcher *watcher;

    ovc_dispatch_sync_success(ovc_mutex_lock(&g_ovc_token_watchers_mutex));
    for (watcher = g_ovc_token_watchers; watcher != NULL;
         watcher = watcher->next) {
        if (watcher->handle != handle) {
            continue;
        }
        ovc_dispatch_sync_success(ovc_mutex_lock(&watcher->mutex));
        watcher->canceled = true;
        ovc_token_watch_schedule(watcher);
        ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&g_ovc_token_watchers_mutex));
}

void ovc_token_watchers_publish(const char *target,
                                size_t target_len,
                                const char *id,
                                size_t id_len,
                                const char *realm,
                                size_t realm_len,
                                uint64_t generation,
                                uint64_t expires_at_unix_nanos,
                                uint32_t reason)
{
    ovc_token_watcher *watcher;
    ovc_token_event *event;
    char *raw_realm;
    char *normalized = NULL;

    /* The report names its instance's realm; normalize it once, and treat an
     * invalid spelling as no realm. */
    if (realm != NULL) {
        raw_realm = ovc_dispatch_slice_copy(realm, realm_len);
        normalized = raw_realm != NULL ? ovc_realm_normalize(raw_realm) : NULL;
        free(raw_realm);
    }

    ovc_dispatch_sync_success(ovc_mutex_lock(&g_ovc_token_watchers_mutex));
    for (watcher = g_ovc_token_watchers; watcher != NULL;
         watcher = watcher->next) {
        event = (ovc_token_event *)calloc(1, sizeof(*event));
        if (event == NULL) {
            continue;
        }
        event->target = ovc_dispatch_slice_copy(target, target_len);
        event->id = ovc_dispatch_slice_copy(id, id_len);
        event->realm =
            normalized != NULL ? ovc_dispatch_cstring_copy(normalized) : NULL;
        if (event->target == NULL || event->id == NULL ||
            (normalized != NULL && event->realm == NULL)) {
            ovc_token_event_free(event);
            continue;
        }
        event->generation = generation;
        event->expires_at_unix_nanos = expires_at_unix_nanos;
        event->reason = reason;
        ovc_dispatch_sync_success(ovc_mutex_lock(&watcher->mutex));
        if (watcher->terminal_delivered || watcher->canceled) {
            ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
            ovc_token_event_free(event);
            continue;
        }
        if (watcher->tail != NULL) {
            watcher->tail->next = event;
        } else {
            watcher->head = event;
        }
        watcher->tail = event;
        ovc_token_watch_schedule(watcher);
        ovc_dispatch_sync_success(ovc_mutex_unlock(&watcher->mutex));
    }
    ovc_dispatch_sync_success(ovc_mutex_unlock(&g_ovc_token_watchers_mutex));
    free(normalized);
}

static const ovc_token_publisher g_ovc_token_watchers_publisher = {
    ovc_token_watchers_publish,
};

void ovstorage_watch_tokens(const ovstorage_credential_authority_t *authority,
                            const ovstorage_layer_handle_t *handle,
                            const ovstorage_token_selector_t *selector,
                            const ovstorage_cancel_token_t *cancel,
                            ovstorage_auth_event_callback_t on_complete,
                            void *user_data)
{
    ovc_token_watcher *watcher;
    const char *target;
    const char *id;
    const char *realm;
    ovstorage_error_t error;
    char *wanted_realm;

    if (on_complete == NULL) {
        return;
    }
    wanted_realm = NULL;
    if (!ovc_credential_authority_is_valid(authority) || handle == NULL ||
        !ovc_token_selector_read(selector, &target, &id, &realm) ||
        (realm != NULL &&
         (wanted_realm = ovc_realm_normalize(realm)) == NULL)) {
        free(wanted_realm);
        error = ovc_dispatch_public_error(
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "watch_tokens needs this copy's credential authority, a live "
            "Stack, and a well-formed selector");
        on_complete(NULL, &error, true, user_data);
        ovc_dispatch_error_done(&error);
        return;
    }
    /* Reports reach the registry only once a watch exists to receive them. */
    ovc_host_set_token_publisher(&g_ovc_token_watchers_publisher);
    watcher = (ovc_token_watcher *)calloc(1, sizeof(*watcher));
    if (watcher == NULL || ovc_mutex_init(&watcher->mutex) != 0) {
        free(watcher);
        free(wanted_realm);
        error = ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL,
                                         "out of memory starting watch_tokens");
        on_complete(NULL, &error, true, user_data);
        ovc_dispatch_error_done(&error);
        return;
    }
    watcher->selector_realm = wanted_realm;
    watcher->selector_target =
        target != NULL ? ovc_dispatch_cstring_copy(target) : NULL;
    watcher->selector_id = id != NULL ? ovc_dispatch_cstring_copy(id) : NULL;
    if ((target != NULL && watcher->selector_target == NULL) ||
        (id != NULL && watcher->selector_id == NULL) ||
        !ovc_dispatch_operation_enter((ovstorage_layer_handle_t *)handle)) {
        free(watcher->selector_target);
        free(watcher->selector_id);
        free(watcher->selector_realm);
        ovc_dispatch_sync_success(ovc_mutex_destroy(&watcher->mutex));
        free(watcher);
        error = ovc_dispatch_public_error(OVSTORAGE_STATUS_INTERNAL,
                                         "Stack is closing or out of memory");
        on_complete(NULL, &error, true, user_data);
        ovc_dispatch_error_done(&error);
        return;
    }
    watcher->handle = (ovstorage_layer_handle_t *)handle;
    watcher->on_complete = on_complete;
    watcher->user_data = user_data;
    /* The snapshot listing is in flight until its completion runs. */
    watcher->listing = true;
    watcher->cancel = ovc_cancel_token_mint(cancel);
    /* Registered before the snapshot so no report between them is lost. */
    ovc_dispatch_sync_success(ovc_mutex_lock(&g_ovc_token_watchers_mutex));
    watcher->next = g_ovc_token_watchers;
    g_ovc_token_watchers = watcher;
    ovc_dispatch_sync_success(ovc_mutex_unlock(&g_ovc_token_watchers_mutex));
    if (watcher->cancel.state != NULL &&
        watcher->cancel.register_callback != NULL) {
        watcher->cancel_subscription = watcher->cancel.register_callback(
            watcher->cancel.state, ovc_token_watch_on_cancel, watcher);
        watcher->subscribed = true;
    }
    ovstorage_list_connections(handle, NULL, ovc_token_watch_listed, watcher);
}

#if defined(OVC_DISPATCH_TEST_MAIN)

#include <assert.h>
#include "ovstorage_defaults.h"
#include "temp_dir.h"

#if defined(NDEBUG)
#error "OVC_DISPATCH_TEST_MAIN requires assertions to be enabled"
#endif

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#include <share.h>

typedef DWORD ovc_dispatch_test_thread_id;

static ovc_dispatch_test_thread_id ovc_dispatch_test_thread_self(void)
{
    return GetCurrentThreadId();
}

static int ovc_dispatch_test_thread_equal(ovc_dispatch_test_thread_id left,
                                          ovc_dispatch_test_thread_id right)
{
    return left == right ? 1 : 0;
}

#define unlink _unlink
#define rmdir _rmdir
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

/* A mapping without a file is not in POSIX.1-2008, the level this source is
 * built at, and a C library may hide both spellings of the flag there. The
 * test that needs one maps /dev/zero on such a system. */
#if !defined(MAP_ANONYMOUS) && defined(MAP_ANON)
#define MAP_ANONYMOUS MAP_ANON
#endif

typedef pthread_t ovc_dispatch_test_thread_id;

static ovc_dispatch_test_thread_id ovc_dispatch_test_thread_self(void)
{
    return pthread_self();
}

static int ovc_dispatch_test_thread_equal(ovc_dispatch_test_thread_id left,
                                          ovc_dispatch_test_thread_id right)
{
    return pthread_equal(left, right);
}
#endif

typedef struct ovc_dispatch_test_result {
    ovc_completion_latch completed;
    ovstorage_status_t status;
    ovstorage_info_t *info;
    ovstorage_bytes_t bytes;
    ovstorage_access_decision_t access;
    bool had_error;
    ovstorage_status_t error_code;
    /* True when the error message names user metadata: the file backend's
     * refusal must say what was declined, not just carry the code. */
    bool error_names_user_metadata;
    size_t callback_count;
    ovc_dispatch_test_thread_id callback_thread;
    bool callback_on_runtime_thread;
} ovc_dispatch_test_result;

typedef struct ovc_dispatch_test_blocking_callback {
    ovc_mutex mutex;
    ovc_cond changed;
    bool entered;
    bool release;
    bool exited;
    ovstorage_status_t status;
    ovstorage_info_t *info;
    bool had_error;
} ovc_dispatch_test_blocking_callback;

typedef struct ovc_dispatch_test_destroy {
    ovstorage_layer_handle_t *handle;
    ovc_mutex mutex;
    ovc_cond changed;
    bool started;
    bool returned;
} ovc_dispatch_test_destroy;

typedef struct ovc_dispatch_test_fake_layer {
    ovc_mutex mutex;
    ovc_cond changed;
    const char *local_path;
    size_t local_size;
    size_t read_calls;
    size_t read_returns;
    uint8_t *last_bytes_ptr;
    size_t materialize_calls;
    size_t materialize_returns;
    size_t streams_created;
    size_t stream_next_calls;
    size_t stream_drop_calls;
    size_t local_lease_drop_calls;
    /* When set, the local lease's drop records the handle's payload buffer
     * count at that moment: how far the read had got when it let go. */
    ovstorage_layer_handle_t *lease_release_handle;
    size_t lease_release_buffers;
    /* The "test://local" delegate: unpinned (no lease) when set, and with
     * `local_mtime_unix_ms` as its info's modification time when present. */
    bool local_unpinned;
    bool local_mtime_present;
    int64_t local_mtime_unix_ms;
    size_t root_calls;
    size_t root_update_next_calls;
    size_t root_update_drop_calls;
    size_t layer_drop_calls;
    size_t cancel_ffi_completions;
    bool cancel_slot_ready;
    bool cancel_thread_created;
    ovc_thread cancel_thread;
    ovc_dispatch_test_thread_id read_slot_thread;
    ovc_dispatch_test_thread_id root_slot_thread;
    /* The config table of the last `probe`/`add_connection` request. */
    size_t connection_calls;
    size_t connection_config_len;
    char *connection_config_keys[8];
    char *connection_config_values[8];
} ovc_dispatch_test_fake_layer;

typedef struct ovc_dispatch_test_fake_stream {
    ovc_dispatch_test_fake_layer *layer;
    size_t next_index;
} ovc_dispatch_test_fake_stream;

typedef struct ovc_dispatch_test_cancel_context {
    ovc_mutex mutex;
    ovc_cond changed;
    bool awakened;
    OvStoragePlugin_CancelTokenFFI cancel;
    OvStoragePlugin_OnComplete on_complete;
    void *user_data;
    ovc_dispatch_test_fake_layer *layer;
} ovc_dispatch_test_cancel_context;

typedef struct ovc_dispatch_test_stream_result {
    ovc_completion_latch completed;
    ovstorage_cancel_token_t *cancel_after_first;
    uint8_t bytes[32];
    size_t bytes_len;
    size_t callback_count;
    size_t chunk_count;
    size_t terminal_count;
    bool terminal_error;
    ovstorage_status_t terminal_error_code;
    bool terminal_seen;
    /* Callbacks delivered on a thread not marked as a runtime thread. */
    size_t callbacks_off_runtime_thread;
} ovc_dispatch_test_stream_result;

typedef struct ovc_dispatch_test_root_result {
    ovc_completion_latch completed;
    ovc_dispatch_test_fake_layer *layer;
    ovstorage_status_t status;
    ovstorage_root_info_list_t *list;
    bool had_error;
    size_t callback_count;
    size_t update_drops_at_callback;
    ovc_dispatch_test_thread_id callback_thread;
} ovc_dispatch_test_root_result;

typedef struct ovc_dispatch_test_local_result {
    ovc_completion_latch completed;
    ovstorage_status_t status;
    ovstorage_local_delegate_t *delegate;
    bool had_error;
    size_t callback_count;
} ovc_dispatch_test_local_result;

/* A streamed listing as the client sees it: entries counted as they are
 * borrowed, the terminal fire recorded once. `first_address` keeps the first
 * entry's address so a test can assert on what was listed after the borrowed
 * entry is gone. */
typedef struct ovc_dispatch_test_list_result {
    ovc_completion_latch completed;
    ovstorage_status_t status;
    bool had_error;
    size_t entry_count;
    size_t terminal_count;
    size_t fires_after_done;
    char first_address[512];
} ovc_dispatch_test_list_result;

static OvStoragePlugin_LayerVTableV1 g_ovc_dispatch_test_fake_vtable;

static void ovc_dispatch_test_fake_lock(
    ovc_dispatch_test_fake_layer *layer)
{
    assert(ovc_mutex_lock(&layer->mutex) == 0);
}

static void ovc_dispatch_test_fake_unlock(
    ovc_dispatch_test_fake_layer *layer)
{
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
}

static void ovc_dispatch_test_fake_info(
    OvStoragePlugin_ObjectInfo *info,
    OvStoragePlugin_Str address,
    uint64_t size)
{
    memset(info, 0, sizeof(*info));
    info->address = address;
    info->kind = OvStoragePlugin_ObjectKindV1_File;
    info->size.present = true;
    info->size.value = size;
}

static uint32_t ovc_dispatch_test_fake_stream_next(
    void *opaque,
    OvStoragePlugin_Bytes *out_chunk,
    OvStoragePlugin_Error *out_error)
{
    static const uint8_t first[] = {'a', 'b'};
    static const uint8_t second[] = {'c', 'd', 'e'};
    ovc_dispatch_test_fake_stream *stream;
    const uint8_t *source;
    size_t length;

    (void)out_error;
    stream = (ovc_dispatch_test_fake_stream *)opaque;
    ovc_dispatch_test_fake_lock(stream->layer);
    ++stream->layer->stream_next_calls;
    ovc_dispatch_test_fake_unlock(stream->layer);
    if (stream->next_index == 0) {
        source = first;
        length = sizeof(first);
    } else if (stream->next_index == 1) {
        source = second;
        length = sizeof(second);
    } else {
        return OvStoragePlugin_StreamStep_Ended;
    }
    ++stream->next_index;
    /* The fake Layer plays the plugin role: mint on the ABI allocator. */
    out_chunk->ptr = (uint8_t *)ovc_abi_alloc(length);
    assert(out_chunk->ptr != NULL);
    memcpy(out_chunk->ptr, source, length);
    out_chunk->len = length;
    return OvStoragePlugin_StreamStep_Yielded;
}

static void ovc_dispatch_test_fake_stream_drop(void *opaque)
{
    ovc_dispatch_test_fake_stream *stream;

    stream = (ovc_dispatch_test_fake_stream *)opaque;
    ovc_dispatch_test_fake_lock(stream->layer);
    ++stream->layer->stream_drop_calls;
    ovc_dispatch_test_fake_unlock(stream->layer);
    free(stream);
}

static void ovc_dispatch_test_fake_local_lease_drop(void *opaque)
{
    ovc_dispatch_test_fake_layer *layer;

    size_t buffers;

    layer = (ovc_dispatch_test_fake_layer *)opaque;
    buffers = layer->lease_release_handle == NULL
                  ? 0
                  : ovc_dispatch_payload_buffer_count(
                        layer->lease_release_handle);
    ovc_dispatch_test_fake_lock(layer);
    ++layer->local_lease_drop_calls;
    layer->lease_release_buffers = buffers;
    ovc_dispatch_test_fake_unlock(layer);
}

static void ovc_dispatch_test_cancel_wake(void *opaque)
{
    ovc_dispatch_test_cancel_context *context;

    context = (ovc_dispatch_test_cancel_context *)opaque;
    assert(ovc_mutex_lock(&context->mutex) == 0);
    context->awakened = true;
    assert(ovc_cond_broadcast(&context->changed) == 0);
    assert(ovc_mutex_unlock(&context->mutex) == 0);
}

static void ovc_dispatch_test_cancel_thread(void *opaque)
{
    ovc_dispatch_test_cancel_context *context;
    OvStoragePlugin_Error *error;
    uint64_t subscription;

    context = (ovc_dispatch_test_cancel_context *)opaque;
    subscription = context->cancel.register_callback(
        context->cancel.state,
        ovc_dispatch_test_cancel_wake,
        context);
    ovc_dispatch_test_fake_lock(context->layer);
    context->layer->cancel_slot_ready = true;
    assert(ovc_cond_broadcast(&context->layer->changed) == 0);
    ovc_dispatch_test_fake_unlock(context->layer);
    assert(ovc_mutex_lock(&context->mutex) == 0);
    while (!context->cancel.is_canceled(context->cancel.state)) {
        assert(ovc_cond_wait(&context->changed, &context->mutex) == 0);
    }
    assert(ovc_mutex_unlock(&context->mutex) == 0);
    if (subscription != 0) {
        context->cancel.unregister_callback(context->cancel.state,
                                            subscription);
    }
    error = ovc_dispatch_plugin_error_create(
        OvStoragePlugin_ErrorCode_Cancelled,
        "fake Layer observed cancellation");
    assert(error != NULL);
    context->on_complete(OvStoragePlugin_FFI_STATUS_ERR,
                         NULL,
                         error,
                         context->user_data);
    context->cancel.drop(context->cancel.state);
    ovc_dispatch_test_fake_lock(context->layer);
    ++context->layer->cancel_ffi_completions;
    ovc_dispatch_test_fake_unlock(context->layer);
    assert(ovc_cond_destroy(&context->changed) == 0);
    assert(ovc_mutex_destroy(&context->mutex) == 0);
    free(context);
}

static void ovc_dispatch_test_fake_connection_config_clear(
    ovc_dispatch_test_fake_layer *layer)
{
    size_t index;

    for (index = 0; index < layer->connection_config_len; ++index) {
        free(layer->connection_config_keys[index]);
        free(layer->connection_config_values[index]);
        layer->connection_config_keys[index] = NULL;
        layer->connection_config_values[index] = NULL;
    }
    layer->connection_config_len = 0;
}

static void ovc_dispatch_test_fake_layer_drop(void *opaque)
{
    ovc_dispatch_test_fake_layer *layer;

    layer = (ovc_dispatch_test_fake_layer *)opaque;
    if (layer->cancel_thread_created) {
        assert(ovc_thread_join(&layer->cancel_thread) == 0);
        layer->cancel_thread_created = false;
    }
    ovc_dispatch_test_fake_lock(layer);
    ovc_dispatch_test_fake_connection_config_clear(layer);
    ++layer->layer_drop_calls;
    ovc_dispatch_test_fake_unlock(layer);
}

/* Fill the "test://local" delegate the fake Layer returns, shaped by the
 * layer's `local_*` settings. */
static void ovc_dispatch_test_fake_local_delegate(
    ovc_dispatch_test_fake_layer *layer,
    OvStoragePlugin_LocalDelegate *delegate,
    OvStoragePlugin_Str address)
{
    assert(ovc_dispatch_abi_cstring_copy(&delegate->path, layer->local_path));
    ovc_dispatch_test_fake_info(&delegate->info,
                                address,
                                (uint64_t)layer->local_size);
    if (layer->local_mtime_present) {
        delegate->info.mtime_unix_ms.present = true;
        delegate->info.mtime_unix_ms.value = layer->local_mtime_unix_ms;
    }
    if (!layer->local_unpinned) {
        delegate->lease.state = layer;
        delegate->lease.drop_fn = ovc_dispatch_test_fake_local_lease_drop;
    }
}

static void ovc_dispatch_test_fake_read(
    void *opaque,
    const OvStoragePlugin_ReadRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_dispatch_test_fake_layer *layer;
    OvStoragePlugin_ReadRequest moved;
    OvStoragePlugin_ReadResult *result;
    char *address;
    bool completes_async;

    layer = (ovc_dispatch_test_fake_layer *)opaque;
    assert(request != NULL);
    assert(request->struct_size >= sizeof(*request));
    moved = *request;
    address = ovc_dispatch_slice_copy(moved.address.ptr,
                                      moved.address.len);
    assert(address != NULL);
    ovc_dispatch_test_fake_lock(layer);
    ++layer->read_calls;
    layer->read_slot_thread = ovc_dispatch_test_thread_self();
    ovc_dispatch_test_fake_unlock(layer);

    result = (OvStoragePlugin_ReadResult *)ovc_abi_alloc(sizeof(*result));
    assert(result != NULL);
    memset(result, 0, sizeof(*result));
    completes_async = false;
    if (strcmp(address, "test://cancel-ffi") == 0) {
        ovc_dispatch_test_cancel_context *context;

        assert(cancel != NULL);
        assert(cancel->state != NULL);
        assert(cancel->is_canceled != NULL);
        assert(cancel->register_callback != NULL);
        assert(cancel->unregister_callback != NULL);
        assert(cancel->clone != NULL);
        assert(cancel->drop != NULL);
        assert(!cancel->is_canceled(cancel->state));
        context = (ovc_dispatch_test_cancel_context *)calloc(
            1, sizeof(*context));
        assert(context != NULL);
        assert(ovc_mutex_init(&context->mutex) == 0);
        assert(ovc_cond_init(&context->changed) == 0);
        context->cancel = *cancel;
        context->cancel.state = cancel->clone(cancel->state);
        assert(context->cancel.state != NULL);
        context->on_complete = on_complete;
        context->user_data = user_data;
        context->layer = layer;
        ovc_abi_free(result);
        result = NULL;
        assert(ovc_thread_create(&layer->cancel_thread,
                                 ovc_dispatch_test_cancel_thread,
                                 context) == 0);
        ovc_dispatch_test_fake_lock(layer);
        assert(!layer->cancel_thread_created);
        layer->cancel_thread_created = true;
        ovc_dispatch_test_fake_unlock(layer);
        completes_async = true;
    } else if (strcmp(address, "test://stream") == 0) {
        ovc_dispatch_test_fake_stream *stream;

        stream = (ovc_dispatch_test_fake_stream *)calloc(1,
                                                         sizeof(*stream));
        assert(stream != NULL);
        stream->layer = layer;
        result->tag = OvStoragePlugin_ReadResultTag_Stream;
        result->stream.stream.state = stream;
        result->stream.stream.next_fn =
            ovc_dispatch_test_fake_stream_next;
        result->stream.stream.drop_fn =
            ovc_dispatch_test_fake_stream_drop;
        ovc_dispatch_test_fake_info(&result->stream.info,
                                    moved.address,
                                    UINT64_C(5));
        memset(&moved.address, 0, sizeof(moved.address));
        ovc_dispatch_test_fake_lock(layer);
        ++layer->streams_created;
        ovc_dispatch_test_fake_unlock(layer);
    } else if (strcmp(address, "test://bytes") == 0 ||
               strcmp(address, "test://empty-bytes") == 0 ||
               strcmp(address, "test://allocated-empty-bytes") == 0 ||
               strcmp(address, "test://bytes-invalid-info") == 0) {
        result->tag = OvStoragePlugin_ReadResultTag_Bytes;
        if (strcmp(address, "test://empty-bytes") != 0) {
            result->bytes.bytes.ptr = (uint8_t *)ovc_abi_alloc(5);
            assert(result->bytes.bytes.ptr != NULL);
            memcpy(result->bytes.bytes.ptr, "abcde", 5);
            result->bytes.bytes.len =
                strcmp(address, "test://allocated-empty-bytes") == 0 ? 0 : 5;
        }
        ovc_dispatch_test_fake_info(&result->bytes.info,
                                    moved.address,
                                    result->bytes.bytes.len);
        memset(&moved.address, 0, sizeof(moved.address));
        if (strcmp(address, "test://bytes-invalid-info") == 0) {
            ovc_dispatch_abi_str_clear(&result->bytes.info.address);
        }
        ovc_dispatch_test_fake_lock(layer);
        layer->last_bytes_ptr = result->bytes.bytes.ptr;
        ovc_dispatch_test_fake_unlock(layer);
    } else if (strcmp(address, "test://local") == 0) {
        result->tag = OvStoragePlugin_ReadResultTag_LocalDelegate;
        ovc_dispatch_test_fake_local_delegate(layer,
                                              &result->local_delegate,
                                              moved.address);
        memset(&moved.address, 0, sizeof(moved.address));
    } else {
        assert(strcmp(address, "test://redirect") == 0);
        result->tag = OvStoragePlugin_ReadResultTag_Redirect;
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.request.method, "GET"));
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.request.url,
            "https://example.invalid/object"));
        result->redirect.request.headers.ptr =
            (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
                sizeof(*result->redirect.request.headers.ptr));
        result->redirect.response_parsing.system_metadata_headers.ptr =
            (OvStoragePlugin_Str *)ovc_abi_alloc(
                sizeof(*result->redirect.response_parsing
                            .system_metadata_headers.ptr));
        result->redirect.response_parsing.user_metadata_header_prefixes.ptr =
            (OvStoragePlugin_Str *)ovc_abi_alloc(
                sizeof(*result->redirect.response_parsing
                            .user_metadata_header_prefixes.ptr));
        result->redirect.response_parsing.checksum_headers.ptr =
            (OvStoragePlugin_ChecksumHeaderBinding *)ovc_abi_alloc(
                sizeof(*result->redirect.response_parsing
                            .checksum_headers.ptr));
        assert(result->redirect.request.headers.ptr != NULL);
        assert(result->redirect.response_parsing
                   .system_metadata_headers.ptr != NULL);
        assert(result->redirect.response_parsing
                   .user_metadata_header_prefixes.ptr != NULL);
        assert(result->redirect.response_parsing.checksum_headers.ptr !=
               NULL);
        memset(result->redirect.request.headers.ptr,
               0,
               sizeof(*result->redirect.request.headers.ptr));
        memset(result->redirect.response_parsing
                   .system_metadata_headers.ptr,
               0,
               sizeof(*result->redirect.response_parsing
                           .system_metadata_headers.ptr));
        memset(result->redirect.response_parsing
                   .user_metadata_header_prefixes.ptr,
               0,
               sizeof(*result->redirect.response_parsing
                           .user_metadata_header_prefixes.ptr));
        memset(result->redirect.response_parsing.checksum_headers.ptr,
               0,
               sizeof(*result->redirect.response_parsing
                           .checksum_headers.ptr));
        result->redirect.request.headers.len = 1;
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.request.headers.ptr[0].key, "accept"));
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.request.headers.ptr[0].value,
            "application/octet-stream"));
        result->redirect.response_parsing.system_metadata_headers.len = 1;
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.response_parsing
                 .system_metadata_headers.ptr[0],
            "x-test-metadata"));
        result->redirect.response_parsing
            .user_metadata_header_prefixes.len = 1;
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.response_parsing
                 .user_metadata_header_prefixes.ptr[0],
            "x-amz-meta-"));
        result->redirect.response_parsing.checksum_headers.len = 1;
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.response_parsing
                 .checksum_headers.ptr[0].algorithm.token,
            "sha256"));
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.response_parsing
                 .checksum_headers.ptr[0].header,
            "x-test-checksum"));
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.scope.physical_url_prefix,
            "https://example.invalid/"));
        assert(ovc_dispatch_abi_cstring_copy(
            &result->redirect.audit_id, "test-audit"));
    }
    free(address);
    ovc_dispatch_abi_str_clear(&moved.address);
    if (moved.options.if_match.present) {
        ovc_dispatch_abi_str_clear(&moved.options.if_match.value);
    }
    if (!completes_async) {
        on_complete(OvStoragePlugin_FFI_STATUS_OK,
                    result,
                    NULL,
                    user_data);
    }
    ovc_dispatch_test_fake_lock(layer);
    ++layer->read_returns;
    ovc_dispatch_test_fake_unlock(layer);
}

static void ovc_dispatch_test_fake_materialize(
    void *opaque,
    const OvStoragePlugin_ReadRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_dispatch_test_fake_layer *layer;
    OvStoragePlugin_ReadRequest moved;
    OvStoragePlugin_LocalDelegate *result;
    char *address;

    (void)cancel;
    layer = (ovc_dispatch_test_fake_layer *)opaque;
    assert(request != NULL);
    assert(request->struct_size >= sizeof(*request));
    moved = *request;
    address = ovc_dispatch_slice_copy(moved.address.ptr,
                                      moved.address.len);
    assert(address != NULL);
    assert(strcmp(address, "test://local") == 0);
    ovc_dispatch_test_fake_lock(layer);
    ++layer->materialize_calls;
    ovc_dispatch_test_fake_unlock(layer);

    result = (OvStoragePlugin_LocalDelegate *)ovc_abi_alloc(
        sizeof(*result));
    assert(result != NULL);
    memset(result, 0, sizeof(*result));
    ovc_dispatch_test_fake_local_delegate(layer, result, moved.address);
    memset(&moved.address, 0, sizeof(moved.address));
    free(address);
    ovc_dispatch_abi_str_clear(&moved.address);
    if (moved.options.if_match.present) {
        ovc_dispatch_abi_str_clear(&moved.options.if_match.value);
    }
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                result,
                NULL,
                user_data);
    ovc_dispatch_test_fake_lock(layer);
    ++layer->materialize_returns;
    ovc_dispatch_test_fake_unlock(layer);
}

static uint32_t ovc_dispatch_test_root_update_next(
    void *opaque,
    OvStoragePlugin_RootInfoChange *out_item,
    OvStoragePlugin_Error *out_error)
{
    ovc_dispatch_test_fake_layer *layer;

    (void)out_item;
    (void)out_error;
    layer = (ovc_dispatch_test_fake_layer *)opaque;
    ovc_dispatch_test_fake_lock(layer);
    ++layer->root_update_next_calls;
    ovc_dispatch_test_fake_unlock(layer);
    return OvStoragePlugin_StreamStep_Ended;
}

static void ovc_dispatch_test_root_update_drop(void *opaque)
{
    ovc_dispatch_test_fake_layer *layer;

    layer = (ovc_dispatch_test_fake_layer *)opaque;
    ovc_dispatch_test_fake_lock(layer);
    ++layer->root_update_drop_calls;
    ovc_dispatch_test_fake_unlock(layer);
}

static void ovc_dispatch_test_fake_roots(
    void *opaque,
    const OvStoragePlugin_ListAddressRootsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_dispatch_test_fake_layer *layer;
    OvStoragePlugin_ListAddressRootsResult *envelope;
    OvStoragePlugin_RootInfoChangeStream *updates;

    (void)request;
    (void)cancel;
    layer = (ovc_dispatch_test_fake_layer *)opaque;
    ovc_dispatch_test_fake_lock(layer);
    ++layer->root_calls;
    layer->root_slot_thread = ovc_dispatch_test_thread_self();
    ovc_dispatch_test_fake_unlock(layer);
    envelope = (OvStoragePlugin_ListAddressRootsResult *)ovc_abi_alloc(
        sizeof(*envelope));
    assert(envelope != NULL);
    memset(envelope, 0, sizeof(*envelope));
    envelope->snapshot.roots.ptr = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(
        sizeof(*envelope->snapshot.roots.ptr));
    assert(envelope->snapshot.roots.ptr != NULL);
    memset(envelope->snapshot.roots.ptr,
           0,
           sizeof(*envelope->snapshot.roots.ptr));
    envelope->snapshot.roots.len = 0;
    envelope->snapshot.updates = true;
    updates = (OvStoragePlugin_RootInfoChangeStream *)ovc_abi_alloc(
        sizeof(*updates));
    assert(updates != NULL);
    memset(updates, 0, sizeof(*updates));
    updates->state = layer;
    updates->next_fn = ovc_dispatch_test_root_update_next;
    updates->drop_fn = ovc_dispatch_test_root_update_drop;
    envelope->updates = updates;
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                envelope,
                NULL,
                user_data);
}

/* Record the config table a `probe` or `add_connection` request crosses
 * with, reclaim the moved request, and complete with a minimal connection. */
static void ovc_dispatch_test_fake_connection_op(
    void *opaque,
    const OvStoragePlugin_LayerConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_dispatch_test_fake_layer *layer;
    OvStoragePlugin_LayerConnectionRequest moved;
    OvStoragePlugin_Connection *result;
    size_t index;

    (void)cancel;
    layer = (ovc_dispatch_test_fake_layer *)opaque;
    assert(request != NULL);
    assert(request->struct_size >= sizeof(*request));
    moved = *request;
    ovc_dispatch_test_fake_lock(layer);
    ovc_dispatch_test_fake_connection_config_clear(layer);
    assert(moved.connection.config.len <=
           sizeof(layer->connection_config_keys) /
               sizeof(layer->connection_config_keys[0]));
    for (index = 0; index < moved.connection.config.len; ++index) {
        const OvStoragePlugin_ConnectionConfigEntry *entry;

        entry = &moved.connection.config.ptr[index];
        assert(entry->value.tag == OvStoragePlugin_ConfigValueTag_String);
        layer->connection_config_keys[index] =
            ovc_dispatch_slice_copy(entry->key.ptr, entry->key.len);
        layer->connection_config_values[index] = ovc_dispatch_slice_copy(
            entry->value.string_value.ptr, entry->value.string_value.len);
        assert(layer->connection_config_keys[index] != NULL);
        assert(layer->connection_config_values[index] != NULL);
        layer->connection_config_len = index + 1;
    }
    ++layer->connection_calls;
    ovc_dispatch_test_fake_unlock(layer);

    result = (OvStoragePlugin_Connection *)ovc_abi_alloc(sizeof(*result));
    assert(result != NULL);
    memset(result, 0, sizeof(*result));
    assert(ovc_dispatch_abi_cstring_copy(&result->id.id, "conn-1"));
    assert(ovc_dispatch_abi_cstring_copy(&result->backend_kind, "http"));
    assert(ovc_dispatch_abi_cstring_copy(&result->display_name, "Recorded"));
    ovc_dispatch_layer_connection_request_clear(&moved);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

static ovstorage_layer_handle_t *ovc_dispatch_test_fake_handle_create(
    ovc_dispatch_test_fake_layer *layer,
    const char *local_path,
    size_t local_size,
    const char *product_name,
    const char *product_version)
{
    OvStoragePlugin_LayerHandle root;

    memset(layer, 0, sizeof(*layer));
    assert(ovc_mutex_init(&layer->mutex) == 0);
    assert(ovc_cond_init(&layer->changed) == 0);
    layer->local_path = local_path;
    layer->local_size = local_size;
    g_ovc_dispatch_test_fake_vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    g_ovc_dispatch_test_fake_vtable.drop =
        ovc_dispatch_test_fake_layer_drop;
    g_ovc_dispatch_test_fake_vtable.read = ovc_dispatch_test_fake_read;
    g_ovc_dispatch_test_fake_vtable.materialize =
        ovc_dispatch_test_fake_materialize;
    g_ovc_dispatch_test_fake_vtable.list_address_roots =
        ovc_dispatch_test_fake_roots;
    g_ovc_dispatch_test_fake_vtable.probe =
        ovc_dispatch_test_fake_connection_op;
    g_ovc_dispatch_test_fake_vtable.add_connection =
        ovc_dispatch_test_fake_connection_op;
    root.state = layer;
    root.vtable = &g_ovc_dispatch_test_fake_vtable;
    return ovc_dispatch_layer_handle_create(
        root, NULL, 0, product_name, product_version, NULL, NULL, 0);
}

static void ovc_dispatch_test_sync(int result)
{
    assert(result == 0);
}

static void ovc_dispatch_test_result_init(ovc_dispatch_test_result *result)
{
    memset(result, 0, sizeof(*result));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&result->completed));
}

static void ovc_dispatch_test_result_wait(ovc_dispatch_test_result *result)
{
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&result->completed));
}

static void ovc_dispatch_test_result_destroy(ovc_dispatch_test_result *result)
{
    ovstorage_destroy_info(result->info);
    ovstorage_destroy_bytes(&result->bytes);
    ovstorage_clear_access_decision(&result->access);
    ovc_dispatch_test_sync(ovc_completion_latch_destroy(&result->completed));
}

static void ovc_dispatch_test_info_complete(
    ovstorage_status_t status,
    ovstorage_info_t *info,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_result *result;

    result = (ovc_dispatch_test_result *)user_data;
    result->status = status;
    result->info = info;
    result->had_error = error != NULL;
    result->error_code = error == NULL ? OVSTORAGE_STATUS_OK : error->code;
    result->error_names_user_metadata =
        error != NULL && error->message != NULL &&
        strstr(error->message, "user metadata") != NULL;
    result->callback_thread = ovc_dispatch_test_thread_self();
    ++result->callback_count;
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_read_complete(
    ovstorage_status_t status,
    ovstorage_bytes_t bytes,
    ovstorage_info_t *info,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_result *result;

    result = (ovc_dispatch_test_result *)user_data;
    result->status = status;
    result->bytes = bytes;
    result->info = info;
    result->had_error = error != NULL;
    result->error_code = error == NULL ? OVSTORAGE_STATUS_OK : error->code;
    result->callback_thread = ovc_dispatch_test_thread_self();
    result->callback_on_runtime_thread = ovstorage_is_runtime_thread();
    ++result->callback_count;
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_status_complete(
    ovstorage_status_t status,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_result *result;

    result = (ovc_dispatch_test_result *)user_data;
    result->status = status;
    result->had_error = error != NULL;
    result->error_code = error == NULL ? OVSTORAGE_STATUS_OK : error->code;
    result->callback_thread = ovc_dispatch_test_thread_self();
    ++result->callback_count;
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_access_complete(
    ovstorage_status_t status,
    ovstorage_access_decision_t decision,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_result *result;

    result = (ovc_dispatch_test_result *)user_data;
    result->status = status;
    result->access = decision;
    result->had_error = error != NULL;
    result->error_code = error == NULL ? OVSTORAGE_STATUS_OK : error->code;
    result->callback_thread = ovc_dispatch_test_thread_self();
    ++result->callback_count;
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_stream_result_init(
    ovc_dispatch_test_stream_result *result,
    ovstorage_cancel_token_t *cancel_after_first)
{
    memset(result, 0, sizeof(*result));
    result->cancel_after_first = cancel_after_first;
    ovc_dispatch_test_sync(ovc_completion_latch_init(&result->completed));
}

static void ovc_dispatch_test_stream_complete(
    ovstorage_bytes_t chunk,
    const ovstorage_error_t *error,
    bool done,
    void *user_data)
{
    ovc_dispatch_test_stream_result *result;

    result = (ovc_dispatch_test_stream_result *)user_data;
    assert(!result->terminal_seen);
    ++result->callback_count;
    if (!ovstorage_is_runtime_thread()) {
        ++result->callbacks_off_runtime_thread;
    }
    if (!done) {
        assert(error == NULL);
        assert(chunk.len <= sizeof(result->bytes) - result->bytes_len);
        if (chunk.len != 0) {
            memcpy(result->bytes + result->bytes_len,
                   chunk.data,
                   chunk.len);
        }
        result->bytes_len += chunk.len;
        ++result->chunk_count;
        ovstorage_destroy_bytes(&chunk);
        if (result->cancel_after_first != NULL &&
            result->chunk_count == 1) {
            ovstorage_request_cancellation(result->cancel_after_first);
        }
        return;
    }
    assert(chunk.data == NULL);
    assert(chunk.len == 0);
    assert(chunk.free_ctx == NULL);
    result->terminal_seen = true;
    result->terminal_error = error != NULL;
    result->terminal_error_code =
        error == NULL ? OVSTORAGE_STATUS_OK : error->code;
    ++result->terminal_count;
    ovc_dispatch_test_sync(
        ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_stream_result_wait_destroy(
    ovc_dispatch_test_stream_result *result)
{
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&result->completed));
    ovc_dispatch_test_sync(ovc_completion_latch_destroy(&result->completed));
}

/*
 * A plugin Layer that publishes one root with services, through both
 * `list_address_roots` and `root_info_for`, so the public calls exercise the
 * whole plugin-to-public path: the dispatch completion, the conversion, the
 * stamping and the release of the plugin-side list.
 */
static OvStoragePlugin_LayerVTableV1 g_ovc_dispatch_test_services_vtable;

typedef struct ovc_dispatch_test_services_result {
    ovc_completion_latch completed;
    ovstorage_status_t status;
    ovstorage_root_info_list_t *list;
    ovstorage_root_info_t *root;
} ovc_dispatch_test_services_result;

typedef struct ovc_dispatch_test_log_capture {
    size_t realm_warnings;
} ovc_dispatch_test_log_capture;

static void ovc_dispatch_test_services_drop(void *opaque)
{
    (void)opaque;
}

typedef struct ovc_dispatch_test_ready_root {
    bool fail;
    /* When set, the probe cancels this token before answering ready. */
    const ovstorage_cancel_token_t *cancel_during_probe;
    /* Number of times the synchronous probe ran. */
    size_t probes;
} ovc_dispatch_test_ready_root;

static bool ovc_dispatch_test_ready_root_info(
    void *state,
    const OvStoragePlugin_RootInfoForRequest *request,
    OvStoragePlugin_RootInfo **out,
    OvStoragePlugin_Error **out_error)
{
    ovc_dispatch_test_ready_root *ready;

    ready = (ovc_dispatch_test_ready_root *)state;
    assert(request->struct_size == sizeof(*request));
    assert(request->url.len == strlen("test://ready/object"));
    assert(!ovstorage_is_runtime_thread());
    ++ready->probes;
    if (ready->cancel_during_probe != NULL) {
        ovstorage_request_cancellation(ready->cancel_during_probe);
    }
    if (ready->fail) {
        *out = NULL;
        *out_error = ovc_dispatch_plugin_error_create(
            OvStoragePlugin_ErrorCode_PermissionDenied, "ready refusal");
        assert(*out_error != NULL);
    } else {
        *out = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(sizeof(**out));
        assert(*out != NULL);
        memset(*out, 0, sizeof(**out));
        (*out)->struct_size = sizeof(**out);
        assert(ovc_dispatch_abi_cstring_copy(&(*out)->root, "test://ready/"));
        assert(ovc_dispatch_abi_cstring_copy(&(*out)->layer_kind, "ready"));
        *out_error = NULL;
    }
    return true;
}

static void ovc_dispatch_test_ready_root_complete(
    ovstorage_status_t status,
    ovstorage_root_info_t *root,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_result *result;

    result = (ovc_dispatch_test_result *)user_data;
    result->status = status;
    result->had_error = error != NULL;
    result->callback_thread = ovc_dispatch_test_thread_self();
    result->callback_on_runtime_thread = ovstorage_is_runtime_thread();
    ++result->callback_count;
    assert((root != NULL) == (status == OVSTORAGE_STATUS_OK));
    ovstorage_destroy_root_info(root);
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_ready_root_marks_callback(void)
{
    OvStoragePlugin_LayerVTableV1 vtable;
    OvStoragePlugin_LayerHandle plugin;
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_test_thread_id caller;
    ovc_dispatch_test_ready_root ready;
    ovstorage_cancel_token_t *cancel;
    size_t index;

    vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    vtable.drop = ovc_dispatch_test_services_drop;
    vtable.root_info_for_cached = ovc_dispatch_test_ready_root_info;
    plugin.vtable = &vtable;
    plugin.state = &ready;
    memset(&ready, 0, sizeof(ready));
    cancel = ovstorage_create_cancel_token();
    assert(cancel != NULL);
    handle = ovc_dispatch_layer_handle_create(plugin, NULL, 0, NULL, NULL,
                                              NULL, NULL, 0);
    assert(handle != NULL);
    caller = ovc_dispatch_test_thread_self();
    assert(!ovstorage_is_runtime_thread());
    /* Index 2: cancellation arrives during the probe, which still answers
     * ready. The started operation completes Cancelled, and that completion
     * is marked like every other started operation's callback. */
    for (index = 0; index < 3; ++index) {
        ovc_dispatch_test_result result;
        ovstorage_status_t expected;

        ready.fail = index == 1;
        ready.cancel_during_probe = index == 2 ? cancel : NULL;
        expected = index == 0   ? OVSTORAGE_STATUS_OK
                   : index == 1 ? OVSTORAGE_STATUS_PERMISSION_DENIED
                                : OVSTORAGE_STATUS_CANCELLED;
        ovc_dispatch_test_result_init(&result);
        ovstorage_get_root_info(handle, "test://ready/object",
                                index == 2 ? cancel : NULL,
                                ovc_dispatch_test_ready_root_complete, &result);
        assert(result.callback_count == 1);
        assert(result.status == expected);
        assert(result.had_error == (expected != OVSTORAGE_STATUS_OK));
        assert(ovc_dispatch_test_thread_equal(result.callback_thread, caller));
        assert(result.callback_on_runtime_thread);
        assert(!ovstorage_is_runtime_thread());
        ovc_dispatch_test_result_destroy(&result);
    }
    assert(ovstorage_is_cancellation_requested(cancel));
    ovstorage_destroy_cancel_token(cancel);
    ovstorage_destroy_layer_handle(handle);
}

static void ovc_dispatch_test_precancelled_root(bool opt_in)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle plugin;
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_test_thread_id caller = ovc_dispatch_test_thread_self();
    ovc_dispatch_test_ready_root ready = {0};
    ovstorage_cancel_token_t *cancel = ovstorage_create_cancel_token();
    ovc_dispatch_test_result result;

    assert(cancel != NULL);
    ovstorage_request_cancellation(cancel);
    vtable.drop = ovc_dispatch_test_services_drop;
    vtable.root_info_for_cached = opt_in ? ovc_dispatch_test_ready_root_info : NULL;
    plugin.vtable = &vtable;
    plugin.state = &ready;
    handle = ovc_dispatch_layer_handle_create(plugin, NULL, 0, NULL, NULL,
                                              NULL, NULL, 0);
    assert(handle != NULL);
    ovc_dispatch_test_result_init(&result);
    ovstorage_get_root_info(handle, "test://ready/object", cancel,
                            ovc_dispatch_test_ready_root_complete, &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status == OVSTORAGE_STATUS_CANCELLED);
    assert(result.had_error && result.callback_on_runtime_thread);
    assert(ovc_dispatch_test_thread_equal(result.callback_thread, caller) == opt_in);
    assert(!ovstorage_is_runtime_thread());
    assert(ready.probes == 0);
    ovc_dispatch_test_result_destroy(&result);
    ovstorage_destroy_cancel_token(cancel);
    ovstorage_destroy_layer_handle(handle);
}

static void ovc_dispatch_test_services_entry(
    OvStoragePlugin_ServiceEntry *entry,
    const char *kind,
    const char *requested_realm)
{
    memset(entry, 0, sizeof(*entry));
    assert(ovc_dispatch_abi_cstring_copy(&entry->kind, kind));
    assert(ovc_dispatch_abi_cstring_copy(&entry->endpoint,
                                         "grpcs://live.example:443"));
    assert(ovc_dispatch_abi_cstring_copy(&entry->transport, "grpc"));
    entry->tls = OvStoragePlugin_TransportSecurity_Required;
    entry->source = OvStoragePlugin_ServiceSource_Discovered;
    if (requested_realm != NULL) {
        entry->requested_realm.present = true;
        assert(ovc_dispatch_abi_cstring_copy(&entry->requested_realm.value,
                                             requested_realm));
    }
    entry->metadata.ptr = (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
        sizeof(*entry->metadata.ptr));
    assert(entry->metadata.ptr != NULL);
    assert(ovc_dispatch_abi_cstring_copy(&entry->metadata.ptr[0].key,
                                         "region"));
    assert(ovc_dispatch_abi_cstring_copy(&entry->metadata.ptr[0].value,
                                         "us"));
    entry->metadata.len = 1;
}

/* Kept: no requested realm, and a requested "none" (the realm a connection
 * that reports none stamps). Dropped: a request for another realm. */
static void ovc_dispatch_test_services_root(OvStoragePlugin_RootInfo *root)
{
    memset(root, 0, sizeof(*root));
    root->struct_size = sizeof(*root);
    assert(ovc_dispatch_abi_cstring_copy(&root->root, "test://svc/"));
    assert(ovc_dispatch_abi_cstring_copy(&root->layer_kind, "svc-kind"));
    root->connection_id.present = true;
    assert(ovc_dispatch_abi_cstring_copy(&root->connection_id.value.id,
                                         "c1"));
    root->owning_target.present = true;
    assert(ovc_dispatch_abi_cstring_copy(&root->owning_target.value, "svc"));
    root->services.ptr = (OvStoragePlugin_ServiceEntry *)ovc_abi_alloc(
        3 * sizeof(*root->services.ptr));
    assert(root->services.ptr != NULL);
    root->services.len = 3;
    ovc_dispatch_test_services_entry(
        &root->services.ptr[0], "nvidia.omniverse.live.v1alpha.LiveService",
        NULL);
    ovc_dispatch_test_services_entry(
        &root->services.ptr[1], "acme.other.v1.Other",
        "discovery:https://elsewhere.example/");
    ovc_dispatch_test_services_entry(
        &root->services.ptr[2], "acme.thumbs.v1.Thumbs", "none");
    root->services_refreshed_at_unix_nanos = 42;
}

static void ovc_dispatch_test_services_roots(
    void *opaque,
    const OvStoragePlugin_ListAddressRootsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_ListAddressRootsResult *envelope;

    (void)opaque;
    (void)cancel;
    ovstorage_plugin_list_address_roots_request_release(request);
    envelope = (OvStoragePlugin_ListAddressRootsResult *)ovc_abi_alloc(
        sizeof(*envelope));
    assert(envelope != NULL);
    memset(envelope, 0, sizeof(*envelope));
    envelope->snapshot.roots.ptr = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(
        sizeof(*envelope->snapshot.roots.ptr));
    assert(envelope->snapshot.roots.ptr != NULL);
    ovc_dispatch_test_services_root(envelope->snapshot.roots.ptr);
    envelope->snapshot.roots.len = 1;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, envelope, NULL, user_data);
}

static void ovc_dispatch_test_services_root_info_for(
    void *opaque,
    const OvStoragePlugin_RootInfoForRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_RootInfo *root;

    (void)opaque;
    (void)cancel;
    ovstorage_plugin_root_info_for_request_release(request);
    root = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(sizeof(*root));
    assert(root != NULL);
    ovc_dispatch_test_services_root(root);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, root, NULL, user_data);
}

static void ovc_dispatch_test_services_list_complete(
    ovstorage_status_t status,
    ovstorage_root_info_list_t *list,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_services_result *result =
        (ovc_dispatch_test_services_result *)user_data;

    (void)error;
    result->status = status;
    result->list = list;
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_services_root_complete(
    ovstorage_status_t status,
    ovstorage_root_info_t *root,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_services_result *result =
        (ovc_dispatch_test_services_result *)user_data;

    (void)error;
    result->status = status;
    result->root = root;
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_services_log_sink(void *sink_state,
                                                ovstorage_plugin_log_level_t level,
                                                const char *target,
                                                size_t target_len,
                                                const char *message,
                                                size_t message_len)
{
    ovc_dispatch_test_log_capture *capture =
        (ovc_dispatch_test_log_capture *)sink_state;
    static const char needle[] = "acme.other.v1.Other";
    size_t index;

    (void)target;
    (void)target_len;
    if (level != OVSTORAGE_PLUGIN_LOG_LEVEL_WARN ||
        message_len < sizeof(needle) - 1) {
        return;
    }
    for (index = 0; index + sizeof(needle) - 1 <= message_len; ++index) {
        if (memcmp(message + index, needle, sizeof(needle) - 1) == 0) {
            ++capture->realm_warnings;
            return;
        }
    }
}

static void ovc_dispatch_test_services_assert_root(
    const ovstorage_root_info_t *root)
{
    size_t index;

    assert(strcmp(root->root, "test://svc/") == 0);
    assert(root->services_refreshed_at_unix_nanos == 42);
    assert(root->services_len == 2);
    assert(strcmp(root->services[0].kind,
                  "nvidia.omniverse.live.v1alpha.LiveService") == 0);
    assert(strcmp(root->services[1].kind, "acme.thumbs.v1.Thumbs") == 0);
    for (index = 0; index < root->services_len; ++index) {
        const ovstorage_service_entry_t *entry = &root->services[index];

        assert(strcmp(entry->endpoint, "grpcs://live.example:443") == 0);
        assert(strcmp(entry->transport, "grpc") == 0);
        assert(entry->tls == OVSTORAGE_TRANSPORT_SECURITY_REQUIRED);
        assert(entry->source == OVSTORAGE_SERVICE_SOURCE_DISCOVERED);
        assert(entry->metadata_len == 1);
        assert(strcmp(entry->metadata[0].key, "region") == 0);
        assert(strcmp(entry->metadata[0].value, "us") == 0);
        /* The publishing connection reports no realm, so the host stamps
         * "none" and no auth connection; the provider is the owning target. */
        assert(strcmp(entry->auth_realm, "none") == 0);
        assert(entry->auth_owning_target == NULL);
        assert(entry->auth_connection_id == NULL);
        assert(strcmp(entry->provider, "svc") == 0);
    }
}

typedef struct ovc_dispatch_test_root_fallback {
    bool with_services;
    unsigned probes;
    unsigned async_calls;
    ovc_dispatch_test_thread_id caller;
    ovc_dispatch_test_result result;
} ovc_dispatch_test_root_fallback;

static bool ovc_dispatch_test_probe_fallback(
    void *opaque,
    const OvStoragePlugin_RootInfoForRequest *request,
    OvStoragePlugin_RootInfo **out,
    OvStoragePlugin_Error **out_error)
{
    ovc_dispatch_test_root_fallback *state = opaque;

    (void)out_error;
    assert(ovc_dispatch_test_thread_equal(ovc_dispatch_test_thread_self(),
                                          state->caller));
    assert(request->url.len == sizeof("test://svc/live.usd") - 1 &&
           memcmp(request->url.ptr, "test://svc/live.usd", request->url.len) == 0);
    ++state->probes;
    if (!state->with_services) {
        return false;
    }
    *out = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(sizeof(**out));
    assert(*out != NULL);
    ovc_dispatch_test_services_root(*out);
    return true;
}

static void ovc_dispatch_test_async_root_after_probe(
    void *opaque,
    const OvStoragePlugin_RootInfoForRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_dispatch_test_root_fallback *state = opaque;

    assert(!ovc_dispatch_test_thread_equal(ovc_dispatch_test_thread_self(),
                                           state->caller));
    assert(request->url.len == sizeof("test://svc/live.usd") - 1 &&
           memcmp(request->url.ptr, "test://svc/live.usd", request->url.len) == 0);
    ++state->async_calls;
    ovc_dispatch_test_services_root_info_for(opaque, request, cancel,
                                             on_complete, user_data);
}

static void ovc_dispatch_test_fallback_root_complete(
    ovstorage_status_t status,
    ovstorage_root_info_t *root,
    const ovstorage_error_t *error,
    void *opaque)
{
    ovc_dispatch_test_root_fallback *state = opaque;

    assert(status == OVSTORAGE_STATUS_OK && root != NULL && error == NULL);
    ovc_dispatch_test_services_assert_root(root);
    ovc_dispatch_test_ready_root_complete(status, root, error, &state->result);
}

/* A declining probe and a ready result with services both dispatch the async
 * slot with the original URL. Only its host-stamped result reaches the caller. */
static void ovc_dispatch_test_root_probe_fallback(bool with_services)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle plugin;
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_test_root_fallback state = {0};

    state.with_services = with_services;
    state.caller = ovc_dispatch_test_thread_self();
    vtable.drop = ovc_dispatch_test_services_drop;
    vtable.root_info_for_cached = ovc_dispatch_test_probe_fallback;
    vtable.root_info_for = ovc_dispatch_test_async_root_after_probe;
    plugin.vtable = &vtable;
    plugin.state = &state;
    handle = ovc_dispatch_layer_handle_create(plugin, NULL, 0, NULL, NULL,
                                              NULL, NULL, 0);
    assert(handle != NULL);
    ovc_dispatch_test_result_init(&state.result);
    ovstorage_get_root_info(handle, "test://svc/live.usd", NULL,
                            ovc_dispatch_test_fallback_root_complete, &state);
    ovc_dispatch_test_result_wait(&state.result);
    ovstorage_destroy_layer_handle(handle);
    assert(state.probes == 1 && state.async_calls == 1);
    assert(state.result.callback_count == 1);
    assert(state.result.callback_on_runtime_thread);
    assert(!ovc_dispatch_test_thread_equal(state.result.callback_thread,
                                           state.caller));
    ovc_dispatch_test_result_destroy(&state.result);
}

typedef struct ovc_dispatch_test_ownerless_root {
    /* Whether the plugin names the root's owner. */
    bool names_owner;
    /* Without an owner: whether the field is marked present over an unset
     * payload, which reads as absent. */
    bool unset_owner_marked_present;
    unsigned probes;
    unsigned async_calls;
    ovc_dispatch_test_thread_id caller;
    ovc_dispatch_test_result result;
} ovc_dispatch_test_ownerless_root;

/* A root a connection published, with no services. */
static OvStoragePlugin_RootInfo *ovc_dispatch_test_ownerless_root_make(
    const ovc_dispatch_test_ownerless_root *state)
{
    OvStoragePlugin_RootInfo *root =
        (OvStoragePlugin_RootInfo *)ovc_abi_alloc(sizeof(*root));

    assert(root != NULL);
    memset(root, 0, sizeof(*root));
    root->struct_size = sizeof(*root);
    assert(ovc_dispatch_abi_cstring_copy(&root->root, "test://svc/"));
    assert(ovc_dispatch_abi_cstring_copy(&root->layer_kind, "svc-kind"));
    root->connection_id.present = true;
    assert(ovc_dispatch_abi_cstring_copy(&root->connection_id.value.id, "c1"));
    if (state->names_owner) {
        root->owning_target.present = true;
        assert(ovc_dispatch_abi_cstring_copy(&root->owning_target.value,
                                             "svc"));
    } else if (state->unset_owner_marked_present) {
        root->owning_target.present = true;
    }
    return root;
}

static bool ovc_dispatch_test_ownerless_root_probe(
    void *opaque,
    const OvStoragePlugin_RootInfoForRequest *request,
    OvStoragePlugin_RootInfo **out,
    OvStoragePlugin_Error **out_error)
{
    ovc_dispatch_test_ownerless_root *state = opaque;

    (void)request;
    (void)out_error;
    ++state->probes;
    *out = ovc_dispatch_test_ownerless_root_make(state);
    return true;
}

static void ovc_dispatch_test_ownerless_root_async(
    void *opaque,
    const OvStoragePlugin_RootInfoForRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_dispatch_test_ownerless_root *state = opaque;

    (void)cancel;
    ovstorage_plugin_root_info_for_request_release(request);
    ++state->async_calls;
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                ovc_dispatch_test_ownerless_root_make(state), NULL, user_data);
}

static void ovc_dispatch_test_ownerless_root_owned_targets(
    void *opaque, OvStoragePlugin_List_Str *out)
{
    ovc_dispatch_test_ownerless_root *state = opaque;

    /* Naming the owner is the async path's: never on the caller's thread. */
    assert(!ovc_dispatch_test_thread_equal(ovc_dispatch_test_thread_self(),
                                           state->caller));
    out->ptr = (OvStoragePlugin_Str *)ovc_abi_alloc(sizeof(*out->ptr));
    assert(out->ptr != NULL);
    memset(out->ptr, 0, sizeof(*out->ptr));
    assert(ovc_dispatch_abi_cstring_copy(&out->ptr[0], "svc"));
    out->len = 1;
}

static void ovc_dispatch_test_ownerless_root_complete(
    ovstorage_status_t status,
    ovstorage_root_info_t *root,
    const ovstorage_error_t *error,
    void *opaque)
{
    ovc_dispatch_test_ownerless_root *state = opaque;

    assert(status == OVSTORAGE_STATUS_OK && root != NULL && error == NULL);
    assert(root->owning_target != NULL &&
           strcmp(root->owning_target, "svc") == 0);
    ovc_dispatch_test_ready_root_complete(status, root, error, &state->result);
}

/* A cached answer for a root a connection published without naming its
 * owner is left to the async path, which asks the Layer for its owned
 * targets off the caller's thread, as the Rust host does for an imported
 * Layer. With the owner named, the cached answer completes inside the call. */
static void ovc_dispatch_test_cached_root_without_owner_is_deferred(
    bool names_owner, bool unset_owner_marked_present)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle plugin;
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_test_ownerless_root state = {0};

    state.names_owner = names_owner;
    state.unset_owner_marked_present = unset_owner_marked_present;
    state.caller = ovc_dispatch_test_thread_self();
    vtable.drop = ovc_dispatch_test_services_drop;
    vtable.root_info_for_cached = ovc_dispatch_test_ownerless_root_probe;
    vtable.root_info_for = ovc_dispatch_test_ownerless_root_async;
    vtable.owned_targets = ovc_dispatch_test_ownerless_root_owned_targets;
    plugin.vtable = &vtable;
    plugin.state = &state;
    handle = ovc_dispatch_layer_handle_create(plugin, NULL, 0, NULL, NULL,
                                              NULL, NULL, 0);
    assert(handle != NULL);
    ovc_dispatch_test_result_init(&state.result);
    ovstorage_get_root_info(handle, "test://svc/live.usd", NULL,
                            ovc_dispatch_test_ownerless_root_complete, &state);
    ovc_dispatch_test_result_wait(&state.result);
    ovstorage_destroy_layer_handle(handle);
    assert(state.probes == 1);
    assert(state.async_calls == (names_owner ? 0u : 1u));
    assert(state.result.callback_count == 1);
    assert(ovc_dispatch_test_thread_equal(state.result.callback_thread,
                                          state.caller) == names_owner);
    ovc_dispatch_test_result_destroy(&state.result);
}

typedef struct ovc_dispatch_test_realm_memo {
    /* The connection id the probe and the async slot name; NULL names
     * none. */
    const char *connection;
    /* The owning target they name; NULL for an owner-less root. */
    const char *owner;
    /* Whether the listing also reports a `c1` owned by target `other`. */
    bool other_c1;
    /* The realm the listing reports for `c1` on `svc`. */
    const char *c1_realm;
    /* Whether the listing fails. */
    bool fail_listing;
    /* The realm the answer is stamped with; NULL for "none". */
    const char *expect;
    unsigned probes;
    unsigned async_calls;
    unsigned listings;
    ovc_dispatch_test_thread_id caller;
    ovc_dispatch_test_result result;
} ovc_dispatch_test_realm_memo;

#define OVC_DISPATCH_TEST_MEMO_REALM "discovery:https://storage.example/"
#define OVC_DISPATCH_TEST_MEMO_OTHER_REALM "discovery:https://other.example/"
/* The realm the fixture root's second service entry requests. */
#define OVC_DISPATCH_TEST_MEMO_MOVED_REALM "discovery:https://elsewhere.example/"

static OvStoragePlugin_RootInfo *ovc_dispatch_test_realm_memo_root(
    const ovc_dispatch_test_realm_memo *state)
{
    OvStoragePlugin_RootInfo *root;

    root = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(sizeof(*root));
    assert(root != NULL);
    ovc_dispatch_test_services_root(root);
    ovc_dispatch_abi_str_clear(&root->connection_id.value.id);
    root->connection_id.present = state->connection != NULL;
    if (state->connection != NULL) {
        assert(ovc_dispatch_abi_cstring_copy(&root->connection_id.value.id,
                                             state->connection));
    }
    ovc_dispatch_abi_str_clear(&root->owning_target.value);
    root->owning_target.present = state->owner != NULL;
    if (state->owner != NULL) {
        assert(ovc_dispatch_abi_cstring_copy(&root->owning_target.value,
                                             state->owner));
    }
    return root;
}

static void ovc_dispatch_test_realm_memo_row(OvStoragePlugin_Connection *row,
                                             const char *owner,
                                             const char *realm)
{
    memset(row, 0, sizeof(*row));
    assert(ovc_dispatch_abi_cstring_copy(&row->id.id, "c1"));
    assert(ovc_dispatch_abi_cstring_copy(&row->backend_kind, "svc-kind"));
    assert(ovc_dispatch_abi_cstring_copy(&row->display_name, owner));
    row->owning_target.present = true;
    assert(ovc_dispatch_abi_cstring_copy(&row->owning_target.value, owner));
    row->realm.present = true;
    assert(ovc_dispatch_abi_cstring_copy(&row->realm.value, realm));
}

/* A root lookup tells the Layer that this host stamps services itself. */
static void ovc_dispatch_test_assert_host_stamps_rider(
    const OvStoragePlugin_Extensions *extensions)
{
    static const char key[] = "ovstorage.root_info.host_stamps_services";

    assert(extensions != NULL && extensions->entries.len == 1);
    assert(extensions->entries.ptr[0].key.len == sizeof(key) - 1);
    assert(memcmp(extensions->entries.ptr[0].key.ptr, key, sizeof(key) - 1) == 0);
    assert(extensions->entries.ptr[0].value.len == 0);
}

static bool ovc_dispatch_test_realm_memo_probe(
    void *opaque,
    const OvStoragePlugin_RootInfoForRequest *request,
    OvStoragePlugin_RootInfo **out,
    OvStoragePlugin_Error **out_error)
{
    ovc_dispatch_test_realm_memo *state = opaque;

    (void)out_error;
    ovc_dispatch_test_assert_host_stamps_rider(request->extensions);
    ++state->probes;
    *out = ovc_dispatch_test_realm_memo_root(state);
    return true;
}

static void ovc_dispatch_test_realm_memo_async(
    void *opaque,
    const OvStoragePlugin_RootInfoForRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_dispatch_test_realm_memo *state = opaque;

    (void)cancel;
    ovc_dispatch_test_assert_host_stamps_rider(request->extensions);
    ovstorage_plugin_root_info_for_request_release(request);
    ++state->async_calls;
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                ovc_dispatch_test_realm_memo_root(state), NULL, user_data);
}

/* Connection `c1` on target `svc`, in `c1_realm`; with `other_c1`, also a
 * `c1` on target `other`, in another realm. With `fail_listing`, the listing
 * fails instead. */
static void ovc_dispatch_test_realm_memo_list(
    void *opaque,
    const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_dispatch_test_realm_memo *state = opaque;
    OvStoragePlugin_ListConnectionsResult *envelope;
    OvStoragePlugin_Connection *rows;
    size_t len = state->other_c1 ? 2 : 1;

    (void)cancel;
    ovstorage_plugin_list_connections_request_release(request);
    ++state->listings;
    if (state->fail_listing) {
        OvStoragePlugin_Error *error = ovc_dispatch_plugin_error_create(
            OvStoragePlugin_ErrorCode_Transient, "listing failed");

        assert(error != NULL);
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL, error, user_data);
        return;
    }
    envelope = (OvStoragePlugin_ListConnectionsResult *)ovc_abi_alloc(
        sizeof(*envelope));
    assert(envelope != NULL);
    memset(envelope, 0, sizeof(*envelope));
    rows = (OvStoragePlugin_Connection *)ovc_abi_alloc(len * sizeof(*rows));
    assert(rows != NULL);
    ovc_dispatch_test_realm_memo_row(&rows[0], "svc", state->c1_realm);
    if (state->other_c1) {
        ovc_dispatch_test_realm_memo_row(&rows[1], "other",
                                         OVC_DISPATCH_TEST_MEMO_OTHER_REALM);
    }
    envelope->snapshot.connections.ptr = rows;
    envelope->snapshot.connections.len = len;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, envelope, NULL, user_data);
}

static void ovc_dispatch_test_realm_memo_complete(
    ovstorage_status_t status,
    ovstorage_root_info_t *root,
    const ovstorage_error_t *error,
    void *opaque)
{
    ovc_dispatch_test_realm_memo *state = opaque;

    assert(status == OVSTORAGE_STATUS_OK && root != NULL && error == NULL);
    assert(strcmp(root->root, "test://svc/") == 0);
    if (state->expect != NULL) {
        /* Stamped with c1's realm: the entry requesting "none" is dropped,
         * and so is the one requesting another realm unless that realm is
         * the stamped one. */
        bool moved = strcmp(state->expect,
                            OVC_DISPATCH_TEST_MEMO_MOVED_REALM) == 0;

        assert(root->services_len == (moved ? 2u : 1u));
        assert(strcmp(root->services[0].auth_realm, state->expect) == 0);
        assert(strcmp(root->services[0].auth_owning_target, "svc") == 0);
        assert(strcmp(root->services[0].auth_connection_id, "c1") == 0);
    } else {
        /* A connection the listing does not report, an owner-less id the
         * listing reports under two targets, or a failed listing stamps
         * "none". */
        assert(root->services_len == 2);
        assert(strcmp(root->services[0].auth_realm, "none") == 0);
    }
    ovc_dispatch_test_ready_root_complete(status, root, error, &state->result);
}

static void ovc_dispatch_test_realm_memo_open(ovc_dispatch_test_realm_memo *state,
                                              ovstorage_layer_handle_t *handle)
{
    ovc_dispatch_test_result_init(&state->result);
    ovstorage_get_root_info(handle, "test://svc/live.usd", NULL,
                            ovc_dispatch_test_realm_memo_complete, state);
    ovc_dispatch_test_result_wait(&state->result);
    assert(state->result.callback_count == 1);
}

/* One lookup of `connection`, expecting the stamp `expect` (NULL: "none"),
 * the given running totals, and a completion on the calling thread exactly
 * when the cached answer was used. */
static void ovc_dispatch_test_realm_memo_step(
    ovc_dispatch_test_realm_memo *state, ovstorage_layer_handle_t *handle,
    const char *connection, const char *expect, unsigned probes,
    unsigned async_calls, unsigned listings)
{
    bool cached;

    cached = state->async_calls == async_calls;
    state->connection = connection;
    state->expect = expect;
    ovc_dispatch_test_realm_memo_open(state, handle);
    assert(state->probes == probes && state->async_calls == async_calls &&
           state->listings == listings);
    assert(ovc_dispatch_test_thread_equal(state->result.callback_thread,
                                          state->caller) == cached);
    ovc_dispatch_test_result_destroy(&state->result);
}

/*
 * A synchronous answer whose services need a realm the handle has not listed
 * yet takes the async path, which lists the connections once. Later answers
 * published by a listed connection are stamped from that listing on the
 * calling thread, with no async dispatch and no listing; an answer naming a
 * connection the listing did not report still takes the async path. So does
 * an answer naming a listed id with no owning target: ids are unique only
 * within a target, so only a fresh listing shows whether the id alone is
 * unambiguous. Here the fresh listing reports `c1` under two targets, so
 * the answer stamps "none", where the memo's single `c1` row would have
 * stamped `svc`'s realm.
 *
 * A connection's realm is fixed for its id. A plugin that breaks that rule,
 * reporting another realm for a listed id, gets the documented outcome:
 * cached answers keep the memoized realm until the next listing, which any
 * lookup the memo cannot answer makes. A failed listing clears the memo, so
 * cached answers decline and the async path stamps "none" until a listing
 * succeeds.
 */
static void ovc_dispatch_test_services_realm_memo(void)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle plugin;
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_test_realm_memo state = {0};

    state.connection = "c1";
    state.owner = "svc";
    state.c1_realm = OVC_DISPATCH_TEST_MEMO_REALM;
    state.expect = OVC_DISPATCH_TEST_MEMO_REALM;
    state.caller = ovc_dispatch_test_thread_self();
    vtable.drop = ovc_dispatch_test_services_drop;
    vtable.root_info_for_cached = ovc_dispatch_test_realm_memo_probe;
    vtable.root_info_for = ovc_dispatch_test_realm_memo_async;
    vtable.list_connections = ovc_dispatch_test_realm_memo_list;
    plugin.vtable = &vtable;
    plugin.state = &state;
    handle = ovc_dispatch_layer_handle_create(plugin, NULL, 0, NULL, NULL,
                                              NULL, NULL, 0);
    assert(handle != NULL);

    ovc_dispatch_test_realm_memo_open(&state, handle);
    assert(state.probes == 1 && state.async_calls == 1 && state.listings == 1);
    assert(!ovc_dispatch_test_thread_equal(state.result.callback_thread,
                                           state.caller));
    ovc_dispatch_test_result_destroy(&state.result);

    ovc_dispatch_test_realm_memo_open(&state, handle);
    assert(state.probes == 2 && state.async_calls == 1 && state.listings == 1);
    assert(ovc_dispatch_test_thread_equal(state.result.callback_thread,
                                          state.caller));
    ovc_dispatch_test_result_destroy(&state.result);

    state.connection = "c2";
    state.expect = NULL;
    ovc_dispatch_test_realm_memo_open(&state, handle);
    assert(state.probes == 3 && state.async_calls == 2 && state.listings == 2);
    assert(!ovc_dispatch_test_thread_equal(state.result.callback_thread,
                                           state.caller));
    ovc_dispatch_test_result_destroy(&state.result);

    state.connection = "c1";
    state.owner = NULL;
    state.other_c1 = true;
    ovc_dispatch_test_realm_memo_open(&state, handle);
    assert(state.probes == 4 && state.async_calls == 3 && state.listings == 3);
    assert(!ovc_dispatch_test_thread_equal(state.result.callback_thread,
                                           state.caller));
    ovc_dispatch_test_result_destroy(&state.result);

    /* The owned `c1` still matches exactly one row of the new memo. */
    state.owner = "svc";
    ovc_dispatch_test_realm_memo_step(&state, handle, "c1",
                                      OVC_DISPATCH_TEST_MEMO_REALM, 5, 3, 3);

    /* The plugin reports another realm for the listed `c1`: the cached
     * answer keeps the memoized realm until a lookup the memo cannot answer
     * lists again, and the next cached answer has the listed realm. */
    state.c1_realm = OVC_DISPATCH_TEST_MEMO_MOVED_REALM;
    ovc_dispatch_test_realm_memo_step(&state, handle, "c1",
                                      OVC_DISPATCH_TEST_MEMO_REALM, 6, 3, 3);
    ovc_dispatch_test_realm_memo_step(&state, handle, "c2", NULL, 7, 4, 4);
    ovc_dispatch_test_realm_memo_step(
        &state, handle, "c1", OVC_DISPATCH_TEST_MEMO_MOVED_REALM, 8, 4, 4);

    /* A failed listing stamps "none" and clears the memo: the listed `c1`
     * then takes the async path, which stamps "none" while listings fail,
     * until a listing succeeds and the memo is learned again. */
    state.fail_listing = true;
    ovc_dispatch_test_realm_memo_step(&state, handle, "c2", NULL, 9, 5, 5);
    ovc_dispatch_test_realm_memo_step(&state, handle, "c1", NULL, 10, 6, 6);
    state.fail_listing = false;
    ovc_dispatch_test_realm_memo_step(
        &state, handle, "c1", OVC_DISPATCH_TEST_MEMO_MOVED_REALM, 11, 7, 7);
    ovc_dispatch_test_realm_memo_step(
        &state, handle, "c1", OVC_DISPATCH_TEST_MEMO_MOVED_REALM, 12, 7, 7);

    /* A root that names no connection stamps "none" from the cached answer,
     * as a listing would, without listing. */
    ovc_dispatch_test_realm_memo_step(&state, handle, NULL, NULL, 13, 7, 7);

    ovstorage_destroy_layer_handle(handle);
}

/*
 * Services published by a plugin Layer reach the public `RootInfo` through
 * both `ovstorage_list_address_roots` and `ovstorage_get_root_info`, with
 * every provider field, the refresh time and the host-stamped fields, and
 * the entry requesting another realm is dropped with one WARN per call.
 */
static void ovc_dispatch_test_services_cross_the_public_calls(void)
{
    OvStoragePlugin_LayerHandle plugin;
    ovstorage_layer_handle_t *handle;
    ovc_dispatch_test_services_result result;
    ovc_dispatch_test_log_capture capture = {0};
    ovstorage_plugin_log_options_t log_options;

    g_ovc_dispatch_test_services_vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    g_ovc_dispatch_test_services_vtable.drop = ovc_dispatch_test_services_drop;
    g_ovc_dispatch_test_services_vtable.list_address_roots =
        ovc_dispatch_test_services_roots;
    g_ovc_dispatch_test_services_vtable.root_info_for =
        ovc_dispatch_test_services_root_info_for;
    plugin.state = NULL;
    plugin.vtable = &g_ovc_dispatch_test_services_vtable;
    handle = ovc_dispatch_layer_handle_create(plugin, NULL, 0, NULL, NULL,
                                              NULL, NULL, 0);
    assert(handle != NULL);
    log_options.level = OVSTORAGE_PLUGIN_LOG_LEVEL_WARN;
    log_options.sink = ovc_dispatch_test_services_log_sink;
    log_options.sink_state = &capture;
    assert(ovstorage_set_plugin_log_options(&log_options, NULL) ==
           OVSTORAGE_STATUS_OK);

    memset(&result, 0, sizeof(result));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&result.completed));
    ovstorage_list_address_roots(handle, NULL,
                                 ovc_dispatch_test_services_list_complete,
                                 &result);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&result.completed));
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(result.list != NULL && result.list->len == 1);
    ovc_dispatch_test_services_assert_root(&result.list->items[0]);
    assert(capture.realm_warnings == 1);
    ovstorage_destroy_root_info_list(result.list);
    ovc_dispatch_test_sync(ovc_completion_latch_destroy(&result.completed));

    memset(&result, 0, sizeof(result));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&result.completed));
    ovstorage_get_root_info(handle, "test://svc/live.usd", NULL,
                            ovc_dispatch_test_services_root_complete,
                            &result);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&result.completed));
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(result.root != NULL);
    ovc_dispatch_test_services_assert_root(result.root);
    assert(capture.realm_warnings == 2);
    ovstorage_destroy_root_info(result.root);
    ovc_dispatch_test_sync(ovc_completion_latch_destroy(&result.completed));

    assert(ovstorage_set_plugin_log_options(NULL, NULL) ==
           OVSTORAGE_STATUS_OK);
    ovstorage_destroy_layer_handle(handle);
}

static void ovc_dispatch_test_root_complete(
    ovstorage_status_t status,
    ovstorage_root_info_list_t *list,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_root_result *result;

    result = (ovc_dispatch_test_root_result *)user_data;
    result->status = status;
    result->list = list;
    result->had_error = error != NULL;
    result->callback_thread = ovc_dispatch_test_thread_self();
    ++result->callback_count;
    ovc_dispatch_test_fake_lock(result->layer);
    result->update_drops_at_callback =
        result->layer->root_update_drop_calls;
    ovc_dispatch_test_fake_unlock(result->layer);
    ovc_dispatch_test_sync(
        ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_local_complete(
    ovstorage_status_t status,
    ovstorage_local_delegate_t *delegate,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_local_result *result;

    result = (ovc_dispatch_test_local_result *)user_data;
    result->status = status;
    result->delegate = delegate;
    result->had_error = error != NULL;
    ++result->callback_count;
    ovc_dispatch_test_sync(
        ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_list_entry(
    const ovstorage_info_t *entry,
    const ovstorage_error_t *error,
    bool done,
    void *user_data)
{
    ovc_dispatch_test_list_result *result;

    result = (ovc_dispatch_test_list_result *)user_data;
    if (result->terminal_count != 0) {
        ++result->fires_after_done;
        return;
    }
    if (!done) {
        assert(entry != NULL);
        assert(error == NULL);
        assert(entry->address != NULL);
        if (result->entry_count == 0) {
            snprintf(result->first_address,
                     sizeof(result->first_address),
                     "%s",
                     entry->address);
        }
        ++result->entry_count;
        return;
    }
    assert(entry == NULL);
    result->status = error == NULL ? OVSTORAGE_STATUS_OK : error->code;
    result->had_error = error != NULL;
    ++result->terminal_count;
    ovc_dispatch_test_sync(
        ovc_completion_latch_complete(&result->completed));
}

static void ovc_dispatch_test_blocking_callback_init(
    ovc_dispatch_test_blocking_callback *callback)
{
    memset(callback, 0, sizeof(*callback));
    ovc_dispatch_test_sync(ovc_mutex_init(&callback->mutex));
    ovc_dispatch_test_sync(ovc_cond_init(&callback->changed));
}

static void ovc_dispatch_test_blocking_info_complete(
    ovstorage_status_t status,
    ovstorage_info_t *info,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_blocking_callback *callback;

    callback = (ovc_dispatch_test_blocking_callback *)user_data;
    ovc_dispatch_test_sync(ovc_mutex_lock(&callback->mutex));
    callback->status = status;
    callback->info = info;
    callback->had_error = error != NULL;
    callback->entered = true;
    ovc_dispatch_test_sync(ovc_cond_broadcast(&callback->changed));
    while (!callback->release) {
        ovc_dispatch_test_sync(
            ovc_cond_wait(&callback->changed, &callback->mutex));
    }
    callback->exited = true;
    ovc_dispatch_test_sync(ovc_cond_broadcast(&callback->changed));
    ovc_dispatch_test_sync(ovc_mutex_unlock(&callback->mutex));
}

static void ovc_dispatch_test_blocking_callback_wait(
    ovc_dispatch_test_blocking_callback *callback)
{
    ovc_dispatch_test_sync(ovc_mutex_lock(&callback->mutex));
    while (!callback->entered) {
        ovc_dispatch_test_sync(
            ovc_cond_wait(&callback->changed, &callback->mutex));
    }
    ovc_dispatch_test_sync(ovc_mutex_unlock(&callback->mutex));
}

static void ovc_dispatch_test_blocking_callback_release(
    ovc_dispatch_test_blocking_callback *callback)
{
    ovc_dispatch_test_sync(ovc_mutex_lock(&callback->mutex));
    callback->release = true;
    ovc_dispatch_test_sync(ovc_cond_broadcast(&callback->changed));
    ovc_dispatch_test_sync(ovc_mutex_unlock(&callback->mutex));
}

static void ovc_dispatch_test_blocking_callback_destroy(
    ovc_dispatch_test_blocking_callback *callback)
{
    assert(callback->entered);
    assert(callback->exited);
    assert(callback->status == OVSTORAGE_STATUS_OK);
    assert(!callback->had_error);
    assert(callback->info != NULL);
    ovstorage_destroy_info(callback->info);
    ovc_dispatch_test_sync(ovc_cond_destroy(&callback->changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&callback->mutex));
}

static void ovc_dispatch_test_destroy_thread(void *argument)
{
    ovc_dispatch_test_destroy *destroy;

    destroy = (ovc_dispatch_test_destroy *)argument;
    ovc_dispatch_test_sync(ovc_mutex_lock(&destroy->mutex));
    destroy->started = true;
    ovc_dispatch_test_sync(ovc_cond_broadcast(&destroy->changed));
    ovc_dispatch_test_sync(ovc_mutex_unlock(&destroy->mutex));

    ovstorage_destroy_layer_handle(destroy->handle);

    ovc_dispatch_test_sync(ovc_mutex_lock(&destroy->mutex));
    destroy->returned = true;
    ovc_dispatch_test_sync(ovc_cond_broadcast(&destroy->changed));
    ovc_dispatch_test_sync(ovc_mutex_unlock(&destroy->mutex));
}

static ovstorage_layer_handle_t *ovc_dispatch_test_build_file_stack(
    const char *root_url,
    uint32_t runtime_threads)
{
    ovstorage_registry_t *registry;
    ovstorage_stack_t *stack;
    ovstorage_connection_request_t *request;
    ovstorage_config_value_t *root;
    ovstorage_stack_build_options_t options;
    ovstorage_layer_handle_t *handle;
    ovstorage_error_t error;

    registry = ovstorage_create_registry();
    stack = ovstorage_create_stack();
    request = ovstorage_create_connection_request("file");
    root = ovstorage_create_config_value_from_string(root_url);
    memset(&options, 0, sizeof(options));
    options.runtime_threads = runtime_threads;
    handle = NULL;
    memset(&error, 0, sizeof(error));

    assert(registry != NULL);
    assert(stack != NULL);
    assert(request != NULL);
    assert(root != NULL);
    assert(ovstorage_add_layer_to_stack(
               stack, registry, "files", "file", &error) ==
           OVSTORAGE_STATUS_OK);
    /* The Stack's declaration pins the factory independently. */
    ovstorage_destroy_registry(registry);
    assert(ovstorage_set_stack_root(stack, "files", &error) ==
           OVSTORAGE_STATUS_OK);
    assert(ovstorage_add_config_to_connection_request(request, "root", root));
    assert(ovstorage_add_connection_to_stack(
               stack, "files", &request, &error) == OVSTORAGE_STATUS_OK);
    assert(request == NULL);
    assert(ovstorage_build_stack_sync(stack, &options, &handle, &error) ==
           OVSTORAGE_STATUS_OK);
    assert(handle != NULL);
    ovstorage_clear_error(&error);
    return handle;
}

static void ovc_dispatch_test_round_trip(ovstorage_layer_handle_t *handle,
                                         const char *root_address,
                                         const char *address,
                                         const char *native_path,
                                         const uint8_t *payload,
                                         size_t payload_len)
{
    ovstorage_write_options_t write_options;
    ovstorage_stat_options_t stat_options;
    ovstorage_read_options_t read_options;
    ovstorage_list_options_t list_options;
    ovc_dispatch_test_result result;
    ovc_dispatch_test_local_result local;
    ovc_dispatch_test_list_result listed;
    char *canonical_path;

    memset(&write_options, 0, sizeof(write_options));
    ovc_dispatch_test_result_init(&result);
    ovstorage_write(handle,
                    address,
                    payload,
                    payload_len,
                    &write_options,
                    NULL,
                    ovc_dispatch_test_info_complete,
                    &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.info != NULL);
    assert(result.callback_count == 1);
    assert(result.info->has_size);
    assert(result.info->size == payload_len);
    ovc_dispatch_test_result_destroy(&result);

    memset(&stat_options, 0, sizeof(stat_options));
    ovc_dispatch_test_result_init(&result);
    ovstorage_stat(handle,
                   address,
                   &stat_options,
                   NULL,
                   ovc_dispatch_test_info_complete,
                   &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.info != NULL);
    assert(result.callback_count == 1);
    assert(result.info->has_size);
    assert(result.info->size == payload_len);
    ovc_dispatch_test_result_destroy(&result);

    memset(&read_options, 0, sizeof(read_options));
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle,
                         address,
                         &read_options,
                         NULL,
                         ovc_dispatch_test_read_complete,
                         &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.info != NULL);
    assert(result.callback_count == 1);
    assert(result.bytes.len == payload_len);
    assert(payload_len == 0 ||
           memcmp(result.bytes.data, payload, payload_len) == 0);
    ovc_dispatch_test_result_destroy(&result);

    memset(&local, 0, sizeof(local));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&local.completed));
    ovstorage_read_local_file(handle,
                              address,
                              &read_options,
                              NULL,
                              ovc_dispatch_test_local_complete,
                              &local);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&local.completed));
    assert(local.status == OVSTORAGE_STATUS_OK);
    assert(!local.had_error);
    assert(local.callback_count == 1);
    assert(local.delegate != NULL);
#if defined(_WIN32)
    /* `_fullpath` makes the path absolute but does NOT expand 8.3 short
     * components, so it is not the Windows analogue of realpath(3).
     * The backend canonicalizes through
     * `GetFinalPathNameByHandleW` (file_backend.c), which returns the long
     * form — so on a host whose %TEMP% carries a short name, as GitHub's
     * runners do (`C:\Users\RUNNER~1\...`), the two disagree and this
     * assertion fails on a correct implementation. Expand to the long form
     * so both sides name the same path. */
    {
        /* WIDE throughout. The ANSI spellings (`_fullpath`,
         * `GetLongPathNameA`) transcode through the active code page, so a
         * temp root outside it -- a non-ASCII account name is enough --
         * fails or comes back mangled, and the assertion below then fires
         * on a correct implementation. The backend canonicalizes wide for
         * the same reason. */
        wchar_t *wide_native = ovc_utf8_to_wide(native_path);
        wchar_t *wide_absolute = NULL;
        wchar_t *wide_long = NULL;
        DWORD long_length;

        canonical_path = NULL;
        if (wide_native != NULL) {
            wide_absolute = _wfullpath(NULL, wide_native, 0);
            free(wide_native);
        }
        if (wide_absolute != NULL) {
            long_length = GetLongPathNameW(wide_absolute, NULL, 0);
            if (long_length != 0) {
                wide_long = (wchar_t *)malloc((size_t)long_length
                                              * sizeof(*wide_long));
                if (wide_long != NULL
                    && GetLongPathNameW(wide_absolute, wide_long, long_length)
                           == 0) {
                    free(wide_long);
                    wide_long = NULL;
                }
            }
            free(wide_absolute);
        }
        if (wide_long != NULL) {
            canonical_path = ovc_wide_to_utf8(wide_long);
            free(wide_long);
        }
    }
#else
    canonical_path = realpath(native_path, NULL);
#endif
    assert(canonical_path != NULL);
    assert(strcmp(ovstorage_get_local_delegate_path(local.delegate),
                  canonical_path) == 0);
    free(canonical_path);
    assert(ovstorage_get_local_delegate_info(local.delegate) != NULL);
    assert(strcmp(ovstorage_get_local_delegate_info(local.delegate)->address,
                  address) == 0);
    assert(ovstorage_get_local_delegate_info(local.delegate)->size == payload_len);
    ovstorage_destroy_local_delegate(local.delegate);
    ovc_dispatch_test_sync(
        ovc_completion_latch_destroy(&local.completed));

    /* The listing streams: one borrowed entry per fire, then exactly one
     * terminal fire, and nothing after it. */
    memset(&list_options, 0, sizeof(list_options));
    memset(&listed, 0, sizeof(listed));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&listed.completed));
    ovstorage_list(handle,
                   root_address,
                   &list_options,
                   NULL,
                   ovc_dispatch_test_list_entry,
                   &listed);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&listed.completed));
    assert(listed.status == OVSTORAGE_STATUS_OK);
    assert(!listed.had_error);
    assert(listed.entry_count == 1);
    assert(listed.terminal_count == 1);
    assert(listed.fires_after_done == 0);
    assert(strcmp(listed.first_address, address) == 0);
    ovc_dispatch_test_sync(
        ovc_completion_latch_destroy(&listed.completed));

    /* A token cancelled before the walk opens ends the stream with
     * Cancelled and no entries: the caller never sees a partial listing
     * presented as complete. */
    {
        ovstorage_cancel_token_t *token;

        token = ovstorage_create_cancel_token();
        assert(token != NULL);
        ovstorage_request_cancellation(token);
        memset(&listed, 0, sizeof(listed));
        ovc_dispatch_test_sync(ovc_completion_latch_init(&listed.completed));
        ovstorage_list(handle,
                       root_address,
                       &list_options,
                       token,
                       ovc_dispatch_test_list_entry,
                       &listed);
        ovc_dispatch_test_sync(ovc_completion_latch_wait(&listed.completed));
        assert(listed.status == OVSTORAGE_STATUS_CANCELLED);
        assert(listed.had_error);
        assert(listed.entry_count == 0);
        assert(listed.terminal_count == 1);
        ovc_dispatch_test_sync(
            ovc_completion_latch_destroy(&listed.completed));
        ovstorage_destroy_cancel_token(token);
    }

    memset(&listed, 0, sizeof(listed));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&listed.completed));
    ovstorage_list_versions(handle,
                            address,
                            NULL,
                            ovc_dispatch_test_list_entry,
                            &listed);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&listed.completed));
    assert(listed.status == OVSTORAGE_STATUS_OK);
    assert(!listed.had_error);
    assert(listed.entry_count == 1);
    assert(listed.terminal_count == 1);
    assert(strcmp(listed.first_address, address) == 0);
    ovc_dispatch_test_sync(
        ovc_completion_latch_destroy(&listed.completed));
}

static bool ovc_dispatch_test_has_user_metadata(
    const ovstorage_info_t *info,
    const char *key,
    const char *value)
{
    size_t index;

    for (index = 0; index < info->user_metadata_len; ++index) {
        const char *item_key;
        const char *item_value;

        item_key = info->user_metadata[index].key;
        item_value = info->user_metadata[index].value;
        if (item_key != NULL && item_value != NULL &&
            strcmp(item_key, key) == 0 && strcmp(item_value, value) == 0) {
            return true;
        }
    }
    return false;
}

static void ovc_dispatch_test_namespace_ops(
    ovstorage_layer_handle_t *handle,
    const char *root_address,
    const char *source_address,
    const uint8_t *payload,
    size_t payload_len)
{
    char copied_address[1024];
    char renamed_address[1024];
    char directory_address[1024];
    ovstorage_read_options_t read_options;
    ovstorage_stat_options_t stat_options;
    ovstorage_update_metadata_options_t *metadata_options;
    ovstorage_access_ops_t access_ops;
    ovstorage_error_t builder_error;
    ovc_dispatch_test_result result;
    int written;

    written = snprintf(copied_address,
                       sizeof(copied_address),
                       "%scopied.bin",
                       root_address);
    assert(written > 0 && (size_t)written < sizeof(copied_address));
    written = snprintf(renamed_address,
                       sizeof(renamed_address),
                       "%srenamed.bin",
                       root_address);
    assert(written > 0 && (size_t)written < sizeof(renamed_address));
    written = snprintf(directory_address,
                       sizeof(directory_address),
                       "%snested/",
                       root_address);
    assert(written > 0 && (size_t)written < sizeof(directory_address));

    ovc_dispatch_test_result_init(&result);
    ovstorage_copy(handle,
                   source_address,
                   copied_address,
                   NULL,
                   NULL,
                   ovc_dispatch_test_info_complete,
                   &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    assert(result.info != NULL);
    assert(strcmp(result.info->address, copied_address) == 0);
    ovc_dispatch_test_result_destroy(&result);

    memset(&read_options, 0, sizeof(read_options));
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle,
                         copied_address,
                         &read_options,
                         NULL,
                         ovc_dispatch_test_read_complete,
                         &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    assert(result.bytes.len == payload_len);
    assert(payload_len == 0 ||
           memcmp(result.bytes.data, payload, payload_len) == 0);
    ovc_dispatch_test_result_destroy(&result);

    memset(&builder_error, 0, sizeof(builder_error));
    metadata_options = ovstorage_create_update_metadata_options();
    assert(metadata_options != NULL);
    assert(ovstorage_set_metadata_option(metadata_options,
                                                 "color",
                                                 "blue",
                                                 &builder_error) ==
           OVSTORAGE_STATUS_OK);
    assert(ovstorage_set_metadata_option(metadata_options,
                                                 "obsolete",
                                                 "old",
                                                 &builder_error) ==
           OVSTORAGE_STATUS_OK);
    ovc_dispatch_test_result_init(&result);
    ovstorage_update_metadata(handle,
                              copied_address,
                              metadata_options,
                              NULL,
                              ovc_dispatch_test_info_complete,
                              &result);
    /* The public const options are borrowed and were cloned before return. */
    ovstorage_destroy_update_metadata_options(metadata_options);
    ovc_dispatch_test_result_wait(&result);
    /* The file backend stores no user metadata: a set patch is refused with
     * Unsupported, delivered through the dispatcher with its message. */
    assert(result.status == OVSTORAGE_STATUS_UNSUPPORTED);
    assert(result.had_error);
    assert(result.error_code == OVSTORAGE_STATUS_UNSUPPORTED);
    assert(result.error_names_user_metadata);
    assert(result.callback_count == 1);
    assert(result.info == NULL);
    ovc_dispatch_test_result_destroy(&result);

    metadata_options = ovstorage_create_update_metadata_options();
    assert(metadata_options != NULL);
    assert(ovstorage_remove_metadata_option(metadata_options,
                                                    "obsolete",
                                                    &builder_error) ==
           OVSTORAGE_STATUS_OK);
    ovc_dispatch_test_result_init(&result);
    ovstorage_update_metadata(handle,
                              copied_address,
                              metadata_options,
                              NULL,
                              ovc_dispatch_test_info_complete,
                              &result);
    ovstorage_destroy_update_metadata_options(metadata_options);
    ovc_dispatch_test_result_wait(&result);
    /* A remove-only patch is refused the same way. */
    assert(result.status == OVSTORAGE_STATUS_UNSUPPORTED);
    assert(result.had_error);
    assert(result.error_code == OVSTORAGE_STATUS_UNSUPPORTED);
    assert(result.error_names_user_metadata);
    assert(result.callback_count == 1);
    assert(result.info == NULL);
    ovc_dispatch_test_result_destroy(&result);
    ovstorage_clear_error(&builder_error);

    memset(&access_ops, 0, sizeof(access_ops));
    access_ops.update_metadata = true;
    ovc_dispatch_test_result_init(&result);
    ovstorage_check_access(handle,
                           root_address,
                           access_ops,
                           NULL,
                           ovc_dispatch_test_access_complete,
                           &result);
    ovc_dispatch_test_result_wait(&result);
    /* check_access reports the filesystem's verdict: a writable root denies
     * nothing, even though update_metadata itself is Unsupported here. */
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    assert(result.access.allowed);
    assert(!result.access.denied_ops.update_metadata);
    assert(result.access.reason == NULL);
    ovstorage_clear_access_decision(&result.access);
    assert(result.access.reason == NULL);
    ovc_dispatch_test_result_destroy(&result);

    ovc_dispatch_test_result_init(&result);
    ovstorage_rename(handle,
                     copied_address,
                     renamed_address,
                     NULL,
                     NULL,
                     ovc_dispatch_test_status_complete,
                     &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    ovc_dispatch_test_result_destroy(&result);

    memset(&stat_options, 0, sizeof(stat_options));
    stat_options.fields = OVSTORAGE_INFO_FIELDS_ALL;
    ovc_dispatch_test_result_init(&result);
    ovstorage_stat(handle,
                   renamed_address,
                   &stat_options,
                   NULL,
                   ovc_dispatch_test_info_complete,
                   &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.info != NULL);
    /* The renamed object carries the backend's empty user-metadata map. */
    assert(result.info->user_metadata_len == 0);
    assert(!ovc_dispatch_test_has_user_metadata(result.info,
                                                "color",
                                                "blue"));
    ovc_dispatch_test_result_destroy(&result);

    ovc_dispatch_test_result_init(&result);
    ovstorage_create_directory(handle,
                               directory_address,
                               NULL,
                               ovc_dispatch_test_info_complete,
                               &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    assert(result.info != NULL);
    assert(result.info->kind == OVSTORAGE_OBJECT_KIND_DIRECTORY);
    assert(result.info->has_effective_permissions);
    assert(result.info->effective_permissions.read);
    ovc_dispatch_test_result_destroy(&result);

    ovc_dispatch_test_result_init(&result);
    ovstorage_delete_directory(handle,
                               directory_address,
                               NULL,
                               ovc_dispatch_test_status_complete,
                               &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    ovc_dispatch_test_result_destroy(&result);

    ovc_dispatch_test_result_init(&result);
    ovstorage_delete(handle,
                     renamed_address,
                     NULL,
                     ovc_dispatch_test_status_complete,
                     &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    ovc_dispatch_test_result_destroy(&result);

    ovc_dispatch_test_result_init(&result);
    ovstorage_stat(handle,
                   renamed_address,
                   &stat_options,
                   NULL,
                   ovc_dispatch_test_info_complete,
                   &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_NOT_FOUND);
    assert(result.had_error);
    assert(result.error_code == OVSTORAGE_STATUS_NOT_FOUND);
    assert(result.callback_count == 1);
    assert(result.info == NULL);
    ovc_dispatch_test_result_destroy(&result);
}

static void ovc_dispatch_test_gather_reserve(void)
{
    static const struct {
        bool size_present;
        uint64_t size;
        bool has_range;
        uint64_t start;
        bool has_end;
        uint64_t end;
        bool has_max;
        uint64_t max;
        size_t reserved;
        size_t final_capacity;
        size_t allocations;
    } cases[] = {
        {true, 5, false, 0, false, 0, false, 0, 5, 5, 1},
        {true, 2, false, 0, false, 0, false, 0, 2, 8, 2},
        {false, 5, false, 0, false, 0, false, 0, 0, 4096, 1},
        {true, 6, false, 0, false, 0, true, 5, 0, 4096, 1},
        {true, 5, false, 0, false, 0, true, 5, 5, 5, 1},
        /* The cap applies to the requested window, not the object size. */
        {true, 100, true, 10, true, 14, true, 5, 5, 5, 1},
        /* Inverted windows skip reservation; equal endpoints cover one byte. */
        {true, 100, true, 10, true, 8, false, 0, 0, 4096, 1},
        {true, 100, true, 10, true, 9, false, 0, 0, 4096, 1},
        {true, 100, true, 10, true, 10, false, 0, 1, 8, 3},
        {true, 100, true, 95, false, 0, false, 0, 5, 5, 1},
        {true, 100, true, 95, true, 200, false, 0, 5, 5, 1},
        {true, 100, true, 100, false, 0, false, 0, 0, 4096, 1},
        {true, 100, true, 101, false, 0, false, 0, 0, 4096, 1},
        {true, 0, false, 0, false, 0, false, 0, 0, 4096, 1},
        {true, 5, true, 0, true, UINT64_MAX, false, 0, 5, 5, 1},
        {true, UINT64_MAX, true, UINT64_MAX - 5, true, UINT64_MAX,
         false, 0, 5, 5, 1},
        /* Hints above 1 MiB reserve their full size without rounding up. */
        {true, 1048575, false, 0, false, 0,
         false, 0, 1048575, 1048575, 1},
        {true, 1048576, false, 0, false, 0,
         false, 0, 1048576, 1048576, 1},
        {true, 1048577, false, 0, false, 0,
         false, 0, 1048577, 1048577, 1},
        {true, 3145729, false, 0, false, 0,
         false, 0, 3145729, 3145729, 1},
        /* The caller's cap prevents reservations for oversized hints. */
        {true, UINT64_MAX, false, 0, false, 0,
         true, 5, 0, 4096, 1},
        {true, UINT64_MAX, false, 0, false, 0,
         true, 1048577, 0, 4096, 1},
        {true, UINT64_MAX, true, 10, true, UINT64_MAX - 1,
         true, 5, 0, 4096, 1},
        {true, UINT64_MAX, true, 10, true, 1048586,
         false, 0, 1048577, 1048577, 1},
        {true, UINT64_MAX, true, 10, true, 14,
         false, 0, 5, 5, 1},
#if SIZE_MAX < UINT64_MAX
        {true, (uint64_t)SIZE_MAX + 1, false, 0, false, 0,
         false, 0, 0, 4096, 1},
#endif
    };
    ovc_dispatch_test_fake_layer layer;
    ovstorage_layer_handle_t *handle;
    size_t index;

    handle = ovc_dispatch_test_fake_handle_create(&layer, NULL, 0, NULL, NULL);
    assert(handle != NULL);
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        ovc_dispatch_operation *operation;
        OvStoragePlugin_ObjectInfo info = {0};
        size_t before;
        size_t part;

        operation = (ovc_dispatch_operation *)calloc(1, sizeof(*operation));
        assert(operation != NULL);
        operation->handle = handle;
        operation->has_range = cases[index].has_range;
        operation->range_start = cases[index].start;
        operation->has_range_end = cases[index].has_end;
        operation->range_end_inclusive = cases[index].end;
        operation->has_max_bytes = cases[index].has_max;
        operation->max_bytes = cases[index].max;
        info.size.present = cases[index].size_present;
        info.size.value = cases[index].size;
        before = ovc_dispatch_payload_buffer_count(handle);
        ovc_dispatch_gather_reserve(operation, &info);
        assert(operation->collected_capacity == cases[index].reserved);
        assert((operation->collected_bytes != NULL) ==
               (cases[index].reserved != 0));
        /* A repeated hint leaves an existing reservation intact. */
        ovc_dispatch_gather_reserve(operation, &info);
        assert(ovc_dispatch_payload_buffer_count(handle) ==
               before + (cases[index].reserved != 0 ? 1 : 0));
        for (part = 0; part < 2; ++part) {
            OvStoragePlugin_Bytes chunk = {0};

            chunk.len = part == 0 ? 2 : 3;
            chunk.ptr = (uint8_t *)ovc_abi_alloc(chunk.len);
            assert(chunk.ptr != NULL);
            memcpy(chunk.ptr, part == 0 ? "ab" : "cde", chunk.len);
            ovc_dispatch_byte_collect_item(&chunk, true, operation);
        }
        assert(!operation->stream_conversion_failed);
        assert(!operation->max_bytes_exceeded);
        assert(operation->collected_len == 5);
        assert(memcmp(operation->collected_bytes, "abcde", 5) == 0);
        assert(operation->collected_capacity == cases[index].final_capacity);
        assert(ovc_dispatch_payload_buffer_count(handle) ==
               before + cases[index].allocations);
        ovc_dispatch_operation_free(operation);
    }
    /* Exercise option propagation and terminal delivery through the pump.
     * The fake emits all five bytes even when the range hints at fewer. */
    for (index = 0; index < 3; ++index) {
        ovc_dispatch_test_result result;
        ovstorage_read_options_t options = {0};
        size_t before = ovc_dispatch_payload_buffer_count(handle);

        options.has_range = index != 0;
        options.range_start = index == 1 ? 1 : 0;
        options.has_range_end = index != 0;
        options.range_end_inclusive = index == 1 ? 3 : UINT64_MAX;
        options.has_max_bytes = true;
        options.max_bytes = 5;
        ovc_dispatch_test_result_init(&result);
        ovstorage_read_bytes(handle, "test://stream", &options, NULL,
                             ovc_dispatch_test_read_complete, &result);
        ovc_dispatch_test_result_wait(&result);
        assert(result.callback_count == 1);
        assert(result.status == OVSTORAGE_STATUS_OK);
        assert(!result.had_error);
        assert(result.info != NULL);
        assert(result.bytes.len == 5);
        assert(memcmp(result.bytes.data, "abcde", 5) == 0);
        assert(result.bytes.free_ctx == result.bytes.data);
        assert(!ovc_bytes_owner_is_abi(&result.bytes));
        assert(ovc_dispatch_payload_buffer_count(handle) ==
               before + (index == 1 ? 2 : 1));
        ovc_dispatch_test_result_destroy(&result);
    }
    ovstorage_destroy_layer_handle(handle);
    assert(layer.streams_created == layer.stream_drop_calls);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));
}

static void ovc_dispatch_test_bytes_handover(void)
{
    static const char *addresses[] = {
        "test://bytes",
        "test://empty-bytes",
        "test://allocated-empty-bytes",
        "test://bytes-invalid-info",
        "test://bytes"
    };
    ovc_dispatch_test_fake_layer layer;
    ovstorage_layer_handle_t *handle;
    size_t index;

    handle = ovc_dispatch_test_fake_handle_create(&layer, NULL, 0, NULL, NULL);
    assert(handle != NULL);
    for (index = 0; index < sizeof(addresses) / sizeof(addresses[0]); ++index) {
        ovc_dispatch_test_result result;
        ovstorage_read_options_t options = {0};
        ovstorage_status_t expected_status;
        size_t buffers_before;

        expected_status = index == 3 ? OVSTORAGE_STATUS_INTERNAL
            : index == 4 ? OVSTORAGE_STATUS_READ_CAP_EXCEEDED
            : OVSTORAGE_STATUS_OK;
        options.has_max_bytes = index == 4;
        options.max_bytes = 4;
        buffers_before = ovc_dispatch_payload_buffer_count(handle);
        ovc_dispatch_test_result_init(&result);
        ovstorage_read_bytes(handle, addresses[index], &options, NULL,
                             ovc_dispatch_test_read_complete, &result);
        ovc_dispatch_test_result_wait(&result);
        assert(result.callback_count == 1);
        assert(result.status == expected_status);
        assert(result.error_code == expected_status);
        assert(result.had_error == (expected_status != OVSTORAGE_STATUS_OK));
        assert(ovc_dispatch_payload_buffer_count(handle) ==
               buffers_before + (index == 1 ? 1 : 0));
        if (expected_status == OVSTORAGE_STATUS_OK) {
            assert(result.info != NULL);
            assert(result.bytes.data != NULL);
            assert(result.bytes.len == (index == 0 ? 5 : 0));
            if (index == 1) {
                assert(!ovc_bytes_owner_is_abi(&result.bytes));
                assert(result.bytes.free_ctx == result.bytes.data);
            } else {
                ovc_dispatch_test_fake_lock(&layer);
                assert(result.bytes.data == layer.last_bytes_ptr);
                ovc_dispatch_test_fake_unlock(&layer);
                assert(ovc_bytes_owner_is_abi(&result.bytes));
                if (result.bytes.len != 0) {
                    assert(memcmp(result.bytes.data, "abcde", 5) == 0);
                }
            }
        } else {
            /* Metadata conversion failure destroys the adopted owner;
             * cap rejection destroys the plugin result before adoption. */
            assert(result.info == NULL);
            assert(result.bytes.data == NULL);
            assert(result.bytes.len == 0);
            assert(result.bytes.free_ctx == NULL);
        }
        ovc_dispatch_test_result_destroy(&result);
    }
    ovstorage_destroy_layer_handle(handle);
    assert(layer.layer_drop_calls == 1);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));
}

/* Each handle observes only its own gather, public-copy, and local-chunk
 * allocations even while another handle in the process also performs reads. */
static void ovc_dispatch_test_payload_buffer_counts(const char *local_path,
                                                     const uint8_t *local_bytes,
                                                     size_t local_len)
{
    ovc_dispatch_test_fake_layer layers[2];
    ovstorage_layer_handle_t *handles[2];
    ovc_dispatch_test_result result;
    ovc_dispatch_test_stream_result stream_result;
    size_t index;

    /* The local read fits in one chunk and one gather allocation. */
    assert(local_len > 0 && local_len < 64 * 1024);
    for (index = 0; index < 2; ++index) {
        handles[index] = ovc_dispatch_test_fake_handle_create(
            &layers[index], local_path, local_len, NULL, NULL);
        assert(handles[index] != NULL);
        assert(ovc_dispatch_payload_buffer_count(handles[index]) == 0);
    }

    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handles[0], "test://stream", NULL, NULL,
                         ovc_dispatch_test_read_complete, &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(result.bytes.len == 5);
    assert(memcmp(result.bytes.data, "abcde", 5) == 0);
    assert(ovc_dispatch_payload_buffer_count(handles[0]) == 1);
    assert(ovc_dispatch_payload_buffer_count(handles[1]) == 0);
    ovc_dispatch_test_result_destroy(&result);

    /* Two plugin chunks each require one public byte copy. */
    ovc_dispatch_test_stream_result_init(&stream_result, NULL);
    ovstorage_read_stream(handles[1], "test://stream", NULL, NULL,
                          ovc_dispatch_test_stream_complete, &stream_result);
    ovc_dispatch_test_stream_result_wait_destroy(&stream_result);
    assert(!stream_result.terminal_error);
    assert(stream_result.chunk_count == 2);
    assert(stream_result.terminal_count == 1);
    assert(stream_result.bytes_len == 5);
    assert(memcmp(stream_result.bytes, "abcde", 5) == 0);
    assert(ovc_dispatch_payload_buffer_count(handles[0]) == 1);
    assert(ovc_dispatch_payload_buffer_count(handles[1]) == 2);

    /* Local chunks include the final allocation that observes EOF. */
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handles[0], "test://local", NULL, NULL,
                         ovc_dispatch_test_read_complete, &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(result.bytes.len == local_len);
    assert(memcmp(result.bytes.data, local_bytes, local_len) == 0);
    assert(ovc_dispatch_payload_buffer_count(handles[0]) == 4);
    assert(ovc_dispatch_payload_buffer_count(handles[1]) == 2);
    ovc_dispatch_test_result_destroy(&result);

    for (index = 0; index < 2; ++index) {
        ovstorage_destroy_layer_handle(handles[index]);
        assert(layers[index].streams_created == layers[index].stream_drop_calls);
        ovc_dispatch_test_sync(ovc_cond_destroy(&layers[index].changed));
        ovc_dispatch_test_sync(ovc_mutex_destroy(&layers[index].mutex));
    }
}

static void ovc_dispatch_test_fake_io(const char *local_path,
                                      const uint8_t *local_bytes,
                                      size_t local_len)
{
    static const uint8_t streamed[] = {'a', 'b', 'c', 'd', 'e'};
    ovc_dispatch_test_fake_layer layer;
    ovstorage_layer_handle_t *handle;
    ovstorage_read_options_t options;
    ovc_dispatch_test_result result;
    ovc_dispatch_test_stream_result stream_result;
    ovc_dispatch_test_root_result roots;
    ovc_dispatch_test_local_result local;
    ovstorage_cancel_token_t *cancel;
    ovc_dispatch_test_thread_id caller_thread;
    size_t next_before;
    size_t drops_before;
    size_t lease_drops_before;

    caller_thread = ovc_dispatch_test_thread_self();
    handle = ovc_dispatch_test_fake_handle_create(&layer,
                                                  local_path,
                                                  local_len,
                                                  NULL,
                                                  NULL);
    assert(handle != NULL);
    memset(&options, 0, sizeof(options));

    ovc_dispatch_test_fake_lock(&layer);
    next_before = layer.stream_next_calls;
    drops_before = layer.stream_drop_calls;
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle,
                         "test://stream",
                         &options,
                         NULL,
                         ovc_dispatch_test_read_complete,
                         &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    assert(result.info != NULL);
    assert(result.bytes.len == sizeof(streamed));
    assert(memcmp(result.bytes.data, streamed, sizeof(streamed)) == 0);
    assert(ovc_dispatch_test_thread_equal(result.callback_thread, caller_thread) == 0);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.stream_next_calls - next_before == 3);
    assert(layer.stream_drop_calls - drops_before == 1);
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_result_destroy(&result);

    ovc_dispatch_test_fake_lock(&layer);
    next_before = layer.stream_next_calls;
    drops_before = layer.stream_drop_calls;
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_stream_result_init(&stream_result, NULL);
    ovstorage_read_stream(handle,
                          "test://stream",
                          &options,
                          NULL,
                          ovc_dispatch_test_stream_complete,
                          &stream_result);
    ovc_dispatch_test_stream_result_wait_destroy(&stream_result);
    assert(stream_result.callback_count == 3);
    /* Chunks arrive on the pump thread, which the copy starts and marks. */
    assert(stream_result.callbacks_off_runtime_thread == 0);
    assert(stream_result.chunk_count == 2);
    assert(stream_result.terminal_count == 1);
    assert(!stream_result.terminal_error);
    assert(stream_result.bytes_len == sizeof(streamed));
    assert(memcmp(stream_result.bytes, streamed, sizeof(streamed)) == 0);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.stream_next_calls - next_before == 3);
    assert(layer.stream_drop_calls - drops_before == 1);
    ovc_dispatch_test_fake_unlock(&layer);

    cancel = ovstorage_create_cancel_token();
    assert(cancel != NULL);
    ovc_dispatch_test_fake_lock(&layer);
    next_before = layer.stream_next_calls;
    drops_before = layer.stream_drop_calls;
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_stream_result_init(&stream_result, cancel);
    ovstorage_read_stream(handle,
                          "test://stream",
                          &options,
                          cancel,
                          ovc_dispatch_test_stream_complete,
                          &stream_result);
    ovc_dispatch_test_stream_result_wait_destroy(&stream_result);
    assert(stream_result.callback_count == 2);
    assert(stream_result.chunk_count == 1);
    assert(stream_result.terminal_count == 1);
    assert(stream_result.terminal_error);
    assert(stream_result.terminal_error_code == OVSTORAGE_STATUS_CANCELLED);
    assert(stream_result.bytes_len == 2);
    assert(memcmp(stream_result.bytes, "ab", 2) == 0);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.stream_next_calls - next_before == 1);
    assert(layer.stream_drop_calls - drops_before == 1);
    ovc_dispatch_test_fake_unlock(&layer);
    ovstorage_destroy_cancel_token(cancel);

    cancel = ovstorage_create_cancel_token();
    assert(cancel != NULL);
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle,
                         "test://cancel-ffi",
                         &options,
                         cancel,
                         ovc_dispatch_test_read_complete,
                         &result);
    ovc_dispatch_test_fake_lock(&layer);
    while (!layer.cancel_slot_ready) {
        assert(ovc_cond_wait(&layer.changed, &layer.mutex) == 0);
    }
    ovc_dispatch_test_fake_unlock(&layer);
    ovstorage_request_cancellation(cancel);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_CANCELLED);
    assert(result.had_error);
    assert(result.error_code == OVSTORAGE_STATUS_CANCELLED);
    assert(result.callback_count == 1);
    assert(result.info == NULL);
    /* The Layer completed from a thread of its own, outside the runtime pool. */
    assert(result.callback_on_runtime_thread);
    assert(!ovstorage_is_runtime_thread());
    ovc_dispatch_test_result_destroy(&result);
    ovstorage_destroy_cancel_token(cancel);

    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle,
                         "test://local",
                         &options,
                         NULL,
                         ovc_dispatch_test_read_complete,
                         &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    assert(result.bytes.len == local_len);
    assert(local_len == 0 ||
           memcmp(result.bytes.data, local_bytes, local_len) == 0);
    ovc_dispatch_test_result_destroy(&result);

    ovc_dispatch_test_stream_result_init(&stream_result, NULL);
    ovstorage_read_stream(handle,
                          "test://local",
                          &options,
                          NULL,
                          ovc_dispatch_test_stream_complete,
                          &stream_result);
    ovc_dispatch_test_stream_result_wait_destroy(&stream_result);
    assert(stream_result.chunk_count >= 1);
    assert(stream_result.terminal_count == 1);
    assert(!stream_result.terminal_error);
    assert(stream_result.bytes_len == local_len);
    assert(local_len == 0 ||
           memcmp(stream_result.bytes, local_bytes, local_len) == 0);

    ovc_dispatch_test_fake_lock(&layer);
    lease_drops_before = layer.local_lease_drop_calls;
    ovc_dispatch_test_fake_unlock(&layer);
    memset(&local, 0, sizeof(local));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&local.completed));
    ovstorage_read_local_file(handle,
                              "test://local",
                              &options,
                              NULL,
                              ovc_dispatch_test_local_complete,
                              &local);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&local.completed));
    assert(local.status == OVSTORAGE_STATUS_OK);
    assert(!local.had_error);
    assert(local.callback_count == 1);
    assert(local.delegate != NULL);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.local_lease_drop_calls == lease_drops_before);
    ovc_dispatch_test_fake_unlock(&layer);
    ovstorage_destroy_local_delegate(local.delegate);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.local_lease_drop_calls == lease_drops_before + 1);
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_sync(
        ovc_completion_latch_destroy(&local.completed));

    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle,
                         "test://redirect",
                         &options,
                         NULL,
                         ovc_dispatch_test_read_complete,
                         &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_UNSUPPORTED);
    assert(result.had_error);
    assert(result.error_code == OVSTORAGE_STATUS_UNSUPPORTED);
    assert(result.callback_count == 1);
    assert(result.info == NULL);
    assert(result.bytes.data == NULL);
    assert(result.bytes.len == 0);
    ovc_dispatch_test_result_destroy(&result);

    cancel = ovstorage_create_cancel_token();
    assert(cancel != NULL);
    ovstorage_request_cancellation(cancel);
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle,
                         "test://stream",
                         &options,
                         cancel,
                         ovc_dispatch_test_read_complete,
                         &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_CANCELLED);
    assert(result.had_error);
    assert(result.error_code == OVSTORAGE_STATUS_CANCELLED);
    assert(result.callback_count == 1);
    assert(result.info == NULL);
    ovc_dispatch_test_result_destroy(&result);
    ovstorage_destroy_cancel_token(cancel);

    memset(&roots, 0, sizeof(roots));
    roots.layer = &layer;
    ovc_dispatch_test_sync(ovc_completion_latch_init(&roots.completed));
    ovstorage_list_address_roots(handle,
                                 NULL,
                                 ovc_dispatch_test_root_complete,
                                 &roots);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&roots.completed));
    assert(roots.status == OVSTORAGE_STATUS_OK);
    assert(!roots.had_error);
    assert(roots.callback_count == 1);
    assert(roots.list != NULL);
    assert(roots.list->len == 0);
    assert(roots.update_drops_at_callback == 1);
    assert(ovc_dispatch_test_thread_equal(roots.callback_thread, caller_thread) == 0);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.root_calls == 1);
    assert(layer.root_update_next_calls == 0);
    assert(layer.root_update_drop_calls == 1);
    assert(ovc_dispatch_test_thread_equal(roots.callback_thread,
                         layer.root_slot_thread) != 0);
    ovc_dispatch_test_fake_unlock(&layer);
    ovstorage_destroy_root_info_list(roots.list);
    ovc_dispatch_test_sync(
        ovc_completion_latch_destroy(&roots.completed));

    ovstorage_destroy_layer_handle(handle);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.read_calls == 7);
    assert(layer.read_returns == layer.read_calls);
    assert(layer.materialize_calls == 1);
    assert(layer.materialize_returns == layer.materialize_calls);
    assert(layer.streams_created == 3);
    assert(layer.stream_drop_calls == layer.streams_created);
    assert(layer.layer_drop_calls == 1);
    assert(layer.cancel_ffi_completions == 1);
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));
}

/* Exercises `ovc_dispatch_local_file_identity_get`/`_equal` directly
 * rather than driving a full `ovstorage_read_stream` race: the mechanism
 * they back needs the underlying file to change between the stream's open
 * and its EOF, and a test that arranges that by racing a concurrent writer
 * against the read is worse than none (it would be flaky by construction).
 * Calling the identity functions on the same open `FILE*` before and after
 * an out-of-band rewrite reproduces exactly what the race would produce,
 * deterministically.
 *
 * On Windows this needs an explicit share mode: two `fopen`/`fopen_s`
 * handles onto the same path deny each other by the CRT's default sharing
 * behavior, unlike POSIX, and the second open (opening the path again to
 * rewrite it while the first handle is still held open, exactly what an
 * external writer racing this read would do) would otherwise fail. */
static FILE *ovc_dispatch_test_fopen(const char *path, const char *mode)
{
#if defined(_WIN32)
    /* Non-inheritable ("N"), so a child another test starts does not keep
     * the file open; the suite opens "rb" and "wb". */
    return mode[0] == 'r' ? _fsopen(path, "rbN", _SH_DENYNO)
                          : _fsopen(path, "wbN", _SH_DENYNO);
#else
    return fopen(path, mode);
#endif
}

/* read_bytes_holds_lease_until_eof: a pinned delegate's lease outlives the
 * fopen that read_bytes opens it with and is released only once the read has
 * reached EOF, after the last chunk, so a cache cannot evict or replace the
 * file while its bytes are still being read. The read names a range covering
 * the whole file, which keeps it on the copying path rather than a mapping. */
static void ovc_dispatch_test_read_bytes_holds_lease_until_eof(
    const char *local_path)
{
    /* Several 64 KiB local chunks, the last one short. */
    const size_t local_len = 3u * 64u * 1024u + 17u;
    ovc_dispatch_test_fake_layer layer;
    ovc_dispatch_test_result result;
    ovstorage_layer_handle_t *handle;
    ovstorage_read_options_t options;
    uint8_t *local;
    size_t index;
    size_t buffers_before;
    size_t buffers_after;
    FILE *file;

    local = (uint8_t *)malloc(local_len);
    assert(local != NULL);
    for (index = 0; index < local_len; ++index) {
        local[index] = (uint8_t)(index * 7u + index / 251u);
    }
    file = ovc_dispatch_test_fopen(local_path, "wb");
    assert(file != NULL);
    assert(fwrite(local, 1, local_len, file) == local_len);
    assert(fclose(file) == 0);

    handle = ovc_dispatch_test_fake_handle_create(&layer, local_path,
                                                  local_len, NULL, NULL);
    assert(handle != NULL);
    layer.lease_release_handle = handle;
    memset(&options, 0, sizeof(options));
    options.has_range = true;
    buffers_before = ovc_dispatch_payload_buffer_count(handle);
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle, "test://local", &options, NULL,
                         ovc_dispatch_test_read_complete, &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(result.bytes.len == local_len);
    assert(memcmp(result.bytes.data, local, local_len) == 0);
    assert(!ovc_bytes_owner_is_mapping(&result.bytes));
    buffers_after = ovc_dispatch_payload_buffer_count(handle);
    /* The gather reserve plus one buffer per chunk, EOF's included. */
    assert(buffers_after >= buffers_before + 5);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.local_lease_drop_calls == 1);
    /* Released after the chunk that observed EOF, not at fopen. */
    assert(layer.lease_release_buffers == buffers_after);
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_result_destroy(&result);

    ovstorage_destroy_layer_handle(handle);
    assert(layer.local_lease_drop_calls == 1);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));
    assert(unlink(local_path) == 0);
    free(local);
}

/* Read "test://local" whole, or ranged when `ranged`: a ranged read streams
 * the delegate's file (ovc_dispatch_local_delegate_to_stream), and a whole
 * read above the mapping threshold maps it (ovc_dispatch_local_delegate_map).
 * Returns the status; on success the bytes match `local`, the delivery took
 * the path `ranged` names, and `*out_mtime_ns` is the reported modification
 * time, or -1 when none is reported. */
static ovstorage_status_t ovc_dispatch_test_read_local_delegate(
    ovstorage_layer_handle_t *handle,
    bool ranged,
    const uint8_t *local,
    size_t local_len,
    int64_t *out_mtime_ns)
{
    ovc_dispatch_test_result result;
    ovstorage_read_options_t options;
    ovstorage_status_t status;

    memset(&options, 0, sizeof(options));
    options.has_range = ranged;
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle, "test://local", &options, NULL,
                         ovc_dispatch_test_read_complete, &result);
    ovc_dispatch_test_result_wait(&result);
    status = result.status;
    *out_mtime_ns = -1;
    if (status == OVSTORAGE_STATUS_OK) {
        assert(!result.had_error);
        assert(result.info != NULL);
        assert(result.bytes.len == local_len);
        assert(memcmp(result.bytes.data, local, local_len) == 0);
        assert(ovc_bytes_owner_is_mapping(&result.bytes) == !ranged);
        if (result.info->has_mtime_unix_nanos) {
            *out_mtime_ns = (int64_t)result.info->mtime_unix_nanos;
        }
    } else {
        assert(result.had_error);
        assert(result.error_code == status);
        assert(result.info == NULL);
    }
    ovc_dispatch_test_result_destroy(&result);
    return status;
}

/* pinned_delegate_reports_the_object_mtime: a pinned delegate's info names
 * the modification time of the object its file copies, which differs from
 * the file's own. Both the streamed and the mapped delivery accept the file
 * and report the object's time, because the delegate guard compares a pinned
 * delegate by size. The same delegate unpinned names a live file whose time
 * does not match, and both deliveries refuse it. */
static void ovc_dispatch_test_pinned_delegate_reports_the_object_mtime(
    const char *local_path)
{
    /* An object modified in 2015: never the time of a file written now. */
    const int64_t object_mtime_ms = INT64_C(1445412480000);
    const size_t local_len = 3u * 64u * 1024u + 17u;
    ovc_dispatch_test_fake_layer layer;
    ovc_dispatch_test_local_result local_result;
    ovstorage_layer_handle_t *handle;
    const ovstorage_info_t *local_info;
    uint8_t *local;
    size_t index;
    int64_t mtime_ns;
    FILE *file;
    int pass;

    local = (uint8_t *)malloc(local_len);
    assert(local != NULL);
    for (index = 0; index < local_len; ++index) {
        local[index] = (uint8_t)(index * 13u + index / 263u);
    }
    file = ovc_dispatch_test_fopen(local_path, "wb");
    assert(file != NULL);
    assert(fwrite(local, 1, local_len, file) == local_len);
    assert(fclose(file) == 0);

    for (pass = 0; pass < 2; ++pass) {
        const bool ranged = pass == 0;

        handle = ovc_dispatch_test_fake_handle_create(&layer, local_path,
                                                      local_len, NULL, NULL);
        assert(handle != NULL);
        layer.local_mtime_present = true;
        layer.local_mtime_unix_ms = object_mtime_ms;
        assert(ovc_dispatch_test_read_local_delegate(handle, ranged, local,
                                                     local_len, &mtime_ns) ==
               OVSTORAGE_STATUS_OK);
        assert(mtime_ns == object_mtime_ms * INT64_C(1000000));
        ovc_dispatch_test_fake_lock(&layer);
        assert(layer.local_lease_drop_calls == 1);
        ovc_dispatch_test_fake_unlock(&layer);
        ovstorage_destroy_layer_handle(handle);
        ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
        ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));

        handle = ovc_dispatch_test_fake_handle_create(&layer, local_path,
                                                      local_len, NULL, NULL);
        assert(handle != NULL);
        layer.local_unpinned = true;
        layer.local_mtime_present = true;
        layer.local_mtime_unix_ms = object_mtime_ms;
        assert(ovc_dispatch_test_read_local_delegate(handle, ranged, local,
                                                     local_len, &mtime_ns) ==
               OVSTORAGE_STATUS_OBJECT_MODIFIED);
        ovstorage_destroy_layer_handle(handle);
        assert(layer.local_lease_drop_calls == 0);
        ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
        ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));
    }

    /* The delegate handed to the caller carries the object's time too. */
    handle = ovc_dispatch_test_fake_handle_create(&layer, local_path,
                                                  local_len, NULL, NULL);
    assert(handle != NULL);
    layer.local_mtime_present = true;
    layer.local_mtime_unix_ms = object_mtime_ms;
    memset(&local_result, 0, sizeof(local_result));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&local_result.completed));
    ovstorage_read_local_file(handle, "test://local", NULL, NULL,
                              ovc_dispatch_test_local_complete,
                              &local_result);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&local_result.completed));
    assert(local_result.status == OVSTORAGE_STATUS_OK);
    assert(local_result.delegate != NULL);
    assert(ovstorage_is_local_delegate_pinned(local_result.delegate));
    local_info = ovstorage_get_local_delegate_info(local_result.delegate);
    assert(local_info != NULL && local_info->has_mtime_unix_nanos);
    assert((int64_t)local_info->mtime_unix_nanos ==
           object_mtime_ms * INT64_C(1000000));
    ovstorage_destroy_local_delegate(local_result.delegate);
    ovc_dispatch_test_sync(
        ovc_completion_latch_destroy(&local_result.completed));
    ovstorage_destroy_layer_handle(handle);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));

    assert(unlink(local_path) == 0);
    free(local);
}

/* read_bytes_maps_and_holds_lease_until_destroy: a whole read of a local
 * delegate above the mapping threshold is delivered as a read-only mapping
 * with no payload buffer, and the delegate's lease is released by
 * ovstorage_destroy_bytes, not when the read completes. */
static void ovc_dispatch_test_read_bytes_maps_and_holds_lease_until_destroy(
    const char *local_path)
{
    const size_t local_len = 3u * 64u * 1024u + 17u;
    ovc_dispatch_test_fake_layer layer;
    ovc_dispatch_test_result result;
    ovstorage_layer_handle_t *handle;
    uint8_t *local;
    size_t index;
    size_t buffers_before;
    FILE *file;

    local = (uint8_t *)malloc(local_len);
    assert(local != NULL);
    for (index = 0; index < local_len; ++index) {
        local[index] = (uint8_t)(index * 11u + index / 257u);
    }
    file = ovc_dispatch_test_fopen(local_path, "wb");
    assert(file != NULL);
    assert(fwrite(local, 1, local_len, file) == local_len);
    assert(fclose(file) == 0);

    handle = ovc_dispatch_test_fake_handle_create(&layer, local_path,
                                                  local_len, NULL, NULL);
    assert(handle != NULL);
    buffers_before = ovc_dispatch_payload_buffer_count(handle);
    ovc_dispatch_test_result_init(&result);
    ovstorage_read_bytes(handle, "test://local", NULL, NULL,
                         ovc_dispatch_test_read_complete, &result);
    ovc_dispatch_test_result_wait(&result);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(result.info != NULL);
    assert(result.bytes.len == local_len);
    assert(memcmp(result.bytes.data, local, local_len) == 0);
    assert(ovc_bytes_owner_is_mapping(&result.bytes));
    assert(!ovc_bytes_owner_is_abi(&result.bytes));
    assert(ovc_dispatch_payload_buffer_count(handle) == buffers_before);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.local_lease_drop_calls == 0);
    ovc_dispatch_test_fake_unlock(&layer);
    ovstorage_destroy_bytes(&result.bytes);
    assert(result.bytes.data == NULL && result.bytes.free_ctx == NULL);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.local_lease_drop_calls == 1);
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_result_destroy(&result);

    ovstorage_destroy_layer_handle(handle);
    assert(layer.local_lease_drop_calls == 1);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));
    assert(unlink(local_path) == 0);
    free(local);
}

static void ovc_dispatch_test_local_file_identity(const char *local_path)
{
    FILE *file;
    FILE *writer;
    ovc_dispatch_local_file_identity opened;
    ovc_dispatch_local_file_identity unchanged;
    ovc_dispatch_local_file_identity after_length_change;

    file = ovc_dispatch_test_fopen(local_path, "wb");
    assert(file != NULL);
    assert(fwrite("hello", 1, 5, file) == 5);
    assert(fclose(file) == 0);

    file = ovc_dispatch_test_fopen(local_path, "rb");
    assert(file != NULL);
    opened = ovc_dispatch_local_file_identity_get(file);
    assert(opened.valid);
    assert(opened.size == 5);

    /* Re-fstat`ing the same untouched handle answers the same identity --
     * this is the "nothing happened" case every ordinary read takes. */
    unchanged = ovc_dispatch_local_file_identity_get(file);
    assert(unchanged.valid);
    assert(ovc_dispatch_local_file_identity_equal(&opened, &unchanged));

    /* Rewrite the file out-of-band while `file` stays open, exactly what a
     * concurrent writer racing this read would do. A length change is
     * detected by `size` alone regardless of the filesystem's mtime clock
     * resolution, so this case needs no explicit mtime manipulation to be
     * deterministic. */
    writer = ovc_dispatch_test_fopen(local_path, "wb");
    assert(writer != NULL);
    assert(fwrite("hello world", 1, 11, writer) == 11);
    assert(fclose(writer) == 0);
    after_length_change = ovc_dispatch_local_file_identity_get(file);
    assert(after_length_change.valid);
    assert(!ovc_dispatch_local_file_identity_equal(&opened, &after_length_change));

    assert(fclose(file) == 0);
    assert(unlink(local_path) == 0);
}

/* Sets a file's mtime to an exact, caller-chosen value via an OS mtime call
 * that goes through neither `ovc_dispatch_local_file_identity_get` nor
 * `materialize`'s own stat, so a test built on this can compute the expected
 * `info.mtime_unix_ms` directly from the value passed in here rather than
 * from either side of the comparison under test. */
#if defined(_WIN32)
static bool ovc_dispatch_test_set_mtime(
    const char *path, int64_t unix_seconds, long nanoseconds)
{
    HANDLE handle;
    FILETIME write_time;
    ULARGE_INTEGER ticks;
    const uint64_t unix_epoch_ticks = UINT64_C(116444736000000000);
    bool ok;

    handle = CreateFileA(path,
                         FILE_WRITE_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL,
                         OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL,
                         NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    ticks.QuadPart = unix_epoch_ticks +
                     (uint64_t)unix_seconds * UINT64_C(10000000) +
                     (uint64_t)nanoseconds / 100;
    write_time.dwLowDateTime = ticks.LowPart;
    write_time.dwHighDateTime = ticks.HighPart;
    ok = SetFileTime(handle, NULL, NULL, &write_time) != 0;
    CloseHandle(handle);
    return ok;
}
#else
static bool ovc_dispatch_test_set_mtime(
    const char *path, int64_t unix_seconds, long nanoseconds)
{
    struct timeval times[2];

    times[0].tv_sec = (time_t)unix_seconds;
    times[0].tv_usec = nanoseconds / 1000;
    times[1] = times[0];
    return utimes(path, times) == 0;
}
#endif

/* Exercises `ovc_dispatch_local_file_identity_matches_info` directly: the
 * race it closes (materialize stats the object, an external process
 * replaces or truncates it, *then* the dispatcher opens the path) lands
 * strictly before the open this function validates against, so there is
 * no open handle to race a concurrent writer against the way
 * `ovc_dispatch_test_local_file_identity` does above. Replacing the file
 * before ever opening it reproduces exactly that ordering, deterministically.
 *
 * `info.mtime_unix_ms` throughout is computed from the exact values handed
 * to `ovc_dispatch_test_set_mtime`, never from `ovc_dispatch_local_file_
 * identity_get` -- a self-consistent test that derived the expected value
 * from the function under test would pass even if that function's
 * precision were simply wrong on both sides of the comparison, which is
 * exactly the shape of bug this test exists to catch. */
static void ovc_dispatch_test_local_file_identity_matches_info(
    const char *local_path)
{
    FILE *file;
    OvStoragePlugin_ObjectInfo info;
    const int64_t base_seconds = INT64_C(1700000000);
    const long base_nanos = 500000000L;

    file = ovc_dispatch_test_fopen(local_path, "wb");
    assert(file != NULL);
    assert(fwrite("hello", 1, 5, file) == 5);
    assert(fclose(file) == 0);
    assert(ovc_dispatch_test_set_mtime(local_path, base_seconds, base_nanos));

    memset(&info, 0, sizeof(info));
    info.size.present = true;
    info.size.value = 5;
    info.mtime_unix_ms.present = true;
    info.mtime_unix_ms.value =
        base_seconds * INT64_C(1000) + base_nanos / 1000000;

    /* No replacement yet: the freshly opened handle's identity matches the
     * materialize-time `ObjectInfo` exactly. */
    file = ovc_dispatch_test_fopen(local_path, "rb");
    assert(file != NULL);
    {
        ovc_dispatch_local_file_identity opened;

        opened = ovc_dispatch_local_file_identity_get(file);
        assert(opened.valid);
        assert(ovc_dispatch_local_file_identity_matches_info(&opened,
                                                              &info,
                                                              false));
    }
    assert(fclose(file) == 0);

    /* Rewrite the SAME five bytes, changing only the mtime. A save-in-place
     * edit that preserves length is exactly the case `size` alone cannot
     * catch, so this isolates the mtime field: if `size` were the only
     * thing this function actually checked, this case would wrongly pass. */
    file = ovc_dispatch_test_fopen(local_path, "wb");
    assert(file != NULL);
    assert(fwrite("HELLO", 1, 5, file) == 5);
    assert(fclose(file) == 0);
    assert(ovc_dispatch_test_set_mtime(
        local_path, base_seconds + 1, base_nanos));

    file = ovc_dispatch_test_fopen(local_path, "rb");
    assert(file != NULL);
    {
        ovc_dispatch_local_file_identity opened;

        opened = ovc_dispatch_local_file_identity_get(file);
        assert(opened.valid);
        assert(opened.size == 5);
        assert(!ovc_dispatch_local_file_identity_matches_info(&opened,
                                                               &info,
                                                               false));
        /* The same file behind a pinned delegate: its info names the
         * object's modification time, which a cache copy does not carry,
         * so a different file mtime at the same size is accepted. */
        assert(ovc_dispatch_local_file_identity_matches_info(&opened,
                                                              &info,
                                                              true));
    }
    assert(fclose(file) == 0);

    /* Replace the file -- with a different length, mtime restored to the
     * original baseline so this case isolates `size` the same way the
     * mtime-only case above isolates mtime -- strictly before the next
     * open, exactly what a materialize-to-open race produces. The
     * open-to-EOF check in `ovc_dispatch_local_file_next` cannot see this:
     * both its fstats describe the replacement and agree with each other.
     * The materialize-time comparison must be the one that catches it. */
    file = ovc_dispatch_test_fopen(local_path, "wb");
    assert(file != NULL);
    assert(fwrite("goodbye world", 1, 13, file) == 13);
    assert(fclose(file) == 0);
    assert(ovc_dispatch_test_set_mtime(local_path, base_seconds, base_nanos));

    file = ovc_dispatch_test_fopen(local_path, "rb");
    assert(file != NULL);
    {
        ovc_dispatch_local_file_identity opened;

        opened = ovc_dispatch_local_file_identity_get(file);
        assert(opened.valid);
        assert(!ovc_dispatch_local_file_identity_matches_info(&opened,
                                                               &info,
                                                               false));
        /* A pinned delegate is still refused when the size differs. */
        assert(!ovc_dispatch_local_file_identity_matches_info(&opened,
                                                               &info,
                                                               true));
    }
    assert(fclose(file) == 0);

    /* A field the delegate never populated is not a mismatch: this is the
     * pseudo-file exception, exercised directly rather than by locating an
     * actual procfs-style file, which is not available on every host this
     * test runs on. */
    {
        OvStoragePlugin_ObjectInfo absent_info;
        ovc_dispatch_local_file_identity opened;

        memset(&absent_info, 0, sizeof(absent_info));
        file = ovc_dispatch_test_fopen(local_path, "rb");
        assert(file != NULL);
        opened = ovc_dispatch_local_file_identity_get(file);
        assert(opened.valid);
        assert(ovc_dispatch_local_file_identity_matches_info(&opened,
                                                              &absent_info,
                                                              false));
        assert(fclose(file) == 0);
    }

    assert(unlink(local_path) == 0);
}

static void ovc_dispatch_test_destroy_drains_callback(
    ovstorage_layer_handle_t *handle,
    const char *address)
{
    static const uint8_t payload[] = "drain me";
    ovstorage_write_options_t options;
    ovc_dispatch_test_blocking_callback callback;
    ovc_dispatch_test_destroy destroy;
    ovc_thread thread;
    bool closing;

    memset(&options, 0, sizeof(options));
    ovc_dispatch_test_blocking_callback_init(&callback);
    ovstorage_write(handle,
                    address,
                    payload,
                    sizeof(payload) - 1,
                    &options,
                    NULL,
                    ovc_dispatch_test_blocking_info_complete,
                    &callback);
    ovc_dispatch_test_blocking_callback_wait(&callback);

    memset(&destroy, 0, sizeof(destroy));
    destroy.handle = handle;
    ovc_dispatch_test_sync(ovc_mutex_init(&destroy.mutex));
    ovc_dispatch_test_sync(ovc_cond_init(&destroy.changed));
    ovc_dispatch_test_sync(
        ovc_thread_create(&thread, ovc_dispatch_test_destroy_thread, &destroy));
    ovc_dispatch_test_sync(ovc_mutex_lock(&destroy.mutex));
    while (!destroy.started) {
        ovc_dispatch_test_sync(
            ovc_cond_wait(&destroy.changed, &destroy.mutex));
    }
    ovc_dispatch_test_sync(ovc_mutex_unlock(&destroy.mutex));

    do {
        ovc_dispatch_test_sync(ovc_mutex_lock(&handle->mutex));
        closing = handle->closing;
        ovc_dispatch_test_sync(ovc_mutex_unlock(&handle->mutex));
    } while (!closing);
    ovc_dispatch_test_sync(ovc_mutex_lock(&destroy.mutex));
    assert(!destroy.returned);
    ovc_dispatch_test_sync(ovc_mutex_unlock(&destroy.mutex));

    ovc_dispatch_test_blocking_callback_release(&callback);
    ovc_dispatch_test_sync(ovc_thread_join(&thread));
    ovc_dispatch_test_sync(ovc_mutex_lock(&destroy.mutex));
    assert(destroy.returned);
    ovc_dispatch_test_sync(ovc_mutex_unlock(&destroy.mutex));
    ovc_dispatch_test_blocking_callback_destroy(&callback);
    ovc_dispatch_test_sync(ovc_cond_destroy(&destroy.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&destroy.mutex));
}

/* Render a native temp-directory path as a `file://` root address ending in
 * `/`.
 *
 * NOT the same conversion as tests/cc/file_url.h, despite the shape.  That
 * helper also percent-encodes every byte per RFC 3986; this one does not,
 * because the paths it sees come from `ovc_temp_dir_create` under a root
 * this suite controls.  Do not read the two as interchangeable.  The
 * duplication is deliberate: this is shipped source and must not include a
 * test header.
 *
 * On Win32 a drive path needs the third slash after `file://` and `\` is a
 * path separator that becomes `/`.  A UNC root is refused outright rather
 * than converted -- see the check below.  On POSIX the path is already
 * rooted at `/` and a `\` in it is an ordinary filename byte, so nothing
 * is rewritten.
 *
 * Returns what snprintf(3) returns for the whole address. */
static int ovc_dispatch_test_root_url(char *out,
                                      size_t out_size,
                                      const char *directory)
{
#if defined(_WIN32)
    int written;
    size_t index;

    /* A UNC root has no `file://` spelling this backend accepts: the parser
     * reads the leading `//` as an authority and refuses a non-empty one,
     * and the Win32 native-path normalizer takes drive-letter roots only.
     * Refuse it here rather than emit an address that fails downstream --
     * the same decision the cc-test helper and the shipped examples make. */
    if (directory[0] == '\\' && directory[1] == '\\') {
        (void)fprintf(stderr,
                      "the temporary root is a UNC path (%s); this suite "
                      "needs a local-drive TMP/TEMP\n",
                      directory);
        return -1;
    }
    written = snprintf(out, out_size, "file:///%s/", directory);
    if (written < 0 || (size_t)written >= out_size) {
        return written;
    }
    /* Only the path component was just written, so every `\` in `out` came
     * from `directory`. */
    for (index = 0; out[index] != '\0'; ++index) {
        if (out[index] == '\\') {
            out[index] = '/';
        }
    }
    return written;
#else
    return snprintf(out, out_size, "file://%s/", directory);
#endif
}

/*
 * Discriminants a plugin writes are raw integers. Each conversion accepts the
 * declared values and rejects a value no variant carries (7, and the largest
 * value of the field's width), instead of casting it into a public enum.
 * Each field is driven from a value that converts, one field at a time.
 */
static void ovc_dispatch_test_unknown_plugin_discriminants_are_rejected(void)
{
    static const uint32_t unknown[] = {7, UINT32_MAX};
    static const uint32_t unknown_codes[] = {99, UINT32_MAX};
    char address[] = "file:///data/a.txt";
    char id_text[] = "conn-1";
    char kind_text[] = "file";
    char name_text[] = "Files";
    char root_text[] = "file:///data/root/";
    char method[] = "PUT";
    char url[] = "https://upload.example/a";
    char prefix[] = "https://upload.example/";
    char audit[] = "audit-1";
    size_t round;

    for (round = 0; round < sizeof(unknown) / sizeof(unknown[0]); ++round) {
        const uint32_t bad = unknown[round];
        OvStoragePlugin_ObjectInfo object;
        OvStoragePlugin_WriteRedirect redirect;
        OvStoragePlugin_Connection connection;
        OvStoragePlugin_RootInfo root;
        OvStoragePlugin_BackendChangeEvent change;
        ovstorage_write_redirect_t public_redirect;
        ovstorage_backend_change_event_t public_change;
        ovstorage_info_t *info;
        ovstorage_connection_t *converted_connection;
        ovstorage_root_info_t *converted_root;

        /* ObjectInfo.kind and etag_strength (uint8_t in the header). */
        memset(&object, 0, sizeof(object));
        object.address.ptr = address;
        object.address.len = strlen(address);
        object.kind = OvStoragePlugin_ObjectKindV1_DirectoryInferred;
        object.etag_strength = OvStoragePlugin_EtagStrengthV1_Weak;
        info = ovc_dispatch_info_from_object(&object);
        assert(info != NULL);
        ovstorage_destroy_info(info);
        object.kind = (uint8_t)bad;
        assert(ovc_dispatch_info_from_object(&object) == NULL);
        object.kind = OvStoragePlugin_ObjectKindV1_File;
        object.etag_strength = (uint8_t)bad;
        assert(ovc_dispatch_info_from_object(&object) == NULL);

        /* WriteRedirect.body_source.tag and scope.credential. */
        memset(&redirect, 0, sizeof(redirect));
        redirect.request.method.ptr = method;
        redirect.request.method.len = strlen(method);
        redirect.request.url.ptr = url;
        redirect.request.url.len = strlen(url);
        redirect.scope.physical_url_prefix.ptr = prefix;
        redirect.scope.physical_url_prefix.len = strlen(prefix);
        redirect.audit_id.ptr = audit;
        redirect.audit_id.len = strlen(audit);
        redirect.scope.credential =
            OvStoragePlugin_RedirectCredential_Connection;
        assert(ovc_dispatch_public_redirect_from_plugin(&public_redirect,
                                                        &redirect));
        ovc_dispatch_public_redirect_clear(&public_redirect);
        redirect.body_source.tag = bad;
        assert(!ovc_dispatch_public_redirect_from_plugin(&public_redirect,
                                                         &redirect));
        redirect.body_source.tag = OvStoragePlugin_RedirectBodySourceTag_Empty;
        redirect.scope.credential = bad;
        assert(!ovc_dispatch_public_redirect_from_plugin(&public_redirect,
                                                         &redirect));

        /* Connection: source tag, static layer, auth-state tag, the
         * awaiting-auth reason tag, and capabilities.version_list_order. */
        memset(&connection, 0, sizeof(connection));
        connection.id.id.ptr = id_text;
        connection.id.id.len = strlen(id_text);
        connection.backend_kind.ptr = kind_text;
        connection.backend_kind.len = strlen(kind_text);
        connection.display_name.ptr = name_text;
        connection.display_name.len = strlen(name_text);
        connection.source.tag = OvStoragePlugin_ConnectionSourceTag_Static;
        connection.source.static_.layer = OvStoragePlugin_ConfigLayer_Machine;
        connection.auth_state.tag =
            OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth;
        connection.auth_state.awaiting_auth.reason.tag =
            OvStoragePlugin_AuthReasonTag_BackendUnreachable;
        connection.capabilities.version_list_order.present = true;
        connection.capabilities.version_list_order.value =
            OvStoragePlugin_VersionListOrder_Unordered;
        converted_connection = ovc_dispatch_connection_from_plugin(&connection);
        assert(converted_connection != NULL);
        ovstorage_destroy_connection(converted_connection);
        connection.source.tag = bad;
        assert(ovc_dispatch_connection_from_plugin(&connection) == NULL);
        connection.source.tag = OvStoragePlugin_ConnectionSourceTag_Static;
        connection.source.static_.layer = bad;
        assert(ovc_dispatch_connection_from_plugin(&connection) == NULL);
        connection.source.static_.layer = OvStoragePlugin_ConfigLayer_User;
        connection.auth_state.awaiting_auth.reason.tag = bad;
        assert(ovc_dispatch_connection_from_plugin(&connection) == NULL);
        connection.auth_state.awaiting_auth.reason.tag =
            OvStoragePlugin_AuthReasonTag_NeverAuthenticated;
        connection.auth_state.tag = bad;
        assert(ovc_dispatch_connection_from_plugin(&connection) == NULL);
        connection.auth_state.tag =
            OvStoragePlugin_ConnectionAuthStateTag_Anonymous;
        connection.capabilities.version_list_order.value = bad;
        assert(ovc_dispatch_connection_from_plugin(&connection) == NULL);

        /* RootInfo: visibility, range read strategy, route source tag and
         * layer, alias source tag and layer, alias state tag, and
         * capabilities.version_list_order. */
        memset(&root, 0, sizeof(root));
        root.struct_size = sizeof(root);
        root.root.ptr = root_text;
        root.root.len = strlen(root_text);
        root.layer_kind.ptr = kind_text;
        root.layer_kind.len = strlen(kind_text);
        root.visibility = OvStoragePlugin_AddressVisibility_Suppressed;
        root.range_read_strategy =
            OvStoragePlugin_RangeReadStrategy_Unsupported;
        root.source.tag = OvStoragePlugin_RouteSourceTag_Alias;
        root.source.layer = OvStoragePlugin_ConfigLayer_Machine;
        root.source.alias_source.present = true;
        root.source.alias_source.value.tag =
            OvStoragePlugin_AliasSourceTag_BrokerDelivered;
        root.source.alias_source.value.layer =
            OvStoragePlugin_ConfigLayer_Machine;
        root.alias_state.present = true;
        root.alias_state.value.tag = OvStoragePlugin_AliasStateTag_ChainTooLong;
        root.capabilities.version_list_order.present = true;
        root.capabilities.version_list_order.value =
            OvStoragePlugin_VersionListOrder_Unordered;
        converted_root = ovc_dispatch_root_info_from_plugin(&root, NULL, NULL);
        assert(converted_root != NULL);
        ovstorage_destroy_root_info(converted_root);
        root.visibility = bad;
        assert(ovc_dispatch_root_info_from_plugin(&root, NULL, NULL) == NULL);
        root.visibility = OvStoragePlugin_AddressVisibility_Visible;
        root.range_read_strategy = bad;
        assert(ovc_dispatch_root_info_from_plugin(&root, NULL, NULL) == NULL);
        root.range_read_strategy = OvStoragePlugin_RangeReadStrategy_Native;
        root.source.tag = bad;
        assert(ovc_dispatch_root_info_from_plugin(&root, NULL, NULL) == NULL);
        /* `layer` carries meaning only for a Static source: under another
         * tag an unknown layer is ignored and reads as Programmatic; under
         * Static it rejects the root. */
        root.source.tag = OvStoragePlugin_RouteSourceTag_Alias;
        root.source.layer = bad;
        root.source.alias_source.value.layer = bad;
        converted_root = ovc_dispatch_root_info_from_plugin(&root, NULL, NULL);
        assert(converted_root != NULL);
        assert(converted_root->source_static_layer ==
               OVSTORAGE_CONFIG_LAYER_PROGRAMMATIC);
        assert(converted_root->source_alias_source_static_layer ==
               OVSTORAGE_CONFIG_LAYER_PROGRAMMATIC);
        ovstorage_destroy_root_info(converted_root);
        root.source.alias_source.value.layer =
            OvStoragePlugin_ConfigLayer_Programmatic;
        root.source.tag = OvStoragePlugin_RouteSourceTag_Static;
        assert(ovc_dispatch_root_info_from_plugin(&root, NULL, NULL) == NULL);
        root.source.tag = OvStoragePlugin_RouteSourceTag_Alias;
        root.source.layer = OvStoragePlugin_ConfigLayer_Programmatic;
        root.source.alias_source.value.tag = bad;
        assert(ovc_dispatch_root_info_from_plugin(&root, NULL, NULL) == NULL);
        root.source.alias_source.value.tag =
            OvStoragePlugin_AliasSourceTag_Static;
        root.source.alias_source.value.layer = bad;
        assert(ovc_dispatch_root_info_from_plugin(&root, NULL, NULL) == NULL);
        root.source.alias_source.value.layer =
            OvStoragePlugin_ConfigLayer_Programmatic;
        root.alias_state.value.tag = bad;
        assert(ovc_dispatch_root_info_from_plugin(&root, NULL, NULL) == NULL);
        root.alias_state.value.tag = OvStoragePlugin_AliasStateTag_Live;
        root.capabilities.version_list_order.value = bad;
        assert(ovc_dispatch_root_info_from_plugin(&root, NULL, NULL) == NULL);

        /* BackendChangeEvent: the event tag and an object event's kind. */
        memset(&change, 0, sizeof(change));
        change.tag = OvStoragePlugin_BackendChangeEventTag_Object;
        change.object.kind = OvStoragePlugin_ChangeKind_MetadataChanged;
        change.object.address.ptr = address;
        change.object.address.len = strlen(address);
        assert(ovc_dispatch_change_from_plugin(&public_change, &change));
        ovc_dispatch_public_change_clear(&public_change);
        change.object.kind = bad;
        assert(!ovc_dispatch_change_from_plugin(&public_change, &change));
        change.object.kind = OvStoragePlugin_ChangeKind_Created;
        change.tag = bad;
        assert(!ovc_dispatch_change_from_plugin(&public_change, &change));

    }

    /* ErrorCode: a code no variant carries reports Internal. ErrorCode
     * declares values past 7, so its unknown values start above them. */
    for (round = 0; round < sizeof(unknown_codes) / sizeof(unknown_codes[0]);
         ++round) {
        const uint32_t code = unknown_codes[round];

        assert(code > OvStoragePlugin_ErrorCode_ReadCapExceeded);
        assert(ovc_status_from_plugin_code((OvStoragePlugin_ErrorCode)code) ==
               OVSTORAGE_STATUS_INTERNAL);
        assert(strcmp(ovc_plugin_error_code_name(
                          (OvStoragePlugin_ErrorCode)code),
                      "Internal") == 0);
    }
    /* SecretValue.tag in a plugin's credentials bundle. */
    for (round = 0; round < sizeof(unknown) / sizeof(unknown[0]); ++round) {
        OvStoragePlugin_SecretBundleEntry entry;
        OvStoragePlugin_SecretBundle bundle;
        ovstorage_secret_bundle_t *converted;
        char field[] = "token";

        memset(&entry, 0, sizeof(entry));
        entry.field.ptr = field;
        entry.field.len = strlen(field);
        entry.value.tag = OvStoragePlugin_SecretValueTag_SystemIdentity;
        memset(&bundle, 0, sizeof(bundle));
        bundle.entries.ptr = &entry;
        bundle.entries.len = 1;
        converted = ovc_dispatch_secret_bundle_from_plugin(&bundle);
        assert(converted != NULL);
        ovstorage_destroy_secret_bundle(converted);
        entry.value.tag = unknown[round];
        assert(ovc_dispatch_secret_bundle_from_plugin(&bundle) == NULL);
    }

    /* A push watch's terminal step is validated before its error pointer is
     * touched: for an unknown step the pointer (here 1, which is no
     * allocation) is neither read nor freed. */
    for (round = 0; round < sizeof(unknown) / sizeof(unknown[0]); ++round) {
        ovstorage_error_t error = ovc_dispatch_watch_terminal_error(
            unknown[round], (OvStoragePlugin_Error *)(uintptr_t)1u);

        assert(error.code == OVSTORAGE_STATUS_INTERNAL);
        ovc_dispatch_error_done(&error);
    }
}

/*
 * Realm stamping at the plugin-to-public conversion: every entry takes the
 * publishing connection's realm and connection, an entry requesting another
 * realm is dropped, an absent request is stamped, and a connection with no
 * realm stamps "none" with no auth connection. Plugin-supplied fields cross
 * unchanged.
 */
static void ovc_dispatch_test_services_are_stamped_from_the_publisher(void)
{
    OvStoragePlugin_RootInfo source;
    OvStoragePlugin_ServiceEntry entries[3];
    OvStoragePlugin_KeyValuePair pair;
    ovstorage_root_info_t root;
    char kind_live[] = "nvidia.omniverse.live.v1alpha.LiveService";
    char kind_thumbs[] = "acme.thumbnails/v1";
    char kind_other[] = "acme.other.v1.Other";
    char endpoint[] = "grpcs://live.example:443";
    char transport[] = "grpc";
    char realm[] = "discovery:https://storage.example/";
    char other_realm[] = "oidc:https://idp.example/";
    char key[] = "region";
    char value[] = "us";
    char target[] = "svc";
    char connection[] = "c1";
    char kind[] = "services";

    memset(&source, 0, sizeof(source));
    memset(entries, 0, sizeof(entries));
    source.struct_size = sizeof(source);
    source.services.ptr = entries;
    source.services.len = 3;
    source.services_refreshed_at_unix_nanos = 42;
    pair.key.ptr = key;
    pair.key.len = strlen(key);
    pair.value.ptr = value;
    pair.value.len = strlen(value);
    entries[0].kind.ptr = kind_live;
    entries[0].kind.len = strlen(kind_live);
    entries[0].requested_realm.present = true;
    entries[0].requested_realm.value.ptr = realm;
    entries[0].requested_realm.value.len = strlen(realm);
    entries[0].metadata.ptr = &pair;
    entries[0].metadata.len = 1;
    entries[0].tls = OvStoragePlugin_TransportSecurity_Required;
    entries[0].source = OvStoragePlugin_ServiceSource_Declared;
    entries[1].kind.ptr = kind_other;
    entries[1].kind.len = strlen(kind_other);
    entries[1].requested_realm.present = true;
    entries[1].requested_realm.value.ptr = other_realm;
    entries[1].requested_realm.value.len = strlen(other_realm);
    entries[2].kind.ptr = kind_thumbs;
    entries[2].kind.len = strlen(kind_thumbs);
    for (size_t index = 0; index < 3; ++index) {
        entries[index].endpoint.ptr = endpoint;
        entries[index].endpoint.len = strlen(endpoint);
        entries[index].transport.ptr = transport;
        entries[index].transport.len = strlen(transport);
    }

    memset(&root, 0, sizeof(root));
    root.owning_target = target;
    root.connection_id = connection;
    root.layer_kind = kind;
    assert(ovc_dispatch_services_from_plugin(&root, &source, realm));
    assert(root.services_refreshed_at_unix_nanos == 42);
    assert(root.services_len == 2);
    assert(strcmp(root.services[0].kind, kind_live) == 0);
    assert(strcmp(root.services[0].endpoint, endpoint) == 0);
    assert(strcmp(root.services[0].transport, transport) == 0);
    assert(root.services[0].tls == OVSTORAGE_TRANSPORT_SECURITY_REQUIRED);
    assert(root.services[0].source == OVSTORAGE_SERVICE_SOURCE_DECLARED);
    assert(strcmp(root.services[0].auth_realm, realm) == 0);
    assert(strcmp(root.services[0].auth_owning_target, target) == 0);
    assert(strcmp(root.services[0].auth_connection_id, connection) == 0);
    assert(strcmp(root.services[0].provider, target) == 0);
    assert(root.services[0].metadata_len == 1);
    assert(strcmp(root.services[0].metadata[0].key, key) == 0);
    assert(strcmp(root.services[0].metadata[0].value, value) == 0);
    assert(strcmp(root.services[1].kind, kind_thumbs) == 0);
    assert(strcmp(root.services[1].auth_realm, realm) == 0);
    ovc_service_entries_destroy(root.services, root.services_len);

    /* No publishing realm: "none", no auth connection; a request for a real
     * realm is dropped. */
    memset(&root, 0, sizeof(root));
    root.connection_id = connection;
    root.layer_kind = kind;
    assert(ovc_dispatch_services_from_plugin(&root, &source, NULL));
    assert(root.services_len == 1);
    assert(strcmp(root.services[0].kind, kind_thumbs) == 0);
    assert(strcmp(root.services[0].auth_realm, "none") == 0);
    assert(root.services[0].auth_owning_target == NULL);
    assert(root.services[0].auth_connection_id == NULL);
    assert(strcmp(root.services[0].provider, kind) == 0);
    ovc_service_entries_destroy(root.services, root.services_len);

    /* Every entry dropped leaves an empty list, not an empty allocation. */
    source.services.len = 2;
    memset(&root, 0, sizeof(root));
    root.layer_kind = kind;
    assert(ovc_dispatch_services_from_plugin(&root, &source, other_realm));
    assert(root.services_len == 1);
    assert(strcmp(root.services[0].kind, kind_other) == 0);
    ovc_service_entries_destroy(root.services, root.services_len);
    source.services.len = 1;
    memset(&root, 0, sizeof(root));
    root.layer_kind = kind;
    assert(ovc_dispatch_services_from_plugin(&root, &source, other_realm));
    assert(root.services_len == 0 && root.services == NULL);
}

static void ovc_dispatch_test_connection_row(OvStoragePlugin_Connection *row,
                                             char *target,
                                             char *id,
                                             char *realm)
{
    memset(row, 0, sizeof(*row));
    row->id.id.ptr = id;
    row->id.id.len = strlen(id);
    if (target != NULL) {
        row->owning_target.present = true;
        row->owning_target.value.ptr = target;
        row->owning_target.value.len = strlen(target);
    }
    if (realm != NULL) {
        row->realm.present = true;
        row->realm.value.ptr = realm;
        row->realm.value.len = strlen(realm);
    }
}

/*
 * A listing that repeats a `(target, id)` pair keeps the last row, the realm
 * the Rust host's map keeps. The repeated pair is one connection, so a root
 * without an owner still finds it by id alone; two owners sharing an id stay
 * ambiguous, and so do two rows that share an id and name no owner.
 */
static void ovc_dispatch_test_repeated_connection_rows_keep_the_last(void)
{
    OvStoragePlugin_ConnectionSnapshot snapshot;
    OvStoragePlugin_Connection rows[8];
    ovc_dispatch_realms *realms;
    char svc[] = "svc";
    char other[] = "other";
    char c1[] = "c1";
    char c2[] = "c2";
    char c3[] = "c3";
    char first[] = "discovery:https://first.example/";
    char last[] = "discovery:https://last.example/";

    ovc_dispatch_test_connection_row(&rows[0], svc, c1, first);
    ovc_dispatch_test_connection_row(&rows[1], svc, c2, first);
    ovc_dispatch_test_connection_row(&rows[2], svc, c1, last);
    ovc_dispatch_test_connection_row(&rows[3], svc, c2, NULL);
    ovc_dispatch_test_connection_row(&rows[4], svc, c2, last);
    ovc_dispatch_test_connection_row(&rows[5], other, c1, first);
    ovc_dispatch_test_connection_row(&rows[6], NULL, c3, first);
    ovc_dispatch_test_connection_row(&rows[7], NULL, c3, last);
    memset(&snapshot, 0, sizeof(snapshot));
    snapshot.connections.ptr = rows;

    snapshot.connections.len = 5;
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, NULL);
    assert(realms != NULL && realms->len == 2);
    assert(strcmp(ovc_dispatch_realms_find(realms, svc, c1), last) == 0);
    assert(strcmp(ovc_dispatch_realms_find(realms, NULL, c1), last) == 0);
    assert(strcmp(ovc_dispatch_realms_find(realms, NULL, c2), last) == 0);
    assert(ovc_dispatch_realms_find(realms, other, c1) == NULL);
    ovc_dispatch_realms_destroy(realms);

    /* The last row of a pair may name no realm, which stamps "none". */
    snapshot.connections.len = 4;
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, NULL);
    assert(realms != NULL && realms->len == 2);
    assert(ovc_dispatch_realms_find(realms, NULL, c2) == NULL);
    ovc_dispatch_realms_destroy(realms);

    /* A second owner of the id makes the id-only match ambiguous. */
    snapshot.connections.len = 6;
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, NULL);
    assert(realms != NULL && realms->len == 3);
    assert(ovc_dispatch_realms_find(realms, NULL, c1) == NULL);
    assert(strcmp(ovc_dispatch_realms_find(realms, svc, c1), last) == 0);
    assert(strcmp(ovc_dispatch_realms_find(realms, other, c1), first) == 0);
    ovc_dispatch_realms_destroy(realms);

    /* Two rows with one id and no owner, from a publisher with no sole
     * target to give them: they may be two connections, so both stay and
     * the id alone names neither. One such row alone is found by its id. */
    snapshot.connections.len = 8;
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, NULL);
    assert(realms != NULL && realms->len == 5);
    assert(ovc_dispatch_realms_find(realms, NULL, c3) == NULL);
    assert(ovc_dispatch_realms_row(realms, NULL, c3) == NULL);
    ovc_dispatch_realms_destroy(realms);
    snapshot.connections.len = 7;
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, NULL);
    assert(realms != NULL && realms->len == 4);
    assert(strcmp(ovc_dispatch_realms_find(realms, NULL, c3), first) == 0);
    ovc_dispatch_realms_destroy(realms);
}

/* How many targets the fixture publisher below reports owning. */
typedef struct ovc_dispatch_test_publisher {
    size_t owned;
} ovc_dispatch_test_publisher;

static void ovc_dispatch_test_publisher_owned_targets(
    void *opaque,
    OvStoragePlugin_List_Str *out)
{
    static const char *const names[] = {"inner", "sibling"};
    const ovc_dispatch_test_publisher *publisher = opaque;
    size_t index;

    memset(out, 0, sizeof(*out));
    if (publisher->owned == 0) {
        return;
    }
    out->ptr = (OvStoragePlugin_Str *)ovc_abi_alloc(publisher->owned *
                                                    sizeof(*out->ptr));
    assert(out->ptr != NULL);
    out->len = publisher->owned;
    for (index = 0; index < publisher->owned; ++index) {
        memset(&out->ptr[index], 0, sizeof(out->ptr[index]));
        assert(ovc_dispatch_abi_cstring_copy(&out->ptr[index], names[index]));
    }
}

/*
 * A root that names its connection but not the Layer owning it takes the
 * publishing Layer's sole owned target, as on the Rust host, and a listed
 * connection that names no owner takes the same one. Its services are then
 * matched to the owner's connection, where the id alone is ambiguous between
 * two owners. A Layer that owns no target or several attributes neither, so
 * the root still matches its connection by id alone.
 */
static void ovc_dispatch_test_missing_root_owner_is_filled_from_the_publisher(void)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    ovc_dispatch_test_publisher state = {1};
    OvStoragePlugin_LayerHandle publisher;
    OvStoragePlugin_ConnectionSnapshot snapshot;
    OvStoragePlugin_Connection rows[2];
    OvStoragePlugin_ServiceEntry entry;
    OvStoragePlugin_RootInfo source;
    ovstorage_root_info_t *converted;
    ovc_dispatch_realms *realms;
    char root_text[] = "test://svc/";
    char kind_text[] = "svc-kind";
    char connection[] = "c1";
    char inner[] = "inner";
    char sibling[] = "sibling";
    char own[] = "own";
    char realm[] = "discovery:https://storage.example/";
    char other_realm[] = "discovery:https://elsewhere.example/";
    char service_kind[] = "acme.thumbs.v1.Thumbs";
    char endpoint[] = "grpcs://live.example:443";
    char transport[] = "grpc";

    vtable.owned_targets = ovc_dispatch_test_publisher_owned_targets;
    publisher.vtable = &vtable;
    publisher.state = &state;
    ovc_dispatch_test_connection_row(&rows[0], inner, connection, realm);
    ovc_dispatch_test_connection_row(&rows[1], sibling, connection, other_realm);
    memset(&snapshot, 0, sizeof(snapshot));
    snapshot.connections.ptr = rows;
    snapshot.connections.len = 2;
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, NULL);
    assert(realms != NULL && realms->len == 2);

    memset(&entry, 0, sizeof(entry));
    entry.kind.ptr = service_kind;
    entry.kind.len = strlen(service_kind);
    entry.endpoint.ptr = endpoint;
    entry.endpoint.len = strlen(endpoint);
    entry.transport.ptr = transport;
    entry.transport.len = strlen(transport);
    memset(&source, 0, sizeof(source));
    source.struct_size = sizeof(source);
    source.root.ptr = root_text;
    source.root.len = strlen(root_text);
    source.layer_kind.ptr = kind_text;
    source.layer_kind.len = strlen(kind_text);
    source.connection_id.present = true;
    source.connection_id.value.id.ptr = connection;
    source.connection_id.value.id.len = strlen(connection);
    source.services.ptr = &entry;
    source.services.len = 1;

    /* One owned target: that target, and its connection's realm. */
    converted = ovc_dispatch_root_info_from_plugin(&source, realms, &publisher);
    assert(converted != NULL);
    assert(strcmp(converted->owning_target, inner) == 0);
    assert(converted->services_len == 1);
    assert(strcmp(converted->services[0].auth_realm, realm) == 0);
    assert(strcmp(converted->services[0].auth_owning_target, inner) == 0);
    assert(strcmp(converted->services[0].provider, inner) == 0);
    ovstorage_destroy_root_info(converted);

    /* Without the publisher the id alone names two connections. */
    converted = ovc_dispatch_root_info_from_plugin(&source, realms, NULL);
    assert(converted != NULL);
    assert(converted->owning_target == NULL);
    assert(strcmp(converted->services[0].auth_realm, "none") == 0);
    ovstorage_destroy_root_info(converted);

    /* No single owned target: the root stays unattributed. */
    for (state.owned = 0; state.owned <= 2; state.owned += 2) {
        converted =
            ovc_dispatch_root_info_from_plugin(&source, realms, &publisher);
        assert(converted != NULL);
        assert(converted->owning_target == NULL);
        assert(strcmp(converted->services[0].auth_realm, "none") == 0);
        ovstorage_destroy_root_info(converted);
    }
    ovc_dispatch_realms_destroy(realms);

    /* A connection row without an owner meets its root under the sole
     * target, beside a same-id connection another target owns. */
    ovc_dispatch_test_connection_row(&rows[0], NULL, connection, realm);
    state.owned = 1;
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, &publisher);
    assert(realms != NULL && realms->len == 2);
    converted = ovc_dispatch_root_info_from_plugin(&source, realms, &publisher);
    assert(converted != NULL);
    assert(strcmp(converted->owning_target, inner) == 0);
    assert(strcmp(converted->services[0].auth_realm, realm) == 0);
    assert(strcmp(converted->services[0].auth_owning_target, inner) == 0);
    ovstorage_destroy_root_info(converted);
    ovc_dispatch_realms_destroy(realms);

    /* A listing leaves the root as the plugin wrote it, on this host as on
     * the Rust one; its one connection with the id is the root's by id
     * alone, under the target the row took. */
    {
        OvStoragePlugin_RootInfoSnapshot roots;
        ovstorage_root_info_list_t *list;

        snapshot.connections.len = 1;
        realms = ovc_dispatch_realms_from_snapshot(&snapshot, &publisher);
        assert(realms != NULL && realms->len == 1);
        assert(strcmp(realms->rows[0].target, inner) == 0);
        memset(&roots, 0, sizeof(roots));
        roots.roots.ptr = &source;
        roots.roots.len = 1;
        list = ovc_dispatch_root_list_from_plugin(&roots, realms);
        assert(list != NULL && list->len == 1);
        assert(list->items[0].owning_target == NULL);
        assert(strcmp(list->items[0].services[0].auth_realm, realm) == 0);
        assert(list->items[0].services[0].auth_owning_target == NULL);
        assert(strcmp(list->items[0].services[0].provider, kind_text) == 0);
        ovstorage_destroy_root_info_list(list);
        ovc_dispatch_realms_destroy(realms);
        snapshot.connections.len = 2;
    }

    /* Under a Layer with several targets neither is attributed, and the one
     * connection with the id is the root's by id alone. */
    snapshot.connections.len = 1;
    state.owned = 2;
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, &publisher);
    assert(realms != NULL && realms->len == 1);
    assert(realms->rows[0].target == NULL);
    converted = ovc_dispatch_root_info_from_plugin(&source, realms, &publisher);
    assert(converted != NULL);
    assert(converted->owning_target == NULL);
    assert(strcmp(converted->services[0].auth_realm, realm) == 0);
    assert(converted->services[0].auth_owning_target == NULL);
    ovstorage_destroy_root_info(converted);
    ovc_dispatch_realms_destroy(realms);
    snapshot.connections.len = 2;
    ovc_dispatch_test_connection_row(&rows[0], inner, connection, realm);
    realms = ovc_dispatch_realms_from_snapshot(&snapshot, NULL);
    assert(realms != NULL && realms->len == 2);
    state.owned = 1;

    /* An owner the plugin reported is kept. */
    source.owning_target.present = true;
    source.owning_target.value.ptr = own;
    source.owning_target.value.len = strlen(own);
    converted = ovc_dispatch_root_info_from_plugin(&source, realms, &publisher);
    assert(converted != NULL);
    assert(strcmp(converted->owning_target, own) == 0);
    ovstorage_destroy_root_info(converted);

    /* A root no connection published has no owner to fill. */
    memset(&source.owning_target, 0, sizeof(source.owning_target));
    memset(&source.connection_id, 0, sizeof(source.connection_id));
    converted = ovc_dispatch_root_info_from_plugin(&source, realms, &publisher);
    assert(converted != NULL);
    assert(converted->owning_target == NULL);
    ovstorage_destroy_root_info(converted);
    ovc_dispatch_realms_destroy(realms);
}

/*
 * `tls` and `source` are raw discriminants a plugin may fill with anything.
 * An entry carrying one the runtime does not know (the unassigned source 1,
 * or 7 in either field) is dropped; the other entries are kept.
 */
static void ovc_dispatch_test_services_with_unknown_discriminants_are_dropped(void)
{
    static const uint32_t bad_tls[] = {OvStoragePlugin_TransportSecurity_Default,
                                       OvStoragePlugin_TransportSecurity_Default,
                                       7};
    static const uint32_t bad_source[] = {1, 7,
                                          OvStoragePlugin_ServiceSource_Discovered};
    char kept[] = "acme.kept.v1.Kept";
    char bad[] = "acme.bad.v1.Bad";
    char endpoint[] = "grpcs://svc.example:443";
    char transport[] = "grpc";
    char kind[] = "services";
    size_t round;

    for (round = 0; round < 3; ++round) {
        OvStoragePlugin_RootInfo source;
        OvStoragePlugin_ServiceEntry entries[2];
        ovstorage_root_info_t root;
        size_t index;

        memset(&source, 0, sizeof(source));
        memset(entries, 0, sizeof(entries));
        source.struct_size = sizeof(source);
        source.services.ptr = entries;
        source.services.len = 2;
        for (index = 0; index < 2; ++index) {
            entries[index].kind.ptr = index == 0 ? kept : bad;
            entries[index].kind.len = strlen(entries[index].kind.ptr);
            entries[index].endpoint.ptr = endpoint;
            entries[index].endpoint.len = strlen(endpoint);
            entries[index].transport.ptr = transport;
            entries[index].transport.len = strlen(transport);
        }
        entries[1].tls = bad_tls[round];
        entries[1].source = bad_source[round];
        memset(&root, 0, sizeof(root));
        root.layer_kind = kind;
        assert(ovc_dispatch_services_from_plugin(&root, &source, NULL));
        assert(root.services_len == 1);
        assert(strcmp(root.services[0].kind, kept) == 0);
        ovc_service_entries_destroy(root.services, root.services_len);
    }
}

/*
 * The client contract says `ovstorage_root_info_t.owning_target` is NULL when the
 * Layer reports none, and an UNSET payload is not an attribution: a plugin that
 * sets `present` and leaves the `Str` alone — the shape a calloc'd struct
 * already has — must reach the caller as NULL, not as a non-NULL empty string
 * that reads as attributed and routes a connection op nowhere. A target the
 * plugin deliberately encoded as empty is a different statement and is kept.
 *
 * All three shapes are asserted, because a guard that rejected too much would
 * silence an attribution the plugin actually made, and the caller would be back
 * to deriving the owner from the address. The middle case — non-NULL pointer,
 * zero length — is what separates discriminating on the encoding from testing
 * the decoded length.
 */
static void ovc_dispatch_test_empty_owning_target_is_not_an_attribution(void)
{
    OvStoragePlugin_RootInfo source;
    ovstorage_root_info_t *converted;
    char root_text[] = "file:///data/root/";
    char kind_text[] = "file";
    char target_text[] = "files";

    memset(&source, 0, sizeof(source));
    source.struct_size = sizeof(source);
    source.root.ptr = root_text;
    source.root.len = strlen(root_text);
    source.layer_kind.ptr = kind_text;
    source.layer_kind.len = strlen(kind_text);

    /* Present with a zeroed `Str`: the calloc shape. */
    source.owning_target.present = true;
    source.owning_target.value.ptr = NULL;
    source.owning_target.value.len = 0;
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(converted->owning_target == NULL);
    ovstorage_destroy_root_info(converted);

    /* Present with a non-NULL pointer and a zero length: a producer that
     * encoded the empty target deliberately. That is a different statement
     * from the calloc shape above and it must survive as an empty string,
     * because an empty layer instance name is legal and routes. This is the
     * half a `len > 0` test cannot express. */
    source.owning_target.value.ptr = target_text;
    source.owning_target.value.len = 0;
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(converted->owning_target != NULL);
    assert(converted->owning_target[0] == '\0');
    ovstorage_destroy_root_info(converted);

    /* A real target still crosses verbatim. */
    source.owning_target.value.ptr = target_text;
    source.owning_target.value.len = strlen(target_text);
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(converted->owning_target != NULL);
    assert(strcmp(converted->owning_target, target_text) == 0);
    ovstorage_destroy_root_info(converted);

    /* And an absent `Optional` is unchanged: still NULL. */
    memset(&source.owning_target, 0, sizeof(source.owning_target));
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(converted->owning_target == NULL);
    ovstorage_destroy_root_info(converted);
}

/*
 * `RootInfo.flags` is the plugin-side word, and `reads_in_place` the one
 * public bool it decodes to. The word is the ABI's extensible tail slot, so
 * these shapes matter: the bit clear, the bit set, and a word carrying a bit
 * this host has no field for — alone, and beside the known one. An unknown
 * bit must not turn a root into an in-place reader: it names a property this
 * build cannot act on, and guessing at it would let a cache drop content it
 * should have held. The unknown bit here is the high one, so the decode
 * cannot be exercised through a signed or 32-bit literal either.
 */
static void ovc_dispatch_test_root_info_flags_decode_to_one_bool(void)
{
    OvStoragePlugin_RootInfo source;
    ovstorage_root_info_t *converted;
    char root_text[] = "file:///data/root/";
    char kind_text[] = "file";

    memset(&source, 0, sizeof(source));
    source.struct_size = sizeof(source);
    source.root.ptr = root_text;
    source.root.len = strlen(root_text);
    source.layer_kind.ptr = kind_text;
    source.layer_kind.len = strlen(kind_text);

    /* Zeroed tail: a producer older than the word, and a producer that made no
     * claim. Both read as "does not read in place". */
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(!converted->reads_in_place);
    ovstorage_destroy_root_info(converted);

    source.flags = OvStoragePlugin_RootInfo_READS_IN_PLACE;
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(converted->reads_in_place);
    ovstorage_destroy_root_info(converted);

    /* A bit this host does not know, set alongside and alone: the known bit
     * still crosses, the unknown one changes nothing. */
    source.flags =
        OvStoragePlugin_RootInfo_READS_IN_PLACE | ((uint64_t)1 << 63);
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(converted->reads_in_place);
    ovstorage_destroy_root_info(converted);

    source.flags = (uint64_t)1 << 63;
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(!converted->reads_in_place);
    ovstorage_destroy_root_info(converted);
}

/* A root's case rule reaches the application as its provider reported it. */
static void ovc_dispatch_test_root_info_case_rule_crosses(void)
{
    OvStoragePlugin_RootInfo source;
    ovstorage_root_info_t *converted;
    char root_text[] = "file:///data/root/";
    char kind_text[] = "file";

    memset(&source, 0, sizeof(source));
    source.struct_size = sizeof(source);
    source.root.ptr = root_text;
    source.root.len = strlen(root_text);
    source.layer_kind.ptr = kind_text;
    source.layer_kind.len = strlen(kind_text);

    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(!converted->case_insensitive);
    ovstorage_destroy_root_info(converted);

    source.case_insensitive = true;
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    assert(converted->case_insensitive);
    ovstorage_destroy_root_info(converted);
}

/*
 * `ovstorage_root_info_t` carries eight optional strings and the header documents
 * every one of them "NULL when absent", so the rule is a property of the
 * conversion rather than of any field. These two helpers name the whole set on
 * both sides of it: every field is driven with the same payload shape and every
 * field is asserted, so each shape below is one assertion over the whole set
 * rather than eight per-field cases, and the membership of the set is written
 * down in one place.
 */
#define OVC_DISPATCH_TEST_ROOT_OPTIONAL_COUNT 8

static void ovc_dispatch_test_root_optionals_set(
    OvStoragePlugin_RootInfo *source,
    bool present,
    char *bytes,
    size_t length)
{
    source->display_name.present = present;
    source->display_name.value.ptr = bytes;
    source->display_name.value.len = length;
    source->connection_id.present = present;
    source->connection_id.value.id.ptr = bytes;
    source->connection_id.value.id.len = length;
    source->owning_target.present = present;
    source->owning_target.value.ptr = bytes;
    source->owning_target.value.len = length;
    source->source.connection_id.present = present;
    source->source.connection_id.value.id.ptr = bytes;
    source->source.connection_id.value.id.len = length;
    source->source.broker_principal.present = present;
    source->source.broker_principal.value.ptr = bytes;
    source->source.broker_principal.value.len = length;
    source->source.alias_to.present = present;
    source->source.alias_to.value.ptr = bytes;
    source->source.alias_to.value.len = length;
    /* The two payloads that carry an optional string inside another
     * `Optional` stay present throughout: the inner `present` is what this
     * test varies. */
    source->source.alias_source.present = true;
    source->source.alias_source.value.broker_principal.present = present;
    source->source.alias_source.value.broker_principal.value.ptr = bytes;
    source->source.alias_source.value.broker_principal.value.len = length;
    source->alias_state.present = true;
    source->alias_state.value.reason.present = present;
    source->alias_state.value.reason.value.ptr = bytes;
    source->alias_state.value.reason.value.len = length;
}

static void ovc_dispatch_test_root_optionals_collect(
    const ovstorage_root_info_t *converted,
    const char *out[OVC_DISPATCH_TEST_ROOT_OPTIONAL_COUNT])
{
    out[0] = converted->display_name;
    out[1] = converted->connection_id;
    out[2] = converted->owning_target;
    out[3] = converted->source_connection_id;
    out[4] = converted->source_broker_principal;
    out[5] = converted->source_alias_to;
    out[6] = converted->source_alias_source_broker_principal;
    out[7] = converted->alias_state_chain_too_long_reason;
}

/*
 * The client contract is that an optional string is NULL when the producer said
 * nothing, and a producer says nothing from C by setting `present` over a slice
 * it never wrote — which is what `calloc` already left there. Copying that shape
 * hands the client a non-NULL empty string, and the client has no way back from
 * it to "absent"; on `connection_id` it is worse still, because the flag beside
 * it answers "is there an id at all", and a positively-flagged empty identifier
 * is one a client will go on to use.
 *
 * The encoded-empty shape is asserted in the same sweep because it is the half
 * that makes this a discrimination rather than a length test: a producer that
 * deliberately encoded an empty string said something, and the Rust `str_to_ffi`
 * emits exactly that shape (a sentinel allocation, `len == 0`) for every empty
 * string that crosses, so it is reachable by construction rather than
 * hypothetical.
 */
static void ovc_dispatch_test_unset_optional_strings_reach_the_client_as_null(
    void)
{
    OvStoragePlugin_RootInfo source;
    ovstorage_root_info_t *converted;
    const char *values[OVC_DISPATCH_TEST_ROOT_OPTIONAL_COUNT];
    char root_text[] = "file:///data/root/";
    char kind_text[] = "file";
    char value_text[] = "supplied";
    size_t index;

    memset(&source, 0, sizeof(source));
    source.struct_size = sizeof(source);
    source.root.ptr = root_text;
    source.root.len = strlen(root_text);
    source.layer_kind.ptr = kind_text;
    source.layer_kind.len = strlen(kind_text);

    /* Present over a zeroed slice: the producer never wrote the field. */
    ovc_dispatch_test_root_optionals_set(&source, true, NULL, 0);
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    ovc_dispatch_test_root_optionals_collect(converted, values);
    for (index = 0; index < OVC_DISPATCH_TEST_ROOT_OPTIONAL_COUNT; ++index) {
        assert(values[index] == NULL);
    }
    assert(!converted->has_connection_id);
    ovstorage_destroy_root_info(converted);

    /* Present over a real allocation of zero length: an empty string the
     * producer encoded on purpose, which survives as an empty string. */
    ovc_dispatch_test_root_optionals_set(&source, true, value_text, 0);
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    ovc_dispatch_test_root_optionals_collect(converted, values);
    for (index = 0; index < OVC_DISPATCH_TEST_ROOT_OPTIONAL_COUNT; ++index) {
        assert(values[index] != NULL);
        assert(values[index][0] == '\0');
    }
    assert(converted->has_connection_id);
    ovstorage_destroy_root_info(converted);

    /* A supplied value still crosses verbatim. */
    ovc_dispatch_test_root_optionals_set(&source,
                                         true,
                                         value_text,
                                         strlen(value_text));
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    ovc_dispatch_test_root_optionals_collect(converted, values);
    for (index = 0; index < OVC_DISPATCH_TEST_ROOT_OPTIONAL_COUNT; ++index) {
        assert(values[index] != NULL);
        assert(strcmp(values[index], value_text) == 0);
    }
    assert(converted->has_connection_id);
    ovstorage_destroy_root_info(converted);

    /* And an absent `Optional` reaches the client as NULL. */
    ovc_dispatch_test_root_optionals_set(&source, false, value_text, 0);
    converted = ovc_dispatch_root_info_from_plugin(&source, NULL, NULL);
    assert(converted != NULL);
    ovc_dispatch_test_root_optionals_collect(converted, values);
    for (index = 0; index < OVC_DISPATCH_TEST_ROOT_OPTIONAL_COUNT; ++index) {
        assert(values[index] == NULL);
    }
    assert(!converted->has_connection_id);
    ovstorage_destroy_root_info(converted);
}

/*
 * The nine optional strings that reach the client through an operation
 * result rather than through root info: two page tokens, four object-info
 * strings (etag, version, modified_by, versioned_address), one access
 * reason, and two change-event strings. Each is documented "NULL when
 * absent", so the rule is a property of the conversion and the set is named
 * once here on both sides of it; the test comment below says why the page
 * tokens lead.
 */
#define OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT 7

typedef struct ovc_dispatch_test_payload_sources {
    OvStoragePlugin_ObjectInfo object;
    OvStoragePlugin_AccessDecision access;
    OvStoragePlugin_BackendChangeEvent change;
} ovc_dispatch_test_payload_sources;

typedef struct ovc_dispatch_test_payload_converted {
    ovstorage_info_t *info;
    ovstorage_access_decision_t access;
    ovstorage_backend_change_event_t change;
} ovc_dispatch_test_payload_converted;

/* Only what a converter refuses to proceed without; zero already satisfies
 * the rest: an object kind of File, a change kind of Created, and a change
 * time of zero. */
static void ovc_dispatch_test_payload_sources_init(
    ovc_dispatch_test_payload_sources *sources,
    char *address_text)
{
    memset(sources, 0, sizeof(*sources));
    sources->object.address.ptr = address_text;
    sources->object.address.len = strlen(address_text);
    sources->change.tag = OvStoragePlugin_BackendChangeEventTag_Object;
    sources->change.object.address.ptr = address_text;
    sources->change.object.address.len = strlen(address_text);
}

/* The source side of the set, in the same index order the collect helper
 * uses on the client side. */
static void ovc_dispatch_test_payload_strings_fields(
    ovc_dispatch_test_payload_sources *sources,
    OvStoragePlugin_Optional_Str *fields[OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT])
{
    fields[0] = &sources->object.etag;
    fields[1] = &sources->object.version;
    fields[2] = &sources->object.modified_by;
    fields[3] = &sources->object.versioned_address;
    fields[4] = &sources->access.reason;
    fields[5] = &sources->change.object.etag;
    fields[6] = &sources->change.object.version;
}

static void ovc_dispatch_test_payload_strings_set(
    ovc_dispatch_test_payload_sources *sources,
    bool present,
    char *bytes,
    size_t length)
{
    OvStoragePlugin_Optional_Str
        *fields[OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT];
    size_t index;

    ovc_dispatch_test_payload_strings_fields(sources, fields);
    for (index = 0; index < OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT; ++index) {
        fields[index]->present = present;
        fields[index]->value.ptr = bytes;
        fields[index]->value.len = length;
    }
}

/* Every converter must succeed before any string is examined, so a wrong
 * precondition fails here, on the converter, rather than in the sweep. */
static void ovc_dispatch_test_payload_convert(
    ovc_dispatch_test_payload_converted *out,
    const ovc_dispatch_test_payload_sources *sources)
{
    memset(out, 0, sizeof(*out));
    out->info = ovc_dispatch_info_from_object(&sources->object);
    assert(out->info != NULL);
    assert(ovc_dispatch_access_from_plugin(&out->access, &sources->access));
    assert(ovc_dispatch_change_from_plugin(&out->change, &sources->change));
}

static void ovc_dispatch_test_payload_strings_collect(
    const ovc_dispatch_test_payload_converted *converted,
    const char *out[OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT])
{
    out[0] = converted->info->etag;
    out[1] = converted->info->version;
    out[2] = converted->info->modified_by;
    out[3] = converted->info->versioned_address;
    out[4] = converted->access.reason;
    out[5] = converted->change.etag;
    out[6] = converted->change.version;
}

/* The two by-value outputs are cleared in place and clearing zeroes their
 * pointers, so collection has to come before this. */
static void ovc_dispatch_test_payload_converted_destroy(
    ovc_dispatch_test_payload_converted *converted)
{
    ovstorage_destroy_info(converted->info);
    ovstorage_clear_access_decision(&converted->access);
    ovc_dispatch_public_change_clear(&converted->change);
    memset(converted, 0, sizeof(*converted));
}

/*
 * Every optional string a converter copies to the client is swept together:
 * a producer that sets `present` over a slice it never wrote — the shape a
 * calloc'd struct already holds — must reach the client as NULL, not as ""
 * standing in for a value it never stated.
 *
 * The encoded-empty shape is asserted in the same sweep because it is what
 * makes this a discrimination rather than a length test: the Rust
 * `str_to_ffi` and the C file backend both emit a sentinel allocation with
 * `len == 0` for every empty string that crosses, so a rule keyed on the
 * length alone would turn a statement the producer made into silence.
 */
static void ovc_dispatch_test_unset_payload_strings_reach_the_client_as_null(
    void)
{
    ovc_dispatch_test_payload_sources sources;
    ovc_dispatch_test_payload_converted converted;
    OvStoragePlugin_Optional_Str
        *fields[OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT];
    const char *values[OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT];
    char address_text[] = "file:///data/root/object.bin";
    char value_text[] = "supplied";
    char supplied_text[OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT][11] = {
        "supplied-0", "supplied-1", "supplied-2", "supplied-3",
        "supplied-4", "supplied-5", "supplied-6",
    };
    size_t index;

    ovc_dispatch_test_payload_sources_init(&sources, address_text);

    /* Present over a zeroed slice: the producer never wrote the field. */
    ovc_dispatch_test_payload_strings_set(&sources, true, NULL, 0);
    ovc_dispatch_test_payload_convert(&converted, &sources);
    ovc_dispatch_test_payload_strings_collect(&converted, values);
    for (index = 0; index < OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT; ++index) {
        assert(values[index] == NULL);
    }
    ovc_dispatch_test_payload_converted_destroy(&converted);

    /* Present over a real allocation of zero length: an empty string the
     * producer encoded on purpose, which survives as an empty string. */
    ovc_dispatch_test_payload_strings_set(&sources, true, value_text, 0);
    ovc_dispatch_test_payload_convert(&converted, &sources);
    ovc_dispatch_test_payload_strings_collect(&converted, values);
    for (index = 0; index < OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT; ++index) {
        assert(values[index] != NULL);
        assert(values[index][0] == '\0');
    }
    ovc_dispatch_test_payload_converted_destroy(&converted);

    /* Distinct supplied values cross verbatim and land at their own index,
     * so a converter that copies one source into another's field fails. */
    ovc_dispatch_test_payload_strings_fields(&sources, fields);
    for (index = 0; index < OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT; ++index) {
        fields[index]->present = true;
        fields[index]->value.ptr = supplied_text[index];
        fields[index]->value.len = strlen(supplied_text[index]);
    }
    ovc_dispatch_test_payload_convert(&converted, &sources);
    ovc_dispatch_test_payload_strings_collect(&converted, values);
    for (index = 0; index < OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT; ++index) {
        assert(values[index] != NULL);
        assert(strcmp(values[index], supplied_text[index]) == 0);
    }
    ovc_dispatch_test_payload_converted_destroy(&converted);

    /* And an absent `Optional` reaches the client as NULL. */
    ovc_dispatch_test_payload_strings_set(&sources, false, value_text, 0);
    ovc_dispatch_test_payload_convert(&converted, &sources);
    ovc_dispatch_test_payload_strings_collect(&converted, values);
    for (index = 0; index < OVC_DISPATCH_TEST_PAYLOAD_STRING_COUNT; ++index) {
        assert(values[index] == NULL);
    }
    ovc_dispatch_test_payload_converted_destroy(&converted);
}

/*
 * `create_directory` and `update_metadata` complete through a backend-item
 * conversion rather than an object-info one, and the two structs carry the
 * same eleven metadata fields. Every field the plugin reports must reach the
 * client, so the three the delegate converts from its own struct —
 * checksums, effective permissions, modified_by — are driven with values
 * the file backend never emits and asserted on the public `Info`.
 */
static void ovc_dispatch_test_backend_item_carries_every_reported_field(void)
{
    OvStoragePlugin_BackendItemInfo source;
    OvStoragePlugin_ChecksumEntry checksum;
    ovstorage_info_t *info;
    char address_text[] = "file:///data/root/dir/";
    char algorithm_text[] = "sha256";
    char modified_by_text[] = "alice";
    uint8_t digest[] = {0xab, 0xcd, 0xef};

    memset(&source, 0, sizeof(source));
    memset(&checksum, 0, sizeof(checksum));
    checksum.algorithm.token.ptr = algorithm_text;
    checksum.algorithm.token.len = strlen(algorithm_text);
    checksum.bytes.ptr = digest;
    checksum.bytes.len = sizeof(digest);
    source.kind = OvStoragePlugin_ObjectKindV1_Directory;
    source.checksums.ptr = &checksum;
    source.checksums.len = 1;
    source.effective_permissions.present = true;
    source.effective_permissions.value.bits =
        OVC_DISPATCH_PERMISSION_READ | OVC_DISPATCH_PERMISSION_UPDATE_METADATA;
    source.modified_by.present = true;
    source.modified_by.value.ptr = modified_by_text;
    source.modified_by.value.len = strlen(modified_by_text);

    info = ovc_dispatch_info_from_backend_item(&source, address_text);
    assert(info != NULL);
    assert(strcmp(info->address, address_text) == 0);
    assert(info->kind == OVSTORAGE_OBJECT_KIND_DIRECTORY);
    assert(info->checksums_len == 1);
    assert(info->checksums != NULL);
    assert(strcmp(info->checksums[0].algorithm, algorithm_text) == 0);
    assert(info->checksums[0].bytes_len == sizeof(digest));
    assert(memcmp(info->checksums[0].bytes, digest, sizeof(digest)) == 0);
    assert(info->has_effective_permissions);
    assert(info->effective_permissions.read);
    assert(!info->effective_permissions.write);
    assert(!info->effective_permissions.delete_);
    assert(info->effective_permissions.update_metadata);
    assert(info->modified_by != NULL);
    assert(strcmp(info->modified_by, modified_by_text) == 0);
    ovstorage_destroy_info(info);

    /* And a plugin that reports none of the three still converts, with each
     * documented "the backend did not report one" value in place. */
    memset(&source, 0, sizeof(source));
    info = ovc_dispatch_info_from_backend_item(&source, address_text);
    assert(info != NULL);
    assert(info->checksums_len == 0);
    assert(!info->has_effective_permissions);
    assert(info->modified_by == NULL);
    ovstorage_destroy_info(info);
}

/*
 * `ovstorage_connection_t::owning_target` follows the root-info field's rule:
 * an absent `Optional` and a present-but-unwritten payload both reach the
 * client as NULL, an empty name the plugin encoded on purpose survives as
 * "", and a real name crosses verbatim. The fixture carries only the three
 * strings the converter refuses to proceed without.
 */
static void ovc_dispatch_test_connection_owning_target_crosses_by_shape(void)
{
    OvStoragePlugin_Connection source;
    ovstorage_connection_t *converted;
    char id_text[] = "conn-1";
    char kind_text[] = "file";
    char name_text[] = "Files";
    char target_text[] = "files";

    memset(&source, 0, sizeof(source));
    source.id.id.ptr = id_text;
    source.id.id.len = strlen(id_text);
    source.backend_kind.ptr = kind_text;
    source.backend_kind.len = strlen(kind_text);
    source.display_name.ptr = name_text;
    source.display_name.len = strlen(name_text);

    /* An absent `Optional` is NULL. */
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->owning_target == NULL);
    ovstorage_destroy_connection(converted);

    /* Present over a zeroed `Str`: the calloc shape, still NULL. */
    source.owning_target.present = true;
    source.owning_target.value.ptr = NULL;
    source.owning_target.value.len = 0;
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->owning_target == NULL);
    ovstorage_destroy_connection(converted);

    /* Present over a real allocation of zero length: a deliberately empty
     * name, kept because an empty layer instance name routes. */
    source.owning_target.value.ptr = target_text;
    source.owning_target.value.len = 0;
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->owning_target != NULL);
    assert(converted->owning_target[0] == '\0');
    ovstorage_destroy_connection(converted);

    /* A real name crosses verbatim. */
    source.owning_target.value.len = strlen(target_text);
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->owning_target != NULL);
    assert(strcmp(converted->owning_target, target_text) == 0);
    ovstorage_destroy_connection(converted);
}

/* Stored attributes retain absence, empty strings, and explicit false. */
static void ovc_dispatch_test_connection_access_mode_and_visible_cross_by_shape(void)
{
    OvStoragePlugin_Connection source;
    ovstorage_connection_t *converted;
    char id_text[] = "conn-1";
    char kind_text[] = "file";
    char name_text[] = "Files";
    char access_mode_text[] = "read-only";

    memset(&source, 0, sizeof(source));
    source.id.id.ptr = id_text;
    source.id.id.len = strlen(id_text);
    source.backend_kind.ptr = kind_text;
    source.backend_kind.len = strlen(kind_text);
    source.display_name.ptr = name_text;
    source.display_name.len = strlen(name_text);

    /* Absent fields ignore even populated payloads. */
    source.access_mode.value.ptr = access_mode_text;
    source.access_mode.value.len = strlen(access_mode_text);
    source.visible.value = true;
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->access_mode == NULL);
    assert(!converted->has_visible && !converted->visible);
    ovstorage_destroy_connection(converted);

    /* An absent visibility field also ignores a non-boolean payload. */
    source.visible.value = UINT8_MAX;
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->access_mode == NULL);
    assert(!converted->has_visible && !converted->visible);
    ovstorage_destroy_connection(converted);

    /* Present over a zeroed string is absent; Some(false) is present. */
    source.access_mode.present = true;
    source.access_mode.value.ptr = NULL;
    source.access_mode.value.len = 0;
    source.visible.present = true;
    source.visible.value = false;
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->access_mode == NULL);
    assert(converted->has_visible && !converted->visible);
    ovstorage_destroy_connection(converted);

    /* Present with a non-null ptr but len=0 is stored as an empty (NUL-only) string. */
    source.access_mode.value.ptr = access_mode_text;
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->access_mode != NULL);
    assert(converted->access_mode[0] == '\0');
    assert(converted->has_visible && !converted->visible);
    ovstorage_destroy_connection(converted);

    /* Stored values cross verbatim into an independent host allocation. */
    source.access_mode.value.len = strlen(access_mode_text);
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->access_mode != NULL);
    assert(converted->access_mode != access_mode_text);
    assert(strcmp(converted->access_mode, access_mode_text) == 0);
    assert(converted->has_visible && !converted->visible);
    ovstorage_destroy_connection(converted);

    source.visible.value = true;
    converted = ovc_dispatch_connection_from_plugin(&source);
    assert(converted != NULL);
    assert(converted->has_visible && converted->visible);
    ovstorage_destroy_connection(converted);

    /* Present visibility bytes must encode false (0) or true (1). */
    source.visible.value = 2;
    assert(ovc_dispatch_connection_from_plugin(&source) == NULL);
    source.visible.value = UINT8_MAX;
    assert(ovc_dispatch_connection_from_plugin(&source) == NULL);
    source.visible.value = 1;

    /* A malformed string fails conversion and releases the partial row. */
    source.access_mode.value.ptr = NULL;
    assert(ovc_dispatch_connection_from_plugin(&source) == NULL);
}

typedef struct ovc_dispatch_test_connection_result {
    ovc_completion_latch completed;
    ovstorage_status_t status;
} ovc_dispatch_test_connection_result;

static void ovc_dispatch_test_connection_complete(
    ovstorage_status_t status,
    ovstorage_connection_t *connection,
    const ovstorage_error_t *error,
    void *user_data)
{
    ovc_dispatch_test_connection_result *result;

    (void)error;
    result = (ovc_dispatch_test_connection_result *)user_data;
    result->status = status;
    ovstorage_destroy_connection(connection);
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

static const char *ovc_dispatch_test_recorded_config(
    ovc_dispatch_test_fake_layer *layer,
    const char *key)
{
    size_t index;
    const char *found = NULL;

    for (index = 0; index < layer->connection_config_len; ++index) {
        if (strcmp(layer->connection_config_keys[index], key) == 0) {
            /* Every key crosses at most once. */
            assert(found == NULL);
            found = layer->connection_config_values[index];
        }
    }
    return found;
}

static ovstorage_connection_request_t *ovc_dispatch_test_override_request(void)
{
    ovstorage_connection_request_t *request;
    ovstorage_config_value_t *value;

    request = ovstorage_create_connection_request("http");
    assert(request != NULL);
    value = ovstorage_create_config_value_from_string("https://example.test/");
    assert(value != NULL);
    assert(ovstorage_add_config_to_connection_request(request, "root_url", value));
    value = ovstorage_create_config_value_from_string("CallerOverride");
    assert(value != NULL);
    assert(ovstorage_add_config_to_connection_request(
        request, "ovstorage_product_name", value));
    value = ovstorage_create_config_value_from_string("0");
    assert(value != NULL);
    assert(ovstorage_add_config_to_connection_request(
        request, "ovstorage_product_version", value));
    return request;
}

/* Run one probe and one add_connection against `handle` and check the
 * config table the root layer received each time. */
static void ovc_dispatch_test_connection_requests_carry(
    ovstorage_layer_handle_t *handle,
    ovc_dispatch_test_fake_layer *layer,
    const char *expected_name,
    const char *expected_version)
{
    ovstorage_connection_request_t *request;
    ovc_dispatch_test_connection_result result;
    size_t calls_before;
    int step;

    for (step = 0; step < 2; ++step) {
        ovc_dispatch_test_fake_lock(layer);
        calls_before = layer->connection_calls;
        ovc_dispatch_test_fake_unlock(layer);
        ovc_dispatch_test_sync(ovc_completion_latch_init(&result.completed));
        result.status = OVSTORAGE_STATUS_INTERNAL;
        request = ovc_dispatch_test_override_request();
        if (step == 0) {
            ovstorage_probe(handle,
                            "http",
                            request,
                            NULL,
                            ovc_dispatch_test_connection_complete,
                            &result);
            ovc_dispatch_test_sync(
                ovc_completion_latch_wait(&result.completed));
            /* A probe borrows the request. */
            ovstorage_destroy_connection_request(request);
        } else {
            ovstorage_add_connection(handle,
                                     "http",
                                     &request,
                                     NULL,
                                     ovc_dispatch_test_connection_complete,
                                     &result);
            ovc_dispatch_test_sync(
                ovc_completion_latch_wait(&result.completed));
            assert(request == NULL);
        }
        assert(result.status == OVSTORAGE_STATUS_OK);
        ovc_dispatch_test_sync(
            ovc_completion_latch_destroy(&result.completed));

        ovc_dispatch_test_fake_lock(layer);
        assert(layer->connection_calls == calls_before + 1);
        assert(strcmp(ovc_dispatch_test_recorded_config(layer, "root_url"),
                      "https://example.test/") == 0);
        if (expected_name == NULL) {
            assert(ovc_dispatch_test_recorded_config(
                       layer, "ovstorage_product_name") == NULL);
        } else {
            assert(strcmp(ovc_dispatch_test_recorded_config(
                              layer, "ovstorage_product_name"),
                          expected_name) == 0);
        }
        if (expected_version == NULL) {
            assert(ovc_dispatch_test_recorded_config(
                       layer, "ovstorage_product_version") == NULL);
        } else {
            assert(strcmp(ovc_dispatch_test_recorded_config(
                              layer, "ovstorage_product_version"),
                          expected_version) == 0);
        }
        assert(layer->connection_config_len ==
               1 + (size_t)(expected_name != NULL) +
                   (size_t)(expected_version != NULL));
        ovc_dispatch_test_fake_unlock(layer);
    }
}

/* The Stack's declared product identity crosses on every runtime `probe`
 * and `add_connection` request with precedence over the reserved keys the
 * caller set, so a connection added after the build can neither override
 * nor drop it; a Stack that declared none forwards the caller's keys
 * verbatim. */
static void ovc_dispatch_test_product_identity_reaches_runtime_requests(
    const char *local_path)
{
    ovc_dispatch_test_fake_layer layer;
    ovstorage_layer_handle_t *handle;

    handle = ovc_dispatch_test_fake_handle_create(
        &layer, local_path, 0, "Kit", "107.1");
    assert(handle != NULL);
    ovc_dispatch_test_connection_requests_carry(handle, &layer, "Kit", "107.1");
    ovstorage_destroy_layer_handle(handle);
    assert(layer.layer_drop_calls == 1);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));

    handle = ovc_dispatch_test_fake_handle_create(
        &layer, local_path, 0, "Kit", NULL);
    assert(handle != NULL);
    ovc_dispatch_test_connection_requests_carry(handle, &layer, "Kit", NULL);
    ovstorage_destroy_layer_handle(handle);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));

    handle = ovc_dispatch_test_fake_handle_create(
        &layer, local_path, 0, NULL, NULL);
    assert(handle != NULL);
    ovc_dispatch_test_connection_requests_carry(
        handle, &layer, "CallerOverride", "0");
    ovstorage_destroy_layer_handle(handle);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));
}

typedef struct ovc_dispatch_test_root_lifetime {
    ovc_layer_factory *factory;
    long expected_references_at_drop;
    size_t drops;
} ovc_dispatch_test_root_lifetime;

static void ovc_dispatch_test_root_lifetime_drop(void *state)
{
    ovc_dispatch_test_root_lifetime *lifetime =
        (ovc_dispatch_test_root_lifetime *)state;

    /* The inner Layer may still use its factory during destruction. */
    assert(lifetime->factory->references.value ==
           lifetime->expected_references_at_drop);
    ++lifetime->drops;
}

static void ovc_dispatch_test_exports_retain_factories(void)
{
    ovstorage_registry_t *registry = ovstorage_create_registry();
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle root;
    OvStoragePlugin_LayerHandle exported;
    OvStoragePlugin_LayerHandle raw_export;
    OvStoragePlugin_LayerHandle reexported;
    ovstorage_layer_handle_t *producer;
    ovstorage_layer_handle_t *imported = NULL;
    ovstorage_layer_handle_t *survivor = NULL;
    ovstorage_error_t error = {0};
    ovc_dispatch_test_root_lifetime lifetime = {0};
    ovc_layer_factory *factories[2];

    assert(registry != NULL);
    lifetime.factory = (ovc_layer_factory *)ovc_registry_find_factory(
        registry, "file");
    assert(lifetime.factory != NULL);
    assert(lifetime.factory->references.value == 1);
    /* One factory can appear multiple times in a composed stack. */
    factories[0] = lifetime.factory;
    factories[1] = lifetime.factory;
    lifetime.expected_references_at_drop = 2;
    vtable.drop = ovc_dispatch_test_root_lifetime_drop;
    root.state = &lifetime;
    root.vtable = &vtable;
    producer = ovc_dispatch_layer_handle_create(
        root, factories, 2, NULL, NULL, NULL, NULL, 0);
    assert(producer != NULL);
    assert(lifetime.factory->references.value == 5);
    assert(ovstorage_export_handle(producer, &exported, &error) ==
           OVSTORAGE_STATUS_OK);
    assert(ovstorage_export_handle(producer, &raw_export, &error) ==
           OVSTORAGE_STATUS_OK);
    ovstorage_destroy_layer_handle(producer);
    ovstorage_destroy_registry(registry);
    assert(lifetime.factory->references.value == 2);
    assert(lifetime.drops == 0);

    assert(ovstorage_import_handle(exported, &imported, &error) ==
           OVSTORAGE_STATUS_OK);
    assert(imported->factory_count == 0);
    assert(ovstorage_export_handle(imported, &reexported, &error) ==
           OVSTORAGE_STATUS_OK);
    ovstorage_destroy_layer_handle(imported);
    raw_export.vtable->drop(raw_export.state);
    assert(lifetime.factory->references.value == 2);
    assert(lifetime.drops == 0);

    assert(ovstorage_import_handle(reexported, &survivor, &error) ==
           OVSTORAGE_STATUS_OK);
    ovstorage_destroy_layer_handle(survivor);
    assert(lifetime.drops == 1);
    ovstorage_clear_error(&error);
}

static void ovc_dispatch_test_refbox_retain_failure_unwinds(void)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle root;
    OvStoragePlugin_LayerHandle proxy = {0};
    ovc_layer_factory first = {0};
    ovc_layer_factory saturated = {0};
    ovc_layer_factory *factories[] = {&first, &saturated};
    ovc_dispatch_test_root_lifetime lifetime = {0};

    first.references.value = 1;
    saturated.references.value = LONG_MAX;
    lifetime.factory = &first;
    lifetime.expected_references_at_drop = 1;
    vtable.drop = ovc_dispatch_test_root_lifetime_drop;
    root.state = &lifetime;
    root.vtable = &vtable;
    assert(!ovc_dispatch_root_proxy_create(root, factories, 2, &proxy));
    assert(proxy.state == NULL && proxy.vtable == NULL);
    assert(first.references.value == 1);
    assert(saturated.references.value == LONG_MAX);
    assert(lifetime.drops == 0);

    /* The handle retains both entries before the refbox's second retain
     * fails. Both ownership lists must unwind without adopting the root. */
    saturated.references.value = LONG_MAX - 1;
    assert(ovc_dispatch_layer_handle_create(
               root, factories, 2, NULL, NULL, NULL, NULL, 0) == NULL);
    assert(first.references.value == 1);
    assert(saturated.references.value == LONG_MAX - 1);
    assert(lifetime.drops == 0);
    root.vtable->drop(root.state);
    assert(lifetime.drops == 1);
}

/* Small file reads yield one chunk; the fake stream yields "ab", then "cde".
 * Both APIs must enforce the same cap even when the producer ignores it. */
static void ovc_dispatch_test_read_caps(
    ovstorage_layer_handle_t *handle,
    const char *address,
    const uint8_t *payload,
    size_t payload_len,
    bool ranged,
    ovc_dispatch_test_fake_layer *layer)
{
    uint64_t caps[6];
    size_t index;
    unsigned int streaming;

    assert(payload_len > 1 && payload_len <= 32);
    caps[0] = 0;
    caps[1] = payload_len - 1;
    caps[2] = payload_len;
    caps[3] = payload_len + 1;
    caps[4] = UINT64_MAX;
    caps[5] = 0; /* A disabled cap ignores the stored value. */
    for (streaming = 0; streaming < 2; ++streaming) {
        for (index = 0; index < sizeof(caps) / sizeof(caps[0]); ++index) {
            ovstorage_read_options_t options;
            bool exceeded;
            size_t next_before = 0;
            size_t drops_before = 0;

            memset(&options, 0, sizeof(options));
            options.has_max_bytes = index != 5;
            options.max_bytes = caps[index];
            options.has_range = ranged;
            options.has_range_end = ranged;
            options.range_end_inclusive = payload_len - 1;
            exceeded = options.has_max_bytes && caps[index] < payload_len;
            if (layer != NULL) {
                ovc_dispatch_test_fake_lock(layer);
                next_before = layer->stream_next_calls;
                drops_before = layer->stream_drop_calls;
                ovc_dispatch_test_fake_unlock(layer);
            }
            if (streaming == 0) {
                ovc_dispatch_test_result result;

                ovc_dispatch_test_result_init(&result);
                ovstorage_read_bytes(handle, address, &options, NULL,
                                     ovc_dispatch_test_read_complete, &result);
                ovc_dispatch_test_result_wait(&result);
                assert(result.callback_count == 1);
                assert(result.had_error == exceeded);
                assert(result.status == (exceeded
                    ? OVSTORAGE_STATUS_READ_CAP_EXCEEDED : OVSTORAGE_STATUS_OK));
                assert(result.error_code == result.status);
                if (exceeded) {
                    assert(!ovstorage_is_status_retryable(result.status));
                    assert(result.bytes.len == 0);
                    assert(result.bytes.data == NULL);
                    assert(result.bytes.free_ctx == NULL);
                    assert(result.info == NULL);
                } else {
                    assert(result.info != NULL);
                    assert(result.bytes.len == payload_len);
                    assert(memcmp(result.bytes.data, payload, payload_len) == 0);
                }
                ovc_dispatch_test_result_destroy(&result);
            } else {
                ovc_dispatch_test_stream_result result;
                size_t delivered = exceeded
                    ? (layer != NULL && caps[index] >= 2 ? 2 : 0)
                    : payload_len;
                size_t chunks = delivered == 0
                    ? 0 : (layer != NULL && !exceeded ? 2 : 1);

                ovc_dispatch_test_stream_result_init(&result, NULL);
                ovstorage_read_stream(handle, address, &options, NULL,
                                      ovc_dispatch_test_stream_complete, &result);
                ovc_dispatch_test_stream_result_wait_destroy(&result);
                assert(result.terminal_count == 1);
                assert(result.terminal_error == exceeded);
                assert(result.terminal_error_code == (exceeded
                    ? OVSTORAGE_STATUS_READ_CAP_EXCEEDED : OVSTORAGE_STATUS_OK));
                if (exceeded) {
                    assert(!ovstorage_is_status_retryable(
                        result.terminal_error_code));
                }
                assert(result.bytes_len == delivered);
                assert(memcmp(result.bytes, payload, delivered) == 0);
                assert(result.chunk_count == chunks);
                assert(result.callback_count == chunks + 1);
            }
            if (layer != NULL) {
                /* Cancellation must stop polling before the producer's Ended
                 * step, while the public terminal still reports the cap. */
                size_t expected_next = exceeded ? (caps[index] == 0 ? 1 : 2) : 3;

                ovc_dispatch_test_fake_lock(layer);
                assert(layer->stream_next_calls - next_before == expected_next);
                assert(layer->stream_drop_calls - drops_before == 1);
                ovc_dispatch_test_fake_unlock(layer);
            }
        }
    }
}

static void ovc_dispatch_test_stream_cap_overflow(void)
{
    ovc_dispatch_operation operation;
    OvStoragePlugin_Bytes chunk;

    memset(&operation, 0, sizeof(operation));
    operation.has_max_bytes = true;
    operation.max_bytes = UINT64_MAX;
    operation.delivered_bytes = UINT64_MAX - 1;
    memset(&chunk, 0, sizeof(chunk));
    chunk.ptr = (uint8_t *)ovc_abi_alloc(2);
    assert(chunk.ptr != NULL);
    chunk.len = 2;
    /* The pump stays NULL: ovc_stream_pump_cancel(NULL) is a no-op.
     * No callback is installed: the crossing chunk must never be delivered. */
    ovc_dispatch_byte_pump_item(&chunk, true, &operation);
    assert(operation.max_bytes_exceeded);
    assert(!operation.stream_conversion_failed);
    assert(operation.delivered_bytes == UINT64_MAX - 1);
}

static void ovc_dispatch_test_info_fields(void)
{
    ovstorage_stat_options_t stat = {0};
    ovstorage_list_options_t list = {0};
    OvStoragePlugin_StatOptions plugin_stat;
    OvStoragePlugin_ListOptions plugin_list;

    stat.fields = OVSTORAGE_INFO_FIELD_CHECKSUMS | OVSTORAGE_INFO_FIELD_ETAG;
    assert(ovc_dispatch_stat_options(&plugin_stat, &stat));
    assert(plugin_stat.fields == stat.fields);
    assert(ovc_dispatch_stat_options(&plugin_stat, NULL));
    assert(plugin_stat.fields == 0);

    list.fields = OVSTORAGE_INFO_FIELD_MTIME | OVSTORAGE_INFO_FIELD_MODIFIED_BY;
    ovc_dispatch_list_options(&plugin_list, &list);
    assert(plugin_list.fields == list.fields);
    ovc_dispatch_list_options(&plugin_list, NULL);
    assert(plugin_list.fields == 0);
}

static void ovc_dispatch_test_read_max_bytes_options(void)
{
    ovstorage_read_options_t options = {0};
    OvStoragePlugin_ReadOptions marshalled;

    assert(OVSTORAGE_HAS_READ_PRECONDITIONS == 1);
    assert(ovc_dispatch_read_options(&marshalled, NULL));
    assert(!marshalled.max_bytes.present);
    assert(ovc_dispatch_read_options(&marshalled, &options));
    assert(!marshalled.max_bytes.present);

    options.has_max_bytes = true;
    assert(ovc_dispatch_read_options(&marshalled, &options));
    assert(marshalled.max_bytes.present);
    assert(marshalled.max_bytes.value == 0);

    options.max_bytes = UINT64_MAX;
    options.has_range = true;
    options.range_start = 3;
    options.has_range_end = true;
    options.range_end_inclusive = 7;
    assert(ovc_dispatch_read_options(&marshalled, &options));
    assert(marshalled.struct_size == sizeof(marshalled));
    assert(marshalled.max_bytes.present);
    assert(marshalled.max_bytes.value == UINT64_MAX);
    assert(marshalled.range.present);
    assert(marshalled.range.value.start == 3);
    assert(marshalled.range.value.end_inclusive.present);
    assert(marshalled.range.value.end_inclusive.value == 7);

    options.has_max_bytes = false;
    assert(ovc_dispatch_read_options(&marshalled, &options));
    assert(!marshalled.max_bytes.present);
    assert(marshalled.max_bytes.value == 0);
}

static void ovc_dispatch_test_write_checkpoint_message_options(void)
{
    static const char message[] = "layer saved";
    ovstorage_write_options_t options = {0};
    OvStoragePlugin_WriteOptions marshalled;
    const char *reason;

    assert(OVSTORAGE_HAS_WRITE_CHECKPOINT_MESSAGE == 1);
    reason = NULL;
    assert(ovc_dispatch_write_options(&marshalled, NULL, &reason));
    assert(!marshalled.message.present);
    assert(ovc_dispatch_write_options(&marshalled, &options, &reason));
    assert(!marshalled.message.present);
    assert(reason == NULL);

    options.checkpoint_message = message;
    assert(ovc_dispatch_write_options(&marshalled, &options, &reason));
    assert(marshalled.message.present);
    assert(marshalled.message.value.len == sizeof(message) - 1);
    assert(memcmp(marshalled.message.value.ptr, message,
                  sizeof(message) - 1) == 0);
    ovc_dispatch_write_options_clear(&marshalled);
    assert(!marshalled.message.present);
    assert(marshalled.message.value.ptr == NULL);

    /* Empty is a message the caller chose, so it crosses as present. */
    options.checkpoint_message = "";
    assert(ovc_dispatch_write_options(&marshalled, &options, &reason));
    assert(marshalled.message.present);
    assert(marshalled.message.value.len == 0);
    ovc_dispatch_write_options_clear(&marshalled);

    options.checkpoint_message = "\xff\xfe";
    assert(!ovc_dispatch_write_options(&marshalled, &options, &reason));
    assert(strcmp(reason, "carries a non-UTF-8 checkpoint_message") == 0);
    assert(!marshalled.message.present);
    ovc_dispatch_write_options_clear(&marshalled);

    /* A refused message leaves the accepted etag to the caller's clear. */
    options.if_match_etag = "etag-1";
    reason = NULL;
    assert(!ovc_dispatch_write_options(&marshalled, &options, &reason));
    assert(strcmp(reason, "carries a non-UTF-8 checkpoint_message") == 0);
    assert(marshalled.if_dest.tag ==
           OvStoragePlugin_IfDestExistsTag_MatchEtag);
    ovc_dispatch_write_options_clear(&marshalled);
    assert(marshalled.if_dest.tag == OvStoragePlugin_IfDestExistsTag_Overwrite);

    options.checkpoint_message = message;
    assert(ovc_dispatch_write_options(&marshalled, &options, &reason));
    assert(marshalled.if_dest.tag ==
           OvStoragePlugin_IfDestExistsTag_MatchEtag);
    assert(marshalled.message.present);
    ovc_dispatch_write_options_clear(&marshalled);
    assert(!marshalled.message.present);
}

typedef struct ovc_dispatch_test_into_result {
    ovc_completion_latch completed;
    ovstorage_status_t status;
    size_t bytes_written;
    ovstorage_info_t *info;
    bool had_error;
    ovstorage_status_t error_code;
    size_t callback_count;
    ovc_dispatch_test_thread_id callback_thread;
} ovc_dispatch_test_into_result;

static void ovc_dispatch_test_into_complete(ovstorage_status_t status,
                                            size_t bytes_written,
                                            ovstorage_info_t *info,
                                            const ovstorage_error_t *error,
                                            void *user_data)
{
    ovc_dispatch_test_into_result *result;

    result = (ovc_dispatch_test_into_result *)user_data;
    result->status = status;
    result->bytes_written = bytes_written;
    result->info = info;
    result->had_error = error != NULL;
    result->error_code = error == NULL ? OVSTORAGE_STATUS_OK : error->code;
    result->callback_thread = ovc_dispatch_test_thread_self();
    ++result->callback_count;
    ovc_dispatch_test_sync(ovc_completion_latch_complete(&result->completed));
}

/* Run one ovstorage_read_into to completion. The result's info is destroyed
 * before returning; `had_info` records whether one was delivered. */
static void ovc_dispatch_test_read_into(ovstorage_layer_handle_t *handle,
                                        const char *address,
                                        const ovstorage_read_options_t *options,
                                        const ovstorage_cancel_token_t *cancel,
                                        void *dst,
                                        size_t dst_len,
                                        ovc_dispatch_test_into_result *result,
                                        bool *had_info)
{
    memset(result, 0, sizeof(*result));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&result->completed));
    ovstorage_read_into(handle, address, options, cancel, dst, dst_len,
                        ovc_dispatch_test_into_complete, result);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&result->completed));
    ovc_dispatch_test_sync(ovc_completion_latch_destroy(&result->completed));
    assert(result->callback_count == 1);
    assert(result->had_error == (result->status != OVSTORAGE_STATUS_OK));
    assert(result->error_code == result->status);
    if (result->status != OVSTORAGE_STATUS_OK) {
        assert(result->bytes_written == 0);
        assert(result->info == NULL);
    } else {
        assert(result->info != NULL);
    }
    *had_info = result->info != NULL;
    ovstorage_destroy_info(result->info);
    result->info = NULL;
}

static void ovc_dispatch_test_read_into_expect(
    ovstorage_layer_handle_t *handle,
    const char *address,
    const ovstorage_read_options_t *options,
    size_t dst_len,
    ovstorage_status_t expected_status,
    const uint8_t *expected,
    size_t expected_len)
{
    ovc_dispatch_test_into_result result;
    uint8_t *dst;
    size_t index;
    size_t buffers_before;
    bool had_info;

    /* One spare byte past dst_len catches a write beyond the buffer. */
    dst = (uint8_t *)malloc(dst_len + 1);
    assert(dst != NULL);
    memset(dst, 0xA5, dst_len + 1);
    buffers_before = ovc_dispatch_payload_buffer_count(handle);
    ovc_dispatch_test_read_into(handle, address, options, NULL, dst, dst_len,
                                &result, &had_info);
    assert(result.status == expected_status);
    /* No host-side payload buffer on any read_into path. */
    assert(ovc_dispatch_payload_buffer_count(handle) == buffers_before);
    assert(dst[dst_len] == 0xA5);
    if (expected_status == OVSTORAGE_STATUS_OK) {
        assert(had_info);
        assert(result.bytes_written == expected_len);
        assert(expected_len == 0 || memcmp(dst, expected, expected_len) == 0);
        for (index = expected_len; index < dst_len; ++index) {
            assert(dst[index] == 0xA5);
        }
    } else if (expected_status == OVSTORAGE_STATUS_READ_CAP_EXCEEDED) {
        assert(!ovstorage_is_status_retryable(result.status));
    }
    free(dst);
}

/* ovstorage_read_into over a fake Layer: a streamed payload (two chunks), a
 * local delegate read straight into the caller's buffer across several
 * read steps, an empty local file, cancellation, and a redirect. */
static void ovc_dispatch_test_read_into_fake(const char *large_path,
                                             const char *empty_path)
{
    static const uint8_t streamed[] = {'a', 'b', 'c', 'd', 'e'};
    /* Larger than one 8 MiB direct read step, and not a multiple of it. */
    const size_t large_len = 9u * 1024u * 1024u + 3u;
    ovc_dispatch_test_fake_layer layer;
    ovc_dispatch_test_into_result result;
    ovc_dispatch_test_result bytes_result;
    ovstorage_layer_handle_t *handle;
    ovstorage_read_options_t options;
    ovstorage_cancel_token_t *cancel;
    ovc_dispatch_test_thread_id caller_thread;
    uint8_t *large;
    uint8_t dst[8];
    size_t index;
    size_t next_before;
    size_t drops_before;
    size_t lease_drops_before;
    size_t buffers_before;
    bool had_info;
    FILE *file;

    large = (uint8_t *)malloc(large_len);
    assert(large != NULL);
    for (index = 0; index < large_len; ++index) {
        large[index] = (uint8_t)(index * 31u + index / 4096u);
    }
    file = ovc_dispatch_test_fopen(large_path, "wb");
    assert(file != NULL);
    assert(fwrite(large, 1, large_len, file) == large_len);
    assert(fclose(file) == 0);
    file = ovc_dispatch_test_fopen(empty_path, "wb");
    assert(file != NULL);
    assert(fclose(file) == 0);

    caller_thread = ovc_dispatch_test_thread_self();
    handle = ovc_dispatch_test_fake_handle_create(&layer, large_path,
                                                  large_len, NULL, NULL);
    assert(handle != NULL);
    memset(&options, 0, sizeof(options));

    /* Control: read_bytes gathers the stream into a host buffer. */
    buffers_before = ovc_dispatch_payload_buffer_count(handle);
    ovc_dispatch_test_result_init(&bytes_result);
    ovstorage_read_bytes(handle, "test://stream", &options, NULL,
                         ovc_dispatch_test_read_complete, &bytes_result);
    ovc_dispatch_test_result_wait(&bytes_result);
    assert(bytes_result.status == OVSTORAGE_STATUS_OK);
    assert(ovc_dispatch_payload_buffer_count(handle) > buffers_before);
    ovc_dispatch_test_result_destroy(&bytes_result);

    /* Streamed: exact fit, short payload, and every cap that cuts it. */
    ovc_dispatch_test_fake_lock(&layer);
    next_before = layer.stream_next_calls;
    drops_before = layer.stream_drop_calls;
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_read_into_expect(handle, "test://stream", &options,
                                       5, OVSTORAGE_STATUS_OK, streamed, 5);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.stream_next_calls - next_before == 3);
    assert(layer.stream_drop_calls - drops_before == 1);
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_read_into_expect(handle, "test://stream", &options,
                                       8, OVSTORAGE_STATUS_OK, streamed, 5);
    ovc_dispatch_test_read_into_expect(handle, "test://stream", NULL,
                                       8, OVSTORAGE_STATUS_OK, streamed, 5);
    for (index = 0; index < 5; ++index) {
        ovc_dispatch_test_fake_lock(&layer);
        next_before = layer.stream_next_calls;
        drops_before = layer.stream_drop_calls;
        ovc_dispatch_test_fake_unlock(&layer);
        ovc_dispatch_test_read_into_expect(
            handle, "test://stream", &options, index,
            OVSTORAGE_STATUS_READ_CAP_EXCEEDED, NULL, 0);
        /* The crossing chunk cancels the pump before the producer ends. */
        ovc_dispatch_test_fake_lock(&layer);
        assert(layer.stream_next_calls - next_before == (index < 2 ? 1 : 2));
        assert(layer.stream_drop_calls - drops_before == 1);
        ovc_dispatch_test_fake_unlock(&layer);
    }
    /* max_bytes below dst_len is the cap; above it, dst_len is. */
    options.has_max_bytes = true;
    options.max_bytes = 4;
    ovc_dispatch_test_read_into_expect(handle, "test://stream", &options,
                                       8, OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                                       NULL, 0);
    options.max_bytes = 5;
    ovc_dispatch_test_read_into_expect(handle, "test://stream", &options,
                                       8, OVSTORAGE_STATUS_OK, streamed, 5);
    options.max_bytes = 100;
    ovc_dispatch_test_read_into_expect(handle, "test://stream", &options,
                                       4, OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                                       NULL, 0);
    memset(&options, 0, sizeof(options));

    /* A NULL dst is accepted only with a zero length. */
    ovc_dispatch_test_read_into(handle, "test://stream", &options, NULL,
                                NULL, 5, &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    ovc_dispatch_test_read_into(handle, "test://stream", &options, NULL,
                                NULL, 0, &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_READ_CAP_EXCEEDED);
    assert(ovc_dispatch_test_thread_equal(result.callback_thread,
                                          caller_thread) == 0);

    /* A local delegate is read straight into dst: no chunk buffers. */
    ovc_dispatch_test_fake_lock(&layer);
    lease_drops_before = layer.local_lease_drop_calls;
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_read_into_expect(handle, "test://local", &options,
                                       large_len, OVSTORAGE_STATUS_OK,
                                       large, large_len);
    ovc_dispatch_test_fake_lock(&layer);
    assert(layer.local_lease_drop_calls == lease_drops_before + 1);
    ovc_dispatch_test_fake_unlock(&layer);
    ovc_dispatch_test_read_into_expect(handle, "test://local", &options,
                                       large_len + 100, OVSTORAGE_STATUS_OK,
                                       large, large_len);
    ovc_dispatch_test_read_into_expect(handle, "test://local", &options,
                                       large_len - 1,
                                       OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                                       NULL, 0);
    ovc_dispatch_test_read_into_expect(handle, "test://local", &options,
                                       8u * 1024u * 1024u,
                                       OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                                       NULL, 0);
    options.has_max_bytes = true;
    options.max_bytes = 3;
    ovc_dispatch_test_read_into_expect(handle, "test://local", &options,
                                       large_len,
                                       OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                                       NULL, 0);
    memset(&options, 0, sizeof(options));

    ovc_dispatch_test_read_into_expect(handle, "test://redirect", &options,
                                       sizeof(dst),
                                       OVSTORAGE_STATUS_UNSUPPORTED, NULL, 0);

    /* A pre-cancelled token, and a cancel observed by the Layer. */
    cancel = ovstorage_create_cancel_token();
    assert(cancel != NULL);
    ovstorage_request_cancellation(cancel);
    ovc_dispatch_test_read_into(handle, "test://stream", &options, cancel,
                                dst, sizeof(dst), &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_CANCELLED);
    ovc_dispatch_test_read_into(handle, "test://local", &options, cancel,
                                dst, sizeof(dst), &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_CANCELLED);
    ovstorage_destroy_cancel_token(cancel);

    cancel = ovstorage_create_cancel_token();
    assert(cancel != NULL);
    memset(&result, 0, sizeof(result));
    ovc_dispatch_test_sync(ovc_completion_latch_init(&result.completed));
    ovstorage_read_into(handle, "test://cancel-ffi", &options, cancel,
                        dst, sizeof(dst), ovc_dispatch_test_into_complete,
                        &result);
    ovc_dispatch_test_fake_lock(&layer);
    while (!layer.cancel_slot_ready) {
        assert(ovc_cond_wait(&layer.changed, &layer.mutex) == 0);
    }
    ovc_dispatch_test_fake_unlock(&layer);
    ovstorage_request_cancellation(cancel);
    ovc_dispatch_test_sync(ovc_completion_latch_wait(&result.completed));
    ovc_dispatch_test_sync(ovc_completion_latch_destroy(&result.completed));
    assert(result.callback_count == 1);
    assert(result.status == OVSTORAGE_STATUS_CANCELLED);
    assert(result.bytes_written == 0);
    assert(result.info == NULL);
    ovstorage_destroy_cancel_token(cancel);

    /* A NULL completion discards the request without writing dst. */
    memset(dst, 0x5A, sizeof(dst));
    ovstorage_read_into(handle, "test://stream", &options, NULL,
                        dst, sizeof(dst), NULL, NULL);
    for (index = 0; index < sizeof(dst); ++index) {
        assert(dst[index] == 0x5A);
    }

    ovstorage_destroy_layer_handle(handle);
    assert(layer.streams_created == layer.stream_drop_calls);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));

    /* An empty local file reads as zero bytes, into no buffer at all. */
    handle = ovc_dispatch_test_fake_handle_create(&layer, empty_path, 0,
                                                  NULL, NULL);
    assert(handle != NULL);
    ovc_dispatch_test_read_into(handle, "test://local", &options, NULL,
                                NULL, 0, &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_OK);
    assert(result.bytes_written == 0);
    assert(had_info);
    ovc_dispatch_test_read_into_expect(handle, "test://local", &options,
                                       sizeof(dst), OVSTORAGE_STATUS_OK,
                                       NULL, 0);
    ovstorage_destroy_layer_handle(handle);
    ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
    ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));

    /* A NULL handle completes inline. */
    ovc_dispatch_test_read_into(NULL, "test://stream", &options, NULL,
                                dst, sizeof(dst), &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(ovc_dispatch_test_thread_equal(result.callback_thread,
                                          caller_thread) != 0);

    assert(unlink(large_path) == 0);
    assert(unlink(empty_path) == 0);
    free(large);
}

/* ovstorage_read_into against the built-in file backend: whole reads come
 * back as a local delegate, ranged reads as plugin Bytes. */
static void ovc_dispatch_test_read_into_file(ovstorage_layer_handle_t *handle,
                                             const char *address,
                                             const uint8_t *payload,
                                             size_t payload_len)
{
    ovc_dispatch_test_into_result result;
    ovstorage_read_options_t options;
    uint8_t dst[64];
    bool had_info;

    assert(payload_len > 8 && payload_len < sizeof(dst));
    memset(&options, 0, sizeof(options));
    ovc_dispatch_test_read_into_expect(handle, address, &options, payload_len,
                                       OVSTORAGE_STATUS_OK, payload,
                                       payload_len);
    ovc_dispatch_test_read_into_expect(handle, address, &options,
                                       payload_len - 1,
                                       OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                                       NULL, 0);

    /* [2, 6] as plugin Bytes: copied once into dst, refused before any
     * byte is written when it does not fit. */
    options.has_range = true;
    options.range_start = 2;
    options.has_range_end = true;
    options.range_end_inclusive = 6;
    ovc_dispatch_test_read_into_expect(handle, address, &options, 5,
                                       OVSTORAGE_STATUS_OK, payload + 2, 5);
    ovc_dispatch_test_read_into_expect(handle, address, &options, 4,
                                       OVSTORAGE_STATUS_READ_CAP_EXCEEDED,
                                       NULL, 0);
    /* A range past the end of the object is a short read. */
    options.range_start = payload_len - 3;
    options.range_end_inclusive = payload_len + 100;
    ovc_dispatch_test_read_into_expect(handle, address, &options, sizeof(dst),
                                       OVSTORAGE_STATUS_OK,
                                       payload + payload_len - 3, 3);
    /* An open-ended range. */
    options.has_range_end = false;
    options.range_start = 4;
    ovc_dispatch_test_read_into_expect(handle, address, &options, sizeof(dst),
                                       OVSTORAGE_STATUS_OK, payload + 4,
                                       payload_len - 4);

    /* if_match_etag: a stale tag fails as it does for read_bytes. */
    memset(&options, 0, sizeof(options));
    options.if_match_etag = "stale-etag";
    ovc_dispatch_test_read_into(handle, address, &options, NULL, dst,
                                sizeof(dst), &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_PRECONDITION_FAILED);
    options.has_range = true;
    options.range_start = 1;
    ovc_dispatch_test_read_into(handle, address, &options, NULL, dst,
                                sizeof(dst), &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_PRECONDITION_FAILED);
    options.if_match_etag = "";
    ovc_dispatch_test_read_into(handle, address, &options, NULL, dst,
                                sizeof(dst), &result, &had_info);
    assert(result.status == OVSTORAGE_STATUS_INVALID_ARGUMENT);
}

typedef struct ovc_dispatch_test_marker_source {
    bool next_on_runtime_thread;
    bool drop_on_runtime_thread;
} ovc_dispatch_test_marker_source;

static ovstorage_write_stream_step_t ovc_dispatch_test_marker_source_next(
    void *state,
    ovstorage_bytes_t *out_chunk,
    ovstorage_status_t *out_status,
    const char **out_error_message)
{
    (void)out_chunk;
    (void)out_status;
    (void)out_error_message;
    ((ovc_dispatch_test_marker_source *)state)->next_on_runtime_thread =
        ovstorage_is_runtime_thread();
    return OVSTORAGE_WRITE_STREAM_STEP_END;
}

static void ovc_dispatch_test_marker_source_drop(void *state)
{
    ((ovc_dispatch_test_marker_source *)state)->drop_on_runtime_thread =
        ovstorage_is_runtime_thread();
}

/* A plugin pulls the caller's write stream from a thread of its own. */
static void ovc_dispatch_test_write_stream_pull_is_marked(void)
{
    ovc_dispatch_test_marker_source source;
    ovc_dispatch_write_stream *stream;
    OvStoragePlugin_Bytes chunk;
    OvStoragePlugin_Error error;

    memset(&source, 0, sizeof(source));
    stream = (ovc_dispatch_write_stream *)calloc(1, sizeof(*stream));
    assert(stream != NULL);
    stream->source.state = &source;
    stream->source.next = ovc_dispatch_test_marker_source_next;
    stream->source.drop = ovc_dispatch_test_marker_source_drop;
    assert(!ovstorage_is_runtime_thread());
    assert(ovc_dispatch_write_stream_next(stream, &chunk, &error) ==
           OvStoragePlugin_StreamStep_Ended);
    ovc_dispatch_write_stream_drop(stream);
    assert(source.next_on_runtime_thread);
    assert(source.drop_on_runtime_thread);
    assert(!ovstorage_is_runtime_thread());
}

int main(void)
{
    static const uint8_t payload[] = "the second stack is still alive";
    char directory_a[OVC_TEMP_DIR_PATH_MAX];
    char directory_b[OVC_TEMP_DIR_PATH_MAX];
    char root_a[1024];
    char root_b[1024];
    char object_a[1024];
    char object_b[1024];
    char native_object_b[1024];
    ovstorage_layer_handle_t *stack_a;
    ovstorage_layer_handle_t *stack_b;
    int written;

    assert(ovc_dispatch_plugin_code_from_status(
               OVSTORAGE_STATUS_OBJECT_MODIFIED) ==
           OvStoragePlugin_ErrorCode_ObjectModified);
    assert(ovc_dispatch_plugin_code_from_status(
               OVSTORAGE_STATUS_NO_ROUTE) ==
           OvStoragePlugin_ErrorCode_NoRoute);
    assert(ovc_dispatch_plugin_code_from_status(
               OVSTORAGE_STATUS_READ_CAP_EXCEEDED) ==
           OvStoragePlugin_ErrorCode_ReadCapExceeded);
    ovc_dispatch_test_write_stream_pull_is_marked();
    ovc_dispatch_test_info_fields();
    ovc_dispatch_test_read_max_bytes_options();
    ovc_dispatch_test_write_checkpoint_message_options();
    ovc_dispatch_test_stream_cap_overflow();
    ovc_dispatch_test_empty_owning_target_is_not_an_attribution();
    ovc_dispatch_test_root_info_flags_decode_to_one_bool();
    ovc_dispatch_test_root_info_case_rule_crosses();
    ovc_dispatch_test_services_are_stamped_from_the_publisher();
    ovc_dispatch_test_repeated_connection_rows_keep_the_last();
    ovc_dispatch_test_missing_root_owner_is_filled_from_the_publisher();
    ovc_dispatch_test_services_with_unknown_discriminants_are_dropped();
    ovc_dispatch_test_unknown_plugin_discriminants_are_rejected();
    ovc_dispatch_test_unset_optional_strings_reach_the_client_as_null();
    ovc_dispatch_test_unset_payload_strings_reach_the_client_as_null();
    ovc_dispatch_test_backend_item_carries_every_reported_field();
    ovc_dispatch_test_connection_owning_target_crosses_by_shape();
    ovc_dispatch_test_connection_access_mode_and_visible_cross_by_shape();
    assert(ovc_temp_dir_create("ovstorage-dispatch-a",
                               directory_a,
                               sizeof(directory_a)) == 0);
    assert(ovc_temp_dir_create("ovstorage-dispatch-b",
                               directory_b,
                               sizeof(directory_b)) == 0);
    written = ovc_dispatch_test_root_url(root_a, sizeof(root_a), directory_a);
    assert(written > 0 && (size_t)written < sizeof(root_a));
    written = ovc_dispatch_test_root_url(root_b, sizeof(root_b), directory_b);
    assert(written > 0 && (size_t)written < sizeof(root_b));
    written = snprintf(object_a, sizeof(object_a), "%sdrain.bin", root_a);
    assert(written > 0 && (size_t)written < sizeof(object_a));
    written = snprintf(object_b, sizeof(object_b), "%sround-trip.bin", root_b);
    assert(written > 0 && (size_t)written < sizeof(object_b));

    stack_a = ovc_dispatch_test_build_file_stack(root_a, 3);
    stack_b = ovc_dispatch_test_build_file_stack(root_b, 3);
    assert(ovc_runtime_worker_count() == 3);
    ovc_dispatch_test_bytes_handover();
    ovc_dispatch_test_gather_reserve();
    ovc_dispatch_test_exports_retain_factories();
    ovc_dispatch_test_refbox_retain_failure_unwinds();
    /* Needs the runtime the file stacks above started. */
    ovc_dispatch_test_ready_root_marks_callback();
    ovc_dispatch_test_precancelled_root(false);
    ovc_dispatch_test_precancelled_root(true);
    ovc_dispatch_test_root_probe_fallback(false);
    ovc_dispatch_test_root_probe_fallback(true);
    ovc_dispatch_test_cached_root_without_owner_is_deferred(false, false);
    ovc_dispatch_test_cached_root_without_owner_is_deferred(false, true);
    ovc_dispatch_test_cached_root_without_owner_is_deferred(true, false);
    {
        /* The guard reads the optionals as the conversion does, and does
         * not read a result too small to hold them. */
        OvStoragePlugin_RootInfo root;
        char id[] = "c1";
        char empty[] = "";

        memset(&root, 0, sizeof(root));
        root.struct_size = sizeof(root);
        root.connection_id.present = true;
        root.connection_id.value.id.ptr = id;
        root.connection_id.value.id.len = 2;
        assert(ovc_dispatch_root_needs_owner(&root));
        root.owning_target.present = true;
        assert(ovc_dispatch_root_needs_owner(&root));
        root.owning_target.value.ptr = empty;
        assert(!ovc_dispatch_root_needs_owner(&root));
        root.owning_target.present = false;
        root.connection_id.value.id.ptr = NULL;
        root.connection_id.value.id.len = 0;
        assert(!ovc_dispatch_root_needs_owner(&root));
        root.connection_id.value.id.ptr = id;
        root.connection_id.value.id.len = 2;
        root.struct_size = sizeof(root) - 1;
        assert(!ovc_dispatch_root_needs_owner(&root));
    }
#if !defined(_WIN32)
    {
        /* A result whose storage ends before the optionals, with an
         * unreadable page behind it: reading either one faults, so the
         * size is what the guard goes by. */
        size_t page = (size_t)sysconf(_SC_PAGESIZE);
        size_t short_size = offsetof(OvStoragePlugin_RootInfo, connection_id);
#if defined(MAP_ANONYMOUS)
        unsigned char *pages = (unsigned char *)mmap(
            NULL, 2 * page, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#else
        int zero = open("/dev/zero", O_RDWR);
        unsigned char *pages = (unsigned char *)mmap(
            NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE, zero, 0);
#endif
        OvStoragePlugin_RootInfo *short_root;

#if !defined(MAP_ANONYMOUS)
        assert(zero >= 0 && close(zero) == 0);
#endif
        assert(pages != MAP_FAILED);
        assert(short_size < offsetof(OvStoragePlugin_RootInfo, owning_target));
        assert(short_size >= sizeof(short_root->struct_size) &&
               short_size <= page && short_size % sizeof(void *) == 0);
        assert(mprotect(pages + page, page, PROT_NONE) == 0);
        short_root = (OvStoragePlugin_RootInfo *)(void *)(pages + page -
                                                          short_size);
        memset(short_root, 0xff, short_size);
        short_root->struct_size = short_size;
        assert(!ovc_dispatch_root_needs_owner(short_root));
        assert(munmap(pages, 2 * page) == 0);
    }
#endif
    ovc_dispatch_test_services_realm_memo();
    ovc_dispatch_test_services_cross_the_public_calls();
    ovc_dispatch_test_destroy_drains_callback(stack_a, object_a);
    assert(ovc_runtime_worker_count() == 3);
    written = snprintf(native_object_b,
                       sizeof(native_object_b),
                       "%s%cround-trip.bin",
                       directory_b,
                       OVC_PATH_SEPARATOR);
    assert(written > 0 && (size_t)written < sizeof(native_object_b));
    ovc_dispatch_test_round_trip(stack_b,
                                 root_b,
                                 object_b,
                                 native_object_b,
                                 payload,
                                 sizeof(payload) - 1);
    ovc_dispatch_test_read_caps(stack_b, object_b, payload,
                                sizeof(payload) - 1, false, NULL);
    /* The ranged payload is smaller than the object's metadata size. */
    ovc_dispatch_test_read_caps(stack_b, object_b, payload, 5, true, NULL);
    ovc_dispatch_test_read_into_file(stack_b, object_b, payload,
                                     sizeof(payload) - 1);
    {
        char large_path[1024];
        char empty_path[1024];

        written = snprintf(large_path, sizeof(large_path),
                           "%s%cread-into-large.bin", directory_b,
                           OVC_PATH_SEPARATOR);
        assert(written > 0 && (size_t)written < sizeof(large_path));
        written = snprintf(empty_path, sizeof(empty_path),
                           "%s%cread-into-empty.bin", directory_b,
                           OVC_PATH_SEPARATOR);
        assert(written > 0 && (size_t)written < sizeof(empty_path));
        ovc_dispatch_test_read_into_fake(large_path, empty_path);
    }
    {
        ovc_dispatch_test_fake_layer layer;
        ovstorage_layer_handle_t *handle = ovc_dispatch_test_fake_handle_create(
            &layer, native_object_b, sizeof(payload) - 1, NULL, NULL);

        assert(handle != NULL);
        ovc_dispatch_test_read_caps(handle, "test://stream",
                                    (const uint8_t *)"abcde", 5, false, &layer);
        ovstorage_destroy_layer_handle(handle);
        assert(layer.streams_created == layer.stream_drop_calls);
        ovc_dispatch_test_sync(ovc_cond_destroy(&layer.changed));
        ovc_dispatch_test_sync(ovc_mutex_destroy(&layer.mutex));
    }
    ovc_dispatch_test_payload_buffer_counts(native_object_b,
                                             payload,
                                             sizeof(payload) - 1);
    ovc_dispatch_test_fake_io(native_object_b,
                              payload,
                              sizeof(payload) - 1);
    {
        char lease_object_b[1024];

        written = snprintf(lease_object_b,
                           sizeof(lease_object_b),
                           "%s%clease-until-eof.bin",
                           directory_b,
                           OVC_PATH_SEPARATOR);
        assert(written > 0 && (size_t)written < sizeof(lease_object_b));
        ovc_dispatch_test_read_bytes_holds_lease_until_eof(lease_object_b);
        ovc_dispatch_test_read_bytes_maps_and_holds_lease_until_destroy(
            lease_object_b);
        ovc_dispatch_test_pinned_delegate_reports_the_object_mtime(
            lease_object_b);
    }
    ovc_dispatch_test_product_identity_reaches_runtime_requests(
        native_object_b);
    {
        char identity_object_b[1024];

        written = snprintf(identity_object_b,
                           sizeof(identity_object_b),
                           "%s%cidentity.bin",
                           directory_b,
                           OVC_PATH_SEPARATOR);
        assert(written > 0 && (size_t)written < sizeof(identity_object_b));
        ovc_dispatch_test_local_file_identity(identity_object_b);
    }
    {
        char identity_matches_info_object_b[1024];

        written = snprintf(identity_matches_info_object_b,
                           sizeof(identity_matches_info_object_b),
                           "%s%cidentity-matches-info.bin",
                           directory_b,
                           OVC_PATH_SEPARATOR);
        assert(written > 0 &&
              (size_t)written < sizeof(identity_matches_info_object_b));
        ovc_dispatch_test_local_file_identity_matches_info(
            identity_matches_info_object_b);
    }
    ovc_dispatch_test_namespace_ops(stack_b,
                                    root_b,
                                    object_b,
                                    payload,
                                    sizeof(payload) - 1);
    assert(ovc_runtime_worker_count() == 3);
    ovstorage_destroy_layer_handle(stack_b);
    assert(ovc_runtime_worker_count() == 3);

    written = snprintf(object_a,
                       sizeof(object_a),
                       "%s%cdrain.bin",
                       directory_a,
                       OVC_PATH_SEPARATOR);
    assert(written > 0 && (size_t)written < sizeof(object_a));
    written = snprintf(object_b,
                       sizeof(object_b),
                       "%s%cround-trip.bin",
                       directory_b,
                       OVC_PATH_SEPARATOR);
    assert(written > 0 && (size_t)written < sizeof(object_b));
    assert(unlink(object_a) == 0);
    assert(unlink(object_b) == 0);
    assert(rmdir(directory_a) == 0);
    assert(rmdir(directory_b) == 0);
    return 0;
}

#endif /* OVC_DISPATCH_TEST_MAIN */
