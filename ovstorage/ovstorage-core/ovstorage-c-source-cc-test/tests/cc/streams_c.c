/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#if defined(_WIN32) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#if defined(OVC_INSPECT_FIXTURE)

#include "ovstorage_plugin.h"

#include <string.h>

#if defined(_WIN32)
#define OVC_TEST_EXPORT __declspec(dllexport)
#else
#define OVC_TEST_EXPORT __attribute__((visibility("default")))
#endif

static char g_inspect_kind[] = "cc-test-inspect";
static char g_inspect_display_name[] = "C source inspect fixture";
static int g_inspect_plugin_state;

static void inspect_fixture_drop(void *plugin_state)
{
    (void)plugin_state;
}

static OvStoragePlugin_FfiStatus inspect_fixture_create_backend(
    void *plugin_state,
    const OvStoragePlugin_CreateBackendRequest *request,
    OvStoragePlugin_LayerHandle *out,
    OvStoragePlugin_Error **error)
{
    (void)plugin_state;
    (void)request;
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (error != NULL) {
        *error = NULL;
    }
    return OvStoragePlugin_FFI_STATUS_ERR;
}

static const OvStoragePlugin_PluginVTableV1 g_inspect_plugin_vtable = {
    .struct_size = sizeof(OvStoragePlugin_PluginVTableV1),
    .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
    .drop = inspect_fixture_drop,
    .create_backend = inspect_fixture_create_backend,
};

static const OvStoragePlugin_LayerKindDescriptor g_inspect_descriptor = {
    .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
    .layer_type = OvStoragePlugin_LayerType_Backend,
    .accepts_connections = true,
    .kind = {g_inspect_kind, sizeof(g_inspect_kind) - 1},
    .display_name = {g_inspect_display_name,
                     sizeof(g_inspect_display_name) - 1},
    .auth_capable = false,
};

OVC_TEST_EXPORT const OvStoragePlugin_PluginManifestV1
    ovstorage_plugin_manifest_v1 = {
        .struct_size = sizeof(OvStoragePlugin_PluginManifestV1),
        .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
        .name = "ovstorage-c-source-cc-test-inspect",
        .version = "0.0.0",
        .test_only = true,
};

OVC_TEST_EXPORT OvStoragePlugin_PluginInitResultV1
ovstorage_plugin_init_v1(const OvStoragePlugin_HostCallbacks *host)
{
    OvStoragePlugin_PluginInitResultV1 result;

    (void)host;
    memset(&result, 0, sizeof(result));
    result.struct_size = sizeof(result);
    result.abi_version =
        OVSTORAGE_PLUGIN_ABI_VERSION;
    result.plugin_state = &g_inspect_plugin_state;
    result.plugin_vtable = &g_inspect_plugin_vtable;
    result.kinds = &g_inspect_descriptor;
    result.kind_count = 1;
    return result;
}

#else /* OVC_INSPECT_FIXTURE */

/* internal.h must precede every libc header in this translation unit. */
#include "../../../../ovstorage-c-source/src/internal.h"
#include "../../../../ovstorage-c-source/src/temp_dir.h"

#include "file_url.h"
#include "ovstorage_defaults.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#define fopen(path, mode) ovc_test_fopen(path, mode)
#define close(descriptor) _close(descriptor)
#define dup(descriptor) _dup(descriptor)
#define dup2(source, destination) _dup2((source), (destination))
#define fileno(stream) _fileno(stream)
#define STDERR_FILENO 2
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "anonymous_temp_file.h"

#if defined(NDEBUG)
#error "the C source contract tests require assertions"
#endif

/* Each bounded wait names its contract and what it waited for before aborting. */
static void streams_fail_line(const char *contract, int line)
{
    fprintf(stderr, "streams_c FAILED in %s at line %d: ", contract, line);
}

static void streams_fail(void)
{
    (void)fflush(stdout);
    (void)fflush(stderr);
    abort();
}

#define streams_expect_before(now, deadline, ...)                          \
    do {                                                                 \
        if (!((now) < (deadline))) {                                      \
            streams_fail_line(__func__, __LINE__);                        \
            fprintf(stderr, __VA_ARGS__);                                \
            streams_fail();                                              \
        }                                                                \
    } while (0)

#define STREAMS_WAIT_TIMEOUT_NS UINT64_C(5000000000)

/* dispatch.c owns this deliberately-private constructor. The cc-test uses it
 * to put a controlled vtable behind the exact public LayerHandle dispatch.
 * The strings are the stack's product identity and persistence ID; NULL
 * declares none, so the stub sees the caller's config verbatim. */
OvStorage_LayerHandle *ovc_dispatch_layer_handle_create(
    OvStoragePlugin_LayerHandle root,
    ovc_layer_factory *const *factories,
    size_t factory_count,
    const char *product_name,
    const char *product_version,
    const char *persistence_id,
    ovc_connection_schema *connection_schemas,
    size_t connection_schema_count);

/* dispatch.c's deliberately-private introspection twin: the number of stream
 * pumps currently registered on a handle. The reap pin below uses it to
 * assert completed auth pumps detach at their terminal, not at destroy. */
size_t ovc_dispatch_registered_pump_count(OvStorage_LayerHandle *handle);
size_t ovc_dispatch_watch_queue_capacity(OvStorage_LayerHandle *handle);

#if defined(OVC_ABI_ALLOC_FAILURE_TEST)
/* Implemented by leak_contracts_main.c in the instrumented contract binary. */
void ovc_test_abi_alloc_arm(size_t byte_count, const char *site);
int ovc_test_abi_alloc_expect_fired(const char *site);
#endif

int ovstorage_c_source_connection_watch_contract(void);
int ovstorage_c_source_connection_watch_concurrency_contract(void);
int ovstorage_c_source_connection_watch_router_contract(const char *plugin_path);

static void test_sleep_ns(ovc_mutex *mutex,
                          ovc_cond *cond,
                          uint64_t wait_ns);
static OvStoragePlugin_Str test_owned_str(const char *value);
static OvStoragePlugin_Bytes test_owned_bytes(const uint8_t *data, size_t len);
static OvStoragePlugin_Connection *stub_connection(const char *id,
                                                   const char *display_name);
static OvStoragePlugin_List_SecretBundleEntry stub_credentials_entries(void);

typedef struct TestIoResult {
    ovc_completion_latch completed;
    OvStorage_Status status;
    OvStorage_Info *info;
    OvStorage_Bytes bytes;
    int callback_count;
    int had_error;
    char error_message[128];
} TestIoResult;

static void test_io_result_init(TestIoResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_completion_latch_init(&result->completed) == 0);
}

static void test_info_complete(OvStorage_Status status,
                               OvStorage_Info *info,
                               const OvStorage_Error *error,
                               void *user_data)
{
    TestIoResult *result;
    const char *message;
    size_t message_len;

    result = (TestIoResult *)user_data;
    result->status = status;
    result->info = info;
    result->had_error = error != NULL;
    message = error == NULL ? NULL : ovstorage_error_message(error);
    if (message != NULL) {
        message_len = strlen(message);
        assert(message_len < sizeof(result->error_message));
        memcpy(result->error_message, message, message_len + 1);
    }
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_read_complete(OvStorage_Status status,
                               OvStorage_Bytes bytes,
                               OvStorage_Info *info,
                               const OvStorage_Error *error,
                               void *user_data)
{
    TestIoResult *result;

    result = (TestIoResult *)user_data;
    result->status = status;
    result->bytes = bytes;
    result->info = info;
    result->had_error = error != NULL;
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_io_result_wait(TestIoResult *result)
{
    assert(ovc_completion_latch_wait(&result->completed) == 0);
}

static void test_io_result_destroy(TestIoResult *result)
{
    ovstorage_info_destroy(result->info);
    ovstorage_bytes_destroy(&result->bytes);
    assert(ovc_completion_latch_destroy(&result->completed) == 0);
}

typedef struct BlockingPullState {
    ovc_mutex mutex;
    ovc_cond changed;
    int block;
    int fail_on_wake;
    int yield_failed_events;
    int yield_cancelled;
    int yield_nul_progress;
    int yield_credentials_success;
    int yield_credentials_success_empty;
    struct StubLayer *auth_layer;
    char auth_id[64];
    char auth_target[64];
    int auth_update_pending;
    int entered;
    int wake;
    int sequence;
    int next_return_sequence;
    int drop_sequence;
    int next_count;
    int drop_count;
    OvStoragePlugin_CancelTokenFFI cancel;
    uint64_t cancel_subscription;
} BlockingPullState;

static void blocking_pull_wake(void *user_data)
{
    BlockingPullState *state;

    state = (BlockingPullState *)user_data;
    assert(ovc_mutex_lock(&state->mutex) == 0);
    state->wake = 1;
    assert(ovc_cond_broadcast(&state->changed) == 0);
    assert(ovc_mutex_unlock(&state->mutex) == 0);
}

static BlockingPullState *blocking_pull_create(
    const OvStoragePlugin_CancelTokenFFI *cancel,
    int block)
{
    BlockingPullState *state;

    assert(cancel != NULL);
    assert(cancel->state != NULL);
    assert(cancel->clone != NULL);
    assert(cancel->register_callback != NULL);
    state = (BlockingPullState *)calloc(1, sizeof(*state));
    assert(state != NULL);
    assert(ovc_mutex_init(&state->mutex) == 0);
    assert(ovc_cond_init(&state->changed) == 0);
    state->block = block;
    state->cancel = *cancel;
    state->cancel.state = cancel->clone(cancel->state);
    assert(state->cancel.state != NULL);
    state->cancel_subscription = state->cancel.register_callback(
        state->cancel.state, blocking_pull_wake, state);
    assert(state->cancel_subscription != 0);
    return state;
}

static uint32_t blocking_pull_next(
    BlockingPullState *state)
{
    assert(ovc_mutex_lock(&state->mutex) == 0);
    state->entered = 1;
    assert(ovc_cond_broadcast(&state->changed) == 0);
    while (state->block && !state->wake) {
        assert(ovc_cond_wait(&state->changed, &state->mutex) == 0);
    }
    ++state->next_count;
    state->next_return_sequence = ++state->sequence;
    assert(ovc_mutex_unlock(&state->mutex) == 0);
    return OvStoragePlugin_StreamStep_Ended;
}

static void blocking_pull_drop(void *opaque)
{
    BlockingPullState *state;

    state = (BlockingPullState *)opaque;
    state->cancel.unregister_callback(state->cancel.state,
                                      state->cancel_subscription);
    state->cancel.drop(state->cancel.state);
    assert(ovc_mutex_lock(&state->mutex) == 0);
    state->drop_sequence = ++state->sequence;
    ++state->drop_count;
    assert(ovc_cond_broadcast(&state->changed) == 0);
    assert(ovc_mutex_unlock(&state->mutex) == 0);
}

static void blocking_pull_wait_entered(BlockingPullState *state)
{
    assert(ovc_mutex_lock(&state->mutex) == 0);
    while (!state->entered) {
        assert(ovc_cond_wait(&state->changed, &state->mutex) == 0);
    }
    assert(ovc_mutex_unlock(&state->mutex) == 0);
}

static void blocking_pull_wait_dropped_at(BlockingPullState *state,
                                          const char *contract, int line)
{
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(5000000000);

    assert(ovc_mutex_lock(&state->mutex) == 0);
    while (state->drop_count == 0) {
        uint64_t now = ovc_monotonic_ns();
        int result;
        if (now >= deadline) {
            streams_fail_line(contract, line);
            fprintf(stderr, "pull drop did not happen within 5 s: "
                    "drop_count=%d, next_count=%d, entered=%d\n",
                    state->drop_count, state->next_count, state->entered);
            streams_fail();
        }
        result = ovc_cond_timedwait_ns(&state->changed, &state->mutex,
                                       deadline - now);
        assert(result == 0 || result == ETIMEDOUT);
    }
    assert(ovc_mutex_unlock(&state->mutex) == 0);
}

#define blocking_pull_wait_dropped(state) \
    blocking_pull_wait_dropped_at((state), __func__, __LINE__)

static void blocking_pull_assert_dropped_once(BlockingPullState *state)
{
    assert(ovc_mutex_lock(&state->mutex) == 0);
    assert(state->next_count == 1);
    assert(state->drop_count == 1);
    assert(state->next_return_sequence != 0);
    assert(state->next_return_sequence < state->drop_sequence);
    assert(ovc_mutex_unlock(&state->mutex) == 0);
}

static void blocking_pull_destroy(BlockingPullState *state)
{
    assert(ovc_cond_destroy(&state->changed) == 0);
    assert(ovc_mutex_destroy(&state->mutex) == 0);
    free(state);
}

typedef struct StubConnectionFrame {
    int kind; /* 0 Added, 1 Updated, 2 Removed, 3 Snapshot, 4 Transient, 5 End */
    char id[64];
    char target[64]; /* Empty means no owning target. */
    uint32_t auth_tag;
    uint32_t reason;
    int64_t expires_at_unix_ms;
    char display_name[64]; /* Empty defaults to the id. */
} StubConnectionFrame;

/* Lock order: layer->mutex before stream->mutex, never the reverse. */
typedef struct StubConnectionStream {
    ovc_mutex mutex;
    ovc_cond changed;
    StubConnectionFrame frames[64];
    size_t head, tail;
    int wake;
    int next_count, drop_count;
    OvStoragePlugin_CancelTokenFFI cancel;
    uint64_t cancel_subscription;
    int ended;
    struct StubLayer *layer;
    struct StubConnectionStream *retained_next;
} StubConnectionStream;

typedef struct StubLayer {
    OvStoragePlugin_LayerVTableV1 vtable;
    ovc_mutex mutex;
    int block_auth;
    int fail_auth;
    int yield_failed_events;
    int yield_cancelled;
    int yield_nul_progress;
    int yield_credentials_success;
    int yield_credentials_success_empty;
    int watch_mode;
    int connections_mode; /* 0 unsupported, 1 snapshot + stream, 2 snapshot only */
    int connection_script; /* -1 manual, 0 canned changes, 1 End only */
    StubConnectionFrame rows[8];
    size_t row_count;
    StubConnectionStream *connection_stream;
    /* Retain counters through relistings; layer teardown frees these states. */
    StubConnectionStream *connection_streams;
    int list_connections_calls;
    int add_connection_calls;
    int remove_connection_calls;
    int fail_watch_open;
    int block_watch_open;
    int watch_open_entered;
    int watch_open_released;
    int redirect_overflow;
    uint64_t watch_poll_interval_ms;
    int drop_count;
    BlockingPullState *last_pull;
    ovc_mutex barrier_mutex;
    ovc_cond barrier_changed;
    int barrier_arrivals;
    int barrier_timed_out;
    /* `stub_update_connection_credentials` copies its request's credentials
     * here (still in plugin form) so the auth-credentials round-trip test
     * can inspect what the host re-encoded, after the async call
     * completes. */
    OvStoragePlugin_SecretBundle captured_update_credentials;
    int captured_update_credentials_present;
} StubLayer;

void ovstorage_c_source_stub_connections_push(StubLayer *layer,
                                             StubConnectionFrame frame);
void ovstorage_c_source_stub_revoke_connection(StubLayer *layer, const char *id);
OvStoragePlugin_LayerHandle ovstorage_c_source_new_ops_stub_root(void);
void ovstorage_c_source_new_ops_stub_arm_connection_script(int script);
void ovstorage_c_source_new_ops_stub_push_connection_snapshot(int shared_ids);
void ovstorage_c_source_new_ops_stub_push_connection_change(
    int kind, const char *id, const char *target, int64_t expires_at_unix_ms);
void ovstorage_c_source_new_ops_stub_wait_connection_idle(void);
void ovstorage_c_source_new_ops_stub_reset_io_barrier(void);
int ovstorage_c_source_new_ops_stub_barrier_rendezvoused(void);

static void stub_connection_auth_change(
    StubLayer *layer, const char *id, const char *target,
    uint32_t auth_tag,
    uint32_t reason, int64_t expires_at_unix_ms);
static void stub_connections_push_locked(StubLayer *layer,
                                         StubConnectionFrame frame);
static void stub_connection_script_snapshot(StubLayer *layer);
static void stub_connection_script_enqueue(StubLayer *layer);

static void stub_connection_key_copy(char out[64], OvStoragePlugin_Str value)
{
    assert(value.len < 64);
    if (value.len != 0) {
        assert(value.ptr != NULL);
        memcpy(out, value.ptr, value.len);
    }
    out[value.len] = '\0';
}

typedef struct StubWatchState {
    int mode;
    int index;
    BlockingPullState *pull;
} StubWatchState;

static uint32_t stub_auth_next(
    void *opaque,
    OvStoragePlugin_AuthEvent *out_event,
    OvStoragePlugin_Error *out_error)
{
    static const char failure_message[] = "stub auth transient failure";
    BlockingPullState *state;
    uint32_t step;

    state = (BlockingPullState *)opaque;
    /* The event flags are initialized before handoff and then accessed only
     * by the pump, so these reads need no lock. */
    /* The next pull follows delivery of the Succeeded event. */
    if (state->auth_update_pending) {
        state->auth_update_pending = 0;
        stub_connection_auth_change(
            state->auth_layer, state->auth_id, state->auth_target,
            OvStoragePlugin_ConnectionAuthStateTag_Authenticated,
            OvStoragePlugin_AuthReasonTag_NeverAuthenticated, -1);
    }
    if (state->yield_failed_events) {
        --state->yield_failed_events;
        memset(out_event, 0, sizeof(*out_event));
        out_event->tag = OvStoragePlugin_AuthEventTag_Failed;
        out_event->failed.error_code = OvStoragePlugin_ErrorCode_AuthRequired;
        out_event->failed.error_message = test_owned_str(
            state->yield_failed_events ? "first auth failure" : "last auth failure");
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (state->yield_cancelled) {
        state->yield_cancelled = 0;
        memset(out_event, 0, sizeof(*out_event));
        out_event->tag = OvStoragePlugin_AuthEventTag_Cancelled;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (state->yield_credentials_success) {
        OvStoragePlugin_Connection *connection;

        state->yield_credentials_success = 0;
        connection = stub_connection("cred-conn", "Cred Result");
        memset(out_event, 0, sizeof(*out_event));
        out_event->tag = OvStoragePlugin_AuthEventTag_Succeeded;
        out_event->succeeded.connection = *connection;
        /* The struct was copied by value above; only the outer allocation
         * is this function's to free, not the nested owned strings it
         * still points at. */
        ovc_abi_free(connection);
        out_event->succeeded.credentials.present = true;
        out_event->succeeded.credentials.value.entries =
            stub_credentials_entries();
        state->auth_update_pending = 1;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (state->yield_credentials_success_empty) {
        OvStoragePlugin_Connection *connection;

        state->yield_credentials_success_empty = 0;
        connection = stub_connection("cred-conn", "Cred Result Empty");
        memset(out_event, 0, sizeof(*out_event));
        out_event->tag = OvStoragePlugin_AuthEventTag_Succeeded;
        out_event->succeeded.connection = *connection;
        ovc_abi_free(connection);
        /* Present, but with no entries: an explicit, valid request to
         * replace/clear the connection's credentials, distinct from the
         * field being absent altogether. */
        out_event->succeeded.credentials.present = true;
        out_event->succeeded.credentials.value.entries.ptr = NULL;
        out_event->succeeded.credentials.value.entries.len = 0;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (state->yield_nul_progress) {
        /* Interior NUL included: the dispatcher must convert this lossily
         * ("step\0one" -> "step\\0one") instead of failing the flow. */
        static const char nul_message[] = "step\0one";
        char *copy;

        state->yield_nul_progress = 0;
        copy = (char *)ovc_abi_alloc(sizeof(nul_message) - 1);
        assert(copy != NULL);
        memcpy(copy, nul_message, sizeof(nul_message) - 1);
        memset(out_event, 0, sizeof(*out_event));
        out_event->tag = OvStoragePlugin_AuthEventTag_Progress;
        out_event->progress.message.ptr = copy;
        out_event->progress.message.len = sizeof(nul_message) - 1;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    step = blocking_pull_next(state);
    if (state->fail_on_wake) {
        static const char hint[] = "Retry once the upstream settles.";
        char *copy;
        char *hint_copy;

        /* Minted with the ABI allocator: the dispatcher releases plugin
         * error messages with ovc_abi_free. */
        copy = (char *)ovc_abi_alloc(sizeof(failure_message));
        assert(copy != NULL);
        memcpy(copy, failure_message, sizeof(failure_message));
        memset(out_error, 0, sizeof(*out_error));
        out_error->code = OvStoragePlugin_ErrorCode_Transient;
        out_error->message_ptr = copy;
        out_error->message_len = sizeof(failure_message) - 1;
        /* A recovery hint, owned by the error exactly like the message. A
         * reclamation path that releases the message but not this one is a
         * leak the sanitizer leg reports; the hint is what a real plugin
         * attaches via with_next_action. */
        hint_copy = (char *)ovc_abi_alloc(sizeof(hint) - 1);
        assert(hint_copy != NULL);
        memcpy(hint_copy, hint, sizeof(hint) - 1);
        out_error->next_action.present = true;
        out_error->next_action.value.ptr = hint_copy;
        out_error->next_action.value.len = sizeof(hint) - 1;
        return OvStoragePlugin_StreamStep_Failed;
    }
    return step;
}

static uint32_t stub_watch_next(
    void *opaque,
    OvStoragePlugin_BackendChangeEvent *out_event,
    OvStoragePlugin_Error *out_error)
{
    (void)out_event;
    (void)out_error;
    return blocking_pull_next((BlockingPullState *)opaque);
}

static OvStoragePlugin_Str stub_watch_str(const char *value)
{
    OvStoragePlugin_Str result;

    result.len = strlen(value);
    result.ptr = (char *)ovc_abi_copy_bytes(value, result.len);
    assert(result.ptr != NULL);
    return result;
}

static int stub_watch_prefix_equals(
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const char *expected)
{
    size_t expected_len;

    expected_len = strlen(expected);
    return request->prefix.len == expected_len &&
           memcmp(request->prefix.ptr, expected, expected_len) == 0;
}

static uint32_t stub_watch_event_next(
    void *opaque,
    OvStoragePlugin_BackendChangeEvent *out_event,
    OvStoragePlugin_Error *out_error)
{
    StubWatchState *state;

    state = (StubWatchState *)opaque;
    memset(out_event, 0, sizeof(*out_event));
    memset(out_error, 0, sizeof(*out_error));
    if (state->mode == 5 && state->index == 0) {
        /* A Lapsed with no `since`: continuity was lost from the open. */
        out_event->tag = OvStoragePlugin_BackendChangeEventTag_Lapsed;
        ++state->index;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (state->mode == 5) {
        return OvStoragePlugin_StreamStep_Ended;
    }
    if (state->mode == 2 && state->index == 0) {
        /* Malformed: a change kind outside the enum the host converts. */
        out_event->tag = OvStoragePlugin_BackendChangeEventTag_Object;
        out_event->object.address =
            stub_watch_str("test://watched/malformed");
        out_event->object.kind = (OvStoragePlugin_ChangeKind)99;
        out_event->object.at_unix_ms = INT64_C(1700000000000);
        ++state->index;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (state->mode != 1 && state->mode != 3 && state->mode != 4 &&
        state->mode != 5) {
        return OvStoragePlugin_StreamStep_Ended;
    }
    if (state->index == 0) {
        out_event->tag = OvStoragePlugin_BackendChangeEventTag_Object;
        out_event->object.address =
            stub_watch_str("test://watched/object");
        out_event->object.kind = OvStoragePlugin_ChangeKind_Modified;
        out_event->object.etag.present = true;
        out_event->object.etag.value = stub_watch_str("etag-1");
        out_event->object.version.present = true;
        out_event->object.version.value = stub_watch_str("version-1");
        out_event->object.size.present = true;
        out_event->object.size.value = 42;
        out_event->object.mtime_unix_ms.present = true;
        out_event->object.mtime_unix_ms.value =
            state->mode == 3 ? -1 : INT64_C(1700000000123);
        out_event->object.at_unix_ms = INT64_C(1700000000000);
        ++state->index;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (state->mode == 4 && state->index == 1) {
        return blocking_pull_next(state->pull);
    }
    if (state->index == 1) {
        out_event->tag = OvStoragePlugin_BackendChangeEventTag_Lapsed;
        out_event->lapsed.since_unix_ms.present = true;
        out_event->lapsed.since_unix_ms.value =
            state->mode == 3 ? -1 : INT64_C(1700000001000);
        ++state->index;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    return OvStoragePlugin_StreamStep_Ended;
}

static void stub_watch_event_drop(void *opaque)
{
    StubWatchState *state;

    state = (StubWatchState *)opaque;
    if (state->pull != NULL) {
        blocking_pull_drop(state->pull);
        blocking_pull_destroy(state->pull);
    }
    free(state);
}

static void stub_layer_drop(void *opaque)
{
    StubLayer *layer;

    layer = (StubLayer *)opaque;
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    ++layer->drop_count;
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
}

static void stub_take_auth_request(
    const OvStoragePlugin_AuthenticateRequest *request)
{
    if (request == NULL) {
        return;
    }
    /* The dispatcher mints moved-in request payloads with ovc_abi_alloc, so
     * the stub that takes them must release them with the matching
     * ovc_abi_free rather than the CRT allocator. */
    ovc_abi_free(request->key.target.ptr);
    ovc_abi_free(request->key.id.ptr);
}

static void stub_authenticate(
    void *opaque,
    const OvStoragePlugin_AuthenticateRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    StubLayer *layer;
    BlockingPullState *pull;
    OvStoragePlugin_AuthEventStream *stream;

    layer = (StubLayer *)opaque;
    pull = blocking_pull_create(cancel, layer->block_auth);
    pull->fail_on_wake = layer->fail_auth;
    pull->yield_failed_events = layer->yield_failed_events;
    pull->yield_cancelled = layer->yield_cancelled;
    pull->yield_nul_progress = layer->yield_nul_progress;
    pull->yield_credentials_success = layer->yield_credentials_success;
    if (pull->yield_credentials_success) {
        pull->auth_layer = layer;
        stub_connection_key_copy(pull->auth_id, request->key.id);
        stub_connection_key_copy(pull->auth_target, request->key.target);
    }
    pull->yield_credentials_success_empty =
        layer->yield_credentials_success_empty;
    /* ABI mint: the dispatcher reclaims this outer block with ovc_abi_free
     * in ovc_dispatch_auth_stream_reclaim. */
    stream = (OvStoragePlugin_AuthEventStream *)ovc_abi_alloc(sizeof(*stream));
    assert(stream != NULL);
    memset(stream, 0, sizeof(*stream));
    stream->state = pull;
    stream->next_fn = stub_auth_next;
    stream->drop_fn = blocking_pull_drop;
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    assert(layer->last_pull == NULL);
    layer->last_pull = pull;
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
    stub_take_auth_request(request);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, stream, NULL, user_data);
}

static void stub_watch_directory(
    void *opaque,
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    StubLayer *layer;
    BlockingPullState *pull;
    StubWatchState *events;
    OvStoragePlugin_BackendChangeStream *stream;
    OvStoragePlugin_WatchDirectoryRequest moved;

    layer = (StubLayer *)opaque;
    if (stub_watch_prefix_equals(request, "test://watched-default/")) {
        assert(!request->options.recursive);
        assert(request->options.include_metadata_changes);
        assert(request->options.poll_interval_ms == 1000);
    }
    layer->watch_poll_interval_ms = request->options.poll_interval_ms;
    if (layer->fail_watch_open) {
        OvStoragePlugin_Error *error;

        error = (OvStoragePlugin_Error *)ovc_abi_alloc(sizeof(*error));
        assert(error != NULL);
        memset(error, 0, sizeof(*error));
        error->code = OvStoragePlugin_ErrorCode_Internal;
        error->message_ptr = (char *)ovc_abi_copy_bytes(
            "stub watch failed before stream creation", 40);
        assert(error->message_ptr != NULL);
        error->message_len = 40;
        moved = *request;
        ovstorage_plugin_str_free(&moved.prefix);
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL, error, user_data);
        return;
    }
    /* The runtime proxy bridges this pull slot to push and reclaims the
     * stream with the matching ABI allocator. */
    stream = (OvStoragePlugin_BackendChangeStream *)ovc_abi_alloc(
        sizeof(*stream));
    assert(stream != NULL);
    memset(stream, 0, sizeof(*stream));
    if (layer->watch_mode == 0) {
        pull = blocking_pull_create(cancel, 1);
        stream->state = pull;
        stream->next_fn = stub_watch_next;
        stream->drop_fn = blocking_pull_drop;
        assert(ovc_mutex_lock(&layer->mutex) == 0);
        assert(layer->last_pull == NULL);
        layer->last_pull = pull;
        assert(ovc_mutex_unlock(&layer->mutex) == 0);
    } else {
        events = (StubWatchState *)calloc(1, sizeof(*events));
        assert(events != NULL);
        events->mode =
            stub_watch_prefix_equals(request, "test://throwing-watch/")
                ? 4
                : layer->watch_mode;
        if (events->mode == 4) {
            events->pull = blocking_pull_create(cancel, 1);
        }
        stream->state = events;
        stream->next_fn = stub_watch_event_next;
        stream->drop_fn = stub_watch_event_drop;
    }
    moved = *request;
    ovstorage_plugin_str_free(&moved.prefix);
    if (layer->block_watch_open) {
        assert(ovc_mutex_lock(&layer->mutex) == 0);
        layer->watch_open_entered = 1;
        assert(ovc_cond_broadcast(&layer->barrier_changed) == 0);
        while (!layer->watch_open_released) {
            assert(ovc_cond_wait(&layer->barrier_changed, &layer->mutex) == 0);
        }
        assert(ovc_mutex_unlock(&layer->mutex) == 0);
    }
    on_complete(OvStoragePlugin_FFI_STATUS_OK, stream, NULL, user_data);
}

static void stub_io_barrier(StubLayer *layer)
{
    uint64_t deadline;
    uint64_t now;
    int result;

    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    assert(ovc_mutex_lock(&layer->barrier_mutex) == 0);
    ++layer->barrier_arrivals;
    assert(ovc_cond_broadcast(&layer->barrier_changed) == 0);
    while (layer->barrier_arrivals != 2 && !layer->barrier_timed_out) {
        now = ovc_monotonic_ns();
        if (now >= deadline) {
            layer->barrier_timed_out = 1;
            assert(ovc_cond_broadcast(&layer->barrier_changed) == 0);
            break;
        }
        result = ovc_cond_timedwait_ns(&layer->barrier_changed,
                                       &layer->barrier_mutex,
                                       deadline - now);
        if (result == ETIMEDOUT) {
            layer->barrier_timed_out = 1;
            assert(ovc_cond_broadcast(&layer->barrier_changed) == 0);
        } else {
            assert(result == 0);
        }
    }
    assert(ovc_mutex_unlock(&layer->barrier_mutex) == 0);
}

static void stub_fill_info(OvStoragePlugin_ObjectInfo *info,
                           OvStoragePlugin_Str address,
                           uint64_t size)
{
    memset(info, 0, sizeof(*info));
    info->address = address;
    info->kind = OvStoragePlugin_ObjectKindV1_File;
    info->size.present = true;
    info->size.value = size;
}

static int stub_str_eq(OvStoragePlugin_Str value, const char *expected)
{
    size_t length;

    length = strlen(expected);
    return value.ptr != NULL && value.len == length &&
           memcmp(value.ptr, expected, length) == 0;
}

static OvStoragePlugin_Connection *stub_connection_full(
    const char *id,
    const char *display_name,
    const char *owning_target,
    uint32_t auth_tag,
    uint32_t reason,
    int64_t expires_at_unix_ms_or_negative)
{
    OvStoragePlugin_Connection *connection;

    connection = (OvStoragePlugin_Connection *)ovc_abi_alloc(
        sizeof(*connection));
    assert(connection != NULL);
    memset(connection, 0, sizeof(*connection));
    connection->id.id = test_owned_str(id);
    connection->backend_kind = test_owned_str("stub-kind");
    connection->display_name = test_owned_str(display_name);
    connection->source.tag =
        OvStoragePlugin_ConnectionSourceTag_Runtime;
    connection->source.runtime.persisted = true;
    if (owning_target != NULL) {
        connection->owning_target.present = true;
        connection->owning_target.value = test_owned_str(owning_target);
    }
    connection->auth_state.tag = auth_tag;
    if (auth_tag == OvStoragePlugin_ConnectionAuthStateTag_Authenticated &&
        expires_at_unix_ms_or_negative >= 0) {
        connection->auth_state.authenticated.expires_at_unix_ms.present = true;
        connection->auth_state.authenticated.expires_at_unix_ms.value =
            expires_at_unix_ms_or_negative;
    } else if (auth_tag == OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth) {
        connection->auth_state.awaiting_auth.reason.tag = reason;
    }
    return connection;
}

static OvStoragePlugin_Connection *stub_connection(
    const char *id,
    const char *display_name)
{
    return stub_connection_full(
        id, display_name, NULL,
        OvStoragePlugin_ConnectionAuthStateTag_Authenticated,
        OvStoragePlugin_AuthReasonTag_NeverAuthenticated, -1);
}

static OvStoragePlugin_Connection *stub_connection_row(
    const StubConnectionFrame *row)
{
    return stub_connection_full(
        row->id, row->display_name[0] == '\0' ? row->id : row->display_name,
        row->target[0] == '\0' ? NULL : row->target,
        row->auth_tag, row->reason, row->expires_at_unix_ms);
}

/* Caller holds layer->mutex so snapshots and producer updates are atomic. */
static OvStoragePlugin_List_Connection stub_connection_rows(StubLayer *layer)
{
    OvStoragePlugin_List_Connection rows;
    size_t index;

    assert(layer->row_count <= sizeof(layer->rows) / sizeof(layer->rows[0]));
    rows.len = layer->row_count;
    rows.ptr = (OvStoragePlugin_Connection *)ovc_abi_alloc(
        (rows.len == 0 ? 1 : rows.len) * sizeof(*rows.ptr));
    assert(rows.ptr != NULL);
    for (index = 0; index < rows.len; ++index) {
        OvStoragePlugin_Connection *connection;

        connection = stub_connection_row(&layer->rows[index]);
        rows.ptr[index] = *connection;
        ovc_abi_free(connection);
    }
    return rows;
}

static void stub_connection_stream_wake(void *opaque)
{
    StubConnectionStream *stream = (StubConnectionStream *)opaque;

    assert(ovc_mutex_lock(&stream->mutex) == 0);
    stream->wake = 1;
    assert(ovc_cond_broadcast(&stream->changed) == 0);
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
}

static StubConnectionStream *stub_connection_stream_create(
    const OvStoragePlugin_CancelTokenFFI *cancel)
{
    StubConnectionStream *stream;

    assert(cancel != NULL && cancel->state != NULL);
    assert(cancel->clone != NULL && cancel->register_callback != NULL);
    stream = (StubConnectionStream *)ovc_abi_alloc(sizeof(*stream));
    assert(stream != NULL);
    memset(stream, 0, sizeof(*stream));
    assert(ovc_mutex_init(&stream->mutex) == 0);
    assert(ovc_cond_init(&stream->changed) == 0);
    stream->cancel = *cancel;
    stream->cancel.state = cancel->clone(cancel->state);
    assert(stream->cancel.state != NULL);
    stream->cancel_subscription = stream->cancel.register_callback(
        stream->cancel.state, stub_connection_stream_wake, stream);
    assert(stream->cancel_subscription != 0);
    return stream;
}

static uint32_t stub_connection_stream_next(
    void *opaque,
    OvStoragePlugin_ConnectionChange *out_item,
    OvStoragePlugin_Error *out_error)
{
    StubConnectionStream *stream = (StubConnectionStream *)opaque;
    StubConnectionFrame frame;

    assert(ovc_mutex_lock(&stream->mutex) == 0);
    ++stream->next_count;
    assert(ovc_cond_broadcast(&stream->changed) == 0);
    while (stream->head == stream->tail && !stream->wake && !stream->ended) {
        assert(ovc_cond_wait(&stream->changed, &stream->mutex) == 0);
    }
    if (stream->ended || stream->head == stream->tail) {
        stream->ended = 1;
        assert(ovc_mutex_unlock(&stream->mutex) == 0);
        return OvStoragePlugin_StreamStep_Ended;
    }
    frame = stream->frames[stream->head++ % 64];
    if (frame.kind == 5) {
        stream->ended = 1;
        assert(ovc_mutex_unlock(&stream->mutex) == 0);
        return OvStoragePlugin_StreamStep_Ended;
    }
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
    if (frame.kind == 4) {
        memset(out_error, 0, sizeof(*out_error));
        out_error->code = OvStoragePlugin_ErrorCode_ResourceExhausted;
        out_error->message_ptr = (char *)ovc_abi_copy_bytes("stub lag", 8);
        assert(out_error->message_ptr != NULL);
        out_error->message_len = 8;
        return OvStoragePlugin_StreamStep_TransientError;
    }
    memset(out_item, 0, sizeof(*out_item));
    if (frame.kind == 0 || frame.kind == 1) {
        OvStoragePlugin_Connection *connection = stub_connection_row(&frame);

        out_item->tag = frame.kind == 0 ? OvStoragePlugin_ConnectionChangeTag_Added
                                         : OvStoragePlugin_ConnectionChangeTag_Updated;
        out_item->connection.present = true;
        out_item->connection.value = *connection;
        ovc_abi_free(connection);
    } else if (frame.kind == 2) {
        out_item->tag = OvStoragePlugin_ConnectionChangeTag_Removed;
        out_item->removed_id.present = true;
        out_item->removed_id.value.id = test_owned_str(frame.id);
    } else {
        assert(frame.kind == 3);
        out_item->tag = OvStoragePlugin_ConnectionChangeTag_Snapshot;
        assert(ovc_mutex_lock(&stream->layer->mutex) == 0);
        out_item->connections = stub_connection_rows(stream->layer);
        assert(ovc_mutex_unlock(&stream->layer->mutex) == 0);
    }
    return OvStoragePlugin_StreamStep_Yielded;
}

static void stub_connection_stream_drop(void *opaque)
{
    StubConnectionStream *stream = (StubConnectionStream *)opaque;

    stream->cancel.unregister_callback(stream->cancel.state,
                                        stream->cancel_subscription);
    stream->cancel.drop(stream->cancel.state);
    assert(ovc_mutex_lock(&stream->layer->mutex) == 0);
    if (stream->layer->connection_stream == stream) {
        stream->layer->connection_stream = NULL;
    }
    assert(ovc_mutex_lock(&stream->mutex) == 0);
    ++stream->drop_count;
    assert(ovc_cond_broadcast(&stream->changed) == 0);
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
    assert(ovc_mutex_unlock(&stream->layer->mutex) == 0);
}

static void stub_list_connections(
    void *opaque,
    const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    StubLayer *layer = (StubLayer *)opaque;
    OvStoragePlugin_ListConnectionsResult *result;

    ovstorage_plugin_list_connections_request_release(request);
    result = (OvStoragePlugin_ListConnectionsResult *)ovc_abi_alloc(sizeof(*result));
    assert(result != NULL);
    memset(result, 0, sizeof(*result));
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    assert(layer->connections_mode == 1 || layer->connections_mode == 2);
    ++layer->list_connections_calls;
    if (layer->connection_script >= 0) {
        stub_connection_script_snapshot(layer);
    }
    result->snapshot.connections = stub_connection_rows(layer);
    result->snapshot.updates = layer->connections_mode == 1;
    if (result->snapshot.updates) {
        StubConnectionStream *stream = stub_connection_stream_create(cancel);

        stream->layer = layer;
        stream->retained_next = layer->connection_streams;
        layer->connection_streams = stream;
        layer->connection_stream = stream;
        result->updates = (OvStoragePlugin_ConnectionChangeStream *)ovc_abi_alloc(
            sizeof(*result->updates));
        assert(result->updates != NULL);
        result->updates->state = stream;
        result->updates->next_fn = stub_connection_stream_next;
        result->updates->drop_fn = stub_connection_stream_drop;
        if (layer->connection_script >= 0) {
            stub_connection_script_enqueue(layer);
        }
    }
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

/* Caller holds layer->mutex; stream drop takes the same lock. */
static void stub_connections_push_locked(StubLayer *layer,
                                         StubConnectionFrame frame)
{
    StubConnectionStream *stream;
    size_t index;

    assert(frame.kind >= 0 && frame.kind <= 5);
    assert(memchr(frame.id, '\0', sizeof(frame.id)) != NULL);
    assert(memchr(frame.target, '\0', sizeof(frame.target)) != NULL);
    assert(memchr(frame.display_name, '\0', sizeof(frame.display_name)) != NULL);
    stream = layer->connection_stream;
    if (stream == NULL) {
        return;
    }
    assert(ovc_mutex_lock(&stream->mutex) == 0);
    if (stream->ended) {
        assert(ovc_mutex_unlock(&stream->mutex) == 0);
        return;
    }
    assert(stream->drop_count == 0);
    assert(stream->tail - stream->head < 64);
    if (frame.kind <= 2) {
        /* The script identifies a producer row by (target, id), even though
         * Removed deliberately transmits only the id across the ABI. */
        for (index = 0; index < layer->row_count; ++index) {
            if (strcmp(layer->rows[index].id, frame.id) == 0 &&
                strcmp(layer->rows[index].target, frame.target) == 0) {
                break;
            }
        }
        if (frame.kind == 2) {
            if (index < layer->row_count) {
                --layer->row_count;
                memmove(&layer->rows[index], &layer->rows[index + 1],
                        (layer->row_count - index) * sizeof(layer->rows[0]));
            }
        } else {
            if (index == layer->row_count) {
                assert(layer->row_count < sizeof(layer->rows) / sizeof(layer->rows[0]));
                ++layer->row_count;
            }
            layer->rows[index] = frame;
        }
    }
    stream->frames[stream->tail++ % 64] = frame;
    assert(ovc_cond_broadcast(&stream->changed) == 0);
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
}

void ovstorage_c_source_stub_connections_push(StubLayer *layer,
                                             StubConnectionFrame frame)
{
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    stub_connections_push_locked(layer, frame);
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
}

/* Mutation slots used by the watch contracts: each successful operation
 * commits the rows listed by the fixture and publishes its matching change. */
static void stub_add_connection(
    void *opaque, const OvStoragePlugin_LayerConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete, void *user_data)
{
    StubLayer *layer = (StubLayer *)opaque;
    StubConnectionFrame frame;
    OvStoragePlugin_Connection *connection;
    size_t index;

    (void)cancel;
    assert(stub_str_eq(request->connection.backend_kind, "stub-kind"));
    assert(request->connection.config.len == 1);
    assert(stub_str_eq(request->connection.config.ptr[0].key, "id"));
    assert(request->connection.config.ptr[0].value.tag ==
           OvStoragePlugin_ConfigValueTag_String);
    memset(&frame, 0, sizeof(frame));
    stub_connection_key_copy(frame.id,
        request->connection.config.ptr[0].value.string_value);
    stub_connection_key_copy(frame.target, request->target);
    if (request->connection.display_name.present) {
        stub_connection_key_copy(frame.display_name,
                                  request->connection.display_name.value);
    }
    frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
    frame.expires_at_unix_ms = -1;
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    assert(layer->connection_stream != NULL);
    for (index = 0; index < layer->row_count; ++index) {
        assert(strcmp(layer->rows[index].id, frame.id) != 0 ||
               strcmp(layer->rows[index].target, frame.target) != 0);
    }
    stub_connections_push_locked(layer, frame);
    ++layer->add_connection_calls;
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
    connection = stub_connection_row(&frame);
    ovstorage_plugin_layer_connection_request_release(request);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, connection, NULL, user_data);
}

static void stub_remove_connection(
    void *opaque, const OvStoragePlugin_RemoveConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete, void *user_data)
{
    StubLayer *layer = (StubLayer *)opaque;
    StubConnectionFrame frame;
    size_t index;

    (void)cancel;
    memset(&frame, 0, sizeof(frame));
    frame.kind = 2;
    stub_connection_key_copy(frame.id, request->key.id);
    stub_connection_key_copy(frame.target, request->key.target);
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    assert(layer->connection_stream != NULL);
    for (index = 0; index < layer->row_count; ++index) {
        if (strcmp(layer->rows[index].id, frame.id) == 0 &&
            strcmp(layer->rows[index].target, frame.target) == 0) {
            break;
        }
    }
    assert(index < layer->row_count);
    stub_connections_push_locked(layer, frame);
    ++layer->remove_connection_calls;
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
    ovstorage_plugin_remove_connection_request_release(request);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, NULL, NULL, user_data);
}

/* Rebuild the initial rows for every listing, including resyncs. */
static void stub_connection_script_snapshot(StubLayer *layer)
{
    memset(layer->rows, 0, sizeof(layer->rows));
    layer->row_count = 2;
    strcpy(layer->rows[0].id, "alpha");
    strcpy(layer->rows[0].target, "a");
    layer->rows[0].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
    layer->rows[0].expires_at_unix_ms = -1;
    strcpy(layer->rows[1].id, "beta");
    strcpy(layer->rows[1].target, "b");
    layer->rows[1].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth;
    layer->rows[1].reason = OvStoragePlugin_AuthReasonTag_NeverAuthenticated;
    layer->rows[1].expires_at_unix_ms = -1;
}

static void stub_connection_script_enqueue(StubLayer *layer)
{
    StubConnectionFrame frame;

    memset(&frame, 0, sizeof(frame));
    if (layer->connection_script == 0) {
        strcpy(frame.id, "gamma");
        strcpy(frame.target, "a");
        frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth;
        frame.reason = OvStoragePlugin_AuthReasonTag_NeverAuthenticated;
        frame.expires_at_unix_ms = -1;
        stub_connections_push_locked(layer, frame);
        frame.kind = 1;
        frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        frame.expires_at_unix_ms = INT64_C(1700000000123);
        stub_connections_push_locked(layer, frame);
        frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth;
        frame.reason = OvStoragePlugin_AuthReasonTag_RefreshTokenRevoked;
        frame.expires_at_unix_ms = -1;
        stub_connections_push_locked(layer, frame);
        frame.kind = 2;
        strcpy(frame.id, "beta");
        strcpy(frame.target, "b");
        stub_connections_push_locked(layer, frame);
    }
    frame.kind = 5;
    stub_connections_push_locked(layer, frame);
}

/* Fixture shared by the auth-credentials round-trip test: what a plugin's
 * Succeeded auth event reports, and what the test later expects the
 * `update_connection_credentials` re-encode to answer back with. One
 * variant per `OvStoragePlugin_SecretValueTag`, so every arm of
 * `ovc_dispatch_secret_bundle_from_plugin`'s decode (and, on the way back
 * out, `ovc_dispatch_secret_value_copy`'s encode) gets exercised. */
static const uint8_t stub_credentials_bytes_value[] = {0x10, 0x11, 0x12};
static const uint8_t stub_credentials_file_value[] = {0x20, 0x21};
static const uint8_t stub_credentials_oauth_token[] = {0x30, 0x31, 0x32, 0x33};
static const uint8_t stub_credentials_oauth_refresh[] = {0x40, 0x41};
/* An exact millisecond value: the host API's expires_at is nanoseconds, and
 * ms -> ns -> ms is only lossless for a value that started as whole
 * milliseconds, which is all any real caller has to begin with. */
static const int64_t stub_credentials_oauth_expires_at_unix_ms = 1700000000123;
/* A negative expiry selects the fixture's default OAuth expiry. A NULL
 * target selects the retained row by id, as the revoke trigger requires. */
static void stub_connection_auth_change(
    StubLayer *layer, const char *id, const char *target,
    uint32_t auth_tag,
    uint32_t reason, int64_t expires_at_unix_ms)
{
    StubConnectionFrame frame;
    size_t index;

    memset(&frame, 0, sizeof(frame));
    assert(strlen(id) < sizeof(frame.id));
    strcpy(frame.id, id);
    if (target != NULL) {
        assert(strlen(target) < sizeof(frame.target));
        strcpy(frame.target, target);
    }
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    for (index = 0; index < layer->row_count; ++index) {
        if (strcmp(layer->rows[index].id, id) == 0 &&
            (target == NULL || strcmp(layer->rows[index].target, target) == 0)) {
            frame = layer->rows[index];
            break;
        }
    }
    frame.kind = 1;
    frame.auth_tag = auth_tag;
    frame.reason = reason;
    frame.expires_at_unix_ms = expires_at_unix_ms < 0
        ? stub_credentials_oauth_expires_at_unix_ms : expires_at_unix_ms;
    stub_connections_push_locked(layer, frame);
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
}

void ovstorage_c_source_stub_revoke_connection(StubLayer *layer, const char *id)
{
    stub_connection_auth_change(
        layer, id, NULL, OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth,
        OvStoragePlugin_AuthReasonTag_RefreshTokenRevoked, -1);
}

static const uint8_t stub_credentials_mtls_cert[] = {0x50, 0x51, 0x52};
static const uint8_t stub_credentials_mtls_key[] = {0x60, 0x61};

static OvStoragePlugin_List_SecretBundleEntry stub_credentials_entries(void)
{
    OvStoragePlugin_List_SecretBundleEntry entries;
    OvStoragePlugin_SecretBundleEntry *ptr;

    entries.len = 5;
    ptr = (OvStoragePlugin_SecretBundleEntry *)ovc_abi_alloc(
        entries.len * sizeof(*ptr));
    assert(ptr != NULL);
    memset(ptr, 0, entries.len * sizeof(*ptr));

    ptr[0].field = test_owned_str("bytes-field");
    ptr[0].value.tag = OvStoragePlugin_SecretValueTag_Bytes;
    ptr[0].value.bytes.bytes = test_owned_bytes(
        stub_credentials_bytes_value, sizeof(stub_credentials_bytes_value));

    ptr[1].field = test_owned_str("file-field");
    ptr[1].value.tag = OvStoragePlugin_SecretValueTag_File;
    ptr[1].value.file.bytes = test_owned_bytes(
        stub_credentials_file_value, sizeof(stub_credentials_file_value));

    ptr[2].field = test_owned_str("oauth-field");
    ptr[2].value.tag = OvStoragePlugin_SecretValueTag_OAuthToken;
    ptr[2].value.oauth_token.token.bytes = test_owned_bytes(
        stub_credentials_oauth_token, sizeof(stub_credentials_oauth_token));
    ptr[2].value.oauth_token.refresh.present = true;
    ptr[2].value.oauth_token.refresh.value.bytes = test_owned_bytes(
        stub_credentials_oauth_refresh,
        sizeof(stub_credentials_oauth_refresh));
    ptr[2].value.oauth_token.expires_at_unix_ms.present = true;
    ptr[2].value.oauth_token.expires_at_unix_ms.value =
        stub_credentials_oauth_expires_at_unix_ms;

    ptr[3].field = test_owned_str("mtls-field");
    ptr[3].value.tag = OvStoragePlugin_SecretValueTag_MtlsCertPair;
    ptr[3].value.mtls_cert_pair.cert_pem.bytes = test_owned_bytes(
        stub_credentials_mtls_cert, sizeof(stub_credentials_mtls_cert));
    ptr[3].value.mtls_cert_pair.key_pem.bytes = test_owned_bytes(
        stub_credentials_mtls_key, sizeof(stub_credentials_mtls_key));

    ptr[4].field = test_owned_str("system-identity-field");
    ptr[4].value.tag = OvStoragePlugin_SecretValueTag_SystemIdentity;

    entries.ptr = ptr;
    return entries;
}

/* Asserts `entries` (as received by `stub_update_connection_credentials`,
 * i.e. after decode-then-re-encode through the host's public SecretBundle)
 * matches what `stub_credentials_entries` originally reported. Field order
 * is not promised by the host API, so this looks each field up by name
 * instead of assuming `stub_credentials_entries`'s order survived. */
static void stub_credentials_entries_assert_round_tripped(
    const OvStoragePlugin_List_SecretBundleEntry *entries)
{
    size_t index;
    int seen_bytes = 0;
    int seen_file = 0;
    int seen_oauth = 0;
    int seen_mtls = 0;
    int seen_system_identity = 0;

    assert(entries->ptr != NULL);
    assert(entries->len == 5);
    for (index = 0; index < entries->len; ++index) {
        const OvStoragePlugin_SecretBundleEntry *entry = &entries->ptr[index];

        if (stub_str_eq(entry->field, "bytes-field")) {
            assert(!seen_bytes);
            seen_bytes = 1;
            assert(entry->value.tag == OvStoragePlugin_SecretValueTag_Bytes);
            assert(entry->value.bytes.bytes.len ==
                   sizeof(stub_credentials_bytes_value));
            assert(memcmp(entry->value.bytes.bytes.ptr,
                          stub_credentials_bytes_value,
                          sizeof(stub_credentials_bytes_value)) == 0);
        } else if (stub_str_eq(entry->field, "file-field")) {
            assert(!seen_file);
            seen_file = 1;
            assert(entry->value.tag == OvStoragePlugin_SecretValueTag_File);
            assert(entry->value.file.bytes.len ==
                   sizeof(stub_credentials_file_value));
            assert(memcmp(entry->value.file.bytes.ptr,
                          stub_credentials_file_value,
                          sizeof(stub_credentials_file_value)) == 0);
        } else if (stub_str_eq(entry->field, "oauth-field")) {
            assert(!seen_oauth);
            seen_oauth = 1;
            assert(entry->value.tag ==
                   OvStoragePlugin_SecretValueTag_OAuthToken);
            assert(entry->value.oauth_token.token.bytes.len ==
                   sizeof(stub_credentials_oauth_token));
            assert(memcmp(entry->value.oauth_token.token.bytes.ptr,
                          stub_credentials_oauth_token,
                          sizeof(stub_credentials_oauth_token)) == 0);
            assert(entry->value.oauth_token.refresh.present);
            assert(entry->value.oauth_token.refresh.value.bytes.len ==
                   sizeof(stub_credentials_oauth_refresh));
            assert(memcmp(entry->value.oauth_token.refresh.value.bytes.ptr,
                          stub_credentials_oauth_refresh,
                          sizeof(stub_credentials_oauth_refresh)) == 0);
            assert(entry->value.oauth_token.expires_at_unix_ms.present);
            assert(entry->value.oauth_token.expires_at_unix_ms.value ==
                   stub_credentials_oauth_expires_at_unix_ms);
        } else if (stub_str_eq(entry->field, "mtls-field")) {
            assert(!seen_mtls);
            seen_mtls = 1;
            assert(entry->value.tag ==
                   OvStoragePlugin_SecretValueTag_MtlsCertPair);
            assert(entry->value.mtls_cert_pair.cert_pem.bytes.len ==
                   sizeof(stub_credentials_mtls_cert));
            assert(memcmp(entry->value.mtls_cert_pair.cert_pem.bytes.ptr,
                          stub_credentials_mtls_cert,
                          sizeof(stub_credentials_mtls_cert)) == 0);
            assert(entry->value.mtls_cert_pair.key_pem.bytes.len ==
                   sizeof(stub_credentials_mtls_key));
            assert(memcmp(entry->value.mtls_cert_pair.key_pem.bytes.ptr,
                          stub_credentials_mtls_key,
                          sizeof(stub_credentials_mtls_key)) == 0);
        } else if (stub_str_eq(entry->field, "system-identity-field")) {
            assert(!seen_system_identity);
            seen_system_identity = 1;
            assert(entry->value.tag ==
                   OvStoragePlugin_SecretValueTag_SystemIdentity);
        } else {
            fprintf(stderr, "unexpected credential field name\n");
            abort();
        }
    }
    assert(seen_bytes && seen_file && seen_oauth && seen_mtls &&
           seen_system_identity);
}

/* Releases a captured `stub_update_connection_credentials` request's
 * bundle. There is no `ovstorage_plugin_secret_bundle_free`, so this walks
 * the entries the same way `stub_credentials_entries_assert_round_tripped`
 * reads them. */
static void stub_secret_bundle_free(OvStoragePlugin_SecretBundle *bundle)
{
    size_t index;

    for (index = 0; index < bundle->entries.len; ++index) {
        OvStoragePlugin_SecretBundleEntry *entry = &bundle->entries.ptr[index];

        ovstorage_plugin_str_free(&entry->field);
        switch (entry->value.tag) {
        case OvStoragePlugin_SecretValueTag_Bytes:
            ovstorage_plugin_bytes_free(&entry->value.bytes.bytes);
            break;
        case OvStoragePlugin_SecretValueTag_File:
            ovstorage_plugin_bytes_free(&entry->value.file.bytes);
            break;
        case OvStoragePlugin_SecretValueTag_OAuthToken:
            ovstorage_plugin_bytes_free(&entry->value.oauth_token.token.bytes);
            if (entry->value.oauth_token.refresh.present) {
                ovstorage_plugin_bytes_free(
                    &entry->value.oauth_token.refresh.value.bytes);
            }
            break;
        case OvStoragePlugin_SecretValueTag_MtlsCertPair:
            ovstorage_plugin_bytes_free(
                &entry->value.mtls_cert_pair.cert_pem.bytes);
            ovstorage_plugin_bytes_free(
                &entry->value.mtls_cert_pair.key_pem.bytes);
            break;
        case OvStoragePlugin_SecretValueTag_SystemIdentity:
        default:
            break;
        }
    }
    ovc_abi_free(bundle->entries.ptr);
    memset(bundle, 0, sizeof(*bundle));
}

static void stub_get_latest_version(
    void *opaque,
    const OvStoragePlugin_ReadRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_ObjectInfo *info;

    (void)opaque;
    (void)cancel;
    assert(request->struct_size == sizeof(*request));
    assert(stub_str_eq(request->address, "test://latest-version"));
    assert(request->options.struct_size == sizeof(request->options));
    assert(request->options.range.present);
    assert(request->options.range.value.start == 2);
    assert(request->options.range.value.end_inclusive.present);
    assert(request->options.range.value.end_inclusive.value == 4);
    info = (OvStoragePlugin_ObjectInfo *)ovc_abi_alloc(sizeof(*info));
    assert(info != NULL);
    stub_fill_info(info, request->address, UINT64_C(777));
    on_complete(OvStoragePlugin_FFI_STATUS_OK, info, NULL, user_data);
}

static void stub_probe(
    void *opaque,
    const OvStoragePlugin_LayerConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    static const uint8_t expected_secret[] = {1, 2, 3, 4};
    OvStoragePlugin_LayerConnectionRequest moved;
    OvStoragePlugin_Connection *connection;

    (void)opaque;
    (void)cancel;
    moved = *request;
    assert(moved.struct_size == sizeof(moved));
    assert(stub_str_eq(moved.target, "test://probe-target"));
    assert(stub_str_eq(moved.connection.backend_kind, "stub-kind"));
    assert(moved.connection.persist);
    assert(moved.connection.display_name.present);
    assert(stub_str_eq(moved.connection.display_name.value,
                       "Probe Display"));
    assert(moved.connection.config.len == 1);
    assert(stub_str_eq(moved.connection.config.ptr[0].key,
                       "endpoint"));
    assert(moved.connection.config.ptr[0].value.tag ==
           OvStoragePlugin_ConfigValueTag_String);
    assert(stub_str_eq(
        moved.connection.config.ptr[0].value.string_value,
        "test://config-value"));
    assert(moved.connection.credentials.entries.len == 1);
    assert(stub_str_eq(
        moved.connection.credentials.entries.ptr[0].field,
        "token"));
    assert(moved.connection.credentials.entries.ptr[0].value.tag ==
           OvStoragePlugin_SecretValueTag_Bytes);
    assert(moved.connection.credentials.entries.ptr[0].value.bytes.bytes.len ==
           sizeof(expected_secret));
    assert(memcmp(
               moved.connection.credentials.entries.ptr[0]
                   .value.bytes.bytes.ptr,
               expected_secret,
               sizeof(expected_secret)) == 0);
    ovstorage_plugin_str_free(&moved.target);
    ovstorage_plugin_connection_request_free(&moved.connection);
    connection = stub_connection("probe-sentinel", "Probe Result");
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                connection,
                NULL,
                user_data);
}

static void stub_update_connection_attributes(
    void *opaque,
    const OvStoragePlugin_UpdateConnectionAttributesRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_UpdateConnectionAttributesRequest moved;
    OvStoragePlugin_Connection *connection;
    size_t index;

    (void)opaque;
    (void)cancel;
    moved = *request;
    assert(moved.struct_size == sizeof(moved));
    assert(stub_str_eq(moved.key.target, "test://attributes-target"));
    assert(stub_str_eq(moved.key.id, "connection-394"));
    assert(moved.patch.display_name.present);
    assert(stub_str_eq(moved.patch.display_name.value,
                       "Updated Display"));
    assert(moved.patch.access_mode.present);
    assert(stub_str_eq(moved.patch.access_mode.value, "read-write"));
    assert(moved.patch.visible.present);
    assert(!moved.patch.visible.value);
    assert(moved.patch.set_user_metadata.len == 1);
    assert(stub_str_eq(moved.patch.set_user_metadata.ptr[0].key,
                       "owner"));
    assert(stub_str_eq(moved.patch.set_user_metadata.ptr[0].value,
                       "integration-test"));
    assert(moved.patch.remove_user_metadata.len == 1);
    assert(stub_str_eq(moved.patch.remove_user_metadata.ptr[0],
                       "obsolete"));

    ovstorage_plugin_str_free(&moved.key.target);
    ovstorage_plugin_str_free(&moved.key.id);
    ovstorage_plugin_str_free(&moved.patch.display_name.value);
    ovstorage_plugin_str_free(&moved.patch.access_mode.value);
    for (index = 0; index < moved.patch.set_user_metadata.len; ++index) {
        ovstorage_plugin_str_free(
            &moved.patch.set_user_metadata.ptr[index].key);
        ovstorage_plugin_str_free(
            &moved.patch.set_user_metadata.ptr[index].value);
    }
    ovc_abi_free(moved.patch.set_user_metadata.ptr);
    for (index = 0; index < moved.patch.remove_user_metadata.len; ++index) {
        ovstorage_plugin_str_free(
            &moved.patch.remove_user_metadata.ptr[index]);
    }
    ovc_abi_free(moved.patch.remove_user_metadata.ptr);
    connection =
        stub_connection("attributes-sentinel", "Attributes Result");
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                connection,
                NULL,
                user_data);
}

/* Captures the request's credentials (still owned, moved rather than
 * inspected here) onto the layer for the auth-credentials round-trip test
 * to assert on after the async call completes -- proving what the host's
 * public SecretBundle re-encoded back to plugin form, the inverse of the
 * decode a Succeeded auth event exercises. */
static void stub_update_connection_credentials(
    void *opaque,
    const OvStoragePlugin_UpdateConnectionCredentialsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    StubLayer *layer;
    OvStoragePlugin_UpdateConnectionCredentialsRequest moved;
    OvStoragePlugin_Connection *connection;
    char id[64], target[64];
    int64_t expires_at = stub_credentials_oauth_expires_at_unix_ms;
    size_t index;

    layer = (StubLayer *)opaque;
    (void)cancel;
    moved = *request;
    assert(moved.struct_size == sizeof(moved));
    if (layer->connections_mode == 0) {
        assert(stub_str_eq(moved.key.target, "test://credentials-target"));
        assert(stub_str_eq(moved.key.id, "cred-conn"));
    }
    stub_connection_key_copy(id, moved.key.id);
    stub_connection_key_copy(target, moved.key.target);
    for (index = 0; index < moved.credentials.entries.len; ++index) {
        const OvStoragePlugin_SecretValue *value =
            &moved.credentials.entries.ptr[index].value;
        if (value->tag == OvStoragePlugin_SecretValueTag_OAuthToken &&
            value->oauth_token.expires_at_unix_ms.present) {
            expires_at = value->oauth_token.expires_at_unix_ms.value;
            break;
        }
    }
    stub_connection_auth_change(
        layer, id, target, OvStoragePlugin_ConnectionAuthStateTag_Authenticated,
        OvStoragePlugin_AuthReasonTag_NeverAuthenticated, expires_at);
    ovstorage_plugin_str_free(&moved.key.target);
    ovstorage_plugin_str_free(&moved.key.id);
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    assert(!layer->captured_update_credentials_present);
    layer->captured_update_credentials = moved.credentials;
    layer->captured_update_credentials_present = 1;
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
    connection =
        stub_connection("credentials-sentinel", "Credentials Result");
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                connection,
                NULL,
                user_data);
}

static void stub_stat(void *opaque,
                      const OvStoragePlugin_StatRequest *request,
                      const OvStoragePlugin_CancelTokenFFI *cancel,
                      OvStoragePlugin_OnComplete on_complete,
                      void *user_data)
{
    StubLayer *layer;
    OvStoragePlugin_ObjectInfo *info;

    (void)cancel;
    layer = (StubLayer *)opaque;
    stub_io_barrier(layer);
    /* ABI mint: the dispatcher reclaims the ObjectInfo with ovc_abi_free. */
    info = (OvStoragePlugin_ObjectInfo *)ovc_abi_alloc(sizeof(*info));
    assert(info != NULL);
    memset(info, 0, sizeof(*info));
    stub_fill_info(info, request->address, UINT64_C(22));
    on_complete(OvStoragePlugin_FFI_STATUS_OK, info, NULL, user_data);
}

static void stub_read(void *opaque,
                      const OvStoragePlugin_ReadRequest *request,
                      const OvStoragePlugin_CancelTokenFFI *cancel,
                      OvStoragePlugin_OnComplete on_complete,
                      void *user_data)
{
    static const uint8_t payload[] = "two runtime workers live";
    StubLayer *layer;
    OvStoragePlugin_ReadResult *result;

    (void)cancel;
    layer = (StubLayer *)opaque;
    stub_io_barrier(layer);
    /* Both allocations are minted with the ABI allocator: the dispatcher
     * reclaims plugin read results (bytes and outer) with ovc_abi_free. */
    result = (OvStoragePlugin_ReadResult *)ovc_abi_alloc(sizeof(*result));
    assert(result != NULL);
    memset(result, 0, sizeof(*result));
    result->tag = OvStoragePlugin_ReadResultTag_Bytes;
    result->bytes.bytes.ptr = (uint8_t *)ovc_abi_alloc(sizeof(payload) - 1);
    assert(result->bytes.bytes.ptr != NULL);
    memcpy(result->bytes.bytes.ptr, payload, sizeof(payload) - 1);
    result->bytes.bytes.len = sizeof(payload) - 1;
    stub_fill_info(&result->bytes.info,
                   request->address,
                   sizeof(payload) - 1);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

static void stub_write_stream(
    void *opaque,
    const OvStoragePlugin_WriteRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_WriteRequest moved;
    OvStoragePlugin_WriteResult *result;
    OvStoragePlugin_Error *failed;
    OvStoragePlugin_Bytes chunk;
    OvStoragePlugin_Error error;
    uint32_t step;
    uint8_t received[14];
    uint64_t total;

    (void)opaque;
    (void)cancel;
    moved = *request;
    assert(moved.body.tag == OvStoragePlugin_BodyTag_Stream);
    total = 0;
    for (;;) {
        memset(&chunk, 0, sizeof(chunk));
        memset(&error, 0, sizeof(error));
        step = moved.body.stream.next_fn(moved.body.stream.state,
                                         &chunk,
                                         &error);
        if (step == OvStoragePlugin_StreamStep_Ended) {
            break;
        }
        if (step == OvStoragePlugin_StreamStep_Failed) {
            failed = (OvStoragePlugin_Error *)ovc_abi_alloc(
                sizeof(*failed));
            assert(failed != NULL);
            *failed = error;
            moved.body.stream.drop_fn(moved.body.stream.state);
            memset(&moved.body.stream, 0, sizeof(moved.body.stream));
            ovstorage_plugin_str_free(&moved.address);
            on_complete(OvStoragePlugin_FFI_STATUS_ERR,
                        NULL,
                        failed,
                        user_data);
            return;
        }
        assert(step == OvStoragePlugin_StreamStep_Yielded);
        assert(total <= sizeof(received));
        assert(chunk.len <= sizeof(received) - total);
        memcpy(received + total, chunk.ptr, chunk.len);
        total += chunk.len;
        ovstorage_plugin_bytes_free(&chunk);
    }
    assert(total == sizeof(received));
    assert(memcmp(received, "streamed write", sizeof(received)) == 0);
    moved.body.stream.drop_fn(moved.body.stream.state);
    memset(&moved.body.stream, 0, sizeof(moved.body.stream));
    result = (OvStoragePlugin_WriteResult *)ovc_abi_alloc(sizeof(*result));
    assert(result != NULL);
    memset(result, 0, sizeof(*result));
    stub_fill_info(&result->info, moved.address, total);
    memset(&moved.address, 0, sizeof(moved.address));
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

static void stub_redirect_clear(OvStoragePlugin_WriteRedirect *redirect)
{
    size_t index;

    ovstorage_plugin_str_free(&redirect->request.method);
    ovstorage_plugin_str_free(&redirect->request.url);
    for (index = 0; index < redirect->request.headers.len; ++index) {
        ovstorage_plugin_str_free(
            &redirect->request.headers.ptr[index].key);
        ovstorage_plugin_str_free(
            &redirect->request.headers.ptr[index].value);
    }
    ovc_abi_free(redirect->request.headers.ptr);
    if (redirect->body_source.tag ==
        OvStoragePlugin_RedirectBodySourceTag_Inline) {
        ovstorage_plugin_bytes_free(&redirect->body_source.inline_);
    }
    for (index = 0; index < redirect->result_capture.headers.len;
         ++index) {
        ovstorage_plugin_str_free(
            &redirect->result_capture.headers.ptr[index]);
    }
    ovc_abi_free(redirect->result_capture.headers.ptr);
    ovstorage_plugin_str_free(&redirect->scope.physical_url_prefix);
    ovstorage_plugin_str_free(&redirect->audit_id);
}

static void stub_redirect_batch_clear(
    OvStoragePlugin_WriteRedirectBatch *batch)
{
    size_t index;

    ovstorage_plugin_bytes_free(&batch->continuation);
    for (index = 0; index < batch->redirects.len; ++index) {
        stub_redirect_clear(&batch->redirects.ptr[index]);
    }
    ovc_abi_free(batch->redirects.ptr);
    memset(batch, 0, sizeof(*batch));
}

static void stub_redirect_results_clear(
    OvStoragePlugin_RedirectResultBatch *batch)
{
    size_t index;
    size_t header_index;

    for (index = 0; index < batch->results.len; ++index) {
        for (header_index = 0;
             header_index <
             batch->results.ptr[index].captured_headers.len;
             ++header_index) {
            ovstorage_plugin_str_free(
                &batch->results.ptr[index]
                     .captured_headers.ptr[header_index]
                     .key);
            ovstorage_plugin_str_free(
                &batch->results.ptr[index]
                     .captured_headers.ptr[header_index]
                     .value);
        }
        ovc_abi_free(
            batch->results.ptr[index].captured_headers.ptr);
        ovstorage_plugin_bytes_free(
            &batch->results.ptr[index].captured_body);
    }
    ovc_abi_free(batch->results.ptr);
    memset(batch, 0, sizeof(*batch));
}

static OvStoragePlugin_WriteRedirectBatch *
stub_redirect_batch(const uint8_t *continuation,
                    size_t continuation_len,
                    int overflow_user_range)
{
    OvStoragePlugin_WriteRedirectBatch *batch;
    OvStoragePlugin_WriteRedirect *redirect;

    batch = (OvStoragePlugin_WriteRedirectBatch *)ovc_abi_alloc(
        sizeof(*batch));
    assert(batch != NULL);
    memset(batch, 0, sizeof(*batch));
    batch->continuation.ptr =
        (uint8_t *)ovc_abi_alloc(continuation_len);
    assert(batch->continuation.ptr != NULL);
    memcpy(batch->continuation.ptr,
           continuation,
           continuation_len);
    batch->continuation.len = continuation_len;
    batch->redirects.ptr =
        (OvStoragePlugin_WriteRedirect *)ovc_abi_alloc(
            sizeof(*batch->redirects.ptr));
    assert(batch->redirects.ptr != NULL);
    batch->redirects.len = 1;
    redirect = &batch->redirects.ptr[0];
    memset(redirect, 0, sizeof(*redirect));
    redirect->request.method = test_owned_str("PUT");
    redirect->request.url =
        test_owned_str("https://upload.example/object");
    redirect->request.headers.ptr =
        (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
            sizeof(*redirect->request.headers.ptr));
    assert(redirect->request.headers.ptr != NULL);
    redirect->request.headers.len = 1;
    redirect->request.headers.ptr[0].key =
        test_owned_str("content-type");
    redirect->request.headers.ptr[0].value =
        test_owned_str("application/octet-stream");
    redirect->body_source.tag =
        OvStoragePlugin_RedirectBodySourceTag_UserBytes;
    redirect->body_source.user_bytes.offset =
        overflow_user_range ? UINT64_MAX : 0;
    redirect->body_source.user_bytes.len = 5;
    redirect->result_capture.headers.ptr =
        (OvStoragePlugin_Str *)ovc_abi_alloc(
            sizeof(*redirect->result_capture.headers.ptr));
    assert(redirect->result_capture.headers.ptr != NULL);
    redirect->result_capture.headers.len = 1;
    redirect->result_capture.headers.ptr[0] =
        test_owned_str("etag");
    redirect->result_capture.body_max_bytes = 64;
    redirect->expires_at_unix_ms = INT64_C(1700000000000);
    redirect->scope.physical_url_prefix =
        test_owned_str("https://upload.example/");
    redirect->scope.operations.write = true;
    redirect->scope.expires_at_unix_ms =
        INT64_C(1700000001000);
    redirect->scope.credential =
        OvStoragePlugin_RedirectCredential_Connection;
    redirect->audit_id = test_owned_str("audit-394");
    redirect->policy_epoch = 9;
    return batch;
}

static void stub_write_redirect(
    void *opaque,
    const OvStoragePlugin_WriteRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    static const uint8_t continuation[] = {1, 3, 5, 7};
    StubLayer *layer;
    OvStoragePlugin_WriteRequest moved;
    OvStoragePlugin_WriteRedirectBatch *batch;

    layer = (StubLayer *)opaque;
    (void)cancel;
    moved = *request;
    assert(moved.body.tag == OvStoragePlugin_BodyTag_Bytes);
    assert(moved.body.bytes.len == 0);
    assert(moved.options.size_hint.present);
    assert(moved.options.size_hint.value == UINT64_C(5));
    assert(moved.options.message.present);
    assert(moved.options.message.value.len == 19);
    assert(memcmp(moved.options.message.value.ptr,
                  "redirect checkpoint",
                  19) == 0);
    batch = stub_redirect_batch(
        continuation,
        sizeof(continuation),
        layer->redirect_overflow);
    ovstorage_plugin_str_free(&moved.address);
    ovstorage_plugin_bytes_free(&moved.body.bytes);
    ovstorage_plugin_str_free(&moved.options.message.value);
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                batch,
                NULL,
                user_data);
}

static void stub_continue_write(
    void *opaque,
    const OvStoragePlugin_ContinueWriteRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    static const char expected_body[] = "saved";
    static const uint8_t next_continuation[] = {2, 4, 6, 8};
    OvStoragePlugin_WriteRedirectBatch *next_batch;
    OvStoragePlugin_ContinueWriteRequest moved;
    OvStoragePlugin_WriteStep *step;
    int first_step;

    (void)opaque;
    (void)cancel;
    moved = *request;
    assert(moved.redirects.continuation.len == 4);
    first_step = moved.redirects.continuation.ptr[0] == 1;
    if (first_step) {
        assert(memcmp(moved.redirects.continuation.ptr,
                      "\x01\x03\x05\x07",
                      4) == 0);
    } else {
        assert(memcmp(moved.redirects.continuation.ptr,
                      next_continuation,
                      sizeof(next_continuation)) == 0);
    }
    assert(moved.redirects.redirects.len == 1);
    assert(moved.redirects.redirects.ptr[0].request.method.len == 3);
    assert(memcmp(moved.redirects.redirects.ptr[0].request.method.ptr,
                  "PUT",
                  3) == 0);
    assert(moved.redirects.redirects.ptr[0].body_source.tag ==
           OvStoragePlugin_RedirectBodySourceTag_UserBytes);
    assert(moved.redirects.redirects.ptr[0]
               .body_source.user_bytes.len == 5);
    assert(moved.redirects.redirects.ptr[0].scope.credential ==
           OvStoragePlugin_RedirectCredential_Connection);
    assert(moved.results.results.len == 1);
    assert(moved.results.results.ptr[0].status_code == 201);
    assert(moved.results.results.ptr[0].captured_headers.len == 1);
    assert(
        moved.results.results.ptr[0].captured_headers.ptr[0].key.len ==
        4);
    assert(memcmp(
               moved.results.results.ptr[0]
                   .captured_headers.ptr[0]
                   .key.ptr,
               "etag",
               4) == 0);
    assert(
        moved.results.results.ptr[0].captured_headers.ptr[0].value.len ==
        5);
    assert(memcmp(
               moved.results.results.ptr[0]
                   .captured_headers.ptr[0]
                   .value.ptr,
               "\"abc\"",
               5) == 0);
    assert(moved.results.results.ptr[0].captured_body.len ==
           sizeof(expected_body) - 1);
    assert(memcmp(moved.results.results.ptr[0].captured_body.ptr,
                  expected_body,
                  sizeof(expected_body) - 1) == 0);
    step = (OvStoragePlugin_WriteStep *)ovc_abi_alloc(sizeof(*step));
    assert(step != NULL);
    memset(step, 0, sizeof(*step));
    if (first_step) {
        step->tag = OvStoragePlugin_WriteStepTag_Redirects;
        next_batch = stub_redirect_batch(
            next_continuation, sizeof(next_continuation), 0);
        step->redirects = *next_batch;
        ovc_abi_free(next_batch);
        ovstorage_plugin_str_free(&moved.address);
    } else {
        step->tag = OvStoragePlugin_WriteStepTag_Done;
        stub_fill_info(&step->done.info, moved.address, UINT64_C(5));
        memset(&moved.address, 0, sizeof(moved.address));
    }
    stub_redirect_batch_clear(&moved.redirects);
    stub_redirect_results_clear(&moved.results);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, step, NULL, user_data);
}

static void stub_layer_init(StubLayer *layer, int block_auth)
{
    memset(layer, 0, sizeof(*layer));
    assert(ovc_mutex_init(&layer->mutex) == 0);
    assert(ovc_mutex_init(&layer->barrier_mutex) == 0);
    assert(ovc_cond_init(&layer->barrier_changed) == 0);
    layer->block_auth = block_auth;
    layer->connection_script = -1;
    layer->vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    layer->vtable.drop = stub_layer_drop;
    layer->vtable.stat = stub_stat;
    layer->vtable.read = stub_read;
    layer->vtable.get_latest_version = stub_get_latest_version;
    layer->vtable.write_stream = stub_write_stream;
    layer->vtable.write_redirect = stub_write_redirect;
    layer->vtable.continue_write = stub_continue_write;
    layer->vtable.watch_directory = stub_watch_directory;
    layer->vtable.probe = stub_probe;
    layer->vtable.update_connection_attributes =
        stub_update_connection_attributes;
    layer->vtable.authenticate_connection = stub_authenticate;
    layer->vtable.update_connection_credentials =
        stub_update_connection_credentials;
}

static void stub_layer_destroy(StubLayer *layer)
{
    StubConnectionStream *stream = layer->connection_streams;

    assert(layer->connection_stream == NULL);
    while (stream != NULL) {
        StubConnectionStream *next = stream->retained_next;

        assert(stream->drop_count == 1);
        assert(ovc_cond_destroy(&stream->changed) == 0);
        assert(ovc_mutex_destroy(&stream->mutex) == 0);
        ovc_abi_free(stream);
        stream = next;
    }
    assert(ovc_cond_destroy(&layer->barrier_changed) == 0);
    assert(ovc_mutex_destroy(&layer->barrier_mutex) == 0);
    assert(ovc_mutex_destroy(&layer->mutex) == 0);
}

static OvStoragePlugin_LayerHandle stub_layer_root(StubLayer *layer)
{
    OvStoragePlugin_LayerHandle root;

    /* Tests configure the mode after init, before publishing the root. */
    if (layer->connections_mode != 0) {
        layer->vtable.list_connections = stub_list_connections;
    }
    root.state = layer;
    root.vtable = &layer->vtable;
    return root;
}

static OvStorage_LayerHandle *stub_layer_public_handle(StubLayer *layer)
{
    return ovc_dispatch_layer_handle_create(
        stub_layer_root(layer), NULL, 0, NULL, NULL, NULL, NULL, 0);
}

/*
 * Controlled root for the C++ wrapper round trip. It uses the same exact
 * request assertions and sentinel results as the C entry-point tests.
 */
static StubLayer *g_ovc_new_ops_layer;

OvStoragePlugin_LayerHandle ovstorage_c_source_new_ops_stub_root(void)
{
    static StubLayer layer;
    static int initialized;
    static ovc_mutex init_mutex = OVC_MUTEX_INITIALIZER;
    OvStoragePlugin_LayerHandle root;

    assert(ovc_mutex_lock(&init_mutex) == 0);
    if (!initialized) {
        stub_layer_init(&layer, 0);
        layer.watch_mode = 1;
        layer.connections_mode = 1;
        layer.connection_script = 0;
        layer.vtable.list_connections = stub_list_connections;
        g_ovc_new_ops_layer = &layer;
        initialized = 1;
    }
    root.state = &layer;
    root.vtable = &layer.vtable;
    assert(ovc_mutex_unlock(&init_mutex) == 0);
    return root;
}

void ovstorage_c_source_new_ops_stub_arm_connection_script(int script)
{
    assert(script >= -1 && script <= 1);
    (void)ovstorage_c_source_new_ops_stub_root();
    assert(ovc_mutex_lock(&g_ovc_new_ops_layer->mutex) == 0);
    g_ovc_new_ops_layer->connection_script = script;
    assert(ovc_mutex_unlock(&g_ovc_new_ops_layer->mutex) == 0);
}

/* Manual frames for the C++ wrapper contracts, using the same retained rows
 * and stream queue as the C contracts. A resync lists the updated rows. */
void ovstorage_c_source_new_ops_stub_push_connection_snapshot(int shared_ids)
{
    StubLayer *layer = g_ovc_new_ops_layer;
    StubConnectionFrame frame;
    size_t index;

    assert(layer != NULL);
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    assert(layer->connection_script == -1);
    memset(layer->rows, 0, sizeof(layer->rows));
    layer->row_count = shared_ids ? 3 : 2;
    for (index = 0; index < layer->row_count; ++index) {
        const char *id = shared_ids ? (index == 2 ? "unique" : "shared")
                                   : (index == 0 ? "p" : "q");
        const char *target = shared_ids ? (index == 2 ? "c" : index == 1 ? "b" : "a")
                                       : "a";
        StubConnectionFrame *row = &layer->rows[index];

        memcpy(row->id, id, strlen(id) + 1);
        memcpy(row->target, target, strlen(target) + 1);
        row->auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        row->expires_at_unix_ms = 1000;
    }
    memset(&frame, 0, sizeof(frame));
    frame.kind = 3;
    stub_connections_push_locked(layer, frame);
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
}

void ovstorage_c_source_new_ops_stub_push_connection_change(
    int kind, const char *id, const char *target, int64_t expires_at_unix_ms)
{
    StubConnectionFrame frame;

    assert(g_ovc_new_ops_layer != NULL);
    assert(id != NULL && target != NULL);
    assert(strlen(id) < sizeof(frame.id));
    assert(strlen(target) < sizeof(frame.target));
    memset(&frame, 0, sizeof(frame));
    frame.kind = kind;
    memcpy(frame.id, id, strlen(id) + 1);
    memcpy(frame.target, target, strlen(target) + 1);
    frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
    frame.expires_at_unix_ms = expires_at_unix_ms;
    ovstorage_c_source_stub_connections_push(g_ovc_new_ops_layer, frame);
}

void ovstorage_c_source_new_ops_stub_wait_connection_idle(void)
{
    StubLayer *layer = g_ovc_new_ops_layer;
    StubConnectionStream *stream;
    size_t count;
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(60000000000);

    assert(layer != NULL);
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    stream = layer->connection_stream;
    assert(stream != NULL);
    assert(ovc_mutex_lock(&stream->mutex) == 0);
    count = stream->tail + 1;
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
    /* Entering the next pull proves every queued frame reached the host,
     * including its coalescing queue while an observer is blocked. */
    while ((size_t)stream->next_count < count) {
        uint64_t now = ovc_monotonic_ns();
        int result;

        streams_expect_before(now, deadline,
            "connection idle did not happen within 60 s: next_count=%d, "
            "expected=%zu, drop_count=%d, ended=%d\n",
            stream->next_count, count, stream->drop_count, stream->ended);
        if (stream->drop_count != 0 || stream->ended) {
            streams_fail_line(__func__, __LINE__);
            fprintf(stderr, "connection dropped or ended before becoming idle "
                    "(60 s bound): next_count=%d, expected=%zu, "
                    "drop_count=%d, ended=%d\n",
                    stream->next_count, count, stream->drop_count, stream->ended);
            streams_fail();
        }
        result = ovc_cond_timedwait_ns(&stream->changed, &stream->mutex,
                                       deadline - now);
        assert(result == 0 || result == ETIMEDOUT);
    }
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
}

void ovstorage_c_source_new_ops_stub_reset_io_barrier(void)
{
    StubLayer *layer = g_ovc_new_ops_layer;

    assert(layer != NULL);
    assert(ovc_mutex_lock(&layer->barrier_mutex) == 0);
    layer->barrier_arrivals = 0;
    layer->barrier_timed_out = 0;
    assert(ovc_mutex_unlock(&layer->barrier_mutex) == 0);
}

int ovstorage_c_source_new_ops_stub_barrier_rendezvoused(void)
{
    StubLayer *layer = g_ovc_new_ops_layer;
    int rendezvoused;

    assert(layer != NULL);
    assert(ovc_mutex_lock(&layer->barrier_mutex) == 0);
    rendezvoused = layer->barrier_arrivals == 2 && !layer->barrier_timed_out;
    assert(ovc_mutex_unlock(&layer->barrier_mutex) == 0);
    return rendezvoused;
}

static void test_copy_error_message(char *out,
                                    size_t capacity,
                                    const OvStorage_Error *error)
{
    const char *message;
    size_t length;

    assert(out != NULL);
    assert(capacity != 0);
    out[0] = '\0';
    message = error == NULL ? NULL : ovstorage_error_message(error);
    if (message == NULL) {
        return;
    }
    length = strlen(message);
    if (length >= capacity) {
        length = capacity - 1u;
    }
    memcpy(out, message, length);
    out[length] = '\0';
}

typedef struct TestAuthResult {
    ovc_completion_latch completed;
    int callback_count;
    int event_count;
    int terminal_count;
    int terminal_had_error;
    OvStorage_Status terminal_error_code;
    const char *terminal_code_name;
    int bad_shape;
    int progress_message_set;
    char progress_message[64];
    char terminal_message[256];
} TestAuthResult;

static void test_auth_result_init(TestAuthResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_completion_latch_init(&result->completed) == 0);
}

static void test_auth_complete(OvStorage_AuthEvent *event,
                               const OvStorage_Error *error,
                               bool done,
                               void *user_data)
{
    TestAuthResult *result;

    result = (TestAuthResult *)user_data;
    ++result->callback_count;
    if (!done) {
        if (event == NULL || error != NULL) {
            result->bad_shape = 1;
        }
        ++result->event_count;
        if (event != NULL && !result->progress_message_set &&
            event->kind == OvStorage_AuthEventKind_Progress) {
            const char *message;

            message = event->as.progress.message;
            if (message != NULL) {
                (void)snprintf(result->progress_message,
                               sizeof(result->progress_message),
                               "%s",
                               message);
                result->progress_message_set = 1;
            }
        }
        ovstorage_auth_event_destroy(event);
        return;
    }
    if (event != NULL) {
        result->bad_shape = 1;
        ovstorage_auth_event_destroy(event);
    }
    ++result->terminal_count;
    result->terminal_had_error = error != NULL;
    result->terminal_error_code =
        error == NULL ? OvStorage_Status_Ok : error->code;
    result->terminal_code_name =
        error == NULL ? NULL : ovstorage_error_code_name(error);
    test_copy_error_message(result->terminal_message,
                            sizeof(result->terminal_message),
                            error);
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_auth_result_wait(TestAuthResult *result)
{
    assert(ovc_completion_latch_wait(&result->completed) == 0);
}

static void test_auth_result_destroy(TestAuthResult *result)
{
    assert(ovc_completion_latch_destroy(&result->completed) == 0);
}

/* Unlike TestAuthResult/test_auth_complete above, which destroys every
 * event as soon as it inspects it, this takes a Succeeded event's
 * credentials before destroying it -- the only way to keep them, since
 * ovstorage_auth_event_destroy wipes an untaken bundle. */
typedef struct TestAuthCredentialsResult {
    ovc_completion_latch completed;
    int callback_count;
    int event_count;
    int terminal_count;
    int terminal_had_error;
    OvStorage_Status terminal_error_code;
    int bad_shape;
    int succeeded_seen;
    OvStorage_SecretBundle *taken_credentials;
} TestAuthCredentialsResult;

static void test_auth_credentials_result_init(
    TestAuthCredentialsResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_completion_latch_init(&result->completed) == 0);
}

static void test_auth_credentials_complete(OvStorage_AuthEvent *event,
                                           const OvStorage_Error *error,
                                           bool done,
                                           void *user_data)
{
    TestAuthCredentialsResult *result;

    result = (TestAuthCredentialsResult *)user_data;
    ++result->callback_count;
    if (!done) {
        if (event == NULL || error != NULL) {
            result->bad_shape = 1;
        }
        ++result->event_count;
        if (event != NULL &&
            event->kind == OvStorage_AuthEventKind_Succeeded) {
            result->succeeded_seen = 1;
            result->taken_credentials =
                ovstorage_auth_event_take_succeeded_credentials(event);
        }
        ovstorage_auth_event_destroy(event);
        return;
    }
    if (event != NULL) {
        result->bad_shape = 1;
        ovstorage_auth_event_destroy(event);
    }
    ++result->terminal_count;
    result->terminal_had_error = error != NULL;
    result->terminal_error_code =
        error == NULL ? OvStorage_Status_Ok : error->code;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_auth_credentials_result_wait(
    TestAuthCredentialsResult *result)
{
    assert(ovc_completion_latch_wait(&result->completed) == 0);
}

static void test_auth_credentials_result_destroy(
    TestAuthCredentialsResult *result)
{
    assert(ovc_completion_latch_destroy(&result->completed) == 0);
}

typedef struct TestWatchResult {
    ovc_completion_latch completed;
    int event_count;
    int opened_count;
    int terminal_count;
    int validate_events;
    int opened_before_first_event;
    ovc_completion_latch *opened_latch;
    OvStorage_CancelToken *cancel;
    OvStorage_Status terminal_status;
} TestWatchResult;

static void test_watch_result_callback(
    const OvStorage_BackendChangeEvent *event,
    const OvStorage_Error *error,
    bool done,
    void *user_data)
{
    TestWatchResult *result;

    result = (TestWatchResult *)user_data;
    if (!done) {
        assert(event != NULL);
        assert(error == NULL);
        if (event->kind == OvStorage_BackendChangeEventKind_Opened) {
            assert(event->address == NULL);
            ++result->opened_count;
            if (result->opened_latch != NULL) {
                assert(ovc_completion_latch_complete(
                           result->opened_latch) == 0);
            }
            return;
        }
        if (result->event_count == 0) {
            result->opened_before_first_event = result->opened_count == 1;
        }
        if (result->validate_events != 0 && result->event_count == 0) {
            assert(event->kind ==
                   OvStorage_BackendChangeEventKind_Object);
            assert(event->change_kind == OvStorage_ChangeKind_Modified);
            assert(strcmp(event->address,
                          "test://watched/object") == 0);
            assert(strcmp(event->etag, "etag-1") == 0);
            assert(strcmp(event->version, "version-1") == 0);
            assert(event->has_size);
            assert(event->size == 42);
            if (result->validate_events == 3) {
                assert(!event->has_mtime_unix_nanos);
            } else {
                assert(event->has_mtime_unix_nanos);
                assert(event->mtime_unix_nanos ==
                       UINT64_C(1700000000123000000));
            }
            assert(event->at_unix_nanos ==
                   UINT64_C(1700000000000000000));
            assert(!event->has_since_unix_nanos);
        } else if (result->validate_events != 0 &&
                   result->event_count == 1) {
            assert(event->kind ==
                   OvStorage_BackendChangeEventKind_Lapsed);
            assert(event->address == NULL);
            if (result->validate_events == 3) {
                assert(!event->has_since_unix_nanos);
            } else {
                assert(event->has_since_unix_nanos);
                assert(event->since_unix_nanos ==
                       UINT64_C(1700000001000000000));
            }
        } else {
            assert(!result->validate_events);
        }
        ++result->event_count;
        if (result->cancel != NULL && result->event_count == 1) {
            ovstorage_cancel_token_cancel(result->cancel);
        }
        return;
    }
    assert(event == NULL);
    ++result->terminal_count;
    result->terminal_status =
        error == NULL ? OvStorage_Status_Ok : error->code;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static OvStoragePlugin_Str test_owned_str(const char *value)
{
    OvStoragePlugin_Str result;

    result.len = strlen(value);
    /* Adopted by the file backend, which frees request payloads with
     * ovc_abi_free — mint with the matching ABI allocator. */
    result.ptr = (char *)ovc_abi_alloc(result.len == 0 ? 1 : result.len);
    assert(result.ptr != NULL);
    if (result.len == 0) {
        result.ptr[0] = '\0';
    } else {
        memcpy(result.ptr, value, result.len);
    }
    return result;
}

static void test_watch_cancel_once(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    TestWatchResult result;
    BlockingPullState *pull;
    ovc_mutex sleep_mutex;
    ovc_cond sleep_cond;
    uint64_t deadline;

    stub_layer_init(&layer, 1);
    /* The root proxy resolves the default push marker over this stub's
     * pull slot, preserving open-time cancellation through stream drop. */
    assert(layer.vtable.watch_directory_push ==
           ovstorage_plugin_watch_directory_push_bridge);
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    memset(&result, 0, sizeof(result));
    assert(ovc_completion_latch_init(&result.completed) == 0);
    ovstorage_watch_directory(handle,
                              "test://blocked/",
                              NULL,
                              token,
                              test_watch_result_callback,
                              &result);
    assert(ovc_mutex_init(&sleep_mutex) == 0);
    assert(ovc_cond_init(&sleep_cond) == 0);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    pull = NULL;
    while (pull == NULL && ovc_monotonic_ns() < deadline) {
        assert(ovc_mutex_lock(&layer.mutex) == 0);
        pull = layer.last_pull;
        assert(ovc_mutex_unlock(&layer.mutex) == 0);
        if (pull == NULL) {
            test_sleep_ns(&sleep_mutex,
                          &sleep_cond,
                          UINT64_C(1000000));
        }
    }
    assert(ovc_cond_destroy(&sleep_cond) == 0);
    assert(ovc_mutex_destroy(&sleep_mutex) == 0);
    if (pull == NULL) {
        streams_fail_line(__func__, __LINE__);
        fprintf(stderr, "pull slot was not created within 5 s: pull=NULL\n");
        streams_fail();
    }
    blocking_pull_wait_entered(pull);
    ovstorage_cancel_token_cancel(token);
    assert(ovc_completion_latch_wait(&result.completed) == 0);
    assert(result.event_count == 0);
    assert(result.opened_count == 1);
    assert(result.terminal_count == 1);
    assert(result.terminal_status == OvStorage_Status_Cancelled);
    ovstorage_layer_handle_destroy(handle);
    /* Cancellation terminal does not wait for the pull worker. Its stream
     * owns its state until next returns and drop signals producer cleanup. */
    blocking_pull_wait_dropped(pull);
    blocking_pull_assert_dropped_once(pull);
    assert(layer.drop_count == 1);
    ovstorage_cancel_token_destroy(token);
    assert(ovc_completion_latch_destroy(&result.completed) == 0);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
}

/* The readiness claim and cancellation are one locked transition out of the
 * scope's pending state: whichever lands first decides, and the other is
 * ordered after it.  Each path that can reach the scope is driven here. */
static void test_watch_readiness_claim_once(void)
{
    OvStorage_CancelToken *parent;
    ovc_stream_cancel_scope *scope;

    /* Claim first: readiness publishes once, later cancellation still
     * reaches the producer. */
    parent = ovstorage_cancel_token_create();
    assert(parent != NULL);
    scope = ovc_stream_cancel_scope_create(parent);
    assert(scope != NULL);
    assert(ovc_stream_cancel_scope_claim_readiness(scope));
    assert(!ovc_stream_cancel_scope_claim_readiness(scope));
    assert(!ovc_stream_cancel_scope_is_canceled(scope));
    ovstorage_cancel_token_cancel(parent);
    assert(ovc_stream_cancel_scope_is_canceled(scope));
    assert(!ovc_stream_cancel_scope_claim_readiness(scope));
    ovc_stream_cancel_scope_destroy(scope);
    ovstorage_cancel_token_destroy(parent);

    /* Parent cancellation forwarded first: the claim is refused. */
    parent = ovstorage_cancel_token_create();
    assert(parent != NULL);
    scope = ovc_stream_cancel_scope_create(parent);
    assert(scope != NULL);
    ovstorage_cancel_token_cancel(parent);
    assert(ovc_stream_cancel_scope_is_canceled(scope));
    assert(!ovc_stream_cancel_scope_claim_readiness(scope));
    ovc_stream_cancel_scope_destroy(scope);
    ovstorage_cancel_token_destroy(parent);

    /* Parent already cancelled at scope creation: the claim is refused. */
    parent = ovstorage_cancel_token_create();
    assert(parent != NULL);
    ovstorage_cancel_token_cancel(parent);
    scope = ovc_stream_cancel_scope_create(parent);
    assert(scope != NULL);
    assert(ovc_stream_cancel_scope_is_canceled(scope));
    assert(!ovc_stream_cancel_scope_claim_readiness(scope));
    ovc_stream_cancel_scope_destroy(scope);
    ovstorage_cancel_token_destroy(parent);

    /* Scope-side cancellation (the pump close path) first: refused. */
    scope = ovc_stream_cancel_scope_create(NULL);
    assert(scope != NULL);
    ovc_stream_cancel_scope_cancel(scope);
    assert(ovc_stream_cancel_scope_is_canceled(scope));
    assert(!ovc_stream_cancel_scope_claim_readiness(scope));
    ovc_stream_cancel_scope_destroy(scope);

    /* No parent and no cancellation: the claim succeeds once. */
    scope = ovc_stream_cancel_scope_create(NULL);
    assert(scope != NULL);
    assert(ovc_stream_cancel_scope_claim_readiness(scope));
    assert(!ovc_stream_cancel_scope_claim_readiness(scope));
    ovc_stream_cancel_scope_destroy(scope);
}

static void test_watch_cancel_before_open_once(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    TestWatchResult result;
    BlockingPullState *pull;

    stub_layer_init(&layer, 1);
    layer.block_watch_open = 1;
    handle = stub_layer_public_handle(&layer);
    token = ovstorage_cancel_token_create();
    assert(handle != NULL && token != NULL);
    memset(&result, 0, sizeof(result));
    assert(ovc_completion_latch_init(&result.completed) == 0);
    ovstorage_watch_directory(handle, "test://blocked-open/", NULL, token,
                              test_watch_result_callback, &result);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    while (!layer.watch_open_entered) {
        assert(ovc_cond_wait(&layer.barrier_changed, &layer.mutex) == 0);
    }
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    ovstorage_cancel_token_cancel(token);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    layer.watch_open_released = 1;
    assert(ovc_cond_broadcast(&layer.barrier_changed) == 0);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    assert(ovc_completion_latch_wait(&result.completed) == 0);
    assert(result.opened_count == 0);
    assert(result.event_count == 0);
    assert(result.terminal_count == 1);
    assert(result.terminal_status == OvStorage_Status_Cancelled);
    /* The cancellation terminal and handle destruction can precede producer
     * cleanup. Wait for the stream's drop before inspecting or freeing it. */
    ovstorage_layer_handle_destroy(handle);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    pull = layer.last_pull;
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    assert(pull != NULL);
    blocking_pull_wait_dropped(pull);
    assert(ovc_mutex_lock(&pull->mutex) == 0);
    assert(pull->next_count == 0);
    assert(pull->drop_count == 1);
    assert(ovc_mutex_unlock(&pull->mutex) == 0);
    ovstorage_cancel_token_destroy(token);
    assert(ovc_completion_latch_destroy(&result.completed) == 0);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
}

static void test_watch_open_failure_once(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    TestWatchResult result;

    stub_layer_init(&layer, 1);
    layer.fail_watch_open = 1;
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    memset(&result, 0, sizeof(result));
    assert(ovc_completion_latch_init(&result.completed) == 0);
    ovstorage_watch_directory(handle, "test://failed-open/", NULL, NULL,
                              test_watch_result_callback, &result);
    assert(ovc_completion_latch_wait(&result.completed) == 0);
    assert(result.opened_count == 0);
    assert(result.event_count == 0);
    assert(result.terminal_count == 1);
    assert(result.terminal_status == OvStorage_Status_Internal);
    ovstorage_layer_handle_destroy(handle);
    assert(ovc_completion_latch_destroy(&result.completed) == 0);
    stub_layer_destroy(&layer);
}

static void test_watch_events_once(
    int watch_mode,
    int expected_events,
    OvStorage_Status expected_terminal)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    OvStorage_WatchDirectoryOptions options;
    TestWatchResult result;

    stub_layer_init(&layer, 1);
    layer.watch_mode = watch_mode;
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    memset(&options, 0, sizeof(options));
    options.recursive = true;
    options.include_metadata_changes = true;
    if (watch_mode == 3 || watch_mode == 5) {
        /* Mode 5 opens onto an immediate `Lapsed`: readiness must still
         * precede it. */
        options.poll_interval_ms = 0;
    } else {
        options.poll_interval_ms = 25;
    }
    memset(&result, 0, sizeof(result));
    result.validate_events =
        watch_mode == 1 || watch_mode == 3 ? watch_mode : 0;
    assert(ovc_completion_latch_init(&result.completed) == 0);
    ovstorage_watch_directory(handle,
                              "test://watched/",
                              &options,
                              NULL,
                              test_watch_result_callback,
                              &result);
    assert(ovc_completion_latch_wait(&result.completed) == 0);
    assert(result.event_count == expected_events);
    assert(result.opened_count == 1);
    if (expected_events != 0) {
        assert(result.opened_before_first_event);
    }
    assert(result.terminal_count == 1);
    assert(result.terminal_status == expected_terminal);
    if (watch_mode == 3 || watch_mode == 5) {
        assert(layer.watch_poll_interval_ms == 1000);
    } else {
        assert(layer.watch_poll_interval_ms == 25);
    }

    ovstorage_layer_handle_destroy(handle);
    assert(layer.drop_count == 1);
    assert(ovc_completion_latch_destroy(&result.completed) == 0);
    stub_layer_destroy(&layer);
}

/* Push producers keep their sink until the test supplies a terminal. This
 * separates prompt user cancellation from producer cleanup deliberately. */
typedef struct PushWatchFixture PushWatchFixture;
typedef struct PushWatchResult {
    PushWatchFixture *fixture;
    size_t opened;
    size_t objects;
    size_t lapsed;
    size_t terminals;
    uint64_t since;
    uint64_t last_at;
    OvStorage_Status status;
    bool active;
    bool block_open;
    bool release;
    size_t block_after_objects;
    bool release_objects;
    OvStorage_CancelToken *cancel_self;
} PushWatchResult;

struct PushWatchFixture {
    OvStoragePlugin_LayerVTableV1 vtable;
    OvStorage_LayerHandle *handle;
    ovc_mutex mutex;
    ovc_cond changed;
    OvStoragePlugin_ChangeSink sinks[2];
    OvStoragePlugin_CancelTokenFFI cancels[2];
    uint64_t subscriptions[2];
    bool ready[2];
    size_t opens;
    size_t canceled;
    size_t drops;
    bool fail_open;
    bool destroyed;
    PushWatchResult results[2];
#if defined(_WIN32)
    DWORD producer_thread;
#else
    pthread_t producer_thread;
#endif
};

static void push_watch_wait(ovc_cond *changed, ovc_mutex *mutex,
                            uint64_t deadline, const char *what,
                            const char *contract, int line)
{
    uint64_t now = ovc_monotonic_ns();
    int status;

    if (now >= deadline) {
        streams_fail_line(contract, line);
        fprintf(stderr, "%s did not happen within 5 s\n", what);
        streams_fail();
    }
    status = ovc_cond_timedwait_ns(changed, mutex, deadline - now);
    if (status == ETIMEDOUT) {
        streams_fail_line(contract, line);
        fprintf(stderr, "%s did not happen within 5 s\n", what);
        streams_fail();
    }
    assert(status == 0 || status == ETIMEDOUT);
}

#define push_watch_wait_for(changed, mutex, deadline, what) \
    push_watch_wait((changed), (mutex), (deadline), (what), __func__, __LINE__)

static void push_watch_canceled(void *context)
{
    PushWatchFixture *fixture = (PushWatchFixture *)context;
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    ++fixture->canceled;
    assert(ovc_cond_broadcast(&fixture->changed) == 0);
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
}

static OvStoragePlugin_Error *push_watch_error(void)
{
    OvStoragePlugin_Error *error = (OvStoragePlugin_Error *)ovc_abi_alloc(
        sizeof(*error));
    assert(error != NULL);
    memset(error, 0, sizeof(*error));
    error->code = OvStoragePlugin_ErrorCode_PermissionDenied;
    error->message_ptr = (char *)ovc_abi_copy_bytes("watch denied", 12);
    error->message_len = 12;
    assert(error->message_ptr != NULL);
    return error;
}

static void push_watch_open(
    const OvStoragePlugin_LayerHandle *owner,
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    const OvStoragePlugin_ChangeSink *sink,
    OvStoragePlugin_OnComplete complete, void *user_data)
{
    PushWatchFixture *fixture = (PushWatchFixture *)owner->state;
    OvStoragePlugin_WatchDirectoryRequest moved = *request;
    size_t index;

    ovstorage_plugin_str_free(&moved.prefix);
    if (fixture->fail_open) {
        complete(OvStoragePlugin_FFI_STATUS_ERR, NULL, push_watch_error(),
                 user_data);
        return;
    }
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    index = fixture->opens++;
    assert(index < 2);
    fixture->sinks[index] = *sink;
    fixture->cancels[index] = *cancel;
    fixture->cancels[index].state = cancel->clone(cancel->state);
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
    fixture->subscriptions[index] = cancel->register_callback(
        cancel->state, push_watch_canceled, fixture);
    complete(OvStoragePlugin_FFI_STATUS_OK, NULL, NULL, user_data);
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    fixture->ready[index] = true;
    assert(ovc_cond_broadcast(&fixture->changed) == 0);
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
}

static void push_watch_drop(void *context)
{
    PushWatchFixture *fixture = (PushWatchFixture *)context;
    size_t index;

    for (index = 0; index < fixture->opens; ++index) {
        OvStoragePlugin_CancelTokenFFI *cancel = &fixture->cancels[index];
        cancel->unregister_callback(cancel->state,
                                    fixture->subscriptions[index]);
        cancel->drop(cancel->state);
    }
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    ++fixture->drops;
    assert(ovc_cond_broadcast(&fixture->changed) == 0);
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
}

static void push_watch_callback(const OvStorage_BackendChangeEvent *event,
                                const OvStorage_Error *error, bool done,
                                void *context)
{
    PushWatchResult *result = (PushWatchResult *)context;
    PushWatchFixture *fixture = result->fixture;
    OvStorage_CancelToken *cancel_self = NULL;
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(5000000000);

#if defined(_WIN32)
    assert(GetCurrentThreadId() != fixture->producer_thread);
#else
    assert(!pthread_equal(pthread_self(), fixture->producer_thread));
#endif
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    assert(!result->active && result->terminals == 0);
    result->active = true;
    if (done) {
        assert(event == NULL);
        result->status = error == NULL ? OvStorage_Status_Ok : error->code;
        if (result->status == OvStorage_Status_PermissionDenied) {
            assert(strcmp(ovstorage_error_message(error), "watch denied") == 0);
        }
        ++result->terminals;
    } else {
        assert(event != NULL && error == NULL);
        if (event->kind == OvStorage_BackendChangeEventKind_Opened) {
            assert(result->opened++ == 0);
            assert(result->objects == 0 && result->lapsed == 0);
            assert(ovc_cond_broadcast(&fixture->changed) == 0);
            while (result->block_open && !result->release) {
                char what[256];
                (void)snprintf(what, sizeof(what),
                               "opened callback release (observed block_open=%d, release=%d)",
                               result->block_open, result->release);
                push_watch_wait_for(&fixture->changed, &fixture->mutex, deadline, what);
            }
            cancel_self = result->cancel_self;
        } else {
            assert(result->opened == 1);
            if (event->kind == OvStorage_BackendChangeEventKind_Lapsed) {
                assert(result->objects == 0);
                ++result->lapsed;
                assert(event->has_since_unix_nanos);
                result->since = event->since_unix_nanos;
            } else {
                assert(event->kind == OvStorage_BackendChangeEventKind_Object);
                assert(event->at_unix_nanos > result->last_at);
                result->last_at = event->at_unix_nanos;
                ++result->objects;
                assert(ovc_cond_broadcast(&fixture->changed) == 0);
                while (result->objects == result->block_after_objects &&
                       !result->release_objects) {
                    char what[256];
                    (void)snprintf(what, sizeof(what),
                                   "object callback release (observed objects=%zu, block_after_objects=%zu, release_objects=%d)",
                                   result->objects, result->block_after_objects, result->release_objects);
                    push_watch_wait_for(&fixture->changed, &fixture->mutex, deadline, what);
                }
            }
        }
    }
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
    if (cancel_self != NULL) {
        ovstorage_cancel_token_cancel(cancel_self);
    }
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    result->active = false;
    assert(ovc_cond_broadcast(&fixture->changed) == 0);
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
}

static void push_watch_init(PushWatchFixture *fixture)
{
    OvStoragePlugin_LayerHandle root;
    OvStorage_Error error = {0};
    size_t index;

    memset(fixture, 0, sizeof(*fixture));
    assert(ovc_mutex_init(&fixture->mutex) == 0);
    assert(ovc_cond_init(&fixture->changed) == 0);
#if defined(_WIN32)
    fixture->producer_thread = GetCurrentThreadId();
#else
    fixture->producer_thread = pthread_self();
#endif
    for (index = 0; index < 2; ++index) {
        fixture->results[index].fixture = fixture;
    }
    fixture->vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    fixture->vtable.watch_directory_push = push_watch_open;
    fixture->vtable.drop = push_watch_drop;
    root.state = fixture;
    root.vtable = &fixture->vtable;
    assert(ovstorage_import_handle(root, &fixture->handle, &error) ==
           OvStorage_Status_Ok);
    ovstorage_error_clear(&error);
}

static void push_watch_start(PushWatchFixture *fixture, size_t index,
                             OvStorage_CancelToken *cancel)
{
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    ovstorage_watch_directory(fixture->handle, "test://push/", NULL, cancel,
                              push_watch_callback, &fixture->results[index]);
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    while (!fixture->ready[index] || fixture->results[index].opened == 0) {
        char what[256];
        (void)snprintf(what, sizeof(what),
                       "watch ready and opened (observed ready=%d, opened=%zu)",
                       fixture->ready[index], fixture->results[index].opened);
        push_watch_wait_for(&fixture->changed, &fixture->mutex, deadline, what);
    }
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
    assert(ovc_dispatch_registered_pump_count(fixture->handle) == 0);
}

static void push_watch_emit(PushWatchFixture *fixture, size_t index,
                            uint64_t at, const char *address)
{
    OvStoragePlugin_BackendChangeEvent event = {0};
    event.tag = OvStoragePlugin_BackendChangeEventTag_Object;
    event.object.kind = OvStoragePlugin_ChangeKind_Created;
    event.object.address = test_owned_str(address);
    event.object.at_unix_ms = at;
    fixture->sinks[index].on_event(fixture->sinks[index].context, event);
}

static void push_watch_terminal(PushWatchFixture *fixture, size_t index,
                                bool failed)
{
    fixture->sinks[index].on_terminal(fixture->sinks[index].context,
        failed ? OvStoragePlugin_StreamStep_Failed : OvStoragePlugin_StreamStep_Ended,
        failed ? push_watch_error() : NULL);
}

static void push_watch_wait_terminal(PushWatchFixture *fixture, size_t index,
                                     OvStorage_Status status)
{
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    while (fixture->results[index].terminals == 0 ||
           fixture->results[index].active) {
        char what[256];
        (void)snprintf(what, sizeof(what),
                       "terminal callback completion (observed terminals=%zu, active=%d)",
                       fixture->results[index].terminals, fixture->results[index].active);
        push_watch_wait_for(&fixture->changed, &fixture->mutex, deadline, what);
    }
    assert(fixture->results[index].terminals == 1);
    assert(fixture->results[index].status == status);
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
}

static void push_watch_cleanup(PushWatchFixture *fixture)
{
    if (!fixture->destroyed) {
        ovstorage_layer_handle_destroy(fixture->handle);
    }
    assert(fixture->drops == 1);
    assert(ovc_cond_destroy(&fixture->changed) == 0);
    assert(ovc_mutex_destroy(&fixture->mutex) == 0);
}

static void test_push_watch_overflow_and_isolation(bool byte_budget)
{
    PushWatchFixture fixture;
    size_t index;

    push_watch_init(&fixture);
    fixture.results[0].block_open = true;
    push_watch_start(&fixture, 0, NULL);
    push_watch_start(&fixture, 1, NULL);
    assert(ovc_dispatch_watch_queue_capacity(fixture.handle) == 0);
    if (byte_budget) {
        size_t length = 16 * 1024 * 1024;
        char *address = (char *)malloc(length + 1);
        assert(address != NULL);
        memset(address, 'x', length);
        address[length] = '\0';
        push_watch_emit(&fixture, 0, 1000, address);
        free(address);
    } else {
        for (index = 0; index <= 4096; ++index) {
            push_watch_emit(&fixture, 0, 1000 + index, "test://push/object");
        }
        assert(ovc_dispatch_watch_queue_capacity(fixture.handle) == 4096);
    }
    push_watch_emit(&fixture, 0, 9000, "test://push/resumed");
    push_watch_terminal(&fixture, 0, true);
    /* This subscription completes while the first callback is still parked. */
    for (index = 0; index < 128; ++index) {
        push_watch_emit(&fixture, 1, index + 1, "test://push/other");
    }
    push_watch_terminal(&fixture, 1, false);
    push_watch_wait_terminal(&fixture, 1, OvStorage_Status_Ok);
    assert(ovc_mutex_lock(&fixture.mutex) == 0);
    assert(fixture.results[1].objects == 128);
    assert(fixture.results[0].terminals == 0);
    assert(fixture.results[0].objects == 0);
    fixture.results[0].release = true;
    assert(ovc_cond_broadcast(&fixture.changed) == 0);
    assert(ovc_mutex_unlock(&fixture.mutex) == 0);
    push_watch_wait_terminal(&fixture, 0, OvStorage_Status_PermissionDenied);
    assert(fixture.results[0].lapsed == 1);
    assert(fixture.results[0].since == UINT64_C(1000000000));
    assert(fixture.results[0].objects == 1);
    push_watch_cleanup(&fixture);
}

static void test_push_watch_queue_grows_from_wrapped_head(void)
{
    PushWatchFixture fixture;
    size_t index;
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(5000000000);

    push_watch_init(&fixture);
    fixture.results[0].block_open = true;
    fixture.results[0].block_after_objects = 9;
    push_watch_start(&fixture, 0, NULL);
    assert(ovc_dispatch_watch_queue_capacity(fixture.handle) == 0);
    for (index = 0; index < 16; ++index) {
        push_watch_emit(&fixture, 0, index + 1, "test://push/object");
    }
    assert(ovc_dispatch_watch_queue_capacity(fixture.handle) == 16);
    assert(ovc_mutex_lock(&fixture.mutex) == 0);
    fixture.results[0].release = true;
    assert(ovc_cond_broadcast(&fixture.changed) == 0);
    while (fixture.results[0].objects != 9) {
        char what[256];
        (void)snprintf(what, sizeof(what),
                       "nine objects delivered (observed objects=%zu)",
                       fixture.results[0].objects);
        push_watch_wait_for(&fixture.changed, &fixture.mutex, deadline, what);
    }
    assert(ovc_mutex_unlock(&fixture.mutex) == 0);
    /* Seven items remain at a nonzero head. Fill the wrapped tail, then grow
     * while all sixteen slots contain live events whose FIFO order matters. */
    for (index = 16; index < 26; ++index) {
        push_watch_emit(&fixture, 0, index + 1, "test://push/object");
    }
    assert(ovc_dispatch_watch_queue_capacity(fixture.handle) == 32);
    push_watch_terminal(&fixture, 0, false);
    assert(ovc_mutex_lock(&fixture.mutex) == 0);
    fixture.results[0].release_objects = true;
    assert(ovc_cond_broadcast(&fixture.changed) == 0);
    assert(ovc_mutex_unlock(&fixture.mutex) == 0);
    push_watch_wait_terminal(&fixture, 0, OvStorage_Status_Ok);
    assert(fixture.results[0].objects == 26);
    assert(fixture.results[0].last_at == UINT64_C(26000000));
    assert(fixture.results[0].lapsed == 0);
    push_watch_cleanup(&fixture);
}

static void push_watch_destroy_thread(void *context)
{
    PushWatchFixture *fixture = (PushWatchFixture *)context;
    ovstorage_layer_handle_destroy(fixture->handle);
    assert(ovc_mutex_lock(&fixture->mutex) == 0);
    fixture->destroyed = true;
    assert(ovc_cond_broadcast(&fixture->changed) == 0);
    assert(ovc_mutex_unlock(&fixture->mutex) == 0);
}

static void test_push_watch_cancel_and_destroy(bool self_cancel)
{
    PushWatchFixture fixture;
    OvStorage_CancelToken *cancel = ovstorage_cancel_token_create();
    ovc_thread destroy_thread;
    uint64_t deadline;

    assert(cancel != NULL);
    push_watch_init(&fixture);
    if (self_cancel) {
        fixture.results[0].cancel_self = cancel;
    }
    push_watch_start(&fixture, 0, cancel);
    if (self_cancel) {
        push_watch_wait_terminal(&fixture, 0, OvStorage_Status_Cancelled);
    }
    assert(ovc_thread_create(&destroy_thread, push_watch_destroy_thread,
                             &fixture) == 0);
    push_watch_wait_terminal(&fixture, 0, OvStorage_Status_Cancelled);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    assert(ovc_mutex_lock(&fixture.mutex) == 0);
    while (fixture.canceled == 0) {
        char what[256];
        (void)snprintf(what, sizeof(what),
                       "producer cancellation (observed canceled=%zu)",
                       fixture.canceled);
        push_watch_wait_for(&fixture.changed, &fixture.mutex, deadline, what);
    }
    assert(!fixture.destroyed && fixture.drops == 0);
    assert(ovc_mutex_unlock(&fixture.mutex) == 0);
    /* Events/errors arriving after user cancellation are silently reclaimed. */
    push_watch_emit(&fixture, 0, 1, "test://push/late");
    push_watch_terminal(&fixture, 0, true);
    assert(ovc_thread_join(&destroy_thread) == 0);
    assert(fixture.results[0].terminals == 1);
    assert(fixture.results[0].objects == 0);
    ovstorage_cancel_token_destroy(cancel);
    push_watch_cleanup(&fixture);
}

static void test_push_watch_failed_open(void)
{
    PushWatchFixture fixture;
    push_watch_init(&fixture);
    fixture.fail_open = true;
    ovstorage_watch_directory(fixture.handle, "test://push/", NULL, NULL,
                              push_watch_callback, &fixture.results[0]);
    push_watch_wait_terminal(&fixture, 0, OvStorage_Status_PermissionDenied);
    assert(fixture.results[0].opened == 0);
    push_watch_cleanup(&fixture);
}

static void test_watch_import_proxy_slots(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Error error = {0};
    TestWatchResult result;

    stub_layer_init(&layer, 0);
    layer.vtable.watch_directory_push = NULL;
    assert(stub_layer_public_handle(&layer) == NULL);
    assert(ovstorage_import_handle(stub_layer_root(&layer), &handle, &error) ==
           OvStorage_Status_IncompatibleType);
    assert(handle == NULL && layer.drop_count == 1);
    ovstorage_error_clear(&error);
    stub_layer_destroy(&layer);

    stub_layer_init(&layer, 0);
    layer.watch_mode = 1;
    assert(ovstorage_import_handle(stub_layer_root(&layer), &handle, &error) ==
           OvStorage_Status_Ok);
    memset(&result, 0, sizeof(result));
    assert(ovc_completion_latch_init(&result.completed) == 0);
    ovstorage_watch_directory(handle, "test://decorated/", NULL, NULL,
                              test_watch_result_callback, &result);
    assert(ovc_completion_latch_wait(&result.completed) == 0);
    assert(result.opened_count == 1 && result.event_count == 2);
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Ok);
    assert(ovc_dispatch_registered_pump_count(handle) == 0);
    ovstorage_layer_handle_destroy(handle);
    assert(ovc_completion_latch_destroy(&result.completed) == 0);
    stub_layer_destroy(&layer);
}

static void test_auth_cancel_once(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    TestAuthResult result;
    BlockingPullState *pull;

    stub_layer_init(&layer, 1);
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    test_auth_result_init(&result);
    ovstorage_authenticate_connection(handle,
                                      "stub",
                                      "blocked",
                                      OvStorage_InteractiveAuthCapability_None,
                                      false,
                                      token,
                                      test_auth_complete,
                                      &result);
    pull = layer.last_pull;
    assert(pull != NULL);
    blocking_pull_wait_entered(pull);
    ovstorage_cancel_token_cancel(token);
    test_auth_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.event_count == 0);
    assert(result.terminal_count == 1);
    assert(result.terminal_had_error);
    assert(result.terminal_error_code == OvStorage_Status_Cancelled);
    assert(!result.bad_shape);
    ovstorage_layer_handle_destroy(handle);
    assert(result.callback_count == 1);
    assert(result.event_count == 0);
    assert(result.terminal_count == 1);
    assert(result.terminal_had_error);
    assert(result.terminal_error_code == OvStorage_Status_Cancelled);
    assert(!result.bad_shape);
    blocking_pull_assert_dropped_once(pull);
    assert(layer.drop_count == 1);
    ovstorage_cancel_token_destroy(token);
    test_auth_result_destroy(&result);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
}

/* Pins the terminal contract for a cancel racing a Failed step: the pump
 * reports CANCELED with the producer's error attached, and the dispatch
 * adapter must release that plugin error and report Cancelled to the host
 * (internal.h stream-pump contract: cancellation is polled before the
 * failed item is examined, which is what decides the race). */
static void test_auth_cancel_failed_step_once(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    TestAuthResult result;
    BlockingPullState *pull;

    stub_layer_init(&layer, 1);
    layer.fail_auth = 1;
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    test_auth_result_init(&result);
    ovstorage_authenticate_connection(handle,
                                      "stub",
                                      "blocked",
                                      OvStorage_InteractiveAuthCapability_None,
                                      false,
                                      token,
                                      test_auth_complete,
                                      &result);
    pull = layer.last_pull;
    assert(pull != NULL);
    blocking_pull_wait_entered(pull);
    ovstorage_cancel_token_cancel(token);
    test_auth_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.event_count == 0);
    assert(result.terminal_count == 1);
    assert(result.terminal_had_error);
    assert(result.terminal_error_code == OvStorage_Status_Cancelled);
    assert(!result.bad_shape);
    ovstorage_layer_handle_destroy(handle);
    assert(result.callback_count == 1);
    assert(result.terminal_count == 1);
    assert(result.terminal_error_code == OvStorage_Status_Cancelled);
    blocking_pull_assert_dropped_once(pull);
    assert(layer.drop_count == 1);
    ovstorage_cancel_token_destroy(token);
    test_auth_result_destroy(&result);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
}

static OvStorage_LayerHandle *test_build_file_stack(const char *root_address,
                                                    uint32_t runtime_threads)
{
    OvStorage_Registry *registry;
    OvStorage_Stack *stack;
    OvStorage_ConnectionRequest *request;
    OvStorage_ConfigValue *root;
    OvStorage_StackBuildOptions options;
    OvStorage_LayerHandle *handle;
    OvStorage_Error error;

    registry = ovstorage_registry_create();
    stack = ovstorage_stack_create();
    request = ovstorage_connection_request_create("file");
    root = ovstorage_config_value_create_string(root_address);
    memset(&options, 0, sizeof(options));
    options.runtime_threads = runtime_threads;
    memset(&error, 0, sizeof(error));
    handle = NULL;
    assert(registry != NULL);
    assert(stack != NULL);
    assert(request != NULL);
    assert(root != NULL);
    assert(ovstorage_stack_add_layer(
               stack, registry, "files", "file", &error) ==
           OvStorage_Status_Ok);
    ovstorage_registry_destroy(registry);
    assert(ovstorage_stack_set_root(stack, "files", &error) ==
           OvStorage_Status_Ok);
    assert(ovstorage_connection_request_add_config(request, "root", root));
    assert(ovstorage_stack_add_connection(
               stack, "files", &request, &error) == OvStorage_Status_Ok);
    assert(request == NULL);
    assert(ovstorage_stack_build(stack, &options, &handle, &error) ==
           OvStorage_Status_Ok);
    assert(handle != NULL);
    ovstorage_error_clear(&error);
    return handle;
}

static void test_file_stack_stat_read(OvStorage_LayerHandle *handle,
                                      const char *address,
                                      const uint8_t *payload,
                                      size_t payload_len)
{
    OvStorage_StatOptions stat_options;
    OvStorage_ReadOptions read_options;
    TestIoResult stat_result;
    TestIoResult read_result;

    memset(&stat_options, 0, sizeof(stat_options));
    memset(&read_options, 0, sizeof(read_options));
    test_io_result_init(&stat_result);
    test_io_result_init(&read_result);
    ovstorage_stat(handle,
                   address,
                   &stat_options,
                   NULL,
                   test_info_complete,
                   &stat_result);
    ovstorage_read_bytes(handle,
                         address,
                         &read_options,
                         NULL,
                         test_read_complete,
                         &read_result);
    test_io_result_wait(&stat_result);
    test_io_result_wait(&read_result);
    assert(stat_result.status == OvStorage_Status_Ok);
    assert(!stat_result.had_error);
    assert(stat_result.callback_count == 1);
    assert(stat_result.info != NULL);
    assert(stat_result.info->has_size);
    assert(stat_result.info->size == payload_len);
    assert(read_result.status == OvStorage_Status_Ok);
    assert(!read_result.had_error);
    assert(read_result.callback_count == 1);
    assert(read_result.info != NULL);
    assert(read_result.bytes.len == payload_len);
    assert(payload_len == 0 ||
           memcmp(read_result.bytes.data, payload, payload_len) == 0);
    test_io_result_destroy(&stat_result);
    test_io_result_destroy(&read_result);
}

/* `directory` is a native path and is encoded; `suffix` is appended as-is,
 * so callers pass literal URL path text.  Returns the snprintf length, or
 * -1 when the composed URL path does not fit. */
static int test_file_url(char *out,
                         size_t out_size,
                         const char *directory,
                         const char *suffix)
{
    /* Worst case, every byte of the URL path escapes to three, plus the
     * leading separator Win32 drive paths take. */
    char encoded_directory[3 * (OVC_TEMP_DIR_PATH_MAX + 2) + 8];

    if (test_file_url_path(directory,
                           encoded_directory,
                           sizeof(encoded_directory)) != 0) {
        return -1;
    }
    return snprintf(out, out_size, "file://%s%s", encoded_directory, suffix);
}

static OvStorage_LayerHandle *test_build_file_stack(const char *root_address,
                                                    uint32_t runtime_threads);

static void test_file_watch_observes_one_mutation(void)
{
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char root_url[1024];
    char object_path[OVC_TEMP_DIR_PATH_MAX + 32];
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    TestWatchResult result;
    ovc_completion_latch opened;
    FILE *object;
    int written;

    assert(ovc_temp_dir_create("ovstorage-c-source-watch", directory,
                               sizeof(directory)) == 0);
    written = test_file_url(root_url, sizeof(root_url), directory, "/");
    assert(written > 0 && (size_t)written < sizeof(root_url));
    written = snprintf(object_path, sizeof(object_path), "%s/changed.bin",
                       directory);
    assert(written > 0 && (size_t)written < sizeof(object_path));
    handle = test_build_file_stack(root_url, 2);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    memset(&result, 0, sizeof(result));
    assert(ovc_completion_latch_init(&result.completed) == 0);
    assert(ovc_completion_latch_init(&opened) == 0);
    result.opened_latch = &opened;
    result.cancel = token;
    ovstorage_watch_directory(handle, root_url, NULL, token,
                              test_watch_result_callback, &result);
    assert(ovc_completion_latch_wait(&opened) == 0);
#if defined(_WIN32)
    object = NULL;
    assert(fopen_s(&object, object_path, "wbN") == 0);
#else
    object = fopen(object_path, "wb");
#endif
    assert(object != NULL);
    assert(fputs("changed", object) >= 0);
    assert(fclose(object) == 0);
    assert(ovc_completion_latch_wait(&result.completed) == 0);
    assert(result.opened_count == 1);
    assert(result.event_count == 1);
    assert(result.terminal_count == 1);
    assert(result.terminal_status == OvStorage_Status_Cancelled);
    ovstorage_layer_handle_destroy(handle);
    ovstorage_cancel_token_destroy(token);
    assert(ovc_completion_latch_destroy(&opened) == 0);
    assert(ovc_completion_latch_destroy(&result.completed) == 0);
    assert(unlink(object_path) == 0);
    assert(rmdir(directory) == 0);
}

int ovstorage_c_source_runtime_contracts(void)
{
    static const uint8_t payload[] = "second Stack remains operational";
    char directory_a[OVC_TEMP_DIR_PATH_MAX];
    char directory_b[OVC_TEMP_DIR_PATH_MAX];
    char root_a[1024];
    char root_b[1024];
    char address_b[1024];
    char path_b[1024];
    char warning[2048];
    OvStorage_LayerHandle *stack_a;
    OvStorage_LayerHandle *stack_b;
    FILE *capture;
    FILE *object;
    int saved_stderr;
    int written;
    size_t warning_len;

    assert(ovc_temp_dir_create("ovstorage-c-source-runtime-a",
                               directory_a,
                               sizeof(directory_a)) == 0);
    assert(ovc_temp_dir_create("ovstorage-c-source-runtime-b",
                               directory_b,
                               sizeof(directory_b)) == 0);
    written = test_file_url(root_a, sizeof(root_a), directory_a, "/");
    assert(written > 0 && (size_t)written < sizeof(root_a));
    written = test_file_url(root_b, sizeof(root_b), directory_b, "/");
    assert(written > 0 && (size_t)written < sizeof(root_b));
    written = test_file_url(
        address_b, sizeof(address_b), directory_b, "/alive.bin");
    assert(written > 0 && (size_t)written < sizeof(address_b));
    written = snprintf(path_b,
                       sizeof(path_b),
                       "%s/alive.bin",
                       directory_b);
    assert(written > 0 && (size_t)written < sizeof(path_b));

    stack_a = test_build_file_stack(root_a, 2);
    assert(ovc_runtime_worker_count() == 2);

    capture = ovc_test_open_anonymous_temp_file();
    assert(capture != NULL);
    assert(fflush(stderr) == 0);
    saved_stderr = dup(STDERR_FILENO);
    assert(saved_stderr >= 0);
    assert(dup2(fileno(capture), STDERR_FILENO) >= 0);
    stack_b = test_build_file_stack(root_b, 4);
    assert(fflush(stderr) == 0);
    assert(dup2(saved_stderr, STDERR_FILENO) >= 0);
    assert(close(saved_stderr) == 0);
    assert(fseek(capture, 0, SEEK_SET) == 0);
    warning_len = fread(warning, 1, sizeof(warning) - 1, capture);
    assert(!ferror(capture));
    warning[warning_len] = '\0';
    assert(fclose(capture) == 0);
    assert(strstr(warning, "ignored runtime_threads=4") != NULL);
    assert(strstr(warning, "already built with 2 worker thread(s)") != NULL);
    assert(ovc_runtime_worker_count() == 2);

    ovstorage_layer_handle_destroy(stack_a);
    assert(ovc_runtime_worker_count() == 2);
#if defined(_WIN32)
    object = NULL;
    assert(fopen_s(&object, path_b, "wbN") == 0);
#else
    object = fopen(path_b, "wb");
#endif
    assert(object != NULL);
    assert(fwrite(payload, 1, sizeof(payload) - 1, object) ==
           sizeof(payload) - 1);
    assert(fclose(object) == 0);
    test_file_stack_stat_read(stack_b,
                              address_b,
                              payload,
                              sizeof(payload) - 1);
    ovstorage_layer_handle_destroy(stack_b);
    assert(ovc_runtime_worker_count() == 2);

    assert(unlink(path_b) == 0);
    assert(rmdir(directory_a) == 0);
    assert(rmdir(directory_b) == 0);
    return EXIT_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/*
 * Ownership reporting for `ovstorage_add_connection` and
 * `ovstorage_update_connection_credentials`.
 *
 * Both take a handle the caller owns, and both have failures on either side
 * of the transfer: an argument the prologue rejects before it touches the
 * handle, and an error the Layer raises after the handle has moved into it.
 * Those two arrive at the caller as the SAME failed status, so status cannot
 * be the oracle for cleanup — re-adopting a handle the callee took double
 * frees it, abandoning one it declined leaks a credential.
 *
 * The slot is the oracle instead: the callee NULLs it exactly when it takes
 * the handle. This contract drives both failures with ONE builder and ONE
 * bundle, and cleans up with the same unconditional `_destroy` call after
 * each — the code a caller following the header actually writes.
 *
 * Read the assertions together with what they cost when they are wrong,
 * because the sanitized leg of this suite catches the same two mutations
 * without them. Clearing the slot on the declined path strands a request
 * nobody frees, which LeakSanitizer reports; leaving it filled on the taken
 * path makes the `_destroy` below a second free, which AddressSanitizer
 * reports. The assertions localize the failure, they do not create it.
 */

typedef struct TestConnResult {
    ovc_completion_latch completed;
    int callback_count;
    OvStorage_Status status;
    OvStorage_Connection *connection;
    char message[256];
} TestConnResult;

static void test_conn_result_init(TestConnResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_completion_latch_init(&result->completed) == 0);
}

static void test_conn_complete(OvStorage_Status status,
                               OvStorage_Connection *connection,
                               const OvStorage_Error *error,
                               void *user_data)
{
    TestConnResult *result;

    result = (TestConnResult *)user_data;
    result->status = status;
    result->connection = connection;
    /* The message is only valid for the duration of this callback, so it is
     * copied rather than pointed at. */
    test_copy_error_message(result->message, sizeof(result->message), error);
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_conn_result_wait(TestConnResult *result)
{
    assert(ovc_completion_latch_wait(&result->completed) == 0);
}

static void test_conn_result_destroy(TestConnResult *result)
{
    ovstorage_connection_destroy(result->connection);
    assert(ovc_completion_latch_destroy(&result->completed) == 0);
}

typedef struct TestStatusResult {
    ovc_completion_latch completed;
    int callback_count;
    OvStorage_Status status;
    char message[256];
} TestStatusResult;

static void test_status_result_init(TestStatusResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_completion_latch_init(&result->completed) == 0);
}

static void test_status_complete(OvStorage_Status status,
                                 const OvStorage_Error *error,
                                 void *user_data)
{
    TestStatusResult *result;

    result = (TestStatusResult *)user_data;
    result->status = status;
    test_copy_error_message(result->message, sizeof(result->message), error);
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_status_result_wait(TestStatusResult *result)
{
    assert(ovc_completion_latch_wait(&result->completed) == 0);
}

static void test_status_result_destroy(TestStatusResult *result)
{
    assert(ovc_completion_latch_destroy(&result->completed) == 0);
}

static void test_public_connection_operations(
    OvStorage_LayerHandle *handle)
{
    static const uint8_t secret_bytes[] = {1, 2, 3, 4};
    OvStorage_ConnectionRequest *request;
    OvStorage_ConfigValue *config;
    OvStorage_SecretValue *secret;
    OvStorage_UpdateMetadataOptions *metadata;
    OvStorage_AttributePatch patch;
    OvStorage_Error error;
    TestConnResult result;

    request = ovstorage_connection_request_create("stub-kind");
    assert(request != NULL);
    ovstorage_connection_request_set_display_name(request,
                                                  "Probe Display");
    ovstorage_connection_request_set_persist(request, true);
    config = ovstorage_config_value_create_string(
        "test://config-value");
    assert(config != NULL);
    assert(ovstorage_connection_request_add_config(
        request, "endpoint", config));
    secret = ovstorage_secret_value_create_bytes(
        secret_bytes, sizeof(secret_bytes));
    assert(secret != NULL);
    assert(ovstorage_connection_request_add_credential(
        request, "token", secret));
    test_conn_result_init(&result);
    ovstorage_probe(handle,
                    "test://probe-target",
                    request,
                    NULL,
                    test_conn_complete,
                    &result);
    test_conn_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status == OvStorage_Status_Ok);
    assert(result.connection != NULL);
    assert(strcmp(result.connection->id, "probe-sentinel") == 0);
    assert(strcmp(result.connection->display_name, "Probe Result") == 0);
    test_conn_result_destroy(&result);

    /* Probe borrows the builder; a successful mutation afterwards proves it
     * remains live rather than merely checking the local pointer value. */
    config = ovstorage_config_value_create_string("still-live");
    assert(config != NULL);
    assert(ovstorage_connection_request_add_config(
        request, "after-probe", config));
    ovstorage_connection_request_destroy(request);

    metadata = ovstorage_update_metadata_options_create();
    assert(metadata != NULL);
    memset(&error, 0, sizeof(error));
    assert(ovstorage_update_metadata_options_set(
               metadata,
               "owner",
               "integration-test",
               &error) == OvStorage_Status_Ok);
    assert(ovstorage_update_metadata_options_remove(
               metadata,
               "obsolete",
               &error) == OvStorage_Status_Ok);
    ovstorage_error_clear(&error);
    memset(&patch, 0, sizeof(patch));
    patch.has_display_name = true;
    patch.display_name = "Updated Display";
    patch.has_access_mode = true;
    patch.access_mode = "read-write";
    patch.has_visible = true;
    patch.visible = false;
    patch.user_metadata = metadata;
    test_conn_result_init(&result);
    ovstorage_update_connection_attributes(
        handle,
        "test://attributes-target",
        "connection-394",
        &patch,
        NULL,
        test_conn_complete,
        &result);
    test_conn_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status == OvStorage_Status_Ok);
    assert(result.connection != NULL);
    assert(strcmp(result.connection->id, "attributes-sentinel") == 0);
    assert(strcmp(result.connection->display_name, "Attributes Result") == 0);
    test_conn_result_destroy(&result);
    ovstorage_update_metadata_options_destroy(metadata);
}

/* A request whose contents span many small allocations. One large block can
 * escape LeakSanitizer behind a stale pointer in a register or on the stack;
 * a few dozen small ones cannot, so a stranded request is unmistakable on
 * the sanitized leg. */
static OvStorage_ConnectionRequest *test_ownership_request(void)
{
    static const uint8_t token[] = {0x73, 0x33, 0x63, 0x72, 0x33, 0x74};
    OvStorage_ConnectionRequest *request;
    OvStorage_ConfigValue *value;
    OvStorage_SecretValue *secret;
    char key[24];
    unsigned index;

    request = ovstorage_connection_request_create("file");
    assert(request != NULL);
    for (index = 0; index < 16; ++index) {
        assert(snprintf(key, sizeof(key), "config-%u", index) > 0);
        value = ovstorage_config_value_create_string("file:///tmp/ownership");
        assert(value != NULL);
        assert(ovstorage_connection_request_add_config(request, key, value));
        assert(snprintf(key, sizeof(key), "secret-%u", index) > 0);
        secret = ovstorage_secret_value_create_bytes(token, sizeof(token));
        assert(secret != NULL);
        assert(
            ovstorage_connection_request_add_credential(request, key, secret));
    }
    return request;
}

static OvStorage_SecretBundle *test_ownership_bundle(void)
{
    static const uint8_t token[] = {0x73, 0x33, 0x63, 0x72, 0x33, 0x74};
    OvStorage_SecretBundle *bundle;
    OvStorage_SecretValue *secret;
    char key[24];
    unsigned index;

    bundle = ovstorage_secret_bundle_create();
    assert(bundle != NULL);
    for (index = 0; index < 16; ++index) {
        assert(snprintf(key, sizeof(key), "secret-%u", index) > 0);
        secret = ovstorage_secret_value_create_bytes(token, sizeof(token));
        assert(secret != NULL);
        assert(ovstorage_secret_bundle_add(bundle, key, secret));
    }
    return bundle;
}

typedef struct TestReplaceResult {
    TestConnResult result;
    OvStorage_ConnectionRequest **slot;
    OvStorage_ConnectionRequest *expected;
} TestReplaceResult;

static void test_replace_complete(OvStorage_Status status,
                                  OvStorage_Connection *connection,
                                  const OvStorage_Error *error,
                                  void *user_data)
{
    TestReplaceResult *result = (TestReplaceResult *)user_data;

    if (result->slot != NULL) {
        assert(*result->slot == result->expected);
    }
    test_conn_complete(status, connection, error, &result->result);
}

static void test_replace_rejections_once(OvStorage_LayerHandle *handle)
{
    static const char invalid_utf8[] = "\xff";
    const char *const targets[] = {
        "files", NULL, invalid_utf8, "files", "files", "files", "files"};
    const char *const ids[] = {
        "incumbent", "incumbent", "incumbent", NULL, invalid_utf8,
        "incumbent", "incumbent"};
    const char *const messages[] = {
        "handle is null", "target", "target", "connection id", "connection id",
        "connection request is null", "connection request is null"};
    OvStorage_ConnectionRequest *request = test_ownership_request();
    OvStorage_ConnectionRequest *original = request;
    OvStorage_ConnectionRequest *empty = NULL;
    size_t index;

    for (index = 0; index < sizeof(targets) / sizeof(targets[0]); ++index) {
        TestReplaceResult result;

        test_conn_result_init(&result.result);
        result.slot = index == 5 ? NULL : index == 6 ? &empty : &request;
        result.expected = index == 6 ? NULL : original;
        ovstorage_replace_connection(index == 0 ? NULL : handle,
                                      targets[index], ids[index], result.slot,
                                      NULL, test_replace_complete, &result);
        /* Prologue completion must happen inline, before any wait. */
        assert(result.result.callback_count == 1);
        assert(result.result.status == OvStorage_Status_InvalidArgument);
        assert(result.result.connection == NULL);
        assert(strncmp(result.result.message, "replace_connection:", 19) == 0);
        assert(strstr(result.result.message, messages[index]) != NULL);
        assert(request == original);
        assert(empty == NULL);
        if (request != NULL) {
            OvStorage_ConfigValue *value =
                ovstorage_config_value_create_string("still-live");
            assert(value != NULL);
            assert(ovstorage_connection_request_add_config(
                request, "after-rejection", value));
        }
        test_conn_result_destroy(&result.result);
    }

    {
        TestReplaceResult result;

        ovstorage_replace_connection(handle, "files", "missing", &request,
                                      NULL, NULL, NULL);
        assert(request == original);
        test_conn_result_init(&result.result);
        result.slot = &request;
        result.expected = NULL;
        ovstorage_replace_connection(handle, "files", "missing", &request,
                                      NULL, test_replace_complete, &result);
        test_conn_result_wait(&result.result);
        assert(result.result.callback_count == 1);
        assert(result.result.status == OvStorage_Status_Unsupported);
        assert(result.result.connection == NULL);
        assert(request == NULL);
        test_conn_result_destroy(&result.result);
        ovstorage_connection_request_destroy(request);
    }
}

static void test_connection_ownership_once(OvStorage_LayerHandle *handle)
{
    OvStorage_ConnectionRequest *request;
    OvStorage_ConfigValue *prefix;
    OvStorage_SecretBundle *bundle;
    OvStorage_AttributePatch patch;
    TestConnResult result;

    test_replace_rejections_once(handle);
    request = test_ownership_request();

    /* A probe borrows the builder. The file Layer does not implement this
     * slot, but the public dispatch must still reach it and leave the request
     * available to the caller after the asynchronous error completion. */
    test_conn_result_init(&result);
    ovstorage_probe(handle,
                    "files",
                    request,
                    NULL,
                    test_conn_complete,
                    &result);
    test_conn_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status == OvStorage_Status_Unsupported);
    assert(request != NULL);
    test_conn_result_destroy(&result);

    memset(&patch, 0, sizeof(patch));
    patch.has_display_name = true;
    patch.display_name = "Renamed";
    patch.has_visible = true;
    patch.visible = false;
    test_conn_result_init(&result);
    ovstorage_update_connection_attributes(handle,
                                           "files",
                                           "missing",
                                           &patch,
                                           NULL,
                                           test_conn_complete,
                                           &result);
    test_conn_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status == OvStorage_Status_Unsupported);
    test_conn_result_destroy(&result);

    /* Declined. A null `target` is rejected by the prologue, which never
     * hands the request to the Layer, so the slot still holds it. */
    test_conn_result_init(&result);
    ovstorage_add_connection(handle,
                             NULL,
                             &request,
                             NULL,
                             test_conn_complete,
                             &result);
    test_conn_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status == OvStorage_Status_InvalidArgument);
    assert(request != NULL);
    test_conn_result_destroy(&result);

    /* Still the caller's, so it is still usable: the same builder is
     * amended and goes into the corrected call below. */
    prefix = ovstorage_config_value_create_string("sub/");
    assert(prefix != NULL);
    assert(ovstorage_connection_request_add_config(request, "prefix", prefix));

    /* Taken. The file Layer rejects the `prefix` config it does not
     * implement, which is a failure raised AFTER the request moved into
     * the Layer — and it reports the SAME InvalidArgument the prologue
     * reported above, so status cannot separate the two. The slot is
     * cleared, so the identical cleanup line below is a no-op. */
    test_conn_result_init(&result);
    ovstorage_add_connection(handle,
                             "files",
                             &request,
                             NULL,
                             test_conn_complete,
                             &result);
    test_conn_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status == OvStorage_Status_InvalidArgument);
    assert(request == NULL);
    test_conn_result_destroy(&result);

    ovstorage_connection_request_destroy(request);
    request = NULL;

    /* The same two-sided contract for the credential bundle, where an
     * abandoned handle is secret material left unwiped on the heap. */
    bundle = test_ownership_bundle();

    test_conn_result_init(&result);
    ovstorage_update_connection_credentials(handle,
                                            NULL,
                                            "missing",
                                            &bundle,
                                            NULL,
                                            test_conn_complete,
                                            &result);
    test_conn_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status == OvStorage_Status_InvalidArgument);
    assert(bundle != NULL);
    test_conn_result_destroy(&result);

    test_conn_result_init(&result);
    ovstorage_update_connection_credentials(handle,
                                            "files",
                                            "missing",
                                            &bundle,
                                            NULL,
                                            test_conn_complete,
                                            &result);
    test_conn_result_wait(&result);
    assert(result.callback_count == 1);
    assert(result.status != OvStorage_Status_Ok);
    assert(bundle == NULL);
    test_conn_result_destroy(&result);

    ovstorage_secret_bundle_destroy(bundle);
    bundle = NULL;
}

/* The prologue names which argument it rejected.
 *
 * Status cannot separate these cases -- every one of them is
 * InvalidArgument, which is what the ownership contract above turns on. The
 * message is therefore the only thing that tells a caller whether they passed
 * a bad target or handed over a request they had already spent, and those have
 * different fixes. A caller who double-`std::move`s one `ConnectionRequest`
 * presents a null handle on the second call; with one shared message that is
 * indistinguishable from a typo in the target.
 *
 * The assertions are pairwise-distinct rather than exact-match so that
 * rewording a message does not break the test, while collapsing any two of
 * them back into one shared string does. */
static void test_connection_diagnostics_once(OvStorage_LayerHandle *handle)
{
    OvStorage_ConnectionRequest *request;
    OvStorage_ConnectionRequest *consumed_alias;
    OvStorage_SecretBundle *bundle;
    OvStorage_Stack *scratch;
    OvStorage_Error scratch_error;
    TestConnResult bad_target;
    TestConnResult null_handle;
    TestConnResult null_request;
    TestConnResult consumed;
    TestConnResult null_bundle;
    TestConnResult bad_id;
    TestConnResult bad_cred_target;
    TestConnResult null_cred_handle;
    TestConnResult consumed_bundle;

    /* A malformed target, with a perfectly good request. Declined before the
     * Layer sees it, so the slot still holds the request. */
    request = test_ownership_request();
    test_conn_result_init(&bad_target);
    ovstorage_add_connection(handle,
                             NULL,
                             &request,
                             NULL,
                             test_conn_complete,
                             &bad_target);
    test_conn_result_wait(&bad_target);
    assert(bad_target.status == OvStorage_Status_InvalidArgument);
    assert(request != NULL);
    ovstorage_connection_request_destroy(request);
    request = NULL;

    /* A good target, and a request slot holding nothing. This is what a
     * moved-from `ConnectionRequest` presents as: the wrapper's `release()`
     * yields a null pointer, so the prologue is the only place that can say
     * which argument was at fault. */
    test_conn_result_init(&null_request);
    ovstorage_add_connection(handle,
                             "files",
                             &request,
                             NULL,
                             test_conn_complete,
                             &null_request);
    test_conn_result_wait(&null_request);
    assert(null_request.status == OvStorage_Status_InvalidArgument);

    /* A null handle, with everything else well formed. */
    test_conn_result_init(&null_handle);
    ovstorage_add_connection(NULL,
                             "files",
                             &request,
                             NULL,
                             test_conn_complete,
                             &null_handle);
    test_conn_result_wait(&null_handle);
    assert(null_handle.status == OvStorage_Status_InvalidArgument);

    /* An already-consumed request, presented through an alias that is still
     * live.
     *
     * Reaching this branch safely takes care. A request consumed by
     * `ovstorage_add_connection` or by a built Stack is destroyed by that
     * call, so an alias to it dangles and reading `consumed` would itself be
     * a use-after-free. `ovstorage_stack_add_connection` is the one consumer
     * that marks the request and keeps it alive -- until the Stack is built
     * or destroyed -- so a scratch Stack that is never built gives a live,
     * consumed object to present. */
    scratch = ovstorage_stack_create();
    assert(scratch != NULL);
    memset(&scratch_error, 0, sizeof(scratch_error));
    {
        OvStorage_Registry *scratch_registry = ovstorage_registry_create();

        assert(scratch_registry != NULL);
        assert(ovstorage_stack_add_layer(
                   scratch, scratch_registry, "files", "file",
                   &scratch_error) == OvStorage_Status_Ok);
        ovstorage_registry_destroy(scratch_registry);
    }
    consumed_alias = test_ownership_request();
    request = consumed_alias;
    assert(ovstorage_stack_add_connection(
               scratch, "files", &request, &scratch_error) ==
           OvStorage_Status_Ok);
    assert(request == NULL);
    ovstorage_error_clear(&scratch_error);

    request = consumed_alias;
    test_conn_result_init(&consumed);
    ovstorage_add_connection(handle,
                             "files",
                             &request,
                             NULL,
                             test_conn_complete,
                             &consumed);
    test_conn_result_wait(&consumed);
    assert(consumed.status == OvStorage_Status_InvalidArgument);
    /* Declined, so the slot still holds the alias -- and the scratch Stack,
     * not this test, owns the request. */
    assert(request == consumed_alias);
    {
        static const char *const expected[] = {
            "handle is null", "target is null", "connection id is null",
            "connection request is null", "already consumed"};
        TestReplaceResult replacements[5];
        OvStorage_ConnectionRequest *fresh = test_ownership_request();
        OvStorage_ConnectionRequest *original = fresh;
        size_t i;
        size_t j;

        for (i = 0; i < 5; ++i) {
            TestReplaceResult *replacement = &replacements[i];

            test_conn_result_init(&replacement->result);
            replacement->slot = i == 3 ? NULL : i == 4 ? &request : &fresh;
            replacement->expected = i == 4 ? consumed_alias : original;
            ovstorage_replace_connection(i == 0 ? NULL : handle,
                                          i == 1 ? NULL : "files",
                                          i == 2 ? NULL : "missing",
                                          replacement->slot, NULL,
                                          test_replace_complete, replacement);
            assert(replacement->result.callback_count == 1);
            assert(replacement->result.status == OvStorage_Status_InvalidArgument);
            assert(replacement->result.connection == NULL);
            assert(strncmp(replacement->result.message,
                           "replace_connection:", 19) == 0);
            assert(strstr(replacement->result.message, expected[i]) != NULL);
            assert(fresh == original);
            assert(request == consumed_alias);
            for (j = 0; j < i; ++j) {
                assert(strcmp(replacement->result.message,
                              replacements[j].result.message) != 0);
            }
        }
        for (i = 0; i < 5; ++i) {
            test_conn_result_destroy(&replacements[i].result);
        }
        ovstorage_connection_request_destroy(fresh);
    }
    ovstorage_stack_destroy(scratch);

    /* The same set for the credential bundle, which reports ownership through
     * its slot in the same way. Every argument rejection is driven, so a
     * partial collapse cannot hide behind an untested message. */
    bundle = NULL;
    test_conn_result_init(&null_bundle);
    ovstorage_update_connection_credentials(handle,
                                            "files",
                                            "missing",
                                            &bundle,
                                            NULL,
                                            test_conn_complete,
                                            &null_bundle);
    test_conn_result_wait(&null_bundle);
    assert(null_bundle.status == OvStorage_Status_InvalidArgument);

    bundle = test_ownership_bundle();
    test_conn_result_init(&bad_id);
    ovstorage_update_connection_credentials(handle,
                                            "files",
                                            NULL,
                                            &bundle,
                                            NULL,
                                            test_conn_complete,
                                            &bad_id);
    test_conn_result_wait(&bad_id);
    assert(bad_id.status == OvStorage_Status_InvalidArgument);
    assert(bundle != NULL);

    test_conn_result_init(&bad_cred_target);
    ovstorage_update_connection_credentials(handle,
                                            NULL,
                                            "missing",
                                            &bundle,
                                            NULL,
                                            test_conn_complete,
                                            &bad_cred_target);
    test_conn_result_wait(&bad_cred_target);
    assert(bad_cred_target.status == OvStorage_Status_InvalidArgument);
    assert(bundle != NULL);

    test_conn_result_init(&null_cred_handle);
    ovstorage_update_connection_credentials(NULL,
                                            "files",
                                            "missing",
                                            &bundle,
                                            NULL,
                                            test_conn_complete,
                                            &null_cred_handle);
    test_conn_result_wait(&null_cred_handle);
    assert(null_cred_handle.status == OvStorage_Status_InvalidArgument);
    assert(bundle != NULL);

    assert(ovc_secret_bundle_mark_consumed(bundle));
    test_conn_result_init(&consumed_bundle);
    ovstorage_update_connection_credentials(handle,
                                            "files",
                                            "missing",
                                            &bundle,
                                            NULL,
                                            test_conn_complete,
                                            &consumed_bundle);
    test_conn_result_wait(&consumed_bundle);
    assert(consumed_bundle.status == OvStorage_Status_InvalidArgument);
    assert(bundle != NULL);
    ovstorage_secret_bundle_destroy(bundle);

    /* Every rejection names its own argument.
     *
     * Three properties, and each catches something the others do not.
     *
     * Pairwise distinctness catches a collapse -- two cases answering with
     * one shared string, which is the defect this whole change exists to
     * remove. Every pair within each function is compared, so a collapse
     * cannot hide behind an untested message.
     *
     * Non-emptiness catches a message that was never set. Without it two
     * absent messages compare equal and the distinctness assertion reports
     * the collapse, which is a confusing way to learn the message is
     * missing.
     *
     * The fallback check catches the case neither of the others can. When a
     * message is NULL the dispatcher substitutes a generic
     * "ovstorage operation failed", which is non-empty AND still distinct
     * from its neighbours -- so a single lost message would satisfy both
     * properties above while destroying the diagnostic. */
    {
        const TestConnResult *const results[] = {
            &bad_target, &null_handle, &null_request, &consumed,
            &null_bundle, &bad_id, &bad_cred_target, &null_cred_handle,
            &consumed_bundle};
        /* What each message must SAY, not merely that it differs from its
         * neighbours. Distinctness alone is preserved under a permutation:
         * swapping two messages keeps all nine unique while diagnosing a bad
         * target as a moved-from request, which is the exact confusion this
         * change removes. These substrings pin the case-to-message mapping
         * while leaving the rest of each message free to be reworded. */
        static const char *const expected[] = {
            "target is null",
            "handle is null",
            "connection request is null",
            "already consumed",
            "credential bundle is null",
            "connection id is null",
            "target is null",
            "handle is null",
            "already consumed"};
        size_t i;
        size_t j;

        for (i = 0; i < sizeof(results) / sizeof(results[0]); ++i) {
            /* Exactly one completion per rejection, on every path. */
            assert(results[i]->callback_count == 1);
            assert(results[i]->message[0] != '\0');
            assert(strcmp(results[i]->message, "ovstorage operation failed") !=
                   0);
            assert(strstr(results[i]->message, expected[i]) != NULL);
        }
        /* Within `add_connection`, indices 0..3; within
         * `update_connection_credentials`, indices 4..8. Cross-function pairs
         * are deliberately not compared -- the two functions prefix their
         * messages differently, and requiring distinctness across them would
         * pin naming rather than behaviour. */
        for (i = 0; i < 4; ++i) {
            for (j = i + 1; j < 4; ++j) {
                assert(strcmp(results[i]->message, results[j]->message) != 0);
            }
        }
        for (i = 4; i < 9; ++i) {
            for (j = i + 1; j < 9; ++j) {
                assert(strcmp(results[i]->message, results[j]->message) != 0);
            }
        }
    }

    test_conn_result_destroy(&bad_target);
    test_conn_result_destroy(&null_handle);
    test_conn_result_destroy(&null_request);
    test_conn_result_destroy(&consumed);
    test_conn_result_destroy(&null_bundle);
    test_conn_result_destroy(&bad_id);
    test_conn_result_destroy(&bad_cred_target);
    test_conn_result_destroy(&null_cred_handle);
    test_conn_result_destroy(&consumed_bundle);
}

static void test_remove_and_authenticate_diagnostics_once(
    OvStorage_LayerHandle *handle)
{
    TestStatusResult remove_null_handle;
    TestStatusResult remove_bad_target;
    TestStatusResult remove_bad_id;
    TestAuthResult auth_null_handle;
    TestAuthResult auth_bad_target;
    TestAuthResult auth_bad_id;
    TestAuthResult auth_bad_capability;
    TestAuthResult auth_negative_capability;

    test_status_result_init(&remove_null_handle);
    ovstorage_remove_connection(NULL,
                                "files",
                                "missing",
                                NULL,
                                test_status_complete,
                                &remove_null_handle);
    test_status_result_wait(&remove_null_handle);

    test_status_result_init(&remove_bad_target);
    ovstorage_remove_connection(handle,
                                NULL,
                                "missing",
                                NULL,
                                test_status_complete,
                                &remove_bad_target);
    test_status_result_wait(&remove_bad_target);

    test_status_result_init(&remove_bad_id);
    ovstorage_remove_connection(handle,
                                "files",
                                NULL,
                                NULL,
                                test_status_complete,
                                &remove_bad_id);
    test_status_result_wait(&remove_bad_id);

    test_auth_result_init(&auth_null_handle);
    ovstorage_authenticate_connection(
        NULL,
        "files",
        "missing",
        OvStorage_InteractiveAuthCapability_None,
        false,
        NULL,
        test_auth_complete,
        &auth_null_handle);
    test_auth_result_wait(&auth_null_handle);

    test_auth_result_init(&auth_bad_target);
    ovstorage_authenticate_connection(
        handle,
        NULL,
        "missing",
        OvStorage_InteractiveAuthCapability_None,
        false,
        NULL,
        test_auth_complete,
        &auth_bad_target);
    test_auth_result_wait(&auth_bad_target);

    test_auth_result_init(&auth_bad_id);
    ovstorage_authenticate_connection(
        handle,
        "files",
        NULL,
        OvStorage_InteractiveAuthCapability_None,
        false,
        NULL,
        test_auth_complete,
        &auth_bad_id);
    test_auth_result_wait(&auth_bad_id);

    test_auth_result_init(&auth_bad_capability);
    ovstorage_authenticate_connection(
        handle,
        "files",
        "missing",
        (OvStorage_InteractiveAuthCapability)(
            OvStorage_InteractiveAuthCapability_Browser + 1),
        false,
        NULL,
        test_auth_complete,
        &auth_bad_capability);
    test_auth_result_wait(&auth_bad_capability);

    test_auth_result_init(&auth_negative_capability);
    ovstorage_authenticate_connection(
        handle,
        "files",
        "missing",
        (OvStorage_InteractiveAuthCapability)-1,
        false,
        NULL,
        test_auth_complete,
        &auth_negative_capability);
    test_auth_result_wait(&auth_negative_capability);

    {
        const TestStatusResult *const results[] = {
            &remove_null_handle, &remove_bad_target, &remove_bad_id};
        static const char *const expected[] = {
            "handle is null", "target is null", "connection id is null"};
        size_t i;
        size_t j;

        for (i = 0; i < sizeof(results) / sizeof(results[0]); ++i) {
            assert(results[i]->callback_count == 1);
            assert(results[i]->status == OvStorage_Status_InvalidArgument);
            assert(results[i]->message[0] != '\0');
            assert(strcmp(results[i]->message, "ovstorage operation failed") !=
                   0);
            assert(strstr(results[i]->message, expected[i]) != NULL);
        }
        for (i = 0; i < sizeof(results) / sizeof(results[0]); ++i) {
            for (j = i + 1; j < sizeof(results) / sizeof(results[0]); ++j) {
                assert(strcmp(results[i]->message, results[j]->message) != 0);
            }
        }
    }

    {
        const TestAuthResult *const results[] = {
            &auth_null_handle,
            &auth_bad_target,
            &auth_bad_id,
            &auth_bad_capability,
            &auth_negative_capability};
        static const char *const expected[] = {
            "handle is null",
            "target is null",
            "connection id is null",
            "capability is not recognized",
            "capability is not recognized"};
        size_t i;
        size_t j;

        for (i = 0; i < sizeof(results) / sizeof(results[0]); ++i) {
            assert(results[i]->callback_count == 1);
            assert(results[i]->terminal_count == 1);
            assert(results[i]->terminal_had_error);
            assert(results[i]->terminal_error_code ==
                   OvStorage_Status_InvalidArgument);
            assert(!results[i]->bad_shape);
            assert(results[i]->terminal_message[0] != '\0');
            assert(strcmp(results[i]->terminal_message,
                          "ovstorage operation failed") != 0);
            assert(strstr(results[i]->terminal_message, expected[i]) != NULL);
        }
        for (i = 0; i < 4; ++i) {
            for (j = i + 1; j < 4; ++j) {
                assert(strcmp(results[i]->terminal_message,
                              results[j]->terminal_message) != 0);
            }
        }
        assert(strcmp(auth_bad_capability.terminal_message,
                      auth_negative_capability.terminal_message) == 0);
    }

    test_status_result_destroy(&remove_null_handle);
    test_status_result_destroy(&remove_bad_target);
    test_status_result_destroy(&remove_bad_id);
    test_auth_result_destroy(&auth_null_handle);
    test_auth_result_destroy(&auth_bad_target);
    test_auth_result_destroy(&auth_bad_id);
    test_auth_result_destroy(&auth_bad_capability);
    test_auth_result_destroy(&auth_negative_capability);
}

#if defined(OVC_ABI_ALLOC_FAILURE_TEST)
static void test_connection_allocation_failures_once(
    OvStorage_LayerHandle *handle)
{
    enum {
        ADD_SECRET_BYTES = 4093,
        UPDATE_SECRET_BYTES = 4091,
        REMOVE_ID_BYTES = 4087,
        AUTH_ID_BYTES = 4079
    };
    uint8_t add_secret_bytes[ADD_SECRET_BYTES];
    uint8_t update_secret_bytes[UPDATE_SECRET_BYTES];
    char remove_id[REMOVE_ID_BYTES + 1];
    char auth_id[AUTH_ID_BYTES + 1];
    OvStorage_ConnectionRequest *request;
    OvStorage_ConnectionRequest *original_request;
    OvStorage_SecretBundle *bundle;
    OvStorage_SecretBundle *original_bundle;
    OvStorage_SecretValue *secret;
    TestConnResult add_result;
    TestConnResult update_result;
    TestStatusResult remove_result;
    TestAuthResult auth_result;

    memset(add_secret_bytes, 0x5a, sizeof(add_secret_bytes));
    request = ovstorage_connection_request_create("file");
    assert(request != NULL);
    secret =
        ovstorage_secret_value_create_bytes(add_secret_bytes,
                                            sizeof(add_secret_bytes));
    assert(secret != NULL);
    assert(ovstorage_connection_request_add_credential(
        request, "allocation-trap", secret));
    original_request = request;

    test_conn_result_init(&add_result);
    ovc_test_abi_alloc_arm(sizeof(add_secret_bytes),
                           "add_connection secret copy");
    ovstorage_add_connection(handle,
                             "files",
                             &request,
                             NULL,
                             test_conn_complete,
                             &add_result);
    assert(ovc_test_abi_alloc_expect_fired(
        "add_connection secret copy"));
    test_conn_result_wait(&add_result);
    assert(add_result.callback_count == 1);
    assert(add_result.status == OvStorage_Status_Internal);
    assert(strstr(add_result.message, "out of memory") != NULL);
    assert(request == original_request);
    test_conn_result_destroy(&add_result);
    ovstorage_connection_request_destroy(request);

    memset(update_secret_bytes, 0x6b, sizeof(update_secret_bytes));
    bundle = ovstorage_secret_bundle_create();
    assert(bundle != NULL);
    secret =
        ovstorage_secret_value_create_bytes(update_secret_bytes,
                                            sizeof(update_secret_bytes));
    assert(secret != NULL);
    assert(ovstorage_secret_bundle_add(bundle, "allocation-trap", secret));
    original_bundle = bundle;

    test_conn_result_init(&update_result);
    ovc_test_abi_alloc_arm(sizeof(update_secret_bytes),
                           "update credentials secret copy");
    ovstorage_update_connection_credentials(handle,
                                            "files",
                                            "missing",
                                            &bundle,
                                            NULL,
                                            test_conn_complete,
                                            &update_result);
    assert(ovc_test_abi_alloc_expect_fired(
        "update credentials secret copy"));
    test_conn_result_wait(&update_result);
    assert(update_result.callback_count == 1);
    assert(update_result.status == OvStorage_Status_Internal);
    assert(strstr(update_result.message, "out of memory") != NULL);
    assert(bundle == original_bundle);
    test_conn_result_destroy(&update_result);
    ovstorage_secret_bundle_destroy(bundle);

    memset(remove_id, 'r', REMOVE_ID_BYTES);
    remove_id[REMOVE_ID_BYTES] = '\0';
    test_status_result_init(&remove_result);
    ovc_test_abi_alloc_arm(REMOVE_ID_BYTES,
                           "remove_connection id copy");
    ovstorage_remove_connection(handle,
                                "files",
                                remove_id,
                                NULL,
                                test_status_complete,
                                &remove_result);
    assert(ovc_test_abi_alloc_expect_fired(
        "remove_connection id copy"));
    test_status_result_wait(&remove_result);
    assert(remove_result.callback_count == 1);
    assert(remove_result.status == OvStorage_Status_Internal);
    assert(strstr(remove_result.message, "out of memory") != NULL);
    test_status_result_destroy(&remove_result);

    memset(auth_id, 'a', AUTH_ID_BYTES);
    auth_id[AUTH_ID_BYTES] = '\0';
    test_auth_result_init(&auth_result);
    ovc_test_abi_alloc_arm(AUTH_ID_BYTES,
                           "authenticate_connection id copy");
    ovstorage_authenticate_connection(
        handle,
        "files",
        auth_id,
        OvStorage_InteractiveAuthCapability_None,
        false,
        NULL,
        test_auth_complete,
        &auth_result);
    assert(ovc_test_abi_alloc_expect_fired(
        "authenticate_connection id copy"));
    test_auth_result_wait(&auth_result);
    assert(auth_result.callback_count == 1);
    assert(auth_result.terminal_count == 1);
    assert(auth_result.terminal_had_error);
    assert(auth_result.terminal_error_code == OvStorage_Status_Internal);
    assert(!auth_result.bad_shape);
    assert(strstr(auth_result.terminal_message, "out of memory") != NULL);
    test_auth_result_destroy(&auth_result);
}
#endif

typedef struct TestConnListResult {
    ovc_completion_latch completed;
    int callback_count;
    OvStorage_Status status;
    OvStorage_ConnectionList *list;
} TestConnListResult;

static void test_conn_list_complete(OvStorage_Status status,
                                    OvStorage_ConnectionList *list,
                                    const OvStorage_Error *error,
                                    void *user_data)
{
    TestConnListResult *result;

    (void)error;
    result = (TestConnListResult *)user_data;
    result->status = status;
    result->list = list;
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

/*
 * Drive the connection values the DISPATCH layer converts and reclaims.
 *
 * The ownership contract above drives probe / update / remove, and every one of
 * those ends in `Unsupported` or a declined prologue — so no
 * `OvStoragePlugin_Connection` is ever produced and
 * `ovc_dispatch_connection_clear` is never entered. The nested allocations of a
 * successful connection value therefore had no sanitizer coverage on the
 * client-API side at all, while the pure-C Stack path (`stack.c`) did.
 *
 * This drives the two shapes that reach it: a SUCCEEDING `add_connection`,
 * whose plugin-side value is converted for the caller and then cleared
 * (`dispatch.c`, the single-connection arm), and `list_connections`, whose
 * snapshot is cleared element by element. Deleting either free reddens this
 * contract under LeakSanitizer.
 *
 * The `owning_target` string is what makes this newly load-bearing: it is the
 * first `Optional<Str>` on `OvStoragePlugin_Connection`, so it is the first
 * nested allocation on these paths that a missing clear would strand.
 */
static void test_dispatch_connection_values_once(OvStorage_LayerHandle *handle,
                                                 const char *root_url)
{
    OvStorage_ConnectionRequest *request;
    OvStorage_ConfigValue *root_value;
    TestConnResult added;
    TestConnListResult listed;
    size_t index;

    request = ovstorage_connection_request_create("file");
    assert(request != NULL);
    root_value = ovstorage_config_value_create_string(root_url);
    assert(root_value != NULL);
    assert(ovstorage_connection_request_add_config(request, "root", root_value));

    test_conn_result_init(&added);
    ovstorage_add_connection(handle,
                             "files",
                             &request,
                             NULL,
                             test_conn_complete,
                             &added);
    test_conn_result_wait(&added);
    assert(added.callback_count == 1);
    assert(added.status == OvStorage_Status_Ok);
    assert(added.connection != NULL);
    /* The file backend stamps its layer instance name on every row, so the
     * converted value carries it and the clear below has a string to free. */
    assert(added.connection->owning_target != NULL);
    assert(strcmp(added.connection->owning_target, "files") == 0);
    /* The taken path consumes the builder, so the slot is cleared. */
    assert(request == NULL);
    test_conn_result_destroy(&added);

    memset(&listed, 0, sizeof(listed));
    assert(ovc_completion_latch_init(&listed.completed) == 0);
    ovstorage_list_connections(handle, NULL, test_conn_list_complete, &listed);
    assert(ovc_completion_latch_wait(&listed.completed) == 0);
    assert(listed.callback_count == 1);
    assert(listed.status == OvStorage_Status_Ok);
    assert(listed.list != NULL);
    assert(listed.list->len > 0);
    for (index = 0; index < listed.list->len; ++index) {
        assert(listed.list->items[index].owning_target != NULL);
        assert(strcmp(listed.list->items[index].owning_target, "files") == 0);
    }
    ovstorage_connection_list_destroy(listed.list);
    assert(ovc_completion_latch_destroy(&listed.completed) == 0);
}

typedef struct TestRootListResult {
    ovc_completion_latch completed;
    int callback_count;
    OvStorage_Status status;
    OvStorage_RootInfoList *list;
} TestRootListResult;

typedef struct TestRootResult {
    ovc_completion_latch completed;
    int callback_count;
    OvStorage_Status status;
    OvStorage_RootInfo *root;
    int had_error;
} TestRootResult;

static void test_root_list_complete(OvStorage_Status status,
                                    OvStorage_RootInfoList *list,
                                    const OvStorage_Error *error,
                                    void *user_data)
{
    TestRootListResult *result;

    (void)error;
    result = (TestRootListResult *)user_data;
    result->status = status;
    result->list = list;
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_root_complete(OvStorage_Status status,
                               OvStorage_RootInfo *root,
                               const OvStorage_Error *error,
                               void *user_data)
{
    TestRootResult *result;

    result = (TestRootResult *)user_data;
    result->status = status;
    result->root = root;
    result->had_error = error != NULL;
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

/*
 * Drive the ROOT values the dispatch layer converts and reclaims.
 *
 * Both root-discovery calls reach `ovc_dispatch_root_info_clear`; this list
 * drive exercises every nested field in one result under LeakSanitizer,
 * including its address, its layer kind, its connection id, its route source,
 * its user metadata and its `owning_target`. Delete any one of them and this
 * contract reports a leak.
 *
 * The `owning_target` assertion below is the premise, not decoration: the free
 * under test runs only for a root that actually carries a target, so a fixture
 * that stopped reporting one would leave this drive exercising nothing while
 * still passing. The file backend stamps its layer INSTANCE name on every
 * connection-contributed root, so "files" is what a root from
 * `test_build_file_stack` must name.
 */
static void test_dispatch_root_values_once(OvStorage_LayerHandle *handle,
                                           const char *unrouted_url)
{
    TestRootListResult listed;
    TestRootResult routed;
    size_t index;
    size_t attributed;
    size_t routed_index;

    memset(&listed, 0, sizeof(listed));
    assert(ovc_completion_latch_init(&listed.completed) == 0);
    ovstorage_list_address_roots(handle, NULL, test_root_list_complete, &listed);
    assert(ovc_completion_latch_wait(&listed.completed) == 0);
    assert(listed.callback_count == 1);
    assert(listed.status == OvStorage_Status_Ok);
    assert(listed.list != NULL);
    assert(listed.list->len > 0);

    attributed = 0;
    for (index = 0; index < listed.list->len; ++index) {
        const OvStorage_RootInfo *root;

        root = &listed.list->items[index];
        assert(root->root != NULL);
        assert(root->layer_kind != NULL);
        if (root->owning_target != NULL) {
            assert(strcmp(root->owning_target, "files") == 0);
            ++attributed;
        }
    }
    assert(attributed > 0);

    routed_index = listed.list->len;
    for (index = 1; index < listed.list->len; ++index) {
        if (strcmp(listed.list->items[index].root,
                   listed.list->items[0].root) != 0) {
            routed_index = index;
            break;
        }
    }
    assert(routed_index < listed.list->len);

    memset(&routed, 0, sizeof(routed));
    assert(ovc_completion_latch_init(&routed.completed) == 0);
    ovstorage_root_info_for(handle,
                            listed.list->items[routed_index].root,
                            NULL,
                            test_root_complete,
                            &routed);
    assert(ovc_completion_latch_wait(&routed.completed) == 0);
    assert(routed.callback_count == 1);
    assert(routed.status == OvStorage_Status_Ok);
    assert(routed.root != NULL);
    assert(!routed.had_error);
    assert(strcmp(routed.root->root,
                  listed.list->items[routed_index].root) == 0);
    ovstorage_root_info_destroy(routed.root);
    assert(ovc_completion_latch_destroy(&routed.completed) == 0);

    memset(&routed, 0, sizeof(routed));
    assert(ovc_completion_latch_init(&routed.completed) == 0);
    ovstorage_root_info_for(handle,
                            unrouted_url,
                            NULL,
                            test_root_complete,
                            &routed);
    assert(ovc_completion_latch_wait(&routed.completed) == 0);
    assert(routed.callback_count == 1);
    assert(routed.status == OvStorage_Status_NoRoute);
    assert(routed.root == NULL);
    assert(routed.had_error);
    assert(ovc_completion_latch_destroy(&routed.completed) == 0);

    ovstorage_root_info_list_destroy(listed.list);
    assert(ovc_completion_latch_destroy(&listed.completed) == 0);
}

typedef struct PersistenceConfigProbe {
    const char *expected;
    size_t calls;
    size_t drops;
} PersistenceConfigProbe;

static void persistence_config_drop(void *opaque)
{
    PersistenceConfigProbe *probe = (PersistenceConfigProbe *)opaque;

    ++probe->drops;
}

static void persistence_config_request(
    void *opaque,
    const OvStoragePlugin_LayerConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    PersistenceConfigProbe *probe = (PersistenceConfigProbe *)opaque;
    OvStoragePlugin_LayerConnectionRequest moved = *request;
    size_t index;
    size_t persistence_keys = 0;
    size_t product_keys = 0;

    (void)cancel;
    for (index = 0; index < moved.connection.config.len; ++index) {
        const OvStoragePlugin_ConnectionConfigEntry *entry =
            &moved.connection.config.ptr[index];

        assert(entry->value.tag == OvStoragePlugin_ConfigValueTag_String);
        if (stub_str_eq(entry->key, "persistence_id")) {
            ++persistence_keys;
            assert(probe->expected != NULL);
            assert(stub_str_eq(entry->value.string_value, probe->expected));
        } else {
            assert(stub_str_eq(entry->key, "ovstorage_product_name"));
            assert(stub_str_eq(entry->value.string_value, "StackProduct"));
            ++product_keys;
        }
    }
    assert(persistence_keys == (size_t)(probe->expected != NULL));
    assert(product_keys == 1);
    ++probe->calls;
    ovstorage_plugin_str_free(&moved.target);
    ovstorage_plugin_connection_request_free(&moved.connection);
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                stub_connection("persistence-test", "Persistence test"),
                NULL,
                user_data);
}

static void persistence_config_replace_request(
    void *opaque,
    const OvStoragePlugin_ReplaceConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_ReplaceConnectionRequest moved = *request;
    OvStoragePlugin_LayerConnectionRequest add = {0};

    assert(request->struct_size == sizeof(*request));
    assert(stub_str_eq(request->key.target, "test://persistence"));
    assert(stub_str_eq(request->key.id, "incumbent"));
    ovstorage_plugin_str_free(&moved.key.id);
    add.struct_size = sizeof(add);
    add.target = moved.key.target;
    add.connection = moved.connection;
    persistence_config_request(opaque, &add, cancel, on_complete, user_data);
}

static void test_runtime_persistence_config(void)
{
    /* The key and kind slices deliberately stop before the final byte. */
    char key[] = "persistence_id!";
    char kind[] = "stub-kind!";
    OvStoragePlugin_ConfigField fields[2] = {0};
    OvStoragePlugin_LayerKindDescriptor descriptor = {0};
    ovc_layer_factory factory = {0};
    ovc_layer_factory *factories[] = {&factory};
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    size_t scenario;
    size_t explicit_value;

    fields[0].key.ptr = "unrelated";
    fields[0].key.len = strlen("unrelated");
    fields[1].key.ptr = key;
    fields[1].key.len = sizeof(key) - 2;
    descriptor.config_schema.ptr = fields;
    descriptor.config_schema.len = 2;
    factory.references.value = 1;
    factory.kind.ptr = kind;
    factory.kind.len = sizeof(kind) - 2;
    factory.descriptor = &descriptor;
    assert(!ovc_factory_declares_config_key(NULL, "persistence_id"));
    assert(ovc_factory_declares_config_key(&factory, "persistence_id"));
    assert(!ovc_factory_declares_config_key(&factory, "persistence"));
    assert(!ovc_factory_declares_config_key(&factory, "persistence_id!"));
    vtable.drop = persistence_config_drop;
    vtable.probe = persistence_config_request;
    vtable.add_connection = persistence_config_request;
    vtable.replace_connection = persistence_config_replace_request;

    /* Eligible, missing key, longer key, missing descriptor, unknown kind,
     * longer kind, no factories, and no stack ID; each with absent, explicit,
     * and empty caller IDs through all three runtime entry points. */
    for (scenario = 0; scenario < 8; ++scenario) {
        for (explicit_value = 0; explicit_value < 3; ++explicit_value) {
            char stack_id[] = "stack-tenant";
            const char *caller_id = explicit_value == 0 ? NULL :
                                    (explicit_value == 1 ? "caller-tenant" : "");
            PersistenceConfigProbe probe = {0};
            OvStoragePlugin_LayerHandle root = {0};
            OvStorage_LayerHandle *handle;
            size_t operation;

            descriptor.config_schema.len = scenario == 1 ? 1 : 2;
            fields[1].key.len = sizeof(key) - (scenario == 2 ? 1 : 2);
            factory.descriptor = scenario == 3 ? NULL : &descriptor;
            factory.kind.len = sizeof(kind) - (scenario == 5 ? 1 : 2);
            probe.expected = caller_id != NULL ? caller_id :
                             (scenario == 0 ? "stack-tenant" : NULL);
            root.state = &probe;
            root.vtable = &vtable;
            handle = ovc_dispatch_layer_handle_create(
                root, factories, scenario == 6 ? 0 : 1,
                "StackProduct", NULL, scenario == 7 ? NULL : stack_id, NULL, 0);
            assert(handle != NULL);
            /* The handle must own its ID after the builder's copy changes. */
            memset(stack_id, 'x', sizeof(stack_id) - 1);
            for (operation = 0; operation < 3; ++operation) {
                OvStorage_ConnectionRequest *request =
                    ovstorage_connection_request_create(
                        scenario == 4 ? "unknown-kind" : "stub-kind");
                TestConnResult result;
                OvStorage_ConfigValue *value;

                assert(request != NULL);
                value = ovstorage_config_value_create_string("CallerProduct");
                assert(value != NULL);
                assert(ovstorage_connection_request_add_config(
                    request, "ovstorage_product_name", value));
                if (caller_id != NULL) {
                    value = ovstorage_config_value_create_string(caller_id);
                    assert(value != NULL);
                    assert(ovstorage_connection_request_add_config(
                        request, "persistence_id", value));
                }
                test_conn_result_init(&result);
                if (operation == 0) {
                    ovstorage_probe(handle, "test://persistence", request,
                                    NULL, test_conn_complete, &result);
                    test_conn_result_wait(&result);
                    ovstorage_connection_request_destroy(request);
                } else if (operation == 1) {
                    ovstorage_add_connection(handle, "test://persistence",
                                             &request, NULL,
                                             test_conn_complete, &result);
                    test_conn_result_wait(&result);
                    assert(request == NULL);
                } else {
                    TestReplaceResult replacement;

                    test_conn_result_init(&replacement.result);
                    replacement.slot = &request;
                    replacement.expected = NULL;
                    ovstorage_replace_connection(
                        handle, "test://persistence", "incumbent", &request,
                        NULL, test_replace_complete, &replacement);
                    test_conn_result_wait(&replacement.result);
                    assert(replacement.result.callback_count == 1);
                    assert(replacement.result.status == OvStorage_Status_Ok);
                    assert(replacement.result.connection != NULL);
                    assert(strcmp(replacement.result.connection->id,
                                  "persistence-test") == 0);
                    assert(request == NULL);
                    assert(probe.calls == operation + 1);
                    test_conn_result_destroy(&replacement.result);
                    test_conn_result_destroy(&result);
                    continue;
                }
                assert(result.status == OvStorage_Status_Ok);
                assert(result.callback_count == 1);
                assert(probe.calls == operation + 1);
                test_conn_result_destroy(&result);
            }
            ovstorage_layer_handle_destroy(handle);
            assert(probe.drops == 1);
            assert(factory.references.value == 1);
        }
    }
    {
        PersistenceConfigProbe probe = {0};
        OvStoragePlugin_LayerHandle root = {0};
        ovc_layer_factory *invalid_factories[] = {&factory, NULL};

        root.state = &probe;
        root.vtable = &vtable;
        /* Failure after copying the strings and retaining one factory. */
        assert(ovc_dispatch_layer_handle_create(
                   root, invalid_factories, 2, "Product", "1", "tenant", NULL, 0) == NULL);
        assert(factory.references.value == 1);
        assert(probe.drops == 0);
    }
}

static void test_stack_persistence_id_validation(void)
{
    static const char *invalid[] = {
        " tenant", "tenant ", "\ttenant", "tenant\n", "\rtenant", "tenant\v",
        "\ftenant", " ", "\xC0\xAF",
        "\xC2\x85" "tenant", "tenant" "\xC2\x85",
        "\xC2\xA0" "tenant", "tenant" "\xC2\xA0",
        "\xE1\x9A\x80" "tenant", "tenant" "\xE1\x9A\x80",
        "\xE2\x80\x80" "tenant", "tenant" "\xE2\x80\x80",
        "\xE2\x80\x81" "tenant", "tenant" "\xE2\x80\x81",
        "\xE2\x80\x82" "tenant", "tenant" "\xE2\x80\x82",
        "\xE2\x80\x83" "tenant", "tenant" "\xE2\x80\x83",
        "\xE2\x80\x84" "tenant", "tenant" "\xE2\x80\x84",
        "\xE2\x80\x85" "tenant", "tenant" "\xE2\x80\x85",
        "\xE2\x80\x86" "tenant", "tenant" "\xE2\x80\x86",
        "\xE2\x80\x87" "tenant", "tenant" "\xE2\x80\x87",
        "\xE2\x80\x88" "tenant", "tenant" "\xE2\x80\x88",
        "\xE2\x80\x89" "tenant", "tenant" "\xE2\x80\x89",
        "\xE2\x80\x8A" "tenant", "tenant" "\xE2\x80\x8A",
        "\xE2\x80\xA8" "tenant", "tenant" "\xE2\x80\xA8",
        "\xE2\x80\xA9" "tenant", "tenant" "\xE2\x80\xA9",
        "\xE2\x80\xAF" "tenant", "tenant" "\xE2\x80\xAF",
        "\xE2\x81\x9F" "tenant", "tenant" "\xE2\x81\x9F",
        "\xE3\x80\x80" "tenant", "tenant" "\xE3\x80\x80"
    };
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_Error error = {0};
    char value[] = "tenant";
    size_t index;

    assert(stack != NULL);
    assert(ovstorage_stack_set_persistence_id(NULL, value, &error) ==
           OvStorage_Status_InvalidArgument);
    assert(ovstorage_stack_set_persistence_id(stack, value, &error) ==
           OvStorage_Status_Ok);
    value[0] = 'x';
    assert(strcmp(stack->persistence_id, "tenant") == 0);
    for (index = 0; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
        assert(ovstorage_stack_set_persistence_id(stack, invalid[index], &error) ==
               OvStorage_Status_InvalidArgument);
        assert(error.code == OvStorage_Status_InvalidArgument);
        assert(strcmp(stack->persistence_id, "tenant") == 0);
    }
    /* Interior whitespace and non-whitespace Unicode endpoints remain valid. */
    assert(ovstorage_stack_set_persistence_id(stack, "a\xE2\x80\x83" "b", &error) ==
           OvStorage_Status_Ok);
    assert(ovstorage_stack_set_persistence_id(stack, "\xC3\xA9" "tenant\xF0\x9F\x98\x80", &error) ==
           OvStorage_Status_Ok);
    assert(ovstorage_stack_set_persistence_id(stack, "\xE2\x80\x8B" "tenant\xEF\xBB\xBF", &error) ==
           OvStorage_Status_Ok);
    assert(ovstorage_stack_set_persistence_id(stack, "other tenant", &error) ==
           OvStorage_Status_Ok);
    assert(error.code == OvStorage_Status_Ok && error.message == NULL);
    assert(strcmp(stack->persistence_id, "other tenant") == 0);
    assert(ovstorage_stack_set_persistence_id(stack, "", &error) ==
           OvStorage_Status_Ok);
    assert(stack->persistence_id == NULL);
    assert(ovstorage_stack_set_persistence_id(stack, "tenant", &error) ==
           OvStorage_Status_Ok);
    assert(ovstorage_stack_set_persistence_id(stack, NULL, &error) ==
           OvStorage_Status_Ok);
    assert(stack->persistence_id == NULL);
    ovstorage_stack_destroy(stack);
    ovstorage_error_clear(&error);
}

typedef struct BuildPersistenceProbe {
    PersistenceConfigProbe config;
    OvStoragePlugin_LayerVTableV1 vtable;
} BuildPersistenceProbe;

static void persistence_factory_drop(void *opaque)
{
    (void)opaque;
}

static OvStoragePlugin_FfiStatus persistence_create_backend(
    void *opaque,
    const OvStoragePlugin_CreateBackendRequest *request,
    OvStoragePlugin_LayerHandle *out,
    OvStoragePlugin_Error **error)
{
    BuildPersistenceProbe *probe = (BuildPersistenceProbe *)opaque;
    OvStoragePlugin_ConnectionRequest moved = {0};
    OvStoragePlugin_Str instance_id = request->instance_id;

    /* The ID defaults connections, not the backend's layer configuration. */
    assert(request->config.len == 1);
    assert(stub_str_eq(request->config.ptr[0].key, "ovstorage_product_name"));
    moved.backend_kind = request->kind;
    moved.config = request->config;
    ovstorage_plugin_connection_request_free(&moved);
    ovstorage_plugin_str_free(&instance_id);
    out->state = &probe->config;
    out->vtable = &probe->vtable;
    *error = NULL;
    return OvStoragePlugin_FFI_STATUS_OK;
}

static OvStoragePlugin_FfiStatus persistence_create_wrapper(
    void *opaque,
    const OvStoragePlugin_CreateWrapperRequest *request,
    OvStoragePlugin_LayerHandle *out,
    OvStoragePlugin_Error **error)
{
    OvStoragePlugin_LayerHandle *inner =
        (OvStoragePlugin_LayerHandle *)malloc(sizeof(*inner));
    OvStoragePlugin_ConnectionRequest moved = {0};
    OvStoragePlugin_Str instance_id = request->instance_id;

    (void)opaque;
    assert(inner != NULL);
    assert(request->config.len == 0);
    *inner = request->inner;
    moved.backend_kind = request->kind;
    moved.config = request->config;
    ovstorage_plugin_connection_request_free(&moved);
    ovstorage_plugin_str_free(&instance_id);
    out->state = inner;
    out->vtable = &OVSTORAGE_PASSTHROUGH_VTABLE;
    *error = NULL;
    return OvStoragePlugin_FFI_STATUS_OK;
}

static void test_build_persistence_config(void)
{
    OvStoragePlugin_PluginVTableV1 plugin_vtable = {0};
    size_t scenario;
    size_t explicit_value;

    plugin_vtable.struct_size = sizeof(plugin_vtable);
    plugin_vtable.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION;
    plugin_vtable.drop = persistence_factory_drop;
    plugin_vtable.create_backend = persistence_create_backend;
    plugin_vtable.create_wrapper = persistence_create_wrapper;
    /* Eligible, undeclared key, cleared by empty, cleared by NULL, unset;
     * direct and wrapper targets, with and without a layer of the requested
     * backend kind. Registry-only kinds still supply connection schemas. */
    for (scenario = 0; scenario < 20; ++scenario) {
        for (explicit_value = 0; explicit_value < 3; ++explicit_value) {
            OvStoragePlugin_ConfigField field = {0};
            OvStoragePlugin_LayerKindDescriptor descriptor = {0};
            OvStoragePlugin_LayerKindDescriptor wrapper_descriptor = {0};
            OvStoragePlugin_LayerKindDescriptor owner_descriptor = {0};
            BuildPersistenceProbe probe = {0};
            OvStorage_Registry *registry = ovstorage_registry_create();
            OvStorage_Stack *stack = ovstorage_stack_create();
            OvStorage_LayerHandle *handle = NULL;
            ovc_layer_factory *schema_factory;
            OvStorage_ConnectionRequest *request =
                ovstorage_connection_request_create("persistence-test");
            OvStorage_Error error = {0};
            bool wrapped = (scenario / 5) % 2 != 0;
            bool registry_only = scenario >= 10;
            const char *target = wrapped ? "wrapper" : "backend";
            const char *owner_kind = registry_only ? "persistence-owner" : "persistence-test";
            size_t config_scenario = scenario % 5;
            size_t operation;
            const char *caller_id = explicit_value == 0 ? NULL :
                                    (explicit_value == 1 ? "caller-tenant" : "");

            assert(registry != NULL && stack != NULL && request != NULL);
            field.key.ptr = "persistence_id";
            field.key.len = strlen("persistence_id");
            descriptor.struct_size = sizeof(descriptor);
            descriptor.kind.ptr = "persistence-test";
            descriptor.kind.len = strlen("persistence-test");
            descriptor.display_name = descriptor.kind;
            descriptor.layer_type = OvStoragePlugin_LayerType_Backend;
            descriptor.accepts_connections = true;
            descriptor.config_schema.ptr = &field;
            descriptor.config_schema.len = config_scenario == 1 ? 0 : 1;
            probe.config.expected = caller_id != NULL ? caller_id :
                                    (config_scenario == 0 ? "stack-tenant" : NULL);
            probe.vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
            probe.vtable.drop = persistence_config_drop;
            probe.vtable.add_connection = persistence_config_request;
            probe.vtable.probe = persistence_config_request;
            assert(ovc_registry_register_builtin_kind(
                       registry, &descriptor, &probe, &plugin_vtable, &error) ==
                   OvStorage_Status_Ok);
            schema_factory = ovc_layer_factory_retain(
                ovc_registry_find_factory(registry, "persistence-test"));
            assert(schema_factory != NULL);
            if (registry_only) {
                owner_descriptor.struct_size = sizeof(owner_descriptor);
                owner_descriptor.kind.ptr = "persistence-owner";
                owner_descriptor.kind.len = strlen("persistence-owner");
                owner_descriptor.display_name = owner_descriptor.kind;
                owner_descriptor.layer_type = OvStoragePlugin_LayerType_Backend;
                owner_descriptor.accepts_connections = true;
                assert(ovc_registry_register_builtin_kind(
                           registry, &owner_descriptor, &probe, &plugin_vtable, &error) ==
                       OvStorage_Status_Ok);
            }
            if (wrapped) {
                wrapper_descriptor.struct_size = sizeof(wrapper_descriptor);
                wrapper_descriptor.kind.ptr = "persistence-wrapper";
                wrapper_descriptor.kind.len = strlen("persistence-wrapper");
                wrapper_descriptor.display_name = wrapper_descriptor.kind;
                wrapper_descriptor.layer_type = OvStoragePlugin_LayerType_Wrapper;
                wrapper_descriptor.accepts_connections = true;
                assert(ovc_registry_register_builtin_kind(
                           registry, &wrapper_descriptor, NULL, &plugin_vtable, &error) ==
                       OvStorage_Status_Ok);
                /* Record the wrapper first: its empty schema must not mask
                 * the requested backend's declaring schema. */
                assert(ovstorage_stack_add_layer(
                           stack, registry, "wrapper", "persistence-wrapper", &error) ==
                       OvStorage_Status_Ok);
            }
            assert(ovstorage_stack_add_layer(
                       stack, registry, "backend", owner_kind, &error) ==
                   OvStorage_Status_Ok);
            if (wrapped) {
                assert(ovstorage_stack_set_inner(stack, "wrapper", "backend", &error) ==
                       OvStorage_Status_Ok);
            }
            assert(ovstorage_stack_set_root(stack, target, &error) ==
                   OvStorage_Status_Ok);
            if (caller_id != NULL) {
                OvStorage_ConfigValue *value =
                    ovstorage_config_value_create_string(caller_id);
                assert(value != NULL);
                assert(ovstorage_connection_request_add_config(
                    request, "persistence_id", value));
            }
            assert(ovstorage_stack_add_connection(stack, target, &request, &error) ==
                   OvStorage_Status_Ok);
            assert(request == NULL);
            /* Set after recording: the declaration is read at build time. */
            if (config_scenario != 4) {
                assert(ovstorage_stack_set_persistence_id(stack, "stack-tenant", &error) ==
                       OvStorage_Status_Ok);
            }
            if (config_scenario == 2 || config_scenario == 3) {
                assert(ovstorage_stack_set_persistence_id(
                           stack, config_scenario == 2 ? "" : NULL, &error) ==
                       OvStorage_Status_Ok);
            }
            assert(ovstorage_stack_set_product_info(stack, "StackProduct", NULL, &error) ==
                   OvStorage_Status_Ok);
            /* Only declared layers retain factories. This holds even when
             * no stack persistence ID is configured. */
            assert(schema_factory->references.value == (registry_only ? 2 : 3));
            ovstorage_registry_destroy(registry);
            registry = NULL;
            assert(schema_factory->references.value == (registry_only ? 1 : 2));
            if (registry_only) {
                /* Release the test's final factory owner and invalidate its
                 * descriptor before build: eligibility owns its key and flag. */
                ovc_layer_factory_release(schema_factory);
                schema_factory = NULL;
                memset(&descriptor, 0, sizeof(descriptor));
                memset(&field, 0, sizeof(field));
            }
            assert(ovstorage_stack_build(stack, NULL, &handle, &error) ==
                   OvStorage_Status_Ok);
            assert(probe.config.calls == 1);
            if (schema_factory != NULL) {
                /* The test, public handle, shared root, and backend's ABI
                 * lifetime pin each own one factory reference. */
                assert(schema_factory->references.value == 4);
            }
            /* The same target and backend kind obey the same rule after build. */
            for (operation = 0; operation < 2; ++operation) {
                TestConnResult result;

                request = ovstorage_connection_request_create("persistence-test");
                assert(request != NULL);
                if (caller_id != NULL) {
                    OvStorage_ConfigValue *value =
                        ovstorage_config_value_create_string(caller_id);
                    assert(value != NULL);
                    assert(ovstorage_connection_request_add_config(
                        request, "persistence_id", value));
                }
                test_conn_result_init(&result);
                if (operation == 0) {
                    ovstorage_add_connection(handle, target, &request, NULL,
                                             test_conn_complete, &result);
                    test_conn_result_wait(&result);
                    assert(request == NULL);
                } else {
                    ovstorage_probe(handle, target, request, NULL,
                                    test_conn_complete, &result);
                    test_conn_result_wait(&result);
                    ovstorage_connection_request_destroy(request);
                }
                assert(result.status == OvStorage_Status_Ok);
                assert(result.callback_count == 1);
                assert(probe.config.calls == operation + 2);
                test_conn_result_destroy(&result);
            }
            ovstorage_layer_handle_destroy(handle);
            assert(probe.config.drops == 1);
            if (schema_factory != NULL) {
                assert(schema_factory->references.value == 1);
            }
            ovc_layer_factory_release(schema_factory);
            ovstorage_registry_destroy(registry);
            ovstorage_error_clear(&error);
        }
    }
}

static void test_persistence_snapshot_precedence(void)
{
    OvStoragePlugin_PluginVTableV1 plugin_vtable = {0};
    size_t scenario;

    plugin_vtable.struct_size = sizeof(plugin_vtable);
    plugin_vtable.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION;
    plugin_vtable.drop = persistence_factory_drop;
    plugin_vtable.create_backend = persistence_create_backend;
    plugin_vtable.create_wrapper = persistence_create_wrapper;
    for (scenario = 0; scenario < 4; ++scenario) {
        bool pinned = scenario >= 2;
        bool originally_declares = scenario % 2 != 0;
        OvStoragePlugin_ConfigField field = {0};
        OvStoragePlugin_LayerKindDescriptor descriptor = {0};
        OvStoragePlugin_LayerKindDescriptor replacement_descriptor;
        OvStoragePlugin_LayerKindDescriptor owner_descriptor = {0};
        OvStoragePlugin_LayerKindDescriptor wrapper_descriptor = {0};
        OvStorage_Registry *registry = ovstorage_registry_create();
        OvStorage_Registry *replacement_registry = ovstorage_registry_create();
        OvStorage_Stack *stack = ovstorage_stack_create();
        OvStorage_LayerHandle *handle = NULL;
        OvStorage_ConnectionRequest *request;
        OvStorage_Error error = {0};
        BuildPersistenceProbe probe = {0};
        ovc_layer_factory *replacement_factory;
        size_t operation;

        assert(registry != NULL && replacement_registry != NULL && stack != NULL);
        field.key.ptr = "persistence_id";
        field.key.len = strlen("persistence_id");
        descriptor.struct_size = sizeof(descriptor);
        descriptor.kind.ptr = "persistence-test";
        descriptor.kind.len = strlen("persistence-test");
        descriptor.display_name = descriptor.kind;
        descriptor.layer_type = OvStoragePlugin_LayerType_Backend;
        descriptor.accepts_connections = true;
        descriptor.config_schema.ptr = &field;
        descriptor.config_schema.len = originally_declares ? 1 : 0;
        replacement_descriptor = descriptor;
        replacement_descriptor.config_schema.len = originally_declares ? 0 : 1;
        owner_descriptor = descriptor;
        owner_descriptor.kind.ptr = "persistence-owner";
        owner_descriptor.kind.len = strlen("persistence-owner");
        owner_descriptor.display_name = owner_descriptor.kind;
        owner_descriptor.config_schema.len = 0;
        wrapper_descriptor.struct_size = sizeof(wrapper_descriptor);
        wrapper_descriptor.kind.ptr = "persistence-wrapper";
        wrapper_descriptor.kind.len = strlen("persistence-wrapper");
        wrapper_descriptor.display_name = wrapper_descriptor.kind;
        wrapper_descriptor.layer_type = OvStoragePlugin_LayerType_Wrapper;
        wrapper_descriptor.accepts_connections = true;
        probe.config.expected = (pinned ? originally_declares : !originally_declares)
                                    ? "stack-tenant" : NULL;
        probe.vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
        probe.vtable.drop = persistence_config_drop;
        probe.vtable.add_connection = persistence_config_request;
        probe.vtable.probe = persistence_config_request;
        assert(ovc_registry_register_builtin_kind(
                   registry, &descriptor, &probe, &plugin_vtable, &error) ==
               OvStorage_Status_Ok);
        assert(ovc_registry_register_builtin_kind(
                   registry, &owner_descriptor, &probe, &plugin_vtable, &error) ==
               OvStorage_Status_Ok);
        assert(ovc_registry_register_builtin_kind(
                   replacement_registry, &replacement_descriptor, &probe,
                   &plugin_vtable, &error) == OvStorage_Status_Ok);
        assert(ovc_registry_register_builtin_kind(
                   replacement_registry, &wrapper_descriptor, NULL,
                   &plugin_vtable, &error) == OvStorage_Status_Ok);
        replacement_factory = ovc_layer_factory_retain(
            ovc_registry_find_factory(replacement_registry, "persistence-test"));
        assert(replacement_factory != NULL);
        assert(ovstorage_stack_add_layer(
                   stack, registry, "backend",
                   pinned ? "persistence-test" : "persistence-owner", &error) ==
               OvStorage_Status_Ok);
        /* A later registry replaces eligibility only for unpinned kinds. */
        assert(ovstorage_stack_add_layer(
                   stack, replacement_registry, "wrapper", "persistence-wrapper",
                   &error) == OvStorage_Status_Ok);
        assert(ovstorage_stack_set_inner(stack, "wrapper", "backend", &error) ==
               OvStorage_Status_Ok);
        assert(ovstorage_stack_set_root(stack, "wrapper", &error) ==
               OvStorage_Status_Ok);
        assert(ovstorage_stack_set_product_info(stack, "StackProduct", NULL, &error) ==
               OvStorage_Status_Ok);
        assert(ovstorage_stack_set_persistence_id(stack, "stack-tenant", &error) ==
               OvStorage_Status_Ok);
        request = ovstorage_connection_request_create("persistence-test");
        assert(request != NULL);
        assert(ovstorage_stack_add_connection(stack, "wrapper", &request, &error) ==
               OvStorage_Status_Ok);
        assert(request == NULL);
        assert(replacement_factory->references.value == 2);
        ovstorage_registry_destroy(registry);
        ovstorage_registry_destroy(replacement_registry);
        assert(replacement_factory->references.value == 1);
        ovc_layer_factory_release(replacement_factory);
        memset(&replacement_descriptor, 0, sizeof(replacement_descriptor));
        if (!pinned) {
            memset(&descriptor, 0, sizeof(descriptor));
        }
        assert(ovstorage_stack_build(stack, NULL, &handle, &error) ==
               OvStorage_Status_Ok);
        assert(probe.config.calls == 1);
        for (operation = 0; operation < 2; ++operation) {
            TestConnResult result;

            request = ovstorage_connection_request_create("persistence-test");
            assert(request != NULL);
            test_conn_result_init(&result);
            if (operation == 0) {
                ovstorage_add_connection(handle, "wrapper", &request, NULL,
                                         test_conn_complete, &result);
                test_conn_result_wait(&result);
                assert(request == NULL);
            } else {
                ovstorage_probe(handle, "wrapper", request, NULL,
                                test_conn_complete, &result);
                test_conn_result_wait(&result);
                ovstorage_connection_request_destroy(request);
            }
            assert(result.status == OvStorage_Status_Ok);
            assert(result.callback_count == 1);
            assert(probe.config.calls == operation + 2);
            test_conn_result_destroy(&result);
        }
        ovstorage_layer_handle_destroy(handle);
        assert(probe.config.drops == 1);
        ovstorage_error_clear(&error);
    }
}

int ovstorage_c_source_persistence_id_unit_contract(void)
{
    test_runtime_persistence_config();
    test_stack_persistence_id_validation();
    test_build_persistence_config();
    test_persistence_snapshot_precedence();
    return 0;
}

int ovstorage_c_source_connection_ownership_contract(void)
{
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char alternate_directory[OVC_TEMP_DIR_PATH_MAX];
    char unrouted_directory[OVC_TEMP_DIR_PATH_MAX];
    char root_url[1024];
    char alternate_root_url[1024];
    char unrouted_url[1024];
    OvStorage_LayerHandle *handle;
    size_t iteration;
    int written;

    assert(ovc_temp_dir_create("ovstorage-c-source-conn-ownership",
                               directory,
                               sizeof(directory)) == 0);
    assert(ovc_temp_dir_create("ovstorage-c-source-conn-alternate",
                               alternate_directory,
                               sizeof(alternate_directory)) == 0);
    assert(ovc_temp_dir_create("ovstorage-c-source-conn-unrouted",
                               unrouted_directory,
                               sizeof(unrouted_directory)) == 0);
    written = test_file_url(root_url, sizeof(root_url), directory, "/");
    assert(written > 0 && (size_t)written < sizeof(root_url));
    written = test_file_url(alternate_root_url,
                            sizeof(alternate_root_url),
                            alternate_directory,
                            "/");
    assert(written > 0 && (size_t)written < sizeof(alternate_root_url));
    written = test_file_url(unrouted_url,
                            sizeof(unrouted_url),
                            unrouted_directory,
                            "/");
    assert(written > 0 && (size_t)written < sizeof(unrouted_url));
    handle = test_build_file_stack(root_url, 2);
    test_dispatch_connection_values_once(handle, alternate_root_url);

    for (iteration = 0; iteration < 10; ++iteration) {
        test_connection_ownership_once(handle);
        test_connection_diagnostics_once(handle);
        test_remove_and_authenticate_diagnostics_once(handle);
        test_dispatch_connection_values_once(handle, root_url);
        test_dispatch_root_values_once(handle, unrouted_url);
    }
#if defined(OVC_ABI_ALLOC_FAILURE_TEST)
    test_connection_allocation_failures_once(handle);
#endif

    ovstorage_layer_handle_destroy(handle);
    assert(rmdir(directory) == 0);
    assert(rmdir(alternate_directory) == 0);
    assert(rmdir(unrouted_directory) == 0);
    return EXIT_SUCCESS;
}

static void test_unsupported_new_operations_release_requests(void);

typedef struct TestCacheFailureForward {
    const OvStoragePlugin_Str *target;
    OvStoragePlugin_Error *reason;
    OvStoragePlugin_Error *query_error;
    int calls;
} TestCacheFailureForward;

static OvStoragePlugin_Error *test_cache_failure_forward(
    void *state,
    const OvStoragePlugin_Str *target,
    OvStoragePlugin_Error **out)
{
    TestCacheFailureForward *forward = (TestCacheFailureForward *)state;

    assert(target == forward->target);
    ++forward->calls;
    *out = forward->reason;
    return forward->query_error;
}

static OvStoragePlugin_Error *test_cache_failure_error(
    OvStoragePlugin_ErrorCode code,
    const char *message)
{
    OvStoragePlugin_Error *error = (OvStoragePlugin_Error *)ovc_abi_alloc(
        sizeof(*error));
    assert(error != NULL);
    memset(error, 0, sizeof(*error));
    error->code = code;
    error->message_len = strlen(message);
    error->message_ptr = (char *)ovc_abi_copy_bytes(message, error->message_len);
    assert(error->message_ptr != NULL);
    return error;
}

static void test_byte_cache_failure_forwarding(void)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    TestCacheFailureForward forward = {0};
    OvStoragePlugin_LayerHandle inner = {&forward, &vtable};
    OvStoragePlugin_Str target = {"optional-cache", 14};
    OvStoragePlugin_Error sentinel = {0};
    OvStoragePlugin_Error *reason = &sentinel;
    OvStoragePlugin_Error *error;

    forward.target = &target;
    forward.reason = test_cache_failure_error(
        OvStoragePlugin_ErrorCode_StateRootUnavailable, "cache unavailable");
    vtable.byte_cache_failure = test_cache_failure_forward;
    error = OVSTORAGE_PASSTHROUGH_VTABLE.byte_cache_failure(
        &inner, &target, &reason);
    assert(error == NULL);
    assert(reason == forward.reason);
    assert(forward.calls == 1);
    ovstorage_plugin_error_free(reason);

    forward.reason = NULL;
    forward.query_error = test_cache_failure_error(
        OvStoragePlugin_ErrorCode_Internal, "query failed");
    error = OVSTORAGE_PASSTHROUGH_VTABLE.byte_cache_failure(
        &inner, &target, &reason);
    assert(error == forward.query_error);
    assert(reason == NULL);
    assert(forward.calls == 2);
    ovstorage_plugin_error_free(error);

    forward.query_error = NULL;
    reason = &sentinel;
    error = OVSTORAGE_PASSTHROUGH_VTABLE.byte_cache_failure(
        &inner, &target, &reason);
    assert(error == NULL);
    assert(reason == NULL);
    assert(forward.calls == 3);

    vtable.byte_cache_failure = NULL;
    reason = &sentinel;
    error = OVSTORAGE_PASSTHROUGH_VTABLE.byte_cache_failure(
        &inner, &target, &reason);
    assert(error == NULL);
    assert(reason == NULL);
    assert(forward.calls == 3);
}

int ovstorage_c_source_default_vtables_reserved_null(void)
{
    size_t index;
    size_t count;

    /* The frozen forward-compat protocol requires unimplemented reserved
     * slots to stay NULL so a newer host sees "not implemented". */
    count = sizeof(OVSTORAGE_UNSUPPORTED_VTABLE._reserved) /
            sizeof(OVSTORAGE_UNSUPPORTED_VTABLE._reserved[0]);
    assert(count == 10);
#define ASSERT_DEFAULT_SLOT(slot) \
    assert(OVSTORAGE_UNSUPPORTED_VTABLE.slot != NULL); \
    assert(OVSTORAGE_PASSTHROUGH_VTABLE.slot != NULL)
    ASSERT_DEFAULT_SLOT(drop);
    ASSERT_DEFAULT_SLOT(name);
    ASSERT_DEFAULT_SLOT(descriptor);
    ASSERT_DEFAULT_SLOT(owned_targets);
    ASSERT_DEFAULT_SLOT(root_info_for);
    ASSERT_DEFAULT_SLOT(list_kinds);
    ASSERT_DEFAULT_SLOT(list_address_roots);
    ASSERT_DEFAULT_SLOT(stat);
    ASSERT_DEFAULT_SLOT(read);
    ASSERT_DEFAULT_SLOT(write);
    ASSERT_DEFAULT_SLOT(write_stream);
    ASSERT_DEFAULT_SLOT(write_redirect);
    ASSERT_DEFAULT_SLOT(continue_write);
    ASSERT_DEFAULT_SLOT(delete_);
    ASSERT_DEFAULT_SLOT(copy);
    ASSERT_DEFAULT_SLOT(rename);
    ASSERT_DEFAULT_SLOT(update_metadata);
    ASSERT_DEFAULT_SLOT(check_access);
    ASSERT_DEFAULT_SLOT(materialize);
    ASSERT_DEFAULT_SLOT(list_stream);
    ASSERT_DEFAULT_SLOT(list_versions);
    ASSERT_DEFAULT_SLOT(get_latest_version);
    ASSERT_DEFAULT_SLOT(watch_directory);
    ASSERT_DEFAULT_SLOT(watch_directory_push);
    assert(OVSTORAGE_UNSUPPORTED_VTABLE.watch_directory_push ==
           ovstorage_plugin_watch_directory_push_bridge);
    assert(OVSTORAGE_PASSTHROUGH_VTABLE.watch_directory_push ==
           ovstorage_plugin_watch_directory_push_bridge);
    ASSERT_DEFAULT_SLOT(create_directory);
    ASSERT_DEFAULT_SLOT(delete_directory);
    ASSERT_DEFAULT_SLOT(probe);
    ASSERT_DEFAULT_SLOT(add_connection);
    ASSERT_DEFAULT_SLOT(remove_connection);
    ASSERT_DEFAULT_SLOT(list_connections);
    ASSERT_DEFAULT_SLOT(update_connection_credentials);
    ASSERT_DEFAULT_SLOT(update_connection_attributes);
    ASSERT_DEFAULT_SLOT(authenticate_connection);
    ASSERT_DEFAULT_SLOT(update_layer_config);
    ASSERT_DEFAULT_SLOT(invalidate_cached_metadata_subtree);
    ASSERT_DEFAULT_SLOT(replace_connection);
    ASSERT_DEFAULT_SLOT(current_access_token);
    assert(OVSTORAGE_PASSTHROUGH_VTABLE.current_access_token ==
           ovstorage_passthrough_current_access_token);
    /* Public defaults must not bypass a layer's async override. */
    assert(OVSTORAGE_UNSUPPORTED_VTABLE.root_info_for_cached == NULL);
    assert(OVSTORAGE_PASSTHROUGH_VTABLE.root_info_for_cached == NULL);
    assert(OVSTORAGE_UNSUPPORTED_VTABLE.byte_cache_failure == NULL);
    assert(OVSTORAGE_PASSTHROUGH_VTABLE.byte_cache_failure != NULL);
#undef ASSERT_DEFAULT_SLOT
    for (index = 0; index < count; ++index) {
        assert(OVSTORAGE_UNSUPPORTED_VTABLE._reserved[index] == NULL);
        assert(OVSTORAGE_PASSTHROUGH_VTABLE._reserved[index] == NULL);
    }
    test_byte_cache_failure_forwarding();
    test_unsupported_new_operations_release_requests();
    return EXIT_SUCCESS;
}

int ovstorage_c_source_stream_cancel_contracts(void)
{
    size_t iteration;

    for (iteration = 0; iteration < 100; ++iteration) {
        test_watch_cancel_once();
        test_auth_cancel_once();
    }
    test_watch_events_once(1, 2, OvStorage_Status_Ok);
    test_watch_events_once(2, 0, OvStorage_Status_Internal);
    test_watch_events_once(3, 2, OvStorage_Status_Ok);
    test_watch_events_once(5, 1, OvStorage_Status_Ok);
    test_push_watch_overflow_and_isolation(false);
    test_push_watch_overflow_and_isolation(true);
    test_push_watch_queue_grows_from_wrapped_head();
    test_push_watch_cancel_and_destroy(false);
    test_push_watch_cancel_and_destroy(true);
    test_push_watch_failed_open();
    test_watch_import_proxy_slots();
    test_watch_readiness_claim_once();
    test_watch_cancel_before_open_once();
    test_watch_open_failure_once();
    test_file_watch_observes_one_mutation();
    return EXIT_SUCCESS;
}

int ovstorage_c_source_auth_cancel_failed_step(void)
{
    size_t iteration;

    for (iteration = 0; iteration < 100; ++iteration) {
        test_auth_cancel_failed_step_once();
    }
    return EXIT_SUCCESS;
}

/* Pins the dispatcher's lossy auth-event conversion: an interior NUL in a
 * Progress message must be escaped ("step\0one" -> "step\\0one"), the event
 * delivered, and the flow still end in a clean success terminal. Escaping
 * rather than dropping is what distinguishes event strings from the
 * connection strings beside them. */
static void test_auth_nul_progress_once(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    TestAuthResult result;
    BlockingPullState *pull;

    stub_layer_init(&layer, 0);
    layer.yield_nul_progress = 1;
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    test_auth_result_init(&result);
    ovstorage_authenticate_connection(handle,
                                      "stub",
                                      "nul-progress",
                                      OvStorage_InteractiveAuthCapability_None,
                                      false,
                                      NULL,
                                      test_auth_complete,
                                      &result);
    pull = layer.last_pull;
    assert(pull != NULL);
    test_auth_result_wait(&result);
    assert(result.callback_count == 2);
    assert(result.event_count == 1);
    assert(result.terminal_count == 1);
    assert(!result.terminal_had_error);
    assert(result.terminal_error_code == OvStorage_Status_Ok);
    assert(result.progress_message_set);
    assert(strcmp(result.progress_message, "step\\0one") == 0);
    assert(!result.bad_shape);
    ovstorage_layer_handle_destroy(handle);
    blocking_pull_assert_dropped_once(pull);
    assert(layer.drop_count == 1);
    test_auth_result_destroy(&result);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
}

int ovstorage_c_source_auth_nul_progress(void)
{
    size_t iteration;

    for (iteration = 0; iteration < 10; ++iteration) {
        test_auth_nul_progress_once();
    }
    return EXIT_SUCCESS;
}

/* Sleep for roughly wait_ns without a signaler: the timed wait can only
 * return ETIMEDOUT, giving the reap poll below a portable pause. */
static void test_sleep_ns(ovc_mutex *mutex, ovc_cond *cond, uint64_t wait_ns)
{
    assert(ovc_mutex_lock(mutex) == 0);
    (void)ovc_cond_timedwait_ns(cond, mutex, wait_ns);
    assert(ovc_mutex_unlock(mutex) == 0);
}

/* Pins that a completed auth pump is reaped from its owning handle at
 * the stream terminal.  Ten flows (successful and cancelled, alternating)
 * run against one live handle without destroying it; if reaping regressed
 * to destroy-time, all ten pumps would still be registered below and the
 * zero assertion would fail. */
int ovstorage_c_source_pump_reap_contract(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    TestAuthResult result;
    BlockingPullState *pull;
    ovc_mutex sleep_mutex;
    ovc_cond sleep_cond;
    uint64_t deadline;
    size_t iteration;
    size_t pump_count;
    int blocked;

    stub_layer_init(&layer, 1);
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);

    for (iteration = 0; iteration < 10; ++iteration) {
        /* Even iterations block and are cancelled; odd iterations end
         * immediately with the empty-success terminal. */
        blocked = (iteration % 2) == 0;
        layer.block_auth = blocked;
        token = NULL;
        if (blocked) {
            token = ovstorage_cancel_token_create();
            assert(token != NULL);
        }
        test_auth_result_init(&result);
        ovstorage_authenticate_connection(
            handle,
            "stub",
            "reap",
            OvStorage_InteractiveAuthCapability_None,
            false,
            token,
            test_auth_complete,
            &result);
        pull = layer.last_pull;
        assert(pull != NULL);
        if (blocked) {
            blocking_pull_wait_entered(pull);
            /* The pump is provably registered while its pull is blocked,
             * so the zero assertion after the loop observes real reaping
             * rather than a counter that never counts. */
            assert(ovc_dispatch_registered_pump_count(handle) >= 1);
            ovstorage_cancel_token_cancel(token);
        }
        test_auth_result_wait(&result);
        assert(result.callback_count == 1);
        assert(result.event_count == 0);
        assert(result.terminal_count == 1);
        assert(result.terminal_had_error == blocked);
        assert(result.terminal_error_code ==
               (blocked ? OvStorage_Status_Cancelled : OvStorage_Status_Ok));
        assert(!result.bad_shape);
        blocking_pull_assert_dropped_once(pull);
        /* Reset the slot so the next flow can record its stream against
         * the same still-live handle. */
        assert(ovc_mutex_lock(&layer.mutex) == 0);
        layer.last_pull = NULL;
        assert(ovc_mutex_unlock(&layer.mutex) == 0);
        ovstorage_cancel_token_destroy(token);
        test_auth_result_destroy(&result);
        blocking_pull_destroy(pull);
    }

    /* The terminal latch fires before the pump detaches itself, so poll
     * the registration count down with a bounded wait. */
    assert(ovc_mutex_init(&sleep_mutex) == 0);
    assert(ovc_cond_init(&sleep_cond) == 0);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    for (;;) {
        pump_count = ovc_dispatch_registered_pump_count(handle);
        if (pump_count == 0 || ovc_monotonic_ns() >= deadline) {
            break;
        }
        test_sleep_ns(&sleep_mutex, &sleep_cond, UINT64_C(1000000));
    }
    assert(ovc_cond_destroy(&sleep_cond) == 0);
    assert(ovc_mutex_destroy(&sleep_mutex) == 0);
    if (pump_count != 0) {
        streams_fail_line(__func__, __LINE__);
        fprintf(stderr, "pump reaping did not finish within 5 s: pump_count=%zu\n",
                pump_count);
        streams_fail();
    }

    ovstorage_layer_handle_destroy(handle);
    assert(layer.drop_count == 1);
    stub_layer_destroy(&layer);
    return EXIT_SUCCESS;
}

/* -------------------------------------------------------------------------
 * Direct-vtable pin for the REAL file backend's etag preconditions.
 *
 * A refusal's identity context, a delete's if_match and a copy or rename's
 * if_source exist only at the plugin ABI: the public error carries no
 * context, the public write, copy and rename options carry only a
 * destination precondition, and ovstorage_delete takes no options.
 * This case resolves the builtin file factory from a seeded Registry,
 * creates the backend Layer, adds a root connection, and drives the read,
 * write, delete, copy and rename slots with a genuinely stale etag captured
 * from an earlier write. */

typedef struct TestPluginCompletion {
    ovc_completion_latch completed;
    int32_t status;
    void *result;
    OvStoragePlugin_Error *error;
    int callback_count;
} TestPluginCompletion;

static void test_plugin_complete(int32_t status,
                                 void *result,
                                 OvStoragePlugin_Error *error,
                                 void *user_data)
{
    TestPluginCompletion *completion;

    completion = (TestPluginCompletion *)user_data;
    completion->status = status;
    completion->result = result;
    completion->error = error;
    ++completion->callback_count;
    assert(ovc_completion_latch_complete(&completion->completed) == 0);
}

static void test_plugin_completion_start(TestPluginCompletion *completion)
{
    memset(completion, 0, sizeof(*completion));
    assert(ovc_completion_latch_init(&completion->completed) == 0);
}

static void test_plugin_completion_finish(TestPluginCompletion *completion)
{
    assert(ovc_completion_latch_destroy(&completion->completed) == 0);
}

/* The Layer consumes owned request payloads in its synchronous prologue,
 * so every Str/Bytes handed over below is a fresh heap allocation. */
static void test_file_backend_add_root(OvStoragePlugin_LayerHandle *backend,
                                       const char *target,
                                       const char *root_url)
{
    OvStoragePlugin_LayerConnectionRequest request;
    OvStoragePlugin_ConnectionConfigEntry *config;
    OvStoragePlugin_CancelTokenFFI cancel;
    TestPluginCompletion completion;

    /* Adopted by the Layer, which frees the entry array with ovc_abi_free —
     * mint with the matching ABI allocator. */
    config = (OvStoragePlugin_ConnectionConfigEntry *)ovc_abi_alloc(
        sizeof(*config));
    assert(config != NULL);
    memset(config, 0, sizeof(*config));
    config->key = test_owned_str("root");
    config->value.tag = OvStoragePlugin_ConfigValueTag_String;
    config->value.string_value = test_owned_str(root_url);
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.target = test_owned_str(target);
    request.connection.backend_kind = test_owned_str("file");
    request.connection.config.ptr = config;
    request.connection.config.len = 1;
    test_plugin_completion_start(&completion);
    cancel = ovc_cancel_token_mint(NULL);
    backend->vtable->add_connection(backend->state,
                                    &request,
                                    &cancel,
                                    test_plugin_complete,
                                    &completion);
    cancel.drop(cancel.state);
    assert(ovc_completion_latch_wait(&completion.completed) == 0);
    assert(completion.callback_count == 1);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    assert(completion.result != NULL);
    /* connection_free drops the nested allocations in place; the outer
     * heap block handed to OnComplete is released through the ABI
     * allocator, matching the dispatch adapter's reclamation. */
    ovstorage_plugin_connection_free(
        (OvStoragePlugin_Connection *)completion.result);
    ovc_abi_free(completion.result);
    test_plugin_completion_finish(&completion);
}

/* Drive one buffered write.  match_etag == NULL writes unconditionally
 * (if_dest Overwrite); otherwise if_dest is MatchEtag with that etag.
 * The caller inspects and releases completion.result/completion.error and
 * then calls test_plugin_completion_finish. */
static void test_file_backend_write(OvStoragePlugin_LayerHandle *backend,
                                    const char *address,
                                    const uint8_t *payload,
                                    size_t payload_len,
                                    const char *match_etag,
                                    TestPluginCompletion *completion)
{
    OvStoragePlugin_WriteRequest request;
    OvStoragePlugin_CancelTokenFFI cancel;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = test_owned_str(address);
    request.body.tag = OvStoragePlugin_BodyTag_Bytes;
    /* The backend steals the body and frees it with ovc_abi_free at task
     * destroy — mint with the matching ABI allocator. */
    request.body.bytes.ptr =
        (uint8_t *)ovc_abi_alloc(payload_len == 0 ? 1 : payload_len);
    assert(request.body.bytes.ptr != NULL);
    if (payload_len != 0) {
        memcpy(request.body.bytes.ptr, payload, payload_len);
    }
    request.body.bytes.len = payload_len;
    request.options.struct_size = sizeof(request.options);
    if (match_etag == NULL) {
        request.options.if_dest.tag =
            OvStoragePlugin_IfDestExistsTag_Overwrite;
    } else {
        request.options.if_dest.tag =
            OvStoragePlugin_IfDestExistsTag_MatchEtag;
        request.options.if_dest.match_etag.etag = test_owned_str(match_etag);
    }
    test_plugin_completion_start(completion);
    cancel = ovc_cancel_token_mint(NULL);
    backend->vtable->write(backend->state,
                           &request,
                           &cancel,
                           test_plugin_complete,
                           completion);
    cancel.drop(cancel.state);
    assert(ovc_completion_latch_wait(&completion->completed) == 0);
    assert(completion->callback_count == 1);
}

/* Drive one delete.  if_match == NULL deletes unconditionally.  The caller
 * inspects and releases completion.error and then calls
 * test_plugin_completion_finish. */
static void test_file_backend_delete(OvStoragePlugin_LayerHandle *backend,
                                     const char *address,
                                     const char *if_match,
                                     TestPluginCompletion *completion)
{
    OvStoragePlugin_DeleteRequest request;
    OvStoragePlugin_CancelTokenFFI cancel;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = test_owned_str(address);
    request.options.struct_size = sizeof(request.options);
    if (if_match != NULL) {
        request.options.if_match.present = true;
        request.options.if_match.value = test_owned_str(if_match);
    }
    test_plugin_completion_start(completion);
    cancel = ovc_cancel_token_mint(NULL);
    backend->vtable->delete_(backend->state,
                             &request,
                             &cancel,
                             test_plugin_complete,
                             completion);
    cancel.drop(cancel.state);
    assert(ovc_completion_latch_wait(&completion->completed) == 0);
    assert(completion->callback_count == 1);
}

/* Drive one copy.  if_source == NULL leaves the source unconditioned;
 * if_dest is the destination precondition, and match_etag is the etag a
 * MatchEtag one compares, read for no other tag.  The caller inspects and
 * releases completion.result/completion.error and then calls
 * test_plugin_completion_finish. */
static void test_file_backend_copy_if_dest(
    OvStoragePlugin_LayerHandle *backend,
    const char *source,
    const char *destination,
    const char *if_source,
    OvStoragePlugin_IfDestExistsTag if_dest,
    const char *match_etag,
    TestPluginCompletion *completion)
{
    OvStoragePlugin_CopyRequest request;
    OvStoragePlugin_CancelTokenFFI cancel;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.source = test_owned_str(source);
    request.destination = test_owned_str(destination);
    request.options.struct_size = sizeof(request.options);
    if (if_source != NULL) {
        request.options.if_source.present = true;
        request.options.if_source.value = test_owned_str(if_source);
    }
    request.options.if_dest.tag = if_dest;
    if (if_dest == OvStoragePlugin_IfDestExistsTag_MatchEtag) {
        request.options.if_dest.match_etag.etag = test_owned_str(match_etag);
    }
    test_plugin_completion_start(completion);
    cancel = ovc_cancel_token_mint(NULL);
    backend->vtable->copy(backend->state,
                          &request,
                          &cancel,
                          test_plugin_complete,
                          completion);
    cancel.drop(cancel.state);
    assert(ovc_completion_latch_wait(&completion->completed) == 0);
    assert(completion->callback_count == 1);
}

/* test_file_backend_copy_if_dest with the destination precondition picked
 * from match_etag: NULL copies with if_dest Overwrite, otherwise if_dest is
 * MatchEtag with that etag. */
static void test_file_backend_copy(OvStoragePlugin_LayerHandle *backend,
                                   const char *source,
                                   const char *destination,
                                   const char *if_source,
                                   const char *match_etag,
                                   TestPluginCompletion *completion)
{
    test_file_backend_copy_if_dest(
        backend,
        source,
        destination,
        if_source,
        match_etag == NULL ? OvStoragePlugin_IfDestExistsTag_Overwrite
                           : OvStoragePlugin_IfDestExistsTag_MatchEtag,
        match_etag,
        completion);
}

/* Drive one rename, with the preconditions test_file_backend_copy takes. */
static void test_file_backend_rename(OvStoragePlugin_LayerHandle *backend,
                                     const char *source,
                                     const char *destination,
                                     const char *if_source,
                                     const char *match_etag,
                                     TestPluginCompletion *completion)
{
    OvStoragePlugin_RenameRequest request;
    OvStoragePlugin_CancelTokenFFI cancel;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.source = test_owned_str(source);
    request.destination = test_owned_str(destination);
    request.options.struct_size = sizeof(request.options);
    if (if_source != NULL) {
        request.options.if_source.present = true;
        request.options.if_source.value = test_owned_str(if_source);
    }
    if (match_etag == NULL) {
        request.options.if_dest.tag =
            OvStoragePlugin_IfDestExistsTag_Overwrite;
    } else {
        request.options.if_dest.tag =
            OvStoragePlugin_IfDestExistsTag_MatchEtag;
        request.options.if_dest.match_etag.etag = test_owned_str(match_etag);
    }
    test_plugin_completion_start(completion);
    cancel = ovc_cancel_token_mint(NULL);
    backend->vtable->rename(backend->state,
                            &request,
                            &cancel,
                            test_plugin_complete,
                            completion);
    cancel.drop(cancel.state);
    assert(ovc_completion_latch_wait(&completion->completed) == 0);
    assert(completion->callback_count == 1);
}

/* Copy an etag the backend reported into a NUL-terminated string the caller
 * frees. */
static char *test_etag_copy(const OvStoragePlugin_Optional_Str *etag)
{
    char *copy;

    assert(etag->present);
    assert(etag->value.ptr != NULL);
    copy = (char *)malloc(etag->value.len + 1);
    assert(copy != NULL);
    memcpy(copy, etag->value.ptr, etag->value.len);
    copy[etag->value.len] = '\0';
    return copy;
}

/* A refused etag precondition: PreconditionFailed whose identity context
 * carries `current_etag`, the etag of the object the precondition names.
 * Releases the error and finishes the completion. */
static void test_assert_etag_refusal(TestPluginCompletion *completion,
                                     const char *current_etag)
{
    const OvStoragePlugin_Optional_Str *new_etag;

    assert(completion->status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion->result == NULL);
    assert(completion->error != NULL);
    assert(completion->error->code ==
           OvStoragePlugin_ErrorCode_PreconditionFailed);
    assert(completion->error->context != NULL);
    assert(completion->error->context->kind ==
           OvStoragePlugin_ErrorContextKindV1_Identity);
    new_etag = &completion->error->context->identity.new_etag;
    assert(new_etag->present);
    assert(new_etag->value.ptr != NULL);
    assert(new_etag->value.len == strlen(current_etag));
    assert(memcmp(new_etag->value.ptr,
                  current_etag,
                  new_etag->value.len) == 0);
    ovstorage_plugin_error_free(completion->error);
    test_plugin_completion_finish(completion);
}

int ovstorage_c_source_file_backend_etag_precondition(void)
{
    static const uint8_t first_payload[] = "etag precondition first";
    static const uint8_t second_payload[] = "etag precondition second write";
    static const uint8_t occupied_payload[] =
        "etag precondition occupied destination";
    char directory_storage[OVC_TEMP_DIR_PATH_MAX];
    char root_url[1024];
    char object_url[1024];
    char occupied_url[1024];
    char copied_url[1024];
    char missing_url[1024];
    char renamed_url[1024];
    char renamed_path[1024];
    char *directory;
    char *stale_etag;
    char *current_etag;
    char *occupied_etag;
    OvStorage_Registry *registry;
    const ovc_layer_factory *factory;
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle backend;
    OvStoragePlugin_Error *factory_error;
    OvStoragePlugin_WriteResult *write_result;
    OvStoragePlugin_WriteStep *copy_result;
    TestPluginCompletion completion;
    int written;

    /* The file backend runs its tasks on the process-global runtime that
     * ovstorage_c_source_runtime_contracts pinned to two workers. */
    assert(ovc_runtime_worker_count() == 2);
    assert(ovc_temp_dir_create("ovstorage-c-source-etag",
                               directory_storage,
                               sizeof(directory_storage)) == 0);
    directory = directory_storage;
    written = test_file_url(root_url, sizeof(root_url), directory, "/");
    assert(written > 0 && (size_t)written < sizeof(root_url));
    written = test_file_url(
        object_url, sizeof(object_url), directory, "/etag.bin");
    assert(written > 0 && (size_t)written < sizeof(object_url));
    written = test_file_url(
        occupied_url, sizeof(occupied_url), directory, "/occupied.bin");
    assert(written > 0 && (size_t)written < sizeof(occupied_url));
    written = test_file_url(
        copied_url, sizeof(copied_url), directory, "/copied.bin");
    assert(written > 0 && (size_t)written < sizeof(copied_url));
    written = test_file_url(
        missing_url, sizeof(missing_url), directory, "/missing.bin");
    assert(written > 0 && (size_t)written < sizeof(missing_url));
    written = test_file_url(
        renamed_url, sizeof(renamed_url), directory, "/renamed.bin");
    assert(written > 0 && (size_t)written < sizeof(renamed_url));
    written = snprintf(renamed_path,
                       sizeof(renamed_path),
                       "%s/renamed.bin",
                       directory);
    assert(written > 0 && (size_t)written < sizeof(renamed_path));

    /* A fresh Registry is seeded with the builtin file factory; this is
     * exactly how stack.c resolves "file" during ovstorage_stack_build. */
    registry = ovstorage_registry_create();
    assert(registry != NULL);
    factory = ovc_registry_find_factory(registry, "file");
    assert(factory != NULL);
    assert(factory->plugin_vtable != NULL);
    assert(factory->plugin_vtable->create_backend != NULL);

    memset(&create, 0, sizeof(create));
    create.struct_size = sizeof(create);
    create.kind = test_owned_str("file");
    create.instance_id = test_owned_str("files");
    memset(&backend, 0, sizeof(backend));
    factory_error = NULL;
    assert(factory->plugin_vtable->create_backend(factory->plugin_state,
                                                  &create,
                                                  &backend,
                                                  &factory_error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
    assert(backend.state != NULL);
    assert(backend.vtable != NULL);

    test_file_backend_add_root(&backend, "files", root_url);

    /* First write pins the object's real etag. */
    test_file_backend_write(&backend,
                            object_url,
                            first_payload,
                            sizeof(first_payload) - 1,
                            NULL,
                            &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    write_result = (OvStoragePlugin_WriteResult *)completion.result;
    assert(write_result != NULL);
    stale_etag = test_etag_copy(&write_result->info.etag);
    ovstorage_plugin_write_result_free(write_result);
    test_plugin_completion_finish(&completion);

    /* The second write changes the object's size, so the first etag is
     * stale regardless of filesystem mtime granularity. */
    test_file_backend_write(&backend,
                            object_url,
                            second_payload,
                            sizeof(second_payload) - 1,
                            NULL,
                            &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    assert(completion.result != NULL);
    write_result = (OvStoragePlugin_WriteResult *)completion.result;
    current_etag = test_etag_copy(&write_result->info.etag);
    ovstorage_plugin_write_result_free(write_result);
    test_plugin_completion_finish(&completion);

    /* Every read-shaped refusal carries the observed etag, including a
     * ranged read and the slots returning only a delegate or metadata. */
    {
        OvStoragePlugin_LayerReadFn read_slots[] = {
            backend.vtable->read,
            backend.vtable->read,
            backend.vtable->materialize,
            backend.vtable->get_latest_version
        };
        size_t index;

        for (index = 0; index < sizeof(read_slots) / sizeof(read_slots[0]);
             ++index) {
            OvStoragePlugin_ReadRequest request;
            OvStoragePlugin_CancelTokenFFI cancel;

            memset(&request, 0, sizeof(request));
            request.struct_size = sizeof(request);
            request.address = test_owned_str(object_url);
            request.options.struct_size = sizeof(request.options);
            request.options.if_match.present = true;
            request.options.if_match.value = test_owned_str(stale_etag);
            request.options.range.present = index == 1;
            request.options.range.value.start = 0;
            request.options.range.value.end_inclusive.present = true;
            request.options.range.value.end_inclusive.value =
                sizeof(second_payload) - 2;
            test_plugin_completion_start(&completion);
            cancel = ovc_cancel_token_mint(NULL);
            assert(read_slots[index] != NULL);
            read_slots[index](backend.state,
                              &request,
                              &cancel,
                              test_plugin_complete,
                              &completion);
            cancel.drop(cancel.state);
            assert(ovc_completion_latch_wait(&completion.completed) == 0);
            assert(completion.callback_count == 1);
            test_assert_etag_refusal(&completion, current_etag);
        }
    }

    /* The stale-etag conditional write must fail with PreconditionFailed:
     * a destination precondition is checked before any bytes commit, so
     * nothing happened.  ObjectModified is reserved for a change detected
     * mid-operation, after bytes have already flowed.  The refusal carries
     * the destination's current etag. */
    test_file_backend_write(&backend,
                            object_url,
                            first_payload,
                            sizeof(first_payload) - 1,
                            stale_etag,
                            &completion);
    test_assert_etag_refusal(&completion, current_etag);

    /* A stale if_match on delete and a stale if_source on copy and rename
     * are refused the same way, carrying the etag of the object they name. */
    test_file_backend_delete(&backend, object_url, stale_etag, &completion);
    test_assert_etag_refusal(&completion, current_etag);
    test_file_backend_copy(
        &backend, object_url, copied_url, stale_etag, NULL, &completion);
    test_assert_etag_refusal(&completion, current_etag);
    test_file_backend_rename(
        &backend, object_url, renamed_url, stale_etag, NULL, &completion);
    test_assert_etag_refusal(&completion, current_etag);

    /* A copy or rename refused on its destination precondition carries the
     * destination's etag, not the source's.  The occupied destination has
     * another size, so the two etags differ. */
    test_file_backend_write(&backend,
                            occupied_url,
                            occupied_payload,
                            sizeof(occupied_payload) - 1,
                            NULL,
                            &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    write_result = (OvStoragePlugin_WriteResult *)completion.result;
    assert(write_result != NULL);
    occupied_etag = test_etag_copy(&write_result->info.etag);
    ovstorage_plugin_write_result_free(write_result);
    test_plugin_completion_finish(&completion);
    assert(strcmp(occupied_etag, current_etag) != 0);
    test_file_backend_copy(
        &backend, object_url, occupied_url, NULL, stale_etag, &completion);
    test_assert_etag_refusal(&completion, occupied_etag);
    test_file_backend_rename(
        &backend, object_url, occupied_url, NULL, stale_etag, &completion);
    test_assert_etag_refusal(&completion, occupied_etag);

    /* MatchEtag against a missing destination is NotFound, not a refused
     * precondition: no object is there to report an etag for, so the error
     * carries no context. */
    test_file_backend_write(&backend,
                            missing_url,
                            first_payload,
                            sizeof(first_payload) - 1,
                            stale_etag,
                            &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion.result == NULL);
    assert(completion.error != NULL);
    assert(completion.error->code == OvStoragePlugin_ErrorCode_NotFound);
    assert(completion.error->context == NULL);
    ovstorage_plugin_error_free(completion.error);
    test_plugin_completion_finish(&completion);

    /* Each verb honours a precondition naming the current etag.  The copy
     * replaces the occupied destination, the delete removes it, and the
     * rename moves the object, so the renamed file is the only one left:
     * the rmdir below fails if a refused write, copy or rename committed
     * anything. */
    test_file_backend_copy(&backend,
                           object_url,
                           occupied_url,
                           current_etag,
                           occupied_etag,
                           &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    copy_result = (OvStoragePlugin_WriteStep *)completion.result;
    assert(copy_result != NULL);
    assert(copy_result->tag == OvStoragePlugin_WriteStepTag_Done);
    free(occupied_etag);
    occupied_etag = test_etag_copy(&copy_result->done.info.etag);
    ovstorage_plugin_write_step_free(copy_result);
    test_plugin_completion_finish(&completion);

    test_file_backend_delete(
        &backend, occupied_url, occupied_etag, &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    assert(completion.result == NULL);
    test_plugin_completion_finish(&completion);

    test_file_backend_rename(
        &backend, object_url, renamed_url, current_etag, NULL, &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    assert(completion.result == NULL);
    test_plugin_completion_finish(&completion);

    free(stale_etag);
    free(current_etag);
    free(occupied_etag);
    backend.vtable->drop(backend.state);
    ovstorage_registry_destroy(registry);
    assert(unlink(renamed_path) == 0);
    assert(rmdir(directory) == 0);
    return EXIT_SUCCESS;
}

/* -------------------------------------------------------------------------
 * Direct-vtable pin for the order the REAL file backend's copy answers its
 * preconditions in, which is the Rust host's order (mod.rs copy).
 *
 * A set if_source answers first: a missing source is NotFound and a stale
 * etag PreconditionFailed carrying the source's etag, whatever the
 * destination holds.  The destination precondition answers only once
 * if_source passes, and is the first check of a copy without one.  The
 * first three refused calls below fail both checks, so each error names
 * the one that ran first. */

#if defined(_WIN32) && !defined(SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif

/* Create `link_path` as a symbolic link to the file `target`, which is
 * taken relative to the link's own directory. */
static void test_make_file_symlink(const char *target, const char *link_path)
{
#if defined(_WIN32)
    wchar_t *wide_target;
    wchar_t *wide_link;

    wide_target = ovc_test_wide_path(target);
    wide_link = ovc_test_wide_path(link_path);
    assert(wide_target != NULL);
    assert(wide_link != NULL);
    assert(CreateSymbolicLinkW(
        wide_link,
        wide_target,
        SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    free(wide_target);
    free(wide_link);
#else
    assert(symlink(target, link_path) == 0);
#endif
}

/* A refusal other than an etag mismatch: `code`, with no context, because
 * NotFound and AlreadyExists have no etag to report.  Releases the error
 * and finishes the completion. */
static void test_assert_plain_refusal(TestPluginCompletion *completion,
                                      OvStoragePlugin_ErrorCode code)
{
    assert(completion->status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion->result == NULL);
    assert(completion->error != NULL);
    assert(completion->error->code == (uint32_t)code);
    assert(completion->error->context == NULL);
    ovstorage_plugin_error_free(completion->error);
    test_plugin_completion_finish(completion);
}

int ovstorage_c_source_file_backend_copy_precondition_order(void)
{
    static const uint8_t first_payload[] = "copy order first";
    static const uint8_t second_payload[] = "copy order second write";
    static const uint8_t occupied_payload[] =
        "copy order occupied destination";
    char directory_storage[OVC_TEMP_DIR_PATH_MAX];
    char root_url[1024];
    char source_url[1024];
    char occupied_url[1024];
    char missing_url[1024];
    char source_path[1024];
    char occupied_path[1024];
    char *directory;
    char *stale_etag;
    char *source_etag;
    char *occupied_etag;
    char *directory_etag;
    OvStorage_Registry *registry;
    const ovc_layer_factory *factory;
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle backend;
    OvStoragePlugin_Error *factory_error;
    OvStoragePlugin_WriteResult *write_result;
    OvStoragePlugin_WriteStep *copy_result;
    TestPluginCompletion completion;
    int written;

    /* The file backend runs its tasks on the process-global runtime that
     * ovstorage_c_source_runtime_contracts pinned to two workers. */
    assert(ovc_runtime_worker_count() == 2);
    assert(ovc_temp_dir_create("ovstorage-c-source-copy-order",
                               directory_storage,
                               sizeof(directory_storage)) == 0);
    directory = directory_storage;
    written = test_file_url(root_url, sizeof(root_url), directory, "/");
    assert(written > 0 && (size_t)written < sizeof(root_url));
    written = test_file_url(
        source_url, sizeof(source_url), directory, "/source.bin");
    assert(written > 0 && (size_t)written < sizeof(source_url));
    written = test_file_url(
        occupied_url, sizeof(occupied_url), directory, "/occupied.bin");
    assert(written > 0 && (size_t)written < sizeof(occupied_url));
    written = test_file_url(
        missing_url, sizeof(missing_url), directory, "/missing.bin");
    assert(written > 0 && (size_t)written < sizeof(missing_url));
    written = snprintf(
        source_path, sizeof(source_path), "%s/source.bin", directory);
    assert(written > 0 && (size_t)written < sizeof(source_path));
    written = snprintf(
        occupied_path, sizeof(occupied_path), "%s/occupied.bin", directory);
    assert(written > 0 && (size_t)written < sizeof(occupied_path));

    registry = ovstorage_registry_create();
    assert(registry != NULL);
    factory = ovc_registry_find_factory(registry, "file");
    assert(factory != NULL);
    assert(factory->plugin_vtable != NULL);
    assert(factory->plugin_vtable->create_backend != NULL);

    memset(&create, 0, sizeof(create));
    create.struct_size = sizeof(create);
    create.kind = test_owned_str("file");
    create.instance_id = test_owned_str("files");
    memset(&backend, 0, sizeof(backend));
    factory_error = NULL;
    assert(factory->plugin_vtable->create_backend(factory->plugin_state,
                                                  &create,
                                                  &backend,
                                                  &factory_error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
    assert(backend.state != NULL);
    assert(backend.vtable != NULL);

    test_file_backend_add_root(&backend, "files", root_url);

    /* The source is written twice with different sizes, so the first etag
     * is stale regardless of filesystem mtime granularity.  The occupied
     * destination has a third size, so its etag is neither of the source's
     * and a refusal's identity shows which object it reports. */
    test_file_backend_write(&backend,
                            source_url,
                            first_payload,
                            sizeof(first_payload) - 1,
                            NULL,
                            &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    write_result = (OvStoragePlugin_WriteResult *)completion.result;
    assert(write_result != NULL);
    stale_etag = test_etag_copy(&write_result->info.etag);
    ovstorage_plugin_write_result_free(write_result);
    test_plugin_completion_finish(&completion);

    test_file_backend_write(&backend,
                            source_url,
                            second_payload,
                            sizeof(second_payload) - 1,
                            NULL,
                            &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    write_result = (OvStoragePlugin_WriteResult *)completion.result;
    assert(write_result != NULL);
    source_etag = test_etag_copy(&write_result->info.etag);
    ovstorage_plugin_write_result_free(write_result);
    test_plugin_completion_finish(&completion);

    test_file_backend_write(&backend,
                            occupied_url,
                            occupied_payload,
                            sizeof(occupied_payload) - 1,
                            NULL,
                            &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    write_result = (OvStoragePlugin_WriteResult *)completion.result;
    assert(write_result != NULL);
    occupied_etag = test_etag_copy(&write_result->info.etag);
    ovstorage_plugin_write_result_free(write_result);
    test_plugin_completion_finish(&completion);
    assert(strcmp(stale_etag, source_etag) != 0);
    assert(strcmp(occupied_etag, source_etag) != 0);
    assert(strcmp(occupied_etag, stale_etag) != 0);

    /* A stale if_source answers before Fail finds the destination. */
    test_file_backend_copy_if_dest(&backend,
                                   source_url,
                                   occupied_url,
                                   stale_etag,
                                   OvStoragePlugin_IfDestExistsTag_Fail,
                                   NULL,
                                   &completion);
    test_assert_etag_refusal(&completion, source_etag);

    /* So does a missing source, once if_source is set. */
    test_file_backend_copy_if_dest(&backend,
                                   missing_url,
                                   occupied_url,
                                   stale_etag,
                                   OvStoragePlugin_IfDestExistsTag_Fail,
                                   NULL,
                                   &completion);
    test_assert_plain_refusal(&completion,
                              OvStoragePlugin_ErrorCode_NotFound);

    /* With both etags stale the refusal is the source's and carries the
     * source's etag, not the destination's. */
    test_file_backend_copy_if_dest(&backend,
                                   source_url,
                                   occupied_url,
                                   stale_etag,
                                   OvStoragePlugin_IfDestExistsTag_MatchEtag,
                                   stale_etag,
                                   &completion);
    test_assert_etag_refusal(&completion, source_etag);

    /* A satisfied if_source leaves the destination precondition to answer. */
    test_file_backend_copy_if_dest(&backend,
                                   source_url,
                                   occupied_url,
                                   source_etag,
                                   OvStoragePlugin_IfDestExistsTag_Fail,
                                   NULL,
                                   &completion);
    test_assert_plain_refusal(&completion,
                              OvStoragePlugin_ErrorCode_AlreadyExists);
    test_file_backend_copy_if_dest(&backend,
                                   source_url,
                                   occupied_url,
                                   source_etag,
                                   OvStoragePlugin_IfDestExistsTag_MatchEtag,
                                   stale_etag,
                                   &completion);
    test_assert_etag_refusal(&completion, occupied_etag);

    /* Both preconditions answer ahead of the refusal of a source that is
     * not a regular file.  A directory, here the connection root, is such a
     * source on every platform: a stale etag is refused with the
     * directory's own etag, and naming that etag leaves Fail to find the
     * destination. */
    test_file_backend_copy_if_dest(&backend,
                                   root_url,
                                   occupied_url,
                                   stale_etag,
                                   OvStoragePlugin_IfDestExistsTag_Fail,
                                   NULL,
                                   &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion.result == NULL);
    assert(completion.error != NULL);
    assert(completion.error->code ==
           OvStoragePlugin_ErrorCode_PreconditionFailed);
    assert(completion.error->context != NULL);
    assert(completion.error->context->kind ==
           OvStoragePlugin_ErrorContextKindV1_Identity);
    directory_etag =
        test_etag_copy(&completion.error->context->identity.new_etag);
    ovstorage_plugin_error_free(completion.error);
    test_plugin_completion_finish(&completion);
    test_file_backend_copy_if_dest(&backend,
                                   root_url,
                                   occupied_url,
                                   directory_etag,
                                   OvStoragePlugin_IfDestExistsTag_Fail,
                                   NULL,
                                   &completion);
    test_assert_plain_refusal(&completion,
                              OvStoragePlugin_ErrorCode_AlreadyExists);
    free(directory_etag);

#if !defined(_WIN32)
    {
        struct stat source_mode;
        FILE *opened;

        /* if_source is answered from the source's name, without opening it.
         * A source that cannot be opened gets both answers above, and
         * neither is the PermissionDenied its open reports.  Root opens any
         * file, so the premise is checked, not assumed, and a run that
         * cannot hold it says the rows did not run.  A mode change leaves
         * the size and mtime the etag is made of. */
        assert(stat(source_path, &source_mode) == 0);
        assert(chmod(source_path, 0) == 0);
        opened = fopen(source_path, "rb");
        if (opened != NULL) {
            assert(fclose(opened) == 0);
            fprintf(stderr,
                    "streams_c: skipping the unopenable-source rows of the "
                    "copy precondition order: this process opens a mode-0 "
                    "file\n");
        } else {
            test_file_backend_copy_if_dest(
                &backend,
                source_url,
                occupied_url,
                stale_etag,
                OvStoragePlugin_IfDestExistsTag_Fail,
                NULL,
                &completion);
            test_assert_etag_refusal(&completion, source_etag);
            test_file_backend_copy_if_dest(
                &backend,
                source_url,
                occupied_url,
                source_etag,
                OvStoragePlugin_IfDestExistsTag_Fail,
                NULL,
                &completion);
            test_assert_plain_refusal(
                &completion, OvStoragePlugin_ErrorCode_AlreadyExists);
        }
        assert(chmod(source_path, source_mode.st_mode & 07777) == 0);
    }
#endif

    {
        char dangling_url[1024];
        char dangling_path[1024];
        char linked_url[1024];
        char linked_path[1024];

        /* The name is followed, as the open that reads the bytes follows
         * it: a link to nothing is a missing source, not an object with an
         * etag of its own. */
        written = test_file_url(
            dangling_url, sizeof(dangling_url), directory, "/dangling.bin");
        assert(written > 0 && (size_t)written < sizeof(dangling_url));
        written = snprintf(dangling_path,
                           sizeof(dangling_path),
                           "%s/dangling.bin",
                           directory);
        assert(written > 0 && (size_t)written < sizeof(dangling_path));
        test_make_file_symlink("nowhere.bin", dangling_path);
        test_file_backend_copy_if_dest(&backend,
                                       dangling_url,
                                       occupied_url,
                                       stale_etag,
                                       OvStoragePlugin_IfDestExistsTag_Fail,
                                       NULL,
                                       &completion);
        test_assert_plain_refusal(&completion,
                                  OvStoragePlugin_ErrorCode_NotFound);
        assert(unlink(dangling_path) == 0);

        /* A link to the source answers with the source's etag, not with
         * one made of the link's own size and mtime. */
        written = test_file_url(
            linked_url, sizeof(linked_url), directory, "/linked.bin");
        assert(written > 0 && (size_t)written < sizeof(linked_url));
        written = snprintf(
            linked_path, sizeof(linked_path), "%s/linked.bin", directory);
        assert(written > 0 && (size_t)written < sizeof(linked_path));
        test_make_file_symlink("source.bin", linked_path);
        test_file_backend_copy_if_dest(&backend,
                                       linked_url,
                                       occupied_url,
                                       stale_etag,
                                       OvStoragePlugin_IfDestExistsTag_Fail,
                                       NULL,
                                       &completion);
        test_assert_etag_refusal(&completion, source_etag);
        test_file_backend_copy_if_dest(&backend,
                                       linked_url,
                                       occupied_url,
                                       source_etag,
                                       OvStoragePlugin_IfDestExistsTag_Fail,
                                       NULL,
                                       &completion);
        test_assert_plain_refusal(&completion,
                                  OvStoragePlugin_ErrorCode_AlreadyExists);
        assert(unlink(linked_path) == 0);
    }

    /* Without if_source the destination precondition is the first check: it
     * answers even though the source is missing. */
    test_file_backend_copy_if_dest(&backend,
                                   missing_url,
                                   occupied_url,
                                   NULL,
                                   OvStoragePlugin_IfDestExistsTag_Fail,
                                   NULL,
                                   &completion);
    test_assert_plain_refusal(&completion,
                              OvStoragePlugin_ErrorCode_AlreadyExists);
    test_file_backend_copy_if_dest(&backend,
                                   missing_url,
                                   occupied_url,
                                   NULL,
                                   OvStoragePlugin_IfDestExistsTag_MatchEtag,
                                   stale_etag,
                                   &completion);
    test_assert_etag_refusal(&completion, occupied_etag);

    /* Naming both current etags copies.  The destination still has the etag
     * it was written with, so no refused call replaced it. */
    test_file_backend_copy_if_dest(&backend,
                                   source_url,
                                   occupied_url,
                                   source_etag,
                                   OvStoragePlugin_IfDestExistsTag_MatchEtag,
                                   occupied_etag,
                                   &completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion.error == NULL);
    copy_result = (OvStoragePlugin_WriteStep *)completion.result;
    assert(copy_result != NULL);
    assert(copy_result->tag == OvStoragePlugin_WriteStepTag_Done);
    ovstorage_plugin_write_step_free(copy_result);
    test_plugin_completion_finish(&completion);

    free(stale_etag);
    free(source_etag);
    free(occupied_etag);
    backend.vtable->drop(backend.state);
    ovstorage_registry_destroy(registry);
    /* The rmdir fails if a refused copy left a staged file or created the
     * missing source's name. */
    assert(unlink(source_path) == 0);
    assert(unlink(occupied_path) == 0);
    assert(rmdir(directory) == 0);
    return EXIT_SUCCESS;
}

/* -------------------------------------------------------------------------
 * update_layer_config routing on the C side.
 *
 * The real file backend answers NotFound for another layer's name, as the
 * Rust `Layer` default does, and Unsupported for its own. The default
 * passthrough must also decline an inner vtable that leaves the nullable
 * update_layer_config slot NULL instead of calling through it, both when
 * driven directly and behind the dispatcher's root proxy. */

static void test_update_layer_config_once(
    const OvStoragePlugin_LayerVTableV1 *vtable,
    void *state,
    const char *target,
    OvStoragePlugin_ErrorCode expected)
{
    OvStoragePlugin_UpdateLayerConfigRequest request;
    TestPluginCompletion completion;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.target = test_owned_str(target);
    request.key = test_owned_str("max_attempts");
    request.value.tag = OvStoragePlugin_ConfigValueTag_Int;
    request.value.int_value = 1;
    test_plugin_completion_start(&completion);
    vtable->update_layer_config(
        state, &request, NULL, test_plugin_complete, &completion);
    assert(ovc_completion_latch_wait(&completion.completed) == 0);
    assert(completion.callback_count == 1);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion.result == NULL);
    assert(completion.error != NULL);
    assert(completion.error->code == (uint32_t)expected);
    ovstorage_plugin_error_free(completion.error);
    test_plugin_completion_finish(&completion);
}

int ovstorage_c_source_update_layer_config_routing(void)
{
    OvStorage_Registry *registry;
    const ovc_layer_factory *factory;
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle backend;
    OvStoragePlugin_LayerHandle legacy;
    OvStoragePlugin_LayerVTableV1 legacy_vtable;
    OvStoragePlugin_Error *factory_error;

    registry = ovstorage_registry_create();
    assert(registry != NULL);
    factory = ovc_registry_find_factory(registry, "file");
    assert(factory != NULL);
    memset(&create, 0, sizeof(create));
    create.struct_size = sizeof(create);
    create.kind = test_owned_str("file");
    create.instance_id = test_owned_str("files");
    memset(&backend, 0, sizeof(backend));
    factory_error = NULL;
    assert(factory->plugin_vtable->create_backend(factory->plugin_state,
                                                  &create,
                                                  &backend,
                                                  &factory_error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);

    test_update_layer_config_once(backend.vtable,
                                  backend.state,
                                  "files",
                                  OvStoragePlugin_ErrorCode_Unsupported);
    test_update_layer_config_once(backend.vtable,
                                  backend.state,
                                  "retry",
                                  OvStoragePlugin_ErrorCode_NotFound);
    /* The passthrough forwards to a populated inner slot. */
    test_update_layer_config_once(&OVSTORAGE_PASSTHROUGH_VTABLE,
                                  &backend,
                                  "retry",
                                  OvStoragePlugin_ErrorCode_NotFound);

    /* An older v19 inner vtable leaves the slot NULL. */
    legacy_vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    legacy_vtable.update_layer_config = NULL;
    legacy.state = NULL;
    legacy.vtable = &legacy_vtable;
    test_update_layer_config_once(&OVSTORAGE_PASSTHROUGH_VTABLE,
                                  &legacy,
                                  "retry",
                                  OvStoragePlugin_ErrorCode_Unsupported);

    /* The same legacy vtable imported as a root: the public entry point runs
     * it through the dispatcher's root proxy and still answers Unsupported. */
    {
        static int legacy_state;
        OvStorage_LayerHandle *root;
        OvStorage_ConfigValue *value;
        OvStorage_Error import_error = {0};
        TestStatusResult result;

        legacy.state = &legacy_state;
        root = NULL;
        assert(ovstorage_import_handle(legacy, &root, &import_error) ==
               OvStorage_Status_Ok);
        assert(root != NULL);
        value = ovstorage_config_value_create_int(1);
        assert(value != NULL);
        test_status_result_init(&result);
        ovstorage_update_layer_config(root,
                                      "retry",
                                      "max_attempts",
                                      value,
                                      NULL,
                                      test_status_complete,
                                      &result);
        test_status_result_wait(&result);
        assert(result.callback_count == 1);
        assert(result.status == OvStorage_Status_Unsupported);
        test_status_result_destroy(&result);
        ovstorage_config_value_destroy(value);
        ovstorage_layer_handle_destroy(root);
        ovstorage_error_clear(&import_error);
    }

    backend.vtable->drop(backend.state);
    ovstorage_registry_destroy(registry);
    return EXIT_SUCCESS;
}

typedef struct TestWriteSource {
    size_t index;
    int fail;
    int drop_count;
} TestWriteSource;

static OvStorage_WriteStreamStep test_write_source_next(
    void *opaque,
    OvStorage_Bytes *out_chunk,
    OvStorage_Status *out_status,
    const char **out_error_message)
{
    static const uint8_t first[] = "streamed ";
    static const uint8_t second[] = "write";
    TestWriteSource *source;

    source = (TestWriteSource *)opaque;
    memset(out_chunk, 0, sizeof(*out_chunk));
    if (source->fail != 0) {
        *out_status = source->fail == 1
                          ? OvStorage_Status_ObjectModified
                          : OvStorage_Status_NoRoute;
        *out_error_message =
            source->fail == 1 ? "stream source changed" : NULL;
        source->fail = 0;
        return OvStorage_WriteStreamStep_Error;
    }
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

static void test_write_source_drop(void *opaque)
{
    TestWriteSource *source;

    source = (TestWriteSource *)opaque;
    ++source->drop_count;
}

static void test_public_write_stream(OvStorage_LayerHandle *handle)
{
    TestWriteSource source;
    OvStorage_WriteStream stream;
    OvStorage_WriteOptions options;
    TestIoResult result;

    memset(&source, 0, sizeof(source));
    memset(&stream, 0, sizeof(stream));
    memset(&options, 0, sizeof(options));
    stream.state = &source;
    stream.next = test_write_source_next;
    stream.drop = test_write_source_drop;
    options.has_size_hint = true;
    options.size_hint = 14;
    test_io_result_init(&result);
    ovstorage_write_stream(handle,
                           "test://streamed-write",
                           &stream,
                           &options,
                           NULL,
                           test_info_complete,
                           &result);
    assert(stream.next == NULL);
    assert(stream.drop == NULL);
    test_io_result_wait(&result);
    assert(result.status == OvStorage_Status_Ok);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    assert(result.info != NULL);
    assert(result.info->has_size);
    assert(result.info->size == 14);
    assert(source.index == 2);
    assert(source.drop_count == 1);
    test_io_result_destroy(&result);
}

static void test_public_get_latest_version(
    OvStorage_LayerHandle *handle)
{
    OvStorage_ReadOptions options;
    TestIoResult result;

    memset(&options, 0, sizeof(options));
    options.has_range = true;
    options.range_start = 2;
    options.has_range_end = true;
    options.range_end_inclusive = 4;
    test_io_result_init(&result);
    ovstorage_get_latest_version(handle,
                                 "test://latest-version",
                                 &options,
                                 NULL,
                                 test_info_complete,
                                 &result);
    test_io_result_wait(&result);
    assert(result.status == OvStorage_Status_Ok);
    assert(!result.had_error);
    assert(result.callback_count == 1);
    assert(result.info != NULL);
    assert(result.info->has_size);
    assert(result.info->size == 777);
    test_io_result_destroy(&result);
}

static void test_public_write_stream_error(
    OvStorage_LayerHandle *handle,
    int fail_mode,
    OvStorage_Status expected_status,
    const char *expected_message)
{
    TestWriteSource source;
    OvStorage_WriteStream stream;
    TestIoResult result;

    memset(&source, 0, sizeof(source));
    source.fail = fail_mode;
    memset(&stream, 0, sizeof(stream));
    stream.state = &source;
    stream.next = test_write_source_next;
    stream.drop = test_write_source_drop;
    test_io_result_init(&result);
    ovstorage_write_stream(handle,
                           "test://streamed-write-error",
                           &stream,
                           NULL,
                           NULL,
                           test_info_complete,
                           &result);
    assert(stream.next == NULL);
    assert(stream.drop == NULL);
    test_io_result_wait(&result);
    assert(result.status == expected_status);
    assert(result.had_error);
    assert(strcmp(result.error_message, expected_message) == 0);
    assert(result.callback_count == 1);
    assert(result.info == NULL);
    assert(source.index == 0);
    assert(source.drop_count == 1);
    test_io_result_destroy(&result);
}

static OvStoragePlugin_Bytes test_owned_bytes(
    const uint8_t *data,
    size_t len)
{
    OvStoragePlugin_Bytes result;

    memset(&result, 0, sizeof(result));
    result.ptr = (uint8_t *)ovc_abi_alloc(len == 0 ? 1 : len);
    assert(result.ptr != NULL);
    if (len != 0) {
        memcpy(result.ptr, data, len);
    }
    result.len = len;
    return result;
}

static void unsupported_complete(
    OvStoragePlugin_FfiStatus status,
    void *result,
    OvStoragePlugin_Error *error,
    void *user_data)
{
    int *callbacks;

    callbacks = (int *)user_data;
    assert(status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(result == NULL);
    assert(error != NULL);
    assert(error->code == OvStoragePlugin_ErrorCode_Unsupported);
    ++*callbacks;
    ovstorage_plugin_error_free(error);
}

static void unsupported_write_request_once(int redirect)
{
    static const uint8_t body[] = "owned body";
    OvStoragePlugin_WriteRequest request;
    TestWriteSource source;
    int callbacks = 0;

    memset(&request, 0, sizeof(request));
    memset(&source, 0, sizeof(source));
    request.struct_size = sizeof(request);
    request.address = test_owned_str("test://unsupported-write");
    if (redirect) {
        request.body.tag = OvStoragePlugin_BodyTag_Bytes;
        request.body.bytes = test_owned_bytes(body, sizeof(body) - 1);
    } else {
        request.body.tag = OvStoragePlugin_BodyTag_Stream;
        request.body.stream.state = &source;
        request.body.stream.next_fn = NULL;
        request.body.stream.drop_fn = test_write_source_drop;
    }
    request.options.struct_size = sizeof(request.options);
    request.options.if_dest.tag =
        OvStoragePlugin_IfDestExistsTag_MatchEtag;
    request.options.if_dest.match_etag.etag =
        test_owned_str("etag-1");
    request.options.user_metadata.present = true;
    request.options.user_metadata.value.ptr =
        (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
            sizeof(*request.options.user_metadata.value.ptr));
    assert(request.options.user_metadata.value.ptr != NULL);
    request.options.user_metadata.value.len = 1;
    request.options.user_metadata.value.ptr[0].key =
        test_owned_str("owner");
    request.options.user_metadata.value.ptr[0].value =
        test_owned_str("test");
    request.options.message.present = true;
    request.options.message.value = test_owned_str("message");
    if (redirect) {
        OVSTORAGE_UNSUPPORTED_VTABLE.write_redirect(
            NULL, &request, NULL, unsupported_complete, &callbacks);
    } else {
        OVSTORAGE_UNSUPPORTED_VTABLE.write_stream(
            NULL, &request, NULL, unsupported_complete, &callbacks);
    }
    assert(callbacks == 1);
    assert(source.drop_count == (redirect ? 0 : 1));
}

static void unsupported_continue_write_once(void)
{
    static const uint8_t continuation[] = {1, 3, 5, 7};
    static const uint8_t body[] = "captured";
    OvStoragePlugin_ContinueWriteRequest request;
    OvStoragePlugin_WriteRedirectBatch *redirects;
    int callbacks = 0;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = test_owned_str("test://unsupported-continue");
    redirects = stub_redirect_batch(
        continuation, sizeof(continuation), 0);
    request.redirects = *redirects;
    ovc_abi_free(redirects);
    request.redirects.redirects.ptr[0].body_source.tag =
        OvStoragePlugin_RedirectBodySourceTag_Inline;
    request.redirects.redirects.ptr[0].body_source.inline_ =
        test_owned_bytes(body, sizeof(body) - 1);
    request.results.results.ptr =
        (OvStoragePlugin_RedirectResult *)ovc_abi_alloc(
            sizeof(*request.results.results.ptr));
    assert(request.results.results.ptr != NULL);
    request.results.results.len = 1;
    memset(request.results.results.ptr,
           0,
           sizeof(*request.results.results.ptr));
    request.results.results.ptr[0].status_code = 201;
    request.results.results.ptr[0].captured_headers.ptr =
        (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
            sizeof(*request.results.results.ptr[0]
                        .captured_headers.ptr));
    assert(request.results.results.ptr[0].captured_headers.ptr != NULL);
    request.results.results.ptr[0].captured_headers.len = 1;
    request.results.results.ptr[0].captured_headers.ptr[0].key =
        test_owned_str("etag");
    request.results.results.ptr[0].captured_headers.ptr[0].value =
        test_owned_str("\"abc\"");
    request.results.results.ptr[0].captured_body =
        test_owned_bytes(body, sizeof(body) - 1);
    OVSTORAGE_UNSUPPORTED_VTABLE.continue_write(
        NULL, &request, NULL, unsupported_complete, &callbacks);
    assert(callbacks == 1);
}

static void unsupported_latest_version_once(void)
{
    OvStoragePlugin_ReadRequest request;
    int callbacks = 0;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = test_owned_str("test://unsupported-latest");
    request.options.struct_size = sizeof(request.options);
    request.options.if_match.present = true;
    request.options.if_match.value = test_owned_str("etag-2");
    OVSTORAGE_UNSUPPORTED_VTABLE.get_latest_version(
        NULL, &request, NULL, unsupported_complete, &callbacks);
    assert(callbacks == 1);
}

static void unsupported_watch_directory_once(void)
{
    OvStoragePlugin_WatchDirectoryRequest request;
    int callbacks = 0;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.prefix = test_owned_str("test://unsupported-watch/");
    request.options.struct_size = sizeof(request.options);
    OVSTORAGE_UNSUPPORTED_VTABLE.watch_directory(
        NULL, &request, NULL, unsupported_complete, &callbacks);
    assert(callbacks == 1);
}

/* A declined open never takes ownership of the sink context. */
static void unsupported_push_event(void *context,
                                   OvStoragePlugin_BackendChangeEvent event)
{
    (void)context;
    (void)event;
    assert(!"a declined push open delivered an event");
}

static void unsupported_push_terminal(void *context,
                                      uint32_t step,
                                      OvStoragePlugin_Error *error)
{
    (void)context;
    (void)step;
    (void)error;
    assert(!"a declined push open delivered a terminal");
}

static void unsupported_watch_directory_push_once(void)
{
    const OvStoragePlugin_LayerVTableV1 *tables[] = {
        &OVSTORAGE_UNSUPPORTED_VTABLE, &OVSTORAGE_PASSTHROUGH_VTABLE
    };
    size_t index;
    for (index = 0; index < sizeof(tables) / sizeof(tables[0]); ++index) {
        OvStoragePlugin_LayerHandle inner = {NULL, &OVSTORAGE_UNSUPPORTED_VTABLE};
        OvStoragePlugin_LayerHandle owner = {&inner, tables[index]};
        OvStoragePlugin_WatchDirectoryRequest request = {0};
        OvStoragePlugin_ChangeSink sink = {0};
        int callbacks = 0;
        request.struct_size = sizeof(request);
        request.prefix = test_owned_str("test://unsupported-push/");
        request.options.struct_size = sizeof(request.options);
        sink.struct_size = sizeof(sink);
        sink.on_event = unsupported_push_event;
        sink.on_terminal = unsupported_push_terminal;
        tables[index]->watch_directory_push(
            &owner, &request, NULL, &sink, unsupported_complete, &callbacks);
        assert(callbacks == 1);
    }
}

static void unsupported_probe_once(void)
{
    OvStoragePlugin_LayerConnectionRequest request;
    int callbacks = 0;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.target = test_owned_str("test://unsupported-probe");
    request.connection.backend_kind = test_owned_str("stub-kind");
    request.connection.display_name.present = true;
    request.connection.display_name.value =
        test_owned_str("Unsupported Probe");
    OVSTORAGE_UNSUPPORTED_VTABLE.probe(
        NULL, &request, NULL, unsupported_complete, &callbacks);
    assert(callbacks == 1);
}

typedef struct TestTokenForward {
    const OvStoragePlugin_CurrentAccessTokenRequest *request;
    int calls;
} TestTokenForward;

static void test_token_forward(
    void *state,
    const OvStoragePlugin_CurrentAccessTokenRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    TestTokenForward *forward = (TestTokenForward *)state;

    assert(request == forward->request);
    ++forward->calls;
    OVSTORAGE_UNSUPPORTED_VTABLE.current_access_token(
        NULL, request, cancel, on_complete, user_data);
}

/* The unsupported default releases the owned key and declines; the
 * passthrough default hands the same request to the inner Layer. */
static void unsupported_current_access_token_once(void)
{
    OvStoragePlugin_CurrentAccessTokenRequest request;
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle inner = {0};
    TestTokenForward forward = {0};
    int passthrough;

    for (passthrough = 0; passthrough < 2; ++passthrough) {
        int callbacks = 0;

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.key.target = test_owned_str("test-backend");
        request.key.id = test_owned_str("connection");
        if (passthrough) {
            forward.request = &request;
            vtable.current_access_token = test_token_forward;
            inner.state = &forward;
            inner.vtable = &vtable;
            OVSTORAGE_PASSTHROUGH_VTABLE.current_access_token(
                &inner, &request, NULL, unsupported_complete, &callbacks);
            assert(forward.calls == 1);
        } else {
            OVSTORAGE_UNSUPPORTED_VTABLE.current_access_token(
                NULL, &request, NULL, unsupported_complete, &callbacks);
        }
        assert(callbacks == 1);
    }
    ovstorage_plugin_current_access_token_request_release(NULL);
}

typedef struct TestReplaceForward {
    const OvStoragePlugin_ReplaceConnectionRequest *request;
    const OvStoragePlugin_CancelTokenFFI *cancel;
    void *user_data;
    int calls;
} TestReplaceForward;

static void test_replace_forward(
    void *state,
    const OvStoragePlugin_ReplaceConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    TestReplaceForward *forward = (TestReplaceForward *)state;

    assert(request == forward->request);
    assert(cancel == forward->cancel);
    assert(on_complete == unsupported_complete);
    assert(user_data == forward->user_data);
    ++forward->calls;
    OVSTORAGE_UNSUPPORTED_VTABLE.replace_connection(
        NULL, request, cancel, on_complete, user_data);
}

static void test_replace_import_drop(void *state)
{
    int *drops = (int *)state;
    ++*drops;
}

static void unsupported_replace_once(void)
{
    static const uint8_t secret[] = "replacement-secret";
    OvStoragePlugin_ReplaceConnectionRequest request;
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle inner = {0};
    OvStoragePlugin_CancelTokenFFI cancel = {0};
    TestReplaceForward forward = {0};
    OvStorage_LayerHandle *imported = NULL;
    OvStorage_Error error = {0};
    int drops = 0;
    int passthrough;

    for (passthrough = 0; passthrough < 2; ++passthrough) {
        int callbacks = 0;
        OvStoragePlugin_SecretBundleEntry *credential;

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.key.target = test_owned_str("test-backend");
        request.key.id = test_owned_str("incumbent");
        request.connection.backend_kind = test_owned_str("stub-kind");
        request.connection.display_name.present = true;
        request.connection.display_name.value = test_owned_str("Successor");
        credential = (OvStoragePlugin_SecretBundleEntry *)ovc_abi_alloc(
            sizeof(*credential));
        assert(credential != NULL);
        memset(credential, 0, sizeof(*credential));
        credential->field = test_owned_str("token");
        credential->value.tag = OvStoragePlugin_SecretValueTag_Bytes;
        credential->value.bytes.bytes = test_owned_bytes(secret, sizeof(secret));
        request.connection.credentials.entries.ptr = credential;
        request.connection.credentials.entries.len = 1;
        if (passthrough) {
            forward.request = &request;
            forward.cancel = &cancel;
            forward.user_data = &callbacks;
            vtable.replace_connection = test_replace_forward;
            inner.state = &forward;
            inner.vtable = &vtable;
            OVSTORAGE_PASSTHROUGH_VTABLE.replace_connection(
                &inner, &request, &cancel, unsupported_complete, &callbacks);
            assert(forward.calls == 1);
        } else {
            OVSTORAGE_UNSUPPORTED_VTABLE.replace_connection(
                NULL, &request, &cancel, unsupported_complete, &callbacks);
        }
        assert(callbacks == 1);
    }

    ovstorage_plugin_replace_connection_request_release(NULL);
    memset(&request, 0, sizeof(request));
    request.struct_size = offsetof(OvStoragePlugin_ReplaceConnectionRequest, key);
    request.key.target.ptr = "absent key must not be freed";
    request.key.target.len = strlen(request.key.target.ptr);
    ovstorage_plugin_replace_connection_request_release(&request);

    /* A partial connection is outside the owned prefix, even if some of its
     * members fit. Only the complete key transfers ownership here. */
    request.struct_size = offsetof(OvStoragePlugin_ReplaceConnectionRequest,
                                   connection) + sizeof(request.connection) - 1;
    request.key.target = test_owned_str("test-backend");
    request.key.id = test_owned_str("incumbent");
    request.connection.backend_kind.ptr = "partial connection must not be freed";
    request.connection.backend_kind.len = strlen(request.connection.backend_kind.ptr);
    ovstorage_plugin_replace_connection_request_release(&request);

    vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    vtable.drop = test_replace_import_drop;
    vtable.replace_connection = NULL;
    inner.state = &drops;
    inner.vtable = &vtable;
    assert(ovstorage_import_handle(inner, &imported, &error) ==
           OvStorage_Status_IncompatibleType);
    assert(imported == NULL);
    assert(drops == 1);
    ovstorage_error_clear(&error);
}

static void unsupported_update_attributes_once(void)
{
    OvStoragePlugin_UpdateConnectionAttributesRequest request;
    int callbacks = 0;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.key.target = test_owned_str("test://unsupported-attrs");
    request.key.id = test_owned_str("connection");
    request.patch.display_name.present = true;
    request.patch.display_name.value = test_owned_str("Display");
    request.patch.access_mode.present = true;
    request.patch.access_mode.value = test_owned_str("read-write");
    request.patch.set_user_metadata.ptr =
        (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
            sizeof(*request.patch.set_user_metadata.ptr));
    assert(request.patch.set_user_metadata.ptr != NULL);
    request.patch.set_user_metadata.len = 1;
    request.patch.set_user_metadata.ptr[0].key =
        test_owned_str("owner");
    request.patch.set_user_metadata.ptr[0].value =
        test_owned_str("test");
    request.patch.remove_user_metadata.ptr =
        (OvStoragePlugin_Str *)ovc_abi_alloc(
            sizeof(*request.patch.remove_user_metadata.ptr));
    assert(request.patch.remove_user_metadata.ptr != NULL);
    request.patch.remove_user_metadata.len = 1;
    request.patch.remove_user_metadata.ptr[0] =
        test_owned_str("obsolete");
    OVSTORAGE_UNSUPPORTED_VTABLE.update_connection_attributes(
        NULL, &request, NULL, unsupported_complete, &callbacks);
    assert(callbacks == 1);
}

static uint32_t test_list_entry_stream_next(
    void *state,
    OvStoragePlugin_ObjectInfo *out_item,
    OvStoragePlugin_Error *out_error)
{
    (void)state;
    (void)out_item;
    (void)out_error;
    return OvStoragePlugin_StreamStep_Ended;
}

static void test_list_entry_stream_drop(void *state)
{
    unsigned *drop_count;

    drop_count = (unsigned *)state;
    ++*drop_count;
}

static void test_list_entry_stream_free_once(void)
{
    OvStoragePlugin_ListEntryStream *stream;
    unsigned drop_count = 0;

    stream = (OvStoragePlugin_ListEntryStream *)ovc_abi_alloc(
        sizeof(*stream));
    assert(stream != NULL);
    stream->state = &drop_count;
    stream->next_fn = test_list_entry_stream_next;
    stream->drop_fn = test_list_entry_stream_drop;

    ovstorage_plugin_list_entry_stream_free(stream);
    assert(drop_count == 1u);
    ovstorage_plugin_list_entry_stream_free(NULL);
    assert(drop_count == 1u);
}

int ovstorage_c_source_list_entry_stream_free_contract(void)
{
    test_list_entry_stream_free_once();
    return EXIT_SUCCESS;
}

static void test_unsupported_new_operations_release_requests(void)
{
    static void (*const cases[])(void) = {
        unsupported_continue_write_once,
        unsupported_latest_version_once,
        unsupported_watch_directory_once,
        unsupported_watch_directory_push_once,
        unsupported_probe_once,
        unsupported_replace_once,
        unsupported_update_attributes_once,
        unsupported_current_access_token_once,
    };
    size_t index;

    unsupported_write_request_once(0);
    unsupported_write_request_once(1);
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        cases[index]();
    }
}

typedef struct TestRedirectResult {
    ovc_completion_latch completed;
    OvStorage_Status status;
    OvStorage_WriteRedirectBatch *redirects;
    OvStorage_Info *info;
    int callback_count;
    int had_error;
} TestRedirectResult;

static void test_redirect_result_init(TestRedirectResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_completion_latch_init(&result->completed) == 0);
}

static void test_write_redirect_complete(
    OvStorage_Status status,
    OvStorage_WriteRedirectBatch *redirects,
    const OvStorage_Error *error,
    void *user_data)
{
    TestRedirectResult *result;

    result = (TestRedirectResult *)user_data;
    result->status = status;
    result->redirects = redirects;
    result->had_error = error != NULL;
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_continue_write_complete(
    OvStorage_Status status,
    OvStorage_Info *info,
    OvStorage_WriteRedirectBatch *redirects,
    const OvStorage_Error *error,
    void *user_data)
{
    TestRedirectResult *result;

    result = (TestRedirectResult *)user_data;
    result->status = status;
    result->info = info;
    result->redirects = redirects;
    result->had_error = error != NULL;
    ++result->callback_count;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_redirect_result_destroy(TestRedirectResult *result)
{
    ovstorage_info_destroy(result->info);
    ovstorage_write_redirect_batch_destroy(result->redirects);
    assert(ovc_completion_latch_destroy(&result->completed) == 0);
}

static void test_public_redirect_write(StubLayer *layer,
                                       OvStorage_LayerHandle *handle)
{
    static const uint8_t expected_continuation[] = {1, 3, 5, 7};
    static const uint8_t next_continuation[] = {2, 4, 6, 8};
    static const uint8_t response_body[] = "saved";
    uint8_t oversized_body[65];
    OvStorage_WriteOptions options;
    TestRedirectResult invalid;
    TestRedirectResult initial;
    TestRedirectResult continued;
    TestRedirectResult finished;
    OvStorage_Header response_header;
    OvStorage_RedirectResult response;
    OvStorage_RedirectResultBatch responses;
    const OvStorage_WriteRedirect *redirect;

    memset(&options, 0, sizeof(options));
    options.has_size_hint = true;
    options.size_hint = 5;
    options.checkpoint_message = "redirect checkpoint";

    layer->redirect_overflow = 1;
    test_redirect_result_init(&invalid);
    ovstorage_write_redirect(handle,
                             "test://redirect-overflow",
                             &options,
                             NULL,
                             test_write_redirect_complete,
                             &invalid);
    assert(ovc_completion_latch_wait(&invalid.completed) == 0);
    assert(invalid.status == OvStorage_Status_Internal);
    assert(invalid.had_error);
    assert(invalid.callback_count == 1);
    assert(invalid.redirects == NULL);
    test_redirect_result_destroy(&invalid);
    layer->redirect_overflow = 0;

    test_redirect_result_init(&initial);
    ovstorage_write_redirect(handle,
                             "test://redirect-write",
                             &options,
                             NULL,
                             test_write_redirect_complete,
                             &initial);
    assert(ovc_completion_latch_wait(&initial.completed) == 0);
    assert(initial.status == OvStorage_Status_Ok);
    assert(!initial.had_error);
    assert(initial.callback_count == 1);
    assert(initial.redirects != NULL);
    assert(initial.redirects->continuation_len ==
           sizeof(expected_continuation));
    assert(memcmp(initial.redirects->continuation,
                  expected_continuation,
                  sizeof(expected_continuation)) == 0);
    assert(initial.redirects->redirects_len == 1);
    redirect = &initial.redirects->redirects[0];
    assert(strcmp(redirect->method, "PUT") == 0);
    assert(strcmp(redirect->url,
                  "https://upload.example/object") == 0);
    assert(redirect->headers_len == 1);
    assert(strcmp(redirect->headers[0].name, "content-type") == 0);
    assert(strcmp(redirect->headers[0].value,
                  "application/octet-stream") == 0);
    assert(redirect->body_source_kind ==
           OvStorage_RedirectBodySourceKind_UserBytes);
    assert(redirect->body_offset == 0);
    assert(redirect->body_len == 5);
    assert(redirect->capture_headers_len == 1);
    assert(strcmp(redirect->capture_headers[0], "etag") == 0);
    assert(redirect->capture_body_max_bytes == 64);
    assert(redirect->expires_at_unix_nanos ==
           UINT64_C(1700000000000000000));
    assert(strcmp(redirect->scope_physical_url_prefix,
                  "https://upload.example/") == 0);
    assert(redirect->scope_operations.write);
    assert(redirect->scope_expires_at_unix_nanos ==
           UINT64_C(1700000001000000000));
    assert(redirect->scope_credential ==
           OvStorage_RedirectCredential_Connection);
    assert(strcmp(redirect->audit_id, "audit-394") == 0);
    assert(redirect->policy_epoch == 9);

    response_header.name = "etag";
    response_header.value = "\"abc\"";
    memset(&response, 0, sizeof(response));
    response.status_code = 201;
    response.captured_headers = &response_header;
    response.captured_headers_len = 1;
    responses.results = &response;
    responses.results_len = 1;

    memset(oversized_body, 0x5a, sizeof(oversized_body));
    response.captured_body = oversized_body;
    response.captured_body_len = sizeof(oversized_body);
    test_redirect_result_init(&invalid);
    ovstorage_continue_write(handle,
                             "test://redirect-write",
                             initial.redirects,
                             &responses,
                             NULL,
                             test_continue_write_complete,
                             &invalid);
    assert(ovc_completion_latch_wait(&invalid.completed) == 0);
    assert(invalid.status == OvStorage_Status_InvalidArgument);
    assert(invalid.had_error);
    assert(invalid.callback_count == 1);
    assert(invalid.info == NULL);
    assert(invalid.redirects == NULL);
    test_redirect_result_destroy(&invalid);

    response.captured_body = response_body;
    response.captured_body_len = sizeof(response_body) - 1;
    test_redirect_result_init(&continued);
    ovstorage_continue_write(handle,
                             "test://redirect-write",
                             initial.redirects,
                             &responses,
                             NULL,
                             test_continue_write_complete,
                             &continued);
    ovstorage_write_redirect_batch_destroy(initial.redirects);
    initial.redirects = NULL;
    assert(ovc_completion_latch_wait(&continued.completed) == 0);
    assert(continued.status == OvStorage_Status_Ok);
    assert(!continued.had_error);
    assert(continued.callback_count == 1);
    assert(continued.info == NULL);
    assert(continued.redirects != NULL);
    assert(continued.redirects->continuation_len ==
           sizeof(next_continuation));
    assert(memcmp(continued.redirects->continuation,
                  next_continuation,
                  sizeof(next_continuation)) == 0);
    assert(continued.redirects->redirects_len == 1);

    test_redirect_result_init(&finished);
    ovstorage_continue_write(handle,
                             "test://redirect-write",
                             continued.redirects,
                             &responses,
                             NULL,
                             test_continue_write_complete,
                             &finished);
    ovstorage_write_redirect_batch_destroy(continued.redirects);
    continued.redirects = NULL;
    assert(ovc_completion_latch_wait(&finished.completed) == 0);
    assert(finished.status == OvStorage_Status_Ok);
    assert(!finished.had_error);
    assert(finished.callback_count == 1);
    assert(finished.info != NULL);
    assert(finished.redirects == NULL);
    assert(finished.info->has_size);
    assert(finished.info->size == 5);
    test_redirect_result_destroy(&finished);
    test_redirect_result_destroy(&continued);
    test_redirect_result_destroy(&initial);
}

/* Exercise the fixture directly through the plugin ABI, independently of the
 * public connection-watch dispatcher. The stream-concurrency entry runs it. */
static void test_stub_connections_complete(int32_t status,
                                            void *result,
                                            OvStoragePlugin_Error *error,
                                            void *user_data)
{
    OvStoragePlugin_ListConnectionsResult **out =
        (OvStoragePlugin_ListConnectionsResult **)user_data;

    assert(status == OvStoragePlugin_FFI_STATUS_OK && error == NULL);
    assert(*out == NULL && result != NULL);
    *out = (OvStoragePlugin_ListConnectionsResult *)result;
}

static OvStoragePlugin_ListConnectionsResult *test_stub_connections_list(
    StubLayer *layer, const OvStoragePlugin_CancelTokenFFI *cancel)
{
    OvStoragePlugin_LayerHandle root = stub_layer_root(layer);
    OvStoragePlugin_ListConnectionsRequest request;
    OvStoragePlugin_ListConnectionsResult *result = NULL;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    root.vtable->list_connections(root.state, &request, cancel,
                                  test_stub_connections_complete, &result);
    assert(result != NULL);
    return result;
}

typedef struct TestStubConnectionPull {
    OvStoragePlugin_ConnectionChangeStream *stream;
    OvStoragePlugin_ConnectionChange item;
    OvStoragePlugin_Error error;
    uint32_t step;
} TestStubConnectionPull;

static void test_stub_connections_pull(void *opaque)
{
    TestStubConnectionPull *pull = (TestStubConnectionPull *)opaque;

    pull->step = pull->stream->next_fn(pull->stream->state,
                                      &pull->item, &pull->error);
}

static void test_stub_connections_wait_pull(StubConnectionStream *stream,
                                            int count)
{
    assert(ovc_mutex_lock(&stream->mutex) == 0);
    while (stream->next_count < count) {
        assert(ovc_cond_wait(&stream->changed, &stream->mutex) == 0);
    }
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
}

static void test_stub_slot_complete(int32_t status, void *result,
                                    OvStoragePlugin_Error *error, void *opaque)
{
    void **out = (void **)opaque;

    assert(status == OvStoragePlugin_FFI_STATUS_OK && error == NULL);
    assert(*out == NULL && result != NULL);
    *out = result;
}

static void test_stub_connection_auth_row(
    const OvStoragePlugin_Connection *row, const char *id, const char *target,
    uint32_t tag,
    uint32_t reason, int64_t expires_at)
{
    assert(stub_str_eq(row->id.id, id));
    assert(row->owning_target.present);
    assert(stub_str_eq(row->owning_target.value, target));
    assert(row->auth_state.tag == tag);
    if (tag == OvStoragePlugin_ConnectionAuthStateTag_Authenticated) {
        assert(row->auth_state.authenticated.expires_at_unix_ms.present ==
               (expires_at >= 0));
        if (expires_at >= 0) {
            assert(row->auth_state.authenticated.expires_at_unix_ms.value ==
                   expires_at);
        }
    } else {
        assert(row->auth_state.awaiting_auth.reason.tag == reason);
    }
}

static void test_stub_connection_auth_slots(void)
{
    StubLayer layer;
    OvStoragePlugin_LayerHandle root;
    OvStoragePlugin_ListConnectionsResult *listing;
    OvStoragePlugin_AuthenticateRequest auth_request;
    OvStoragePlugin_AuthEventStream *auth_stream;
    OvStoragePlugin_AuthEvent event;
    OvStoragePlugin_Error error;
    OvStoragePlugin_CancelTokenFFI cancel;
    ovc_stream_cancel_scope *scope = ovc_stream_cancel_scope_create(NULL);
    TestStubConnectionPull pull;
    void *result = NULL;
    int variant;

    assert(scope != NULL);
    cancel = ovc_stream_cancel_scope_mint_producer(scope);
    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    layer.yield_credentials_success = 1;
    layer.row_count = 1;
    strcpy(layer.rows[0].id, "auth-row");
    strcpy(layer.rows[0].target, "auth-target");
    strcpy(layer.rows[0].display_name, "Retained auth row");
    layer.rows[0].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth;
    layer.rows[0].reason = OvStoragePlugin_AuthReasonTag_NeverAuthenticated;
    root = stub_layer_root(&layer);
    listing = test_stub_connections_list(&layer, &cancel);
    memset(&pull, 0, sizeof(pull));
    pull.stream = listing->updates;
    memset(&auth_request, 0, sizeof(auth_request));
    auth_request.struct_size = sizeof(auth_request);
    auth_request.key.id = test_owned_str("auth-row");
    auth_request.key.target = test_owned_str("auth-target");
    root.vtable->authenticate_connection(root.state, &auth_request, &cancel,
                                         test_stub_slot_complete, &result);
    auth_stream = (OvStoragePlugin_AuthEventStream *)result;
    assert(auth_stream->next_fn(auth_stream->state, &event, &error) ==
           OvStoragePlugin_StreamStep_Yielded);
    assert(event.tag == OvStoragePlugin_AuthEventTag_Succeeded);
    ovstorage_plugin_auth_event_free(&event);
    assert(!layer.last_pull->yield_credentials_success);
    assert(layer.connection_stream->tail == 0);
    assert(auth_stream->next_fn(auth_stream->state, &event, &error) ==
           OvStoragePlugin_StreamStep_Ended);
    assert(layer.connection_stream->tail == 1);
    test_stub_connections_pull(&pull);
    assert(pull.step == OvStoragePlugin_StreamStep_Yielded);
    assert(pull.item.tag == OvStoragePlugin_ConnectionChangeTag_Updated);
    test_stub_connection_auth_row(
        &pull.item.connection.value, "auth-row", "auth-target",
        OvStoragePlugin_ConnectionAuthStateTag_Authenticated,
        OvStoragePlugin_AuthReasonTag_NeverAuthenticated,
        stub_credentials_oauth_expires_at_unix_ms);
    assert(stub_str_eq(pull.item.connection.value.display_name,
                       "Retained auth row"));
    ovstorage_plugin_connection_change_free(&pull.item);
    /* Further auth pulls cannot duplicate the transition. */
    assert(auth_stream->next_fn(auth_stream->state, &event, &error) ==
           OvStoragePlugin_StreamStep_Ended);
    assert(layer.connection_stream->tail == layer.connection_stream->head);
    ovstorage_plugin_auth_event_stream_free(auth_stream);
    blocking_pull_destroy(layer.last_pull);
    layer.last_pull = NULL;

    /* Explicit OAuth expiry, absent expiry, and an empty bundle. */
    for (variant = 0; variant < 3; ++variant) {
        OvStoragePlugin_UpdateConnectionCredentialsRequest request;
        int64_t expected_expiry = variant == 0 ? INT64_C(1800000000456)
            : stub_credentials_oauth_expires_at_unix_ms;
        size_t queued = layer.connection_stream->tail;

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.key.id = test_owned_str("auth-row");
        request.key.target = test_owned_str("auth-target");
        if (variant != 2) {
            request.credentials.entries = stub_credentials_entries();
            request.credentials.entries.ptr[2].value.oauth_token
                .expires_at_unix_ms.present = variant == 0;
            request.credentials.entries.ptr[2].value.oauth_token
                .expires_at_unix_ms.value = expected_expiry;
        }
        result = NULL;
        root.vtable->update_connection_credentials(
            root.state, &request, &cancel, test_stub_slot_complete, &result);
        ovstorage_plugin_connection_free((OvStoragePlugin_Connection *)result);
        ovc_abi_free(result);
        assert(layer.connection_stream->tail == queued + 1);
        test_stub_connections_pull(&pull);
        assert(pull.step == OvStoragePlugin_StreamStep_Yielded);
        assert(pull.item.tag == OvStoragePlugin_ConnectionChangeTag_Updated);
        test_stub_connection_auth_row(
            &pull.item.connection.value, "auth-row", "auth-target",
            OvStoragePlugin_ConnectionAuthStateTag_Authenticated,
            OvStoragePlugin_AuthReasonTag_NeverAuthenticated, expected_expiry);
        ovstorage_plugin_connection_change_free(&pull.item);
        stub_secret_bundle_free(&layer.captured_update_credentials);
        layer.captured_update_credentials_present = 0;
    }
    ovstorage_c_source_stub_revoke_connection(&layer, "auth-row");
    assert(layer.connection_stream->tail == layer.connection_stream->head + 1);
    test_stub_connections_pull(&pull);
    assert(pull.step == OvStoragePlugin_StreamStep_Yielded);
    assert(pull.item.tag == OvStoragePlugin_ConnectionChangeTag_Updated);
    test_stub_connection_auth_row(
        &pull.item.connection.value, "auth-row", "auth-target",
        OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth,
        OvStoragePlugin_AuthReasonTag_RefreshTokenRevoked, -1);
    ovstorage_plugin_connection_change_free(&pull.item);
    assert(layer.row_count == 1);
    assert(layer.connection_stream->tail == layer.connection_stream->head);
    ovstorage_plugin_list_connections_result_free(listing);
    /* Slots remain usable when the observer has closed. */
    ovstorage_c_source_stub_revoke_connection(&layer, "auth-row");
    cancel.drop(cancel.state);
    ovc_stream_cancel_scope_destroy(scope);
    stub_layer_destroy(&layer);
}

static void test_stub_connection_scripts(void)
{
    static const int scripts[] = {0, 0, 1, 0};
    StubLayer layer;
    OvStoragePlugin_LayerHandle root;
    OvStoragePlugin_CancelTokenFFI cancel;
    ovc_stream_cancel_scope *scope = ovc_stream_cancel_scope_create(NULL);
    size_t index;

    assert(scope != NULL);
    cancel = ovc_stream_cancel_scope_mint_producer(scope);
    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    root = stub_layer_root(&layer);
    for (index = 0; index < sizeof(scripts) / sizeof(scripts[0]); ++index) {
        OvStoragePlugin_ListConnectionsResult *listing = NULL;
        OvStoragePlugin_ListConnectionsRequest request;
        TestStubConnectionPull pull;
        int frame;

        /* Leave the repeated listing unarmed to check automatic re-arming. */
        if (index != 1) {
            layer.connection_script = scripts[index];
        }
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        root.vtable->list_connections(root.state, &request, &cancel,
                                      test_stub_connections_complete, &listing);
        assert(listing != NULL);
        assert(listing->snapshot.updates && listing->updates != NULL);
        assert(listing->snapshot.connections.len == 2);
        test_stub_connection_auth_row(
            &listing->snapshot.connections.ptr[0], "alpha", "a",
            OvStoragePlugin_ConnectionAuthStateTag_Authenticated,
            OvStoragePlugin_AuthReasonTag_NeverAuthenticated, -1);
        test_stub_connection_auth_row(
            &listing->snapshot.connections.ptr[1], "beta", "b",
            OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth,
            OvStoragePlugin_AuthReasonTag_NeverAuthenticated, -1);
        memset(&pull, 0, sizeof(pull));
        pull.stream = listing->updates;
        for (frame = 0; scripts[index] == 0 && frame < 4; ++frame) {
            test_stub_connections_pull(&pull);
            assert(pull.step == OvStoragePlugin_StreamStep_Yielded);
            if (frame == 3) {
                assert(pull.item.tag == OvStoragePlugin_ConnectionChangeTag_Removed);
                assert(pull.item.removed_id.present);
                assert(stub_str_eq(pull.item.removed_id.value.id, "beta"));
                assert(!pull.item.connection.present);
            } else {
                uint32_t expected_tag = frame == 0
                    ? OvStoragePlugin_ConnectionChangeTag_Added
                    : OvStoragePlugin_ConnectionChangeTag_Updated;

                assert(pull.item.tag == expected_tag);
                assert(pull.item.connection.present);
                test_stub_connection_auth_row(
                    &pull.item.connection.value, "gamma", "a", frame == 1
                        ? OvStoragePlugin_ConnectionAuthStateTag_Authenticated
                        : OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth,
                    frame == 2 ? OvStoragePlugin_AuthReasonTag_RefreshTokenRevoked
                               : OvStoragePlugin_AuthReasonTag_NeverAuthenticated,
                    frame == 1 ? INT64_C(1700000000123) : -1);
            }
            ovstorage_plugin_connection_change_free(&pull.item);
        }
        test_stub_connections_pull(&pull);
        assert(pull.step == OvStoragePlugin_StreamStep_Ended);
        ovstorage_plugin_list_connections_result_free(listing);
    }
    cancel.drop(cancel.state);
    ovc_stream_cancel_scope_destroy(scope);
    stub_layer_destroy(&layer);
}

static void test_stub_connections(void)
{
    StubLayer layer;
    StubConnectionFrame frame;
    StubConnectionStream *first;
    OvStoragePlugin_ListConnectionsResult *listing;
    OvStoragePlugin_ListConnectionsResult *fresh;
    OvStoragePlugin_CancelTokenFFI cancel;
    ovc_stream_cancel_scope *scope;
    TestStubConnectionPull pull;
    ovc_thread thread;
    int index;

    stub_layer_init(&layer, 0);
    assert(stub_layer_root(&layer).vtable->list_connections ==
           OVSTORAGE_UNSUPPORTED_VTABLE.list_connections);
    layer.connections_mode = 2;
    listing = test_stub_connections_list(&layer, NULL);
    assert(!listing->snapshot.updates && listing->updates == NULL);
    assert(listing->snapshot.connections.len == 0);
    assert(listing->snapshot.connections.ptr != NULL);
    ovstorage_plugin_list_connections_result_free(listing);

    memset(&frame, 0, sizeof(frame));
    strcpy(frame.id, "shared-id");
    strcpy(frame.target, "left");
    strcpy(frame.display_name, "Left connection");
    frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
    frame.expires_at_unix_ms = INT64_C(1700000000123);
    layer.rows[0] = frame;
    layer.row_count = 1;
    layer.connections_mode = 1;
    scope = ovc_stream_cancel_scope_create(NULL);
    assert(scope != NULL);
    cancel = ovc_stream_cancel_scope_mint_producer(scope);
    listing = test_stub_connections_list(&layer, &cancel);
    assert(listing->snapshot.updates && listing->updates != NULL);
    assert(listing->snapshot.connections.len == 1);
    assert(stub_str_eq(listing->snapshot.connections.ptr[0].display_name,
                       "Left connection"));
    assert(listing->snapshot.connections.ptr[0].owning_target.present);
    assert(stub_str_eq(listing->snapshot.connections.ptr[0].owning_target.value,
                       "left"));
    assert(listing->snapshot.connections.ptr[0].auth_state.authenticated
               .expires_at_unix_ms.present);
    assert(listing->snapshot.connections.ptr[0].auth_state.authenticated
               .expires_at_unix_ms.value == frame.expires_at_unix_ms);
    first = layer.connection_stream;
    memset(&pull, 0, sizeof(pull));
    pull.stream = listing->updates;
    assert(ovc_thread_create(&thread, test_stub_connections_pull, &pull) == 0);
    test_stub_connections_wait_pull(first, 1);
    strcpy(frame.target, "right");
    frame.display_name[0] = '\0';
    frame.expires_at_unix_ms = -1;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    assert(ovc_thread_join(&thread) == 0);
    assert(pull.step == OvStoragePlugin_StreamStep_Yielded);
    assert(pull.item.tag == OvStoragePlugin_ConnectionChangeTag_Added);
    assert(pull.item.connection.present);
    assert(!pull.item.connection.value.auth_state.authenticated
                .expires_at_unix_ms.present);
    assert(stub_str_eq(pull.item.connection.value.display_name, "shared-id"));
    assert(layer.row_count == 2);
    ovstorage_plugin_connection_change_free(&pull.item);

    /* Repeated pulls also cross the bounded queue's wraparound. */
    frame.kind = 1;
    frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth;
    frame.reason = OvStoragePlugin_AuthReasonTag_RefreshTokenRevoked;
    for (index = 0; index < 70; ++index) {
        ovstorage_c_source_stub_connections_push(&layer, frame);
        test_stub_connections_pull(&pull);
        assert(pull.step == OvStoragePlugin_StreamStep_Yielded);
        assert(pull.item.tag == OvStoragePlugin_ConnectionChangeTag_Updated);
        assert(pull.item.connection.value.auth_state.tag == frame.auth_tag);
        assert(pull.item.connection.value.auth_state.awaiting_auth.reason.tag ==
               frame.reason);
        ovstorage_plugin_connection_change_free(&pull.item);
    }
    frame.kind = 2;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_stub_connections_pull(&pull);
    assert(pull.step == OvStoragePlugin_StreamStep_Yielded);
    assert(pull.item.tag == OvStoragePlugin_ConnectionChangeTag_Removed);
    assert(pull.item.removed_id.present && !pull.item.connection.present);
    assert(stub_str_eq(pull.item.removed_id.value.id, "shared-id"));
    assert(layer.row_count == 1 && strcmp(layer.rows[0].target, "left") == 0);
    ovstorage_plugin_connection_change_free(&pull.item);
    frame.kind = 4;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_stub_connections_pull(&pull);
    assert(pull.step == OvStoragePlugin_StreamStep_TransientError);
    assert(pull.error.code == OvStoragePlugin_ErrorCode_ResourceExhausted);
    assert(pull.error.message_len == 8);
    assert(memcmp(pull.error.message_ptr, "stub lag", 8) == 0);
    ovc_abi_free(pull.error.message_ptr);
    memset(&pull.error, 0, sizeof(pull.error));
    frame.kind = 3;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_stub_connections_pull(&pull);
    assert(pull.step == OvStoragePlugin_StreamStep_Yielded);
    assert(pull.item.tag == OvStoragePlugin_ConnectionChangeTag_Snapshot);
    assert(pull.item.connections.len == 1);
    assert(stub_str_eq(pull.item.connections.ptr[0].owning_target.value, "left"));
    ovstorage_plugin_connection_change_free(&pull.item);

    fresh = test_stub_connections_list(&layer, &cancel);
    cancel.drop(cancel.state);
    assert(fresh != listing && fresh->updates != listing->updates);
    assert(fresh->snapshot.connections.ptr != listing->snapshot.connections.ptr);
    assert(fresh->snapshot.connections.len == 1);
    assert(layer.connection_stream != first);
    ovstorage_plugin_list_connections_result_free(listing);
    assert(first->drop_count == 1);
    assert(layer.connection_stream == fresh->updates->state);
    pull.stream = fresh->updates;
    assert(ovc_thread_create(&thread, test_stub_connections_pull, &pull) == 0);
    test_stub_connections_wait_pull(layer.connection_stream, 1);
    ovc_stream_cancel_scope_cancel(scope);
    assert(ovc_thread_join(&thread) == 0);
    assert(pull.step == OvStoragePlugin_StreamStep_Ended);
    ovstorage_plugin_list_connections_result_free(fresh);
    assert(layer.connection_stream == NULL);
    ovc_stream_cancel_scope_destroy(scope);

    /* A new open has its own token and End stays terminal on repeated pulls. */
    scope = ovc_stream_cancel_scope_create(NULL);
    assert(scope != NULL);
    cancel = ovc_stream_cancel_scope_mint_producer(scope);
    listing = test_stub_connections_list(&layer, &cancel);
    cancel.drop(cancel.state);
    pull.stream = listing->updates;
    frame.kind = 5;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_stub_connections_pull(&pull);
    assert(pull.step == OvStoragePlugin_StreamStep_Ended);
    test_stub_connections_pull(&pull);
    assert(pull.step == OvStoragePlugin_StreamStep_Ended);
    ovstorage_plugin_list_connections_result_free(listing);
    ovc_stream_cancel_scope_destroy(scope);
    assert(layer.list_connections_calls == 4);
    stub_layer_destroy(&layer);
}

/* Shared recorder for connection-watch contracts. Payloads are consumed in the
 * callback; only copied values cross the synchronization boundary. */
typedef struct TestConnWatchResult {
    ovc_mutex mutex;
    ovc_cond changed;
    ovc_completion_latch terminal;
    int change_count;
    int snapshot_count;
    int terminal_count;
    OvStorage_Status terminal_status;
    int change_after_terminal;
    struct {
        int kind;
        char id[64];
        char target[64];
        OvStorage_ConnectionAuthStateKind auth_kind;
        OvStorage_AuthReason reason;
        int has_expires;
        uint64_t expires;
    } events[128];
    size_t event_len;
    ovc_completion_latch *block_in_callback;
    OvStorage_CancelToken *cancel_in_snapshot;
    OvStorage_CancelToken *cancel_in_removed;
} TestConnWatchResult;

static void test_conn_watch_init(TestConnWatchResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_mutex_init(&result->mutex) == 0);
    assert(ovc_cond_init(&result->changed) == 0);
    assert(ovc_completion_latch_init(&result->terminal) == 0);
}

/* Caller holds result->mutex. An empty recorded target denotes NULL. */
static void test_conn_watch_record(TestConnWatchResult *result, int kind,
                                   const OvStorage_Connection *connection,
                                   const char *id, const char *target)
{
    size_t index = result->event_len++;

    assert(index < sizeof(result->events) / sizeof(result->events[0]));
    result->events[index].kind = kind;
    assert(id != NULL && strlen(id) < sizeof(result->events[index].id));
    strcpy(result->events[index].id, id);
    if (target != NULL) {
        assert(target[0] != '\0');
        assert(strlen(target) < sizeof(result->events[index].target));
        strcpy(result->events[index].target, target);
    }
    if (connection != NULL) {
        result->events[index].auth_kind = connection->auth_state_kind;
        result->events[index].reason = connection->awaiting_auth_reason;
        result->events[index].has_expires = connection->has_authenticated_expires_at;
        result->events[index].expires = connection->authenticated_expires_at_unix_nanos;
    }
}

static void test_conn_watch_on_terminal(
    OvStorage_Status status, const OvStorage_Error *error, void *opaque);

static void test_conn_watch_on_change(
    const OvStorage_ConnectionChangeEvent *event,
    const OvStorage_Error *error, bool done, void *opaque)
{
    TestConnWatchResult *result = (TestConnWatchResult *)opaque;
    ovc_completion_latch *block;
    OvStorage_CancelToken *cancel;
    size_t index;

    if (done) {
        assert(event == NULL);
        test_conn_watch_on_terminal(
            error == NULL ? OvStorage_Status_Ok : error->code, error, opaque);
        return;
    }
    assert(event != NULL && error == NULL);

    assert(ovc_mutex_lock(&result->mutex) == 0);
    if (result->terminal_count != 0) {
        ++result->change_after_terminal;
    }
    assert(result->terminal_count == 0);
    if (result->change_count == 0) {
        assert(event->kind == OvStorage_ConnectionChangeKind_Snapshot);
    }
    ++result->change_count;
    if (event->kind == OvStorage_ConnectionChangeKind_Snapshot) {
        assert(event->snapshot != NULL && event->connection == NULL);
        ++result->snapshot_count;
        for (index = 0; index < event->snapshot->len; ++index) {
            const OvStorage_Connection *row = &event->snapshot->items[index];
            test_conn_watch_record(result, event->kind, row, row->id,
                                   row->owning_target);
        }
        ovstorage_connection_list_destroy(event->snapshot);
    } else if (event->kind == OvStorage_ConnectionChangeKind_Removed) {
        assert(event->snapshot == NULL && event->connection == NULL);
        test_conn_watch_record(result, event->kind, NULL, event->removed_id,
                               event->removed_owning_target);
    } else {
        assert(event->kind == OvStorage_ConnectionChangeKind_Added ||
               event->kind == OvStorage_ConnectionChangeKind_Updated);
        assert(event->snapshot == NULL && event->connection != NULL);
        test_conn_watch_record(result, event->kind, event->connection,
                               event->connection->id,
                               event->connection->owning_target);
    }
    ovstorage_connection_destroy(event->connection);
    block = result->block_in_callback;
    cancel = event->kind == OvStorage_ConnectionChangeKind_Snapshot
                 ? result->cancel_in_snapshot :
             event->kind == OvStorage_ConnectionChangeKind_Removed
                 ? result->cancel_in_removed : NULL;
    assert(ovc_cond_broadcast(&result->changed) == 0);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
    if (cancel != NULL) {
        ovstorage_cancel_token_cancel(cancel);
    }
    if (block != NULL) {
        assert(ovc_completion_latch_wait(block) == 0);
    }
}

static void test_conn_watch_on_terminal(
    OvStorage_Status status, const OvStorage_Error *error, void *opaque)
{
    TestConnWatchResult *result = (TestConnWatchResult *)opaque;

    assert(ovc_mutex_lock(&result->mutex) == 0);
    assert(result->terminal_count == 0);
    if (error != NULL) {
        assert(error->code == status);
    }
    ++result->terminal_count;
    result->terminal_status = status;
    assert(ovc_cond_broadcast(&result->changed) == 0);
    assert(ovc_completion_latch_complete(&result->terminal) == 0);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

/* Returns with the mutex held so all observations remain synchronized. */
static void test_conn_watch_wait(TestConnWatchResult *result, int changes)
{
    assert(ovc_mutex_lock(&result->mutex) == 0);
    while (result->change_count < changes) {
        assert(result->terminal_count == 0);
        assert(ovc_cond_wait(&result->changed, &result->mutex) == 0);
    }
    assert(result->change_count == changes);
}

static void test_conn_watch_destroy(TestConnWatchResult *result)
{
    assert(ovc_completion_latch_destroy(&result->terminal) == 0);
    assert(ovc_cond_destroy(&result->changed) == 0);
    assert(ovc_mutex_destroy(&result->mutex) == 0);
}

typedef struct TestConnectionBlockedTerminal {
    TestConnWatchResult watch;
    ovc_completion_latch entered;
    ovc_completion_latch release;
    int check_cancelling_thread;
#if defined(_WIN32)
    DWORD cancelling_thread;
#else
    pthread_t cancelling_thread;
#endif
} TestConnectionBlockedTerminal;

static void test_connection_blocked_terminal_init(
    TestConnectionBlockedTerminal *result)
{
    memset(result, 0, sizeof(*result));
    test_conn_watch_init(&result->watch);
    assert(ovc_completion_latch_init(&result->entered) == 0);
    assert(ovc_completion_latch_init(&result->release) == 0);
}

static void test_connection_blocked_terminal(
    const OvStorage_ConnectionChangeEvent *event,
    const OvStorage_Error *error, bool done, void *opaque)
{
    TestConnectionBlockedTerminal *result =
        (TestConnectionBlockedTerminal *)opaque;

    assert(done && event == NULL && error != NULL);
    assert(ovstorage_is_runtime_thread());
    if (result->check_cancelling_thread) {
#if defined(_WIN32)
        assert(GetCurrentThreadId() != result->cancelling_thread);
#else
        assert(!pthread_equal(pthread_self(), result->cancelling_thread));
#endif
    }
    test_conn_watch_on_change(event, error, done, &result->watch);
    assert(ovc_completion_latch_complete(&result->entered) == 0);
    assert(ovc_completion_latch_wait(&result->release) == 0);
}

static void test_connection_blocked_terminal_destroy(
    TestConnectionBlockedTerminal *result)
{
    test_conn_watch_destroy(&result->watch);
    assert(ovc_completion_latch_destroy(&result->entered) == 0);
    assert(ovc_completion_latch_destroy(&result->release) == 0);
}

typedef struct TestConnectionPendingLayer {
    StubLayer stub;
    OvStorage_LayerHandle *handle;
    BlockingPullState *pull;
    OvStoragePlugin_OnComplete complete;
    void *complete_data;
    ovc_completion_latch started;
    ovc_completion_latch destroyed;
    ovc_thread listing_thread;
    OvStoragePlugin_CancelTokenFFI inline_cancel;
    uint64_t inline_subscription;
    int complete_inline;
    OvStoragePlugin_ErrorCode completion_code;
    OvStorage_CancelToken *cancel_on_completion;
    int producer_canceled;
} TestConnectionPendingLayer;

static void test_connection_pending_complete(TestConnectionPendingLayer *layer)
{
    OvStoragePlugin_Error *error;

    assert(layer->producer_canceled);
    if (layer->cancel_on_completion != NULL) {
        /* Teardown has already canceled the producer. An explicit caller
         * cancellation before completion must still report Cancelled, even
         * after the caller releases its public token wrapper. */
        ovstorage_cancel_token_cancel(layer->cancel_on_completion);
        ovstorage_cancel_token_destroy(layer->cancel_on_completion);
        layer->cancel_on_completion = NULL;
    }
    error = (OvStoragePlugin_Error *)ovc_abi_alloc(sizeof(*error));
    assert(error != NULL);
    memset(error, 0, sizeof(*error));
    error->code = layer->completion_code;
    error->message_ptr = test_owned_str("pending connection listing failed").ptr;
    error->message_len = strlen("pending connection listing failed");
    layer->complete(OvStoragePlugin_FFI_STATUS_ERR, NULL, error,
                    layer->complete_data);
}

static void test_connection_pending_finish(void *opaque)
{
    TestConnectionPendingLayer *layer = (TestConnectionPendingLayer *)opaque;

    (void)blocking_pull_next(layer->pull);
    layer->producer_canceled = layer->pull->cancel.is_canceled(
        layer->pull->cancel.state);
    blocking_pull_drop(layer->pull);
    test_connection_pending_complete(layer);
}

static void test_connection_pending_inline(void *opaque)
{
    TestConnectionPendingLayer *layer = (TestConnectionPendingLayer *)opaque;

    layer->producer_canceled = layer->inline_cancel.is_canceled(
        layer->inline_cancel.state);
    test_connection_pending_complete(layer);
}

static void test_connection_pending_list(
    void *opaque, const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete complete, void *user_data)
{
    TestConnectionPendingLayer *layer = (TestConnectionPendingLayer *)opaque;

    ovstorage_plugin_list_connections_request_release(request);
    ++layer->stub.list_connections_calls;
    layer->complete = complete;
    layer->complete_data = user_data;
    if (layer->complete_inline) {
        layer->inline_cancel = *cancel;
        layer->inline_cancel.state = cancel->clone(cancel->state);
        assert(layer->inline_cancel.state != NULL);
        layer->inline_subscription = cancel->register_callback(
            layer->inline_cancel.state, test_connection_pending_inline, layer);
        assert(layer->inline_subscription != 0);
    } else {
        layer->pull = blocking_pull_create(cancel, 1);
        assert(ovc_thread_create(&layer->listing_thread,
                                test_connection_pending_finish, layer) == 0);
    }
    assert(ovc_completion_latch_complete(&layer->started) == 0);
}

static void test_connection_pending_destroy(void *opaque)
{
    TestConnectionPendingLayer *layer = (TestConnectionPendingLayer *)opaque;

    ovstorage_layer_handle_destroy(layer->handle);
    assert(ovc_completion_latch_complete(&layer->destroyed) == 0);
}

static void test_latch_wait_at(ovc_completion_latch *latch, const char *label,
                               uint64_t timeout_ns, const char *contract,
                               int line)
{
    uint64_t started = ovc_monotonic_ns();
    uint64_t deadline = started + timeout_ns;

    if (label[0] == '&') label++;

    assert(ovc_mutex_lock(&latch->mutex) == 0);
    while (!latch->completed) {
        uint64_t now = ovc_monotonic_ns();
        int status;

        if (!(now < deadline)) {
            streams_fail_line(contract, line);
            fprintf(stderr, "latch %s did not complete within %llu ms: "
                    "elapsed=%.6fs workers=%u\n",
                    label, (unsigned long long)(timeout_ns / UINT64_C(1000000)),
                    (double)(now - started) / 1000000000.0,
                    (unsigned int)ovc_runtime_worker_count());
            streams_fail();
        }
        status = ovc_cond_timedwait_ns(&latch->condition, &latch->mutex,
                                       deadline - now);
        assert(status == 0 || status == ETIMEDOUT);
    }
    assert(ovc_mutex_unlock(&latch->mutex) == 0);
}

#define test_latch_wait(latch) \
    test_latch_wait_at((latch), #latch, STREAMS_WAIT_TIMEOUT_NS, __func__, __LINE__)

typedef struct TestConnectionPendingCancel {
    OvStorage_CancelToken *token;
    ovc_completion_latch returned;
    TestConnectionBlockedTerminal *terminal;
} TestConnectionPendingCancel;

static void test_connection_pending_cancel(void *opaque)
{
    TestConnectionPendingCancel *call = (TestConnectionPendingCancel *)opaque;

    assert(!ovstorage_is_runtime_thread());
#if defined(_WIN32)
    call->terminal->cancelling_thread = GetCurrentThreadId();
#else
    call->terminal->cancelling_thread = pthread_self();
#endif
    ovstorage_cancel_token_cancel(call->token);
    assert(ovc_completion_latch_complete(&call->returned) == 0);
}

static void test_connection_watch_cancel_pending_listing(int complete_inline)
{
    TestConnectionPendingLayer layer;
    TestConnectionPendingCancel call;
    TestConnectionBlockedTerminal result;
    ovc_thread cancel_thread;

    memset(&layer, 0, sizeof(layer));
    stub_layer_init(&layer.stub, 0);
    layer.stub.vtable.list_connections = test_connection_pending_list;
    layer.complete_inline = complete_inline;
    layer.completion_code = OvStoragePlugin_ErrorCode_Cancelled;
    layer.handle = stub_layer_public_handle(&layer.stub);
    assert(layer.handle != NULL);
    assert(ovc_completion_latch_init(&layer.started) == 0);
    assert(ovc_completion_latch_init(&call.returned) == 0);
    call.token = ovstorage_cancel_token_create();
    assert(call.token != NULL);
    test_connection_blocked_terminal_init(&result);
    result.check_cancelling_thread = 1;
    call.terminal = &result;
    ovstorage_watch_connections(layer.handle, call.token,
                                test_connection_blocked_terminal, &result);
    test_latch_wait(&layer.started);
    /* Unlike teardown, explicit cancellation holds no extra registry scope
     * reference while the producer completes inline from its callback. */
    assert(ovc_thread_create(&cancel_thread, test_connection_pending_cancel,
                            &call) == 0);
    test_latch_wait(&result.entered);
    /* Terminal delivery stays on a library thread even when the producer
     * completes inline, and cannot hold the application inside cancel. */
    test_latch_wait(&call.returned);
    assert(ovc_mutex_lock(&result.release.mutex) == 0);
    assert(!result.release.completed);
    assert(ovc_mutex_unlock(&result.release.mutex) == 0);
    assert(ovc_completion_latch_complete(&result.release) == 0);
    assert(ovc_thread_join(&cancel_thread) == 0);
    test_latch_wait(&result.watch.terminal);
    if (!complete_inline) {
        assert(ovc_thread_join(&layer.listing_thread) == 0);
    }
    assert(layer.producer_canceled);
    assert(result.watch.terminal_count == 1);
    assert(result.watch.terminal_status == OvStorage_Status_Cancelled);
    assert(result.watch.change_count == 0 && result.watch.snapshot_count == 0);
    assert(result.watch.change_after_terminal == 0);
    ovstorage_cancel_token_destroy(call.token);
    ovstorage_layer_handle_destroy(layer.handle);
    assert(layer.stub.list_connections_calls == 1 && layer.stub.drop_count == 1);
    if (complete_inline) {
        layer.inline_cancel.unregister_callback(layer.inline_cancel.state,
                                                 layer.inline_subscription);
        layer.inline_cancel.drop(layer.inline_cancel.state);
    } else {
        blocking_pull_assert_dropped_once(layer.pull);
        blocking_pull_destroy(layer.pull);
    }
    test_connection_blocked_terminal_destroy(&result);
    assert(ovc_completion_latch_destroy(&layer.started) == 0);
    assert(ovc_completion_latch_destroy(&call.returned) == 0);
    stub_layer_destroy(&layer.stub);
}

static void test_connection_watch_destroy_pending_listing(
    int complete_inline, OvStoragePlugin_ErrorCode completion_code,
    OvStorage_Status expected_status, int cancel_during_destroy)
{
    TestConnectionPendingLayer layer;
    TestConnWatchResult result;
    ovc_thread destroy_thread;

    memset(&layer, 0, sizeof(layer));
    stub_layer_init(&layer.stub, 0);
    layer.stub.vtable.list_connections = test_connection_pending_list;
    layer.complete_inline = complete_inline;
    layer.completion_code = completion_code;
    layer.handle = stub_layer_public_handle(&layer.stub);
    assert(layer.handle != NULL);
    assert(ovc_completion_latch_init(&layer.started) == 0);
    assert(ovc_completion_latch_init(&layer.destroyed) == 0);
    test_conn_watch_init(&result);
    if (cancel_during_destroy) {
        layer.cancel_on_completion = ovstorage_cancel_token_create();
        assert(layer.cancel_on_completion != NULL);
    }
    ovstorage_watch_connections(layer.handle, layer.cancel_on_completion,
                                test_conn_watch_on_change, &result);
    test_latch_wait(&layer.started);
    assert(ovc_mutex_lock(&result.mutex) == 0);
    assert(result.change_count == 0 && result.terminal_count == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    /* The reserved delivery pump is still unarmed. Destruction itself must
     * cancel the listing before the producer can complete it or cancel the
     * caller token. */
    assert(ovc_thread_create(&destroy_thread,
                            test_connection_pending_destroy, &layer) == 0);
    test_latch_wait(&layer.destroyed);
    assert(ovc_thread_join(&destroy_thread) == 0);
    if (!complete_inline) {
        assert(ovc_thread_join(&layer.listing_thread) == 0);
    }
    assert(layer.producer_canceled);
    assert(layer.cancel_on_completion == NULL);
    assert(layer.stub.list_connections_calls == 1 && layer.stub.drop_count == 1);
    assert(result.terminal_count == 1 && result.terminal_status == expected_status);
    assert(result.change_count == 0 && result.snapshot_count == 0);
    assert(result.change_after_terminal == 0);
    if (complete_inline) {
        layer.inline_cancel.unregister_callback(layer.inline_cancel.state,
                                                 layer.inline_subscription);
        layer.inline_cancel.drop(layer.inline_cancel.state);
    } else {
        blocking_pull_assert_dropped_once(layer.pull);
        blocking_pull_destroy(layer.pull);
    }
    test_conn_watch_destroy(&result);
    assert(ovc_completion_latch_destroy(&layer.started) == 0);
    assert(ovc_completion_latch_destroy(&layer.destroyed) == 0);
    stub_layer_destroy(&layer.stub);
}

int ovstorage_c_source_connection_watch_contract(void)
{
    StubLayer layer;
    StubConnectionFrame frame;
    StubConnectionStream *stream;
    StubConnectionStream *retired;
    TestConnWatchResult result;
    TestAuthResult auth;
    TestConnResult updated;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    OvStorage_SecretBundle *bundle;
    OvStorage_SecretValue *secret;
    BlockingPullState *auth_pull;
    const uint64_t expires =
        (uint64_t)stub_credentials_oauth_expires_at_unix_ms * UINT64_C(1000000);
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char root_url[3 * OVC_TEMP_DIR_PATH_MAX + 32];
    int written;

    test_connection_watch_cancel_pending_listing(0);
    test_connection_watch_cancel_pending_listing(1);
    test_connection_watch_destroy_pending_listing(
        0, OvStoragePlugin_ErrorCode_Cancelled, OvStorage_Status_Ok, 0);
    test_connection_watch_destroy_pending_listing(
        1, OvStoragePlugin_ErrorCode_Cancelled, OvStorage_Status_Ok, 0);
    /* Teardown must not hide an actual listing failure behind a clean end. */
    test_connection_watch_destroy_pending_listing(
        0, OvStoragePlugin_ErrorCode_PermissionDenied,
        OvStorage_Status_PermissionDenied, 0);
    test_connection_watch_destroy_pending_listing(
        1, OvStoragePlugin_ErrorCode_PermissionDenied,
        OvStorage_Status_PermissionDenied, 0);
    test_connection_watch_destroy_pending_listing(
        0, OvStoragePlugin_ErrorCode_Cancelled, OvStorage_Status_Cancelled, 1);
    test_connection_watch_destroy_pending_listing(
        1, OvStoragePlugin_ErrorCode_Cancelled, OvStorage_Status_Cancelled, 1);

    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    layer.yield_credentials_success = 1;
    layer.vtable.add_connection = stub_add_connection;
    layer.vtable.remove_connection = stub_remove_connection;
    stub_connection_script_snapshot(&layer);
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    test_conn_watch_init(&result);
    ovstorage_watch_connections(handle, token, test_conn_watch_on_change, &result);
    test_conn_watch_wait(&result, 1);
    assert(result.snapshot_count == 1 && result.event_len == 2);
    assert(result.events[0].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[0].id, "alpha") == 0);
    assert(strcmp(result.events[0].target, "a") == 0);
    assert(result.events[1].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[1].id, "beta") == 0);
    assert(strcmp(result.events[1].target, "b") == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    test_sleep_ns(&result.mutex, &result.changed, UINT64_C(10000000));
    test_conn_watch_wait(&result, 1);
    assert(result.terminal_count == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    {
        OvStorage_ConnectionRequest *request =
            ovstorage_connection_request_create("stub-kind");
        OvStorage_ConfigValue *id = ovstorage_config_value_create_string("gamma");
        TestConnResult added;
        TestStatusResult removed;

        assert(request != NULL && id != NULL);
        assert(ovstorage_connection_request_add_config(request, "id", id));
        test_conn_result_init(&added);
        ovstorage_add_connection(handle, "a", &request, NULL,
                                 test_conn_complete, &added);
        test_conn_result_wait(&added);
        assert(request == NULL);
        assert(added.callback_count == 1 && added.status == OvStorage_Status_Ok);
        assert(added.connection != NULL);
        assert(strcmp(added.connection->id, "gamma") == 0);
        assert(strcmp(added.connection->owning_target, "a") == 0);
        test_conn_result_destroy(&added);
        test_status_result_init(&removed);
        ovstorage_remove_connection(handle, "b", "beta", NULL,
                                    test_status_complete, &removed);
        test_status_result_wait(&removed);
        assert(removed.callback_count == 1 && removed.status == OvStorage_Status_Ok);
        test_status_result_destroy(&removed);
        assert(layer.add_connection_calls == 1 && layer.remove_connection_calls == 1);
    }
    test_conn_watch_wait(&result, 3);
    assert(result.event_len == 4);
    assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Added);
    assert(strcmp(result.events[2].id, "gamma") == 0);
    assert(strcmp(result.events[2].target, "a") == 0);
    assert(result.events[3].kind == OvStorage_ConnectionChangeKind_Removed);
    assert(strcmp(result.events[3].id, "beta") == 0);
    assert(strcmp(result.events[3].target, "b") == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    /* A producer that merges id-only removals without retaining each child's
     * rows cannot select an owning target. Its ambiguous removal has a NULL
     * target, then refreshes the authoritative snapshot. The real Router's
     * child-aware merge is exercised by the separate router contract. */
    memset(&frame, 0, sizeof(frame));
    frame.kind = 2;
    frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
    frame.expires_at_unix_ms = -1;
    strcpy(frame.id, "alpha");
    strcpy(frame.target, "a");
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_conn_watch_wait(&result, 4);
    assert(result.events[4].kind == OvStorage_ConnectionChangeKind_Removed);
    assert(strcmp(result.events[4].id, "alpha") == 0);
    assert(strcmp(result.events[4].target, "a") == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    stub_connection_script_snapshot(&layer);
    strcpy(layer.rows[0].id, "shared");
    strcpy(layer.rows[1].id, "shared");
    frame.kind = 3;
    stub_connections_push_locked(&layer, frame);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    test_conn_watch_wait(&result, 6);
    assert(result.snapshot_count == 2 && result.event_len == 8);
    /* A streamed Snapshot removes unique ids before replacing retained rows. */
    assert(result.events[5].kind == OvStorage_ConnectionChangeKind_Removed);
    assert(strcmp(result.events[5].id, "gamma") == 0);
    assert(strcmp(result.events[5].target, "a") == 0);
    assert(result.events[6].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[6].id, "shared") == 0);
    assert(strcmp(result.events[6].target, "a") == 0);
    assert(result.events[7].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[7].id, "shared") == 0);
    assert(strcmp(result.events[7].target, "b") == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    frame.kind = 2;
    strcpy(frame.id, "shared");
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    retired = layer.connection_stream;
    stub_connections_push_locked(&layer, frame);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    test_conn_watch_wait(&result, 8);
    assert(result.snapshot_count == 3 && result.event_len == 10);
    assert(result.events[8].kind == OvStorage_ConnectionChangeKind_Removed);
    assert(strcmp(result.events[8].id, "shared") == 0);
    assert(result.events[8].target[0] == '\0');
    assert(result.events[9].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[9].id, "shared") == 0);
    assert(strcmp(result.events[9].target, "b") == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    assert(layer.list_connections_calls == 2);
    stream = layer.connection_stream;
    assert(stream != NULL && stream != retired);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    test_stub_connections_wait_pull(stream, 1);
    assert(ovc_mutex_lock(&retired->mutex) == 0);
    assert(retired->drop_count == 1);
    assert(ovc_mutex_unlock(&retired->mutex) == 0);
    strcpy(frame.target, "b");
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_conn_watch_wait(&result, 9);
    assert(result.snapshot_count == 3 && result.event_len == 11);
    assert(result.events[10].kind == OvStorage_ConnectionChangeKind_Removed);
    assert(strcmp(result.events[10].id, "shared") == 0);
    assert(strcmp(result.events[10].target, "b") == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    frame.kind = 0;
    strcpy(frame.id, "n1");
    strcpy(frame.target, "a");
    frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth;
    frame.reason = OvStoragePlugin_AuthReasonTag_NeverAuthenticated;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_conn_watch_wait(&result, 10);
    assert(result.events[11].kind == OvStorage_ConnectionChangeKind_Added);
    assert(strcmp(result.events[11].id, "n1") == 0);
    assert(strcmp(result.events[11].target, "a") == 0);
    assert(result.events[11].auth_kind == OvStorage_ConnectionAuthStateKind_AwaitingAuth);
    assert(result.events[11].reason == OvStorage_AuthReason_NeverAuthenticated);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    test_auth_result_init(&auth);
    ovstorage_authenticate_connection(handle, "a", "n1",
        OvStorage_InteractiveAuthCapability_None, false, NULL,
        test_auth_complete, &auth);
    test_auth_result_wait(&auth);
    assert(auth.terminal_count == 1 && !auth.terminal_had_error && !auth.bad_shape);
    assert(auth.event_count == 1 && auth.terminal_error_code == OvStorage_Status_Ok);
    test_conn_watch_wait(&result, 11);
    assert(result.events[12].kind == OvStorage_ConnectionChangeKind_Updated);
    assert(strcmp(result.events[12].id, "n1") == 0);
    assert(strcmp(result.events[12].target, "a") == 0);
    assert(result.events[12].auth_kind == OvStorage_ConnectionAuthStateKind_Authenticated);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    ovstorage_c_source_stub_revoke_connection(&layer, "n1");
    test_conn_watch_wait(&result, 12);
    assert(result.events[13].kind == OvStorage_ConnectionChangeKind_Updated);
    assert(strcmp(result.events[13].id, "n1") == 0);
    assert(strcmp(result.events[13].target, "a") == 0);
    assert(result.events[13].auth_kind == OvStorage_ConnectionAuthStateKind_AwaitingAuth);
    assert(result.events[13].reason == OvStorage_AuthReason_RefreshTokenRevoked);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    bundle = ovstorage_secret_bundle_create();
    assert(bundle != NULL);
    secret = ovstorage_secret_value_create_oauth_token(
        (const uint8_t *)"access", 6, NULL, 0, false, expires, true);
    assert(secret != NULL);
    assert(ovstorage_secret_bundle_add(bundle, "oauth", secret));
    test_conn_result_init(&updated);
    ovstorage_update_connection_credentials(handle, "a", "n1", &bundle, NULL,
                                           test_conn_complete, &updated);
    test_conn_result_wait(&updated);
    assert(updated.status == OvStorage_Status_Ok && updated.callback_count == 1);
    assert(bundle == NULL);
    test_conn_watch_wait(&result, 13);
    assert(result.event_len == 15);
    assert(result.events[14].kind == OvStorage_ConnectionChangeKind_Updated);
    assert(strcmp(result.events[14].id, "n1") == 0);
    assert(strcmp(result.events[14].target, "a") == 0);
    assert(result.events[14].auth_kind == OvStorage_ConnectionAuthStateKind_Authenticated);
    assert(result.events[14].has_expires && result.events[14].expires == expires);
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    ovstorage_cancel_token_cancel(token);
    assert(ovc_completion_latch_wait(&result.terminal) == 0);
    assert(ovc_mutex_lock(&result.mutex) == 0);
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Cancelled);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_sleep_ns(&result.mutex, &result.changed, UINT64_C(10000000));
    assert(ovc_mutex_lock(&result.mutex) == 0);
    assert(result.change_after_terminal == 0 && result.change_count == 13);
    assert(result.terminal_count == 1);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    ovstorage_layer_handle_destroy(handle);
    ovstorage_cancel_token_destroy(token);
    assert(layer.drop_count == 1);
    stream = layer.connection_streams;
    assert(stream != NULL && stream->drop_count == 1);
    auth_pull = layer.last_pull;
    assert(auth_pull != NULL);
    blocking_pull_assert_dropped_once(auth_pull);
    blocking_pull_destroy(auth_pull);
    assert(layer.captured_update_credentials_present);
    stub_secret_bundle_free(&layer.captured_update_credentials);
    layer.captured_update_credentials_present = 0;
    test_auth_result_destroy(&auth);
    test_conn_result_destroy(&updated);
    test_conn_watch_destroy(&result);
    stub_layer_destroy(&layer);

    /* Destroy must finish the terminal callback before returning, including
     * when the producer is blocked waiting for its next frame. */
    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    stub_connection_script_snapshot(&layer);
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    test_conn_watch_init(&result);
    ovstorage_watch_connections(handle, NULL, test_conn_watch_on_change, &result);
    test_conn_watch_wait(&result, 1);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    stream = layer.connection_stream;
    assert(stream != NULL);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    assert(ovc_mutex_lock(&stream->mutex) == 0);
    while (stream->next_count == 0) {
        assert(ovc_cond_wait(&stream->changed, &stream->mutex) == 0);
    }
    assert(stream->head == stream->tail && !stream->ended);
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
    ovstorage_layer_handle_destroy(handle);
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Ok);
    assert(result.change_count == 1 && result.change_after_terminal == 0);
    assert(stream->drop_count == 1 && layer.drop_count == 1);
    test_conn_watch_destroy(&result);
    stub_layer_destroy(&layer);

    assert(ovc_temp_dir_create("ovstorage-connection-contract", directory,
                               sizeof(directory)) == 0);
    written = test_file_url(root_url, sizeof(root_url), directory, "/");
    assert(written > 0 && (size_t)written < sizeof(root_url));
    handle = test_build_file_stack(root_url, 2);
    test_conn_watch_init(&result);
    ovstorage_watch_connections(handle, NULL, test_conn_watch_on_change, &result);
    assert(ovc_completion_latch_wait(&result.terminal) == 0);
    ovstorage_layer_handle_destroy(handle);
    assert(result.snapshot_count == 1 && result.change_count == 1);
    assert(result.event_len == 1);
    assert(result.events[0].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Ok);
    assert(result.change_after_terminal == 0);
    test_conn_watch_destroy(&result);
    assert(rmdir(directory) == 0);

    test_conn_watch_init(&result);
    ovstorage_watch_connections(NULL, NULL, test_conn_watch_on_change, &result);
    assert(ovc_completion_latch_wait(&result.terminal) == 0);
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_InvalidArgument);
    assert(result.change_count == 0);
    test_conn_watch_destroy(&result);
    test_conn_watch_init(&result);
    ovstorage_watch_connections(NULL, NULL, NULL, &result);
    assert(result.change_count == 0 && result.terminal_count == 0);
    test_conn_watch_destroy(&result);
    return EXIT_SUCCESS;
}

static void test_conn_router_child_name(void *opaque, OvStoragePlugin_Str *out)
{
    StubLayer *layer = (StubLayer *)opaque;

    assert(ovc_mutex_lock(&layer->mutex) == 0);
    *out = test_owned_str(layer->rows[0].target);
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
}

static void test_conn_router_child_targets(void *opaque,
                                           OvStoragePlugin_List_Str *out)
{
    out->len = 1;
    out->ptr = (OvStoragePlugin_Str *)ovc_abi_alloc(sizeof(*out->ptr));
    assert(out->ptr != NULL);
    test_conn_router_child_name(opaque, &out->ptr[0]);
}

static void test_conn_router_child_roots(
    void *opaque, const OvStoragePlugin_ListAddressRootsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete, void *user_data)
{
    OvStoragePlugin_ListAddressRootsResult *result;

    (void)opaque;
    (void)cancel;
    ovstorage_plugin_list_address_roots_request_release(request);
    result = (OvStoragePlugin_ListAddressRootsResult *)ovc_abi_alloc(sizeof(*result));
    assert(result != NULL);
    memset(result, 0, sizeof(*result));
    result->snapshot.roots.ptr = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(
        sizeof(*result->snapshot.roots.ptr));
    assert(result->snapshot.roots.ptr != NULL);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

static void test_conn_router_wait_child_stream_drop_at(
    StubLayer *layer, const char *contract, int line)
{
    StubConnectionStream *stream;
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(5000000000);

    assert(ovc_mutex_lock(&layer->mutex) == 0);
    stream = layer->connection_streams;
    assert(stream != NULL);
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
    assert(ovc_mutex_lock(&stream->mutex) == 0);
    while (stream->drop_count == 0) {
        uint64_t now = ovc_monotonic_ns();
        int status;

        if (now >= deadline) {
            streams_fail_line(contract, line);
            fprintf(stderr, "child stream drop did not happen within 5 s: "
                    "drop_count=%d, next_count=%d, ended=%d\n",
                    stream->drop_count, stream->next_count, stream->ended);
            streams_fail();
        }
        status = ovc_cond_timedwait_ns(&stream->changed, &stream->mutex,
                                      deadline - now);
        assert(status == 0 || status == ETIMEDOUT);
    }
    assert(stream->drop_count == 1);
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
    /* The drop callback signals before its final layer access. Acquire this
     * lock separately, in the fixture's lock order, before freeing either. */
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
}

#define test_conn_router_wait_child_stream_drop(layer) \
    test_conn_router_wait_child_stream_drop_at((layer), __func__, __LINE__)

typedef struct TestConnRouterFiniteResult {
    TestConnWatchResult watch;
    StubLayer *layers;
    uint64_t first_snapshot_ns;
    uint64_t healthy_snapshot_ns;
    int snapshots;
    int exhaust_recovery;
    int terminal_listings[2];
} TestConnRouterFiniteResult;

static void test_conn_router_finite_change(
    const OvStorage_ConnectionChangeEvent *event,
    const OvStorage_Error *error, bool done, void *opaque)
{
    TestConnRouterFiniteResult *result = (TestConnRouterFiniteResult *)opaque;
    int close_stream = 0;
    size_t index;

    if (done) {
        if (result->exhaust_recovery) {
            assert(error != NULL);
            assert(error->code == OvStorage_Status_ResourceExhausted);
            assert(strcmp(error->message,
                          "connection watch recovery limit exceeded") == 0);
        }
        for (index = 0; index < 2; ++index) {
            assert(ovc_mutex_lock(&result->layers[index].mutex) == 0);
            result->terminal_listings[index] =
                result->layers[index].list_connections_calls;
            assert(ovc_mutex_unlock(&result->layers[index].mutex) == 0);
        }
    } else if (event->kind == OvStorage_ConnectionChangeKind_Snapshot) {
        assert(ovc_mutex_lock(&result->watch.mutex) == 0);
        ++result->snapshots;
        if (result->snapshots == 1) {
            result->first_snapshot_ns = ovc_monotonic_ns();
        } else if (result->snapshots == 5) {
            result->healthy_snapshot_ns = ovc_monotonic_ns();
        }
        assert(!result->exhaust_recovery || result->snapshots <= 9);
        close_stream = result->exhaust_recovery || result->snapshots < 5;
        assert(ovc_mutex_unlock(&result->watch.mutex) == 0);
    }
    test_conn_watch_on_change(event, error, done, &result->watch);
    if (close_stream) {
        StubConnectionFrame frame;

        if (result->exhaust_recovery) {
            uint64_t deadline = ovc_monotonic_ns() + UINT64_C(1100000000);

            /* Recovery frequency may reset after an idle second; the total
             * producer-error budget must survive that interval and updates. */
            assert(ovc_mutex_lock(&result->watch.mutex) == 0);
            for (;;) {
                uint64_t now = ovc_monotonic_ns();
                int status;

                if (now >= deadline) {
                    break;
                }
                status = ovc_cond_timedwait_ns(&result->watch.changed,
                                               &result->watch.mutex,
                                               deadline - now);
                assert(status == 0 || status == ETIMEDOUT);
            }
            assert(ovc_mutex_unlock(&result->watch.mutex) == 0);
        }
        /* End only after the Router has returned its initial snapshot. An
         * ordinary update before every EOF must not reset recovery backoff. */
        memset(&frame, 0, sizeof(frame));
        frame.kind = 1;
        strcpy(frame.id, "finite");
        strcpy(frame.target, "a");
        frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        frame.expires_at_unix_ms = 1000 + result->snapshots;
        ovstorage_c_source_stub_connections_push(&result->layers[0], frame);
        frame.kind = 5;
        ovstorage_c_source_stub_connections_push(&result->layers[0], frame);
    }
}

typedef struct TestConnRouterFinish {
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    int destroy;
    ovc_completion_latch returned;
} TestConnRouterFinish;

static void test_conn_router_finish(void *opaque)
{
    TestConnRouterFinish *call = (TestConnRouterFinish *)opaque;

    if (call->destroy) {
        ovstorage_layer_handle_destroy(call->handle);
    } else {
        ovstorage_cancel_token_cancel(call->token);
    }
    assert(ovc_completion_latch_complete(&call->returned) == 0);
}

static void test_conn_router_finite_streams(ovc_layer_factory *factory,
                                           int destroy, int exhaust_recovery)
{
    StubLayer layers[2];
    OvStoragePlugin_RouterChild children[2];
    OvStoragePlugin_CreateRouterRequest request;
    OvStoragePlugin_LayerHandle root;
    OvStoragePlugin_Error *plugin_error = NULL;
    TestConnRouterFiniteResult result;
    TestConnRouterFinish finish;
    StubConnectionFrame frame;
    StubConnectionStream *stream;
    ovc_thread finish_thread;
    uint64_t deadline;
    size_t index;

    memset(&result, 0, sizeof(result));
    memset(children, 0, sizeof(children));
    for (index = 0; index < 2; ++index) {
        stub_layer_init(&layers[index], 0);
        layers[index].connections_mode = 1;
        layers[index].row_count = 1;
        strcpy(layers[index].rows[0].id, index == 0 ? "finite" : "live");
        strcpy(layers[index].rows[0].target, index == 0 ? "a" : "b");
        layers[index].rows[0].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        layers[index].rows[0].expires_at_unix_ms = 1000;
        layers[index].vtable.name = test_conn_router_child_name;
        layers[index].vtable.owned_targets = test_conn_router_child_targets;
        layers[index].vtable.list_address_roots = test_conn_router_child_roots;
        children[index].handle = stub_layer_root(&layers[index]);
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.kind = test_owned_str("router");
    request.instance_id = test_owned_str("connection-watch-finite-router");
    request.config.ptr = (OvStoragePlugin_ConnectionConfigEntry *)ovc_abi_alloc(
        sizeof(*request.config.ptr));
    assert(request.config.ptr != NULL);
    request.children = children;
    request.child_count = 2;
    memset(&root, 0, sizeof(root));
    assert(factory->plugin_vtable->create_router(factory->plugin_state, &request,
                                                  &root, &plugin_error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(plugin_error == NULL && root.state != NULL && root.vtable != NULL);
    finish.handle = ovc_dispatch_layer_handle_create(root, NULL, 0, NULL,
                                                    NULL, NULL, NULL, 0);
    assert(finish.handle != NULL);
    finish.token = ovstorage_cancel_token_create();
    assert(finish.token != NULL);
    finish.destroy = destroy;
    assert(ovc_completion_latch_init(&finish.returned) == 0);
    result.layers = layers;
    result.exhaust_recovery = exhaust_recovery;
    test_conn_watch_init(&result.watch);
    ovstorage_watch_connections(finish.handle, finish.token,
                                test_conn_router_finite_change, &result);
    if (exhaust_recovery) {
        deadline = ovc_monotonic_ns() + UINT64_C(20000000000);
        assert(ovc_mutex_lock(&result.watch.mutex) == 0);
        while (result.watch.terminal_count == 0) {
            uint64_t now = ovc_monotonic_ns();
            int status;

            streams_expect_before(now, deadline,
                "watch terminal did not arrive within 20 s: terminal_count=%d, "
                "change_count=%d, snapshot_count=%d, event_len=%zu\n",
                result.watch.terminal_count, result.watch.change_count,
                result.watch.snapshot_count, result.watch.event_len);
            status = ovc_cond_timedwait_ns(&result.watch.changed,
                                           &result.watch.mutex,
                                           deadline - now);
            assert(status == 0 || status == ETIMEDOUT);
        }
        assert(result.watch.snapshot_count == 9);
        assert(result.watch.change_count == 18 && result.watch.event_len == 27);
        for (index = 0; index < 9; ++index) {
            size_t first = index * 3;

            assert(result.watch.events[first].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(strcmp(result.watch.events[first].id, "finite") == 0);
            assert(strcmp(result.watch.events[first].target, "a") == 0);
            assert(result.watch.events[first].has_expires);
            assert(result.watch.events[first].expires ==
                   (UINT64_C(1000) + index) * UINT64_C(1000000));
            assert(result.watch.events[first + 1].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(strcmp(result.watch.events[first + 1].id, "live") == 0);
            assert(strcmp(result.watch.events[first + 1].target, "b") == 0);
            assert(result.watch.events[first + 2].kind == OvStorage_ConnectionChangeKind_Updated);
            assert(strcmp(result.watch.events[first + 2].id, "finite") == 0);
            assert(strcmp(result.watch.events[first + 2].target, "a") == 0);
            assert(result.watch.events[first + 2].has_expires);
            assert(result.watch.events[first + 2].expires ==
                   (UINT64_C(1001) + index) * UINT64_C(1000000));
        }
        assert(ovc_mutex_unlock(&result.watch.mutex) == 0);
        /* Destruction joins the terminated pump and cannot trigger another
         * listing after the initial listing plus eight recovery attempts. */
        ovstorage_layer_handle_destroy(finish.handle);
    } else {
        test_conn_watch_wait(&result.watch, 9);
        assert(result.watch.snapshot_count == 5 && result.watch.event_len == 14);
        /* The first recovery is immediate; the next three wait 100, 200 and
         * 400 ms. Measuring from the initial Snapshot also includes listing time. */
        assert(result.healthy_snapshot_ns >= result.first_snapshot_ns + UINT64_C(700000000));
        assert(result.watch.events[12].kind == OvStorage_ConnectionChangeKind_Snapshot);
        assert(strcmp(result.watch.events[12].id, "finite") == 0);
        assert(result.watch.events[12].has_expires);
        assert(result.watch.events[12].expires == UINT64_C(1004000000));
        assert(ovc_mutex_unlock(&result.watch.mutex) == 0);
        for (index = 0; index < 2; ++index) {
            assert(ovc_mutex_lock(&layers[index].mutex) == 0);
            assert(layers[index].list_connections_calls == 5);
            assert(ovc_mutex_unlock(&layers[index].mutex) == 0);
        }

        /* A healthy replacement keeps delivering its sibling's live updates. */
        memset(&frame, 0, sizeof(frame));
        frame.kind = 1;
        strcpy(frame.id, "live");
        strcpy(frame.target, "b");
        frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        frame.expires_at_unix_ms = 2000;
        ovstorage_c_source_stub_connections_push(&layers[1], frame);
        test_conn_watch_wait(&result.watch, 10);
        assert(result.watch.events[14].kind == OvStorage_ConnectionChangeKind_Updated);
        assert(strcmp(result.watch.events[14].id, "live") == 0);
        assert(strcmp(result.watch.events[14].target, "b") == 0);
        assert(result.watch.events[14].expires == UINT64_C(2000000000));
        assert(ovc_mutex_unlock(&result.watch.mutex) == 0);

        /* Request another recovery, then cancel or destroy during its delay.
         * EOF is consumed before shutdown; cancellation must wake the waiting pump. */
        assert(ovc_mutex_lock(&layers[0].mutex) == 0);
        stream = layers[0].connection_stream;
        assert(stream != NULL);
        frame.kind = 5;
        stub_connections_push_locked(&layers[0], frame);
        assert(ovc_mutex_unlock(&layers[0].mutex) == 0);
        deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
        assert(ovc_mutex_lock(&stream->mutex) == 0);
        while (!stream->ended) {
            int status;
            streams_expect_before(ovc_monotonic_ns(), deadline,
                "stream EOF was not consumed within 5 s: ended=%d, "
                "next_count=%d, drop_count=%d\n",
                stream->ended, stream->next_count, stream->drop_count);
            status = ovc_cond_timedwait_ns(&stream->changed, &stream->mutex,
                                          UINT64_C(10000000));
            assert(status == 0 || status == ETIMEDOUT);
        }
        assert(ovc_mutex_unlock(&stream->mutex) == 0);
        assert(ovc_thread_create(&finish_thread, test_conn_router_finish, &finish) == 0);
        test_latch_wait(&finish.returned);
        assert(ovc_thread_join(&finish_thread) == 0);
        test_latch_wait(&result.watch.terminal);
        if (!destroy) {
            ovstorage_layer_handle_destroy(finish.handle);
        }
    }
    assert(result.watch.terminal_count == 1);
    assert(result.watch.terminal_status ==
           (exhaust_recovery ? OvStorage_Status_ResourceExhausted :
            destroy ? OvStorage_Status_Ok : OvStorage_Status_Cancelled));
    assert(result.watch.change_after_terminal == 0);
    for (index = 0; index < 2; ++index) {
        size_t stream_count = 0;

        assert(layers[index].list_connections_calls == result.terminal_listings[index]);
        if (exhaust_recovery) {
            assert(result.terminal_listings[index] == 9);
        }
        /* The asynchronous ABI readers release all retired streams before the
         * fixture is freed, including streams replaced during EOF recovery. */
        for (stream = layers[index].connection_streams; stream != NULL;
             stream = stream->retained_next) {
            ++stream_count;
            deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
            assert(ovc_mutex_lock(&stream->mutex) == 0);
            while (stream->drop_count == 0) {
                uint64_t now = ovc_monotonic_ns();
                int status;
                streams_expect_before(now, deadline,
                    "retired stream drop did not happen within 5 s: "
                    "layer index=%zu, stream index=%zu, drop_count=%d, "
                    "next_count=%d, ended=%d\n",
                    index, stream_count - 1, stream->drop_count,
                    stream->next_count, stream->ended);
                status = ovc_cond_timedwait_ns(&stream->changed, &stream->mutex,
                                               deadline - now);
                assert(status == 0 || status == ETIMEDOUT);
            }
            assert(stream->drop_count == 1);
            assert(ovc_mutex_unlock(&stream->mutex) == 0);
        }
        if (exhaust_recovery) {
            assert(stream_count == 9);
        }
        assert(ovc_mutex_lock(&layers[index].mutex) == 0);
        assert(ovc_mutex_unlock(&layers[index].mutex) == 0);
        assert(layers[index].drop_count == 1);
        stub_layer_destroy(&layers[index]);
    }
    ovstorage_cancel_token_destroy(finish.token);
    assert(ovc_completion_latch_destroy(&finish.returned) == 0);
    test_conn_watch_destroy(&result.watch);
}

int ovstorage_c_source_connection_watch_router_contract(const char *plugin_path)
{
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Error error;
    ovc_layer_factory *factory = NULL;
    size_t index;
    int cancel_removed;

    memset(&error, 0, sizeof(error));
    assert(ovstorage_load_plugin(plugin_path, false, &plugin, &error) == OvStorage_Status_Ok);
    assert(plugin != NULL);
    for (index = 0; index < plugin->factory_count; ++index) {
        ovc_layer_factory *candidate = plugin->factories[index];
        if (candidate->kind.len == 6 && memcmp(candidate->kind.ptr, "router", 6) == 0) {
            factory = candidate;
            break;
        }
    }
    assert(factory != NULL && factory->plugin_vtable->create_router != NULL);
    for (cancel_removed = 0; cancel_removed < 2; ++cancel_removed) {
        StubLayer layers[2];
        TestStatusResult removed;
        OvStoragePlugin_RouterChild children[2];
        OvStoragePlugin_CreateRouterRequest request;
        OvStoragePlugin_LayerHandle root;
        OvStoragePlugin_Error *plugin_error = NULL;
        OvStorage_LayerHandle *handle;
        OvStorage_CancelToken *token;
        TestConnWatchResult result;

        memset(children, 0, sizeof(children));
        for (index = 0; index < 2; ++index) {
            stub_layer_init(&layers[index], 0);
            layers[index].connections_mode = 1;
            layers[index].vtable.add_connection = stub_add_connection;
            layers[index].vtable.remove_connection = stub_remove_connection;
            layers[index].row_count = 1;
            strcpy(layers[index].rows[0].id, "shared");
            strcpy(layers[index].rows[0].target, index == 0 ? "a" : "b");
            layers[index].rows[0].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
            layers[index].rows[0].expires_at_unix_ms = 1000;
            layers[index].vtable.name = test_conn_router_child_name;
            layers[index].vtable.owned_targets = test_conn_router_child_targets;
            layers[index].vtable.list_address_roots = test_conn_router_child_roots;
            children[index].handle = stub_layer_root(&layers[index]);
        }
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.kind = test_owned_str("router");
        request.instance_id = test_owned_str("connection-watch-router");
        request.config.ptr = (OvStoragePlugin_ConnectionConfigEntry *)ovc_abi_alloc(
            sizeof(*request.config.ptr));
        assert(request.config.ptr != NULL);
        request.children = children;
        request.child_count = 2;
        memset(&root, 0, sizeof(root));
        assert(factory->plugin_vtable->create_router(factory->plugin_state, &request,
                                                      &root, &plugin_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(plugin_error == NULL && root.state != NULL && root.vtable != NULL);
        handle = ovc_dispatch_layer_handle_create(root, NULL, 0, NULL, NULL, NULL, NULL, 0);
        assert(handle != NULL);
        token = ovstorage_cancel_token_create();
        assert(token != NULL);
        test_conn_watch_init(&result);
        if (cancel_removed) {
            result.cancel_in_removed = token;
        }
        ovstorage_watch_connections(handle, token, test_conn_watch_on_change, &result);
        test_conn_watch_wait(&result, 1);
        assert(result.snapshot_count == 1 && result.event_len == 2);
        for (index = 0; index < 2; ++index) {
            assert(strcmp(result.events[index].id, "shared") == 0);
            assert(strcmp(result.events[index].target, index == 0 ? "a" : "b") == 0);
        }
        assert(ovc_mutex_unlock(&result.mutex) == 0);

        /* Drive mutations through the C dispatcher and real Rust Router.
         * The selected child publishes an id-only removal; the Router uses
         * its provenance to send an authoritative merged Snapshot. */
        test_status_result_init(&removed);
        ovstorage_remove_connection(handle, "a", "shared", NULL,
                                    test_status_complete, &removed);
        test_status_result_wait(&removed);
        assert(removed.callback_count == 1 && removed.status == OvStorage_Status_Ok);
        test_status_result_destroy(&removed);
        if (!cancel_removed) {
            test_conn_watch_wait(&result, 3);
            assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[2].id, "shared") == 0);
            assert(strcmp(result.events[2].target, "a") == 0);
            assert(result.events[3].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(strcmp(result.events[3].id, "shared") == 0);
            assert(strcmp(result.events[3].target, "b") == 0);
            assert(ovc_mutex_unlock(&result.mutex) == 0);
            {
                OvStorage_ConnectionRequest *added_request =
                    ovstorage_connection_request_create("stub-kind");
                OvStorage_ConfigValue *id =
                    ovstorage_config_value_create_string("shared");
                TestConnResult added;

                assert(added_request != NULL && id != NULL);
                assert(ovstorage_connection_request_add_config(added_request, "id", id));
                test_conn_result_init(&added);
                ovstorage_add_connection(handle, "a", &added_request, NULL,
                                         test_conn_complete, &added);
                test_conn_result_wait(&added);
                assert(added_request == NULL);
                assert(added.callback_count == 1 && added.status == OvStorage_Status_Ok);
                assert(added.connection != NULL);
                assert(strcmp(added.connection->id, "shared") == 0);
                assert(strcmp(added.connection->owning_target, "a") == 0);
                test_conn_result_destroy(&added);
            }
            test_conn_watch_wait(&result, 4);
            assert(result.events[4].kind == OvStorage_ConnectionChangeKind_Added);
            assert(strcmp(result.events[4].id, "shared") == 0);
            assert(strcmp(result.events[4].target, "a") == 0);
            assert(ovc_mutex_unlock(&result.mutex) == 0);
            test_status_result_init(&removed);
            ovstorage_remove_connection(handle, "b", "shared", NULL,
                                        test_status_complete, &removed);
            test_status_result_wait(&removed);
            assert(removed.callback_count == 1 && removed.status == OvStorage_Status_Ok);
            test_status_result_destroy(&removed);
            test_conn_watch_wait(&result, 6);
            assert(result.events[5].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[5].id, "shared") == 0);
            assert(strcmp(result.events[5].target, "b") == 0);
            assert(result.events[6].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(strcmp(result.events[6].target, "a") == 0);
            assert(ovc_mutex_unlock(&result.mutex) == 0);
            test_status_result_init(&removed);
            ovstorage_remove_connection(handle, "a", "shared", NULL,
                                        test_status_complete, &removed);
            test_status_result_wait(&removed);
            assert(removed.callback_count == 1 && removed.status == OvStorage_Status_Ok);
            test_status_result_destroy(&removed);
            test_conn_watch_wait(&result, 7);
            assert(result.events[7].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[7].id, "shared") == 0);
            assert(strcmp(result.events[7].target, "a") == 0);
            assert(result.snapshot_count == 3 && result.event_len == 8);
            assert(ovc_mutex_unlock(&result.mutex) == 0);
            ovstorage_cancel_token_cancel(token);
        }
        assert(ovc_completion_latch_wait(&result.terminal) == 0);
        ovstorage_layer_handle_destroy(handle);
        assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Cancelled);
        assert(result.change_after_terminal == 0);
        if (cancel_removed) {
            assert(result.change_count == 2 && result.snapshot_count == 1);
            assert(result.event_len == 3);
            assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[2].target, "a") == 0);
        }
        assert(layers[0].add_connection_calls == (cancel_removed ? 0 : 1));
        assert(layers[0].remove_connection_calls == (cancel_removed ? 1 : 2));
        assert(layers[1].add_connection_calls == 0);
        assert(layers[1].remove_connection_calls == (cancel_removed ? 0 : 1));
        for (index = 0; index < 2; ++index) {
            /* Derived streams may outlive their Layer handle. The Rust ABI
             * bridge retires its child readers asynchronously after cancel. */
            test_conn_router_wait_child_stream_drop(&layers[index]);
            assert(layers[index].list_connections_calls == 1);
            assert(layers[index].drop_count == 1);
            stub_layer_destroy(&layers[index]);
        }
        ovstorage_cancel_token_destroy(token);
        test_conn_watch_destroy(&result);
    }
    test_conn_router_finite_streams(factory, 0, 0);
    test_conn_router_finite_streams(factory, 1, 0);
    test_conn_router_finite_streams(factory, 0, 1);
    ovstorage_plugin_destroy(plugin);
    return EXIT_SUCCESS;
}

static void test_conn_watch_push_updates(void *opaque)
{
    StubLayer *layer = (StubLayer *)opaque;
    StubConnectionFrame frame;
    int index;

    memset(&frame, 0, sizeof(frame));
    frame.kind = 1;
    strcpy(frame.target, "a");
    frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
    for (index = 0; index < 50; ++index) {
        strcpy(frame.id, index % 2 == 0 ? "p" : "q");
        frame.expires_at_unix_ms = 1001 + index;
        ovstorage_c_source_stub_connections_push(layer, frame);
    }
}

static int test_conn_watch_io_completed(TestIoResult *result, uint64_t deadline)
{
    int completed;

    assert(ovc_mutex_lock(&result->completed.mutex) == 0);
    while (!result->completed.completed) {
        uint64_t now = ovc_monotonic_ns();
        int status;

        if (now >= deadline) {
            break;
        }
        status = ovc_cond_timedwait_ns(&result->completed.condition,
                                      &result->completed.mutex, deadline - now);
        assert(status == 0 || status == ETIMEDOUT);
    }
    completed = result->completed.completed;
    assert(ovc_mutex_unlock(&result->completed.mutex) == 0);
    return completed;
}

static void test_connection_failed_list(
    void *opaque, const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete complete, void *user_data)
{
    StubLayer *layer = (StubLayer *)opaque;

    (void)cancel;
    assert(ovstorage_is_runtime_thread());
    ovstorage_plugin_list_connections_request_release(request);
    assert(ovc_mutex_lock(&layer->mutex) == 0);
    ++layer->list_connections_calls;
    assert(ovc_mutex_unlock(&layer->mutex) == 0);
    complete(OvStoragePlugin_FFI_STATUS_ERR, NULL, push_watch_error(), user_data);
}

static void test_conn_watch_failed_initial_back_pressure(void)
{
    StubLayer failed, healthy;
    OvStorage_LayerHandle *failed_handle, *healthy_handle;
    TestConnectionBlockedTerminal results[2];
    TestConnListResult listed;
    int index;

    assert(ovc_runtime_worker_count() == 2);
    stub_layer_init(&failed, 0);
    failed.vtable.list_connections = test_connection_failed_list;
    failed_handle = stub_layer_public_handle(&failed);
    assert(failed_handle != NULL);
    stub_layer_init(&healthy, 0);
    healthy.connections_mode = 2;
    healthy.vtable.list_connections = stub_list_connections;
    healthy_handle = stub_layer_public_handle(&healthy);
    assert(healthy_handle != NULL);
    /* Both failed listings complete on runtime workers. Blocking terminal
     * delivery must leave those workers available for another stack. */
    for (index = 0; index < 2; ++index) {
        test_connection_blocked_terminal_init(&results[index]);
        ovstorage_watch_connections(failed_handle, NULL,
                                    test_connection_blocked_terminal,
                                    &results[index]);
        test_latch_wait(&results[index].entered);
    }
    memset(&listed, 0, sizeof(listed));
    assert(ovc_completion_latch_init(&listed.completed) == 0);
    ovstorage_list_connections(healthy_handle, NULL,
                               test_conn_list_complete, &listed);
    test_latch_wait(&listed.completed);
    assert(listed.callback_count == 1 && listed.status == OvStorage_Status_Ok);
    assert(listed.list != NULL && listed.list->len == 0);
    for (index = 0; index < 2; ++index) {
        assert(ovc_mutex_lock(&results[index].release.mutex) == 0);
        assert(!results[index].release.completed);
        assert(ovc_mutex_unlock(&results[index].release.mutex) == 0);
        assert(ovc_completion_latch_complete(&results[index].release) == 0);
    }
    ovstorage_layer_handle_destroy(failed_handle);
    ovstorage_layer_handle_destroy(healthy_handle);
    assert(failed.list_connections_calls == 2 && failed.drop_count == 1);
    assert(healthy.list_connections_calls == 1 && healthy.drop_count == 1);
    for (index = 0; index < 2; ++index) {
        assert(results[index].watch.terminal_count == 1);
        assert(results[index].watch.terminal_status == OvStorage_Status_PermissionDenied);
        assert(results[index].watch.snapshot_count == 0);
        assert(results[index].watch.change_count == 0);
        assert(results[index].watch.change_after_terminal == 0);
        test_connection_blocked_terminal_destroy(&results[index]);
    }
    ovstorage_connection_list_destroy(listed.list);
    assert(ovc_completion_latch_destroy(&listed.completed) == 0);
    stub_layer_destroy(&failed);
    stub_layer_destroy(&healthy);
}

static void test_conn_watch_initial_back_pressure(void)
{
    static const char payload[] = "snapshot callbacks leave workers available";
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char root_url[3 * OVC_TEMP_DIR_PATH_MAX + 32];
    char object_url[3 * OVC_TEMP_DIR_PATH_MAX + 64];
    char object_path[OVC_TEMP_DIR_PATH_MAX + 32];
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    OvStorage_StatOptions stat_options;
    OvStorage_ReadOptions read_options;
    TestConnWatchResult results[2];
    TestIoResult stat_result, read_result;
    ovc_completion_latch release_callback;
    uint64_t deadline;
    FILE *object;
    int index, written, stat_completed, read_completed;

    assert(ovc_temp_dir_create("ovstorage-initial-snapshot", directory,
                               sizeof(directory)) == 0);
    written = test_file_url(root_url, sizeof(root_url), directory, "/");
    assert(written > 0 && (size_t)written < sizeof(root_url));
    written = test_file_url(object_url, sizeof(object_url), directory, "/object");
    assert(written > 0 && (size_t)written < sizeof(object_url));
    written = snprintf(object_path, sizeof(object_path), "%s/object", directory);
    assert(written > 0 && (size_t)written < sizeof(object_path));
#if defined(_WIN32)
    object = NULL;
    assert(fopen_s(&object, object_path, "wbN") == 0);
#else
    object = fopen(object_path, "wb");
#endif
    assert(object != NULL);
    assert(fwrite(payload, 1, sizeof(payload) - 1, object) == sizeof(payload) - 1);
    assert(fclose(object) == 0);
    handle = test_build_file_stack(root_url, 2);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    assert(ovc_runtime_worker_count() == 2);
    assert(ovc_completion_latch_init(&release_callback) == 0);
    /* File listings complete on runtime workers and have no update stream.
     * Two blocked initial callbacks must leave both workers free for I/O. */
    for (index = 0; index < 2; ++index) {
        test_conn_watch_init(&results[index]);
        results[index].block_in_callback = &release_callback;
        results[index].cancel_in_snapshot = index == 0 ? token : NULL;
        ovstorage_watch_connections(handle, index == 0 ? token : NULL,
                                    test_conn_watch_on_change, &results[index]);
        test_conn_watch_wait(&results[index], 1);
        assert(results[index].snapshot_count == 1);
        assert(results[index].terminal_count == 0);
        assert(ovc_mutex_unlock(&results[index].mutex) == 0);
    }
    memset(&stat_options, 0, sizeof(stat_options));
    memset(&read_options, 0, sizeof(read_options));
    test_io_result_init(&stat_result);
    test_io_result_init(&read_result);
    ovstorage_stat(handle, object_url, &stat_options, NULL,
                   test_info_complete, &stat_result);
    ovstorage_read_bytes(handle, object_url, &read_options, NULL,
                         test_read_complete, &read_result);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    stat_completed = test_conn_watch_io_completed(&stat_result, deadline);
    read_completed = test_conn_watch_io_completed(&read_result, deadline);
    assert(ovc_mutex_lock(&release_callback.mutex) == 0);
    assert(!release_callback.completed);
    assert(ovc_mutex_unlock(&release_callback.mutex) == 0);
    for (index = 0; index < 2; ++index) {
        test_conn_watch_wait(&results[index], 1);
        assert(results[index].terminal_count == 0);
        assert(ovc_mutex_unlock(&results[index].mutex) == 0);
    }
    /* Release both callbacks even on an I/O timeout so teardown can join. */
    assert(ovc_completion_latch_complete(&release_callback) == 0);
    test_io_result_wait(&stat_result);
    test_io_result_wait(&read_result);
    for (index = 0; index < 2; ++index) {
        assert(ovc_completion_latch_wait(&results[index].terminal) == 0);
    }
    ovstorage_layer_handle_destroy(handle);
    if (!stat_completed || !read_completed) {
        streams_fail_line(__func__, __LINE__);
        fprintf(stderr, "stat/read completion did not finish within 5 s while "
                "initial snapshot callbacks were blocked: stat_completed=%d, "
                "read_completed=%d\n", stat_completed, read_completed);
        streams_fail();
    }
    assert(stat_result.status == OvStorage_Status_Ok && !stat_result.had_error);
    assert(stat_result.callback_count == 1 && stat_result.info != NULL);
    assert(stat_result.info->has_size && stat_result.info->size == sizeof(payload) - 1);
    assert(read_result.status == OvStorage_Status_Ok && !read_result.had_error);
    assert(read_result.callback_count == 1 && read_result.info != NULL);
    assert(read_result.bytes.len == sizeof(payload) - 1);
    assert(memcmp(read_result.bytes.data, payload, sizeof(payload) - 1) == 0);
    for (index = 0; index < 2; ++index) {
        assert(results[index].terminal_count == 1);
        assert(results[index].terminal_status ==
               (index == 0 ? OvStorage_Status_Cancelled : OvStorage_Status_Ok));
        assert(results[index].snapshot_count == 1 && results[index].change_count == 1);
        assert(results[index].change_after_terminal == 0);
        test_conn_watch_destroy(&results[index]);
    }
    ovstorage_cancel_token_destroy(token);
    test_io_result_destroy(&stat_result);
    test_io_result_destroy(&read_result);
    assert(ovc_completion_latch_destroy(&release_callback) == 0);
    assert(unlink(object_path) == 0);
    assert(rmdir(directory) == 0);
}

static void test_conn_watch_ambiguous_removal_commits(void)
{
    StubLayer layer;
    StubConnectionFrame frame;
    StubConnectionStream *old_stream, *replacement;
    TestConnWatchResult result;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    ovc_completion_latch release_callback;
    size_t index;

    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    layer.row_count = 3;
    for (index = 0; index < layer.row_count; ++index) {
        strcpy(layer.rows[index].id, index == 2 ? "other" : "shared");
        strcpy(layer.rows[index].target, index == 1 ? "b" : "a");
        layer.rows[index].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        layer.rows[index].expires_at_unix_ms = 1000;
    }
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    test_conn_watch_init(&result);
    assert(ovc_completion_latch_init(&release_callback) == 0);
    result.block_in_callback = &release_callback;
    ovstorage_watch_connections(handle, token, test_conn_watch_on_change, &result);
    test_conn_watch_wait(&result, 1);
    assert(result.snapshot_count == 1 && result.event_len == 3);
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    /* Later commits can restore the first removed row and remove its peer.
     * A fresh listing cannot identify the target of the first id-only frame. */
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    old_stream = layer.connection_stream;
    assert(old_stream != NULL);
    frame = layer.rows[0];
    frame.kind = 2;
    stub_connections_push_locked(&layer, frame);
    frame.kind = 0;
    stub_connections_push_locked(&layer, frame);
    frame.kind = 2;
    strcpy(frame.target, "b");
    stub_connections_push_locked(&layer, frame);
    frame.kind = 1;
    strcpy(frame.id, "other");
    strcpy(frame.target, "a");
    frame.expires_at_unix_ms = 9000;
    stub_connections_push_locked(&layer, frame);
    assert(ovc_mutex_lock(&old_stream->mutex) == 0);
    assert(old_stream->head <= 1 && old_stream->tail == 4);
    assert(ovc_mutex_unlock(&old_stream->mutex) == 0);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    test_conn_watch_wait(&result, 1);
    result.block_in_callback = NULL;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_completion_latch_complete(&release_callback) == 0);

    test_conn_watch_wait(&result, 3);
    assert(result.snapshot_count == 2 && result.event_len == 6);
    assert(result.events[3].kind == OvStorage_ConnectionChangeKind_Removed);
    assert(strcmp(result.events[3].id, "shared") == 0);
    assert(result.events[3].target[0] == '\0');
    /* The resync Snapshot also preserves unrelated updates in the retired queue. */
    assert(result.events[4].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[4].id, "other") == 0);
    assert(strcmp(result.events[4].target, "a") == 0);
    assert(result.events[4].has_expires && result.events[4].expires == UINT64_C(9000000000));
    assert(result.events[5].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[5].id, "shared") == 0);
    assert(strcmp(result.events[5].target, "a") == 0);
    assert(result.terminal_count == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    assert(layer.list_connections_calls == 2);
    replacement = layer.connection_stream;
    assert(replacement != NULL && replacement != old_stream);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    test_stub_connections_wait_pull(replacement, 1);
    assert(ovc_mutex_lock(&old_stream->mutex) == 0);
    assert(old_stream->head == 1 && old_stream->tail == 4);
    assert(old_stream->drop_count == 1);
    assert(ovc_mutex_unlock(&old_stream->mutex) == 0);

    frame.kind = 2;
    strcpy(frame.id, "shared");
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_conn_watch_wait(&result, 4);
    assert(result.snapshot_count == 2 && result.event_len == 7);
    assert(result.events[6].kind == OvStorage_ConnectionChangeKind_Removed);
    assert(strcmp(result.events[6].id, "shared") == 0);
    assert(strcmp(result.events[6].target, "a") == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    ovstorage_cancel_token_cancel(token);
    assert(ovc_completion_latch_wait(&result.terminal) == 0);
    ovstorage_layer_handle_destroy(handle);
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Cancelled);
    assert(result.change_count == 4 && result.change_after_terminal == 0);
    assert(layer.list_connections_calls == 2 && layer.drop_count == 1);
    assert(old_stream->drop_count == 1 && replacement->drop_count == 1);
    ovstorage_cancel_token_destroy(token);
    assert(ovc_completion_latch_destroy(&release_callback) == 0);
    test_conn_watch_destroy(&result);
    stub_layer_destroy(&layer);
}

/* Returns with the mutex held, including when recovery ends the watch. */
static void test_conn_watch_recovery_wait_at(TestConnWatchResult *result,
                                            int changes, int terminal,
                                            const char *contract, int line)
{
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(5000000000);

    assert(ovc_mutex_lock(&result->mutex) == 0);
    while (result->change_count < changes || result->terminal_count < terminal) {
        uint64_t now = ovc_monotonic_ns();
        int status;

        if (result->terminal_count != 0 || now >= deadline) {
            streams_fail_line(contract, line);
            fprintf(stderr, "watch recovery: change_count=%d, expected changes=%d, "
                    "terminal_count=%d, expected terminal=%d: %s (5 s bound)\n",
                    result->change_count, changes, result->terminal_count, terminal,
                    result->terminal_count != 0 ? "the watch ended first"
                                                : "the wait timed out");
            streams_fail();
        }
        status = ovc_cond_timedwait_ns(&result->changed, &result->mutex,
                                       deadline - now);
        assert(status == 0 || status == ETIMEDOUT);
    }
    assert(result->change_count == changes);
    assert(result->terminal_count == terminal);
}

#define test_conn_watch_recovery_wait(result, changes, terminal) \
    test_conn_watch_recovery_wait_at((result), (changes), (terminal), __func__, __LINE__)

static void test_conn_watch_recovery_change(
    const OvStorage_ConnectionChangeEvent *event,
    const OvStorage_Error *error, bool done, void *opaque)
{
    if (done) {
        assert(error != NULL && error->code == OvStorage_Status_ResourceExhausted);
        assert(strcmp(error->message, "connection watch recovery limit exceeded") == 0);
    }
    test_conn_watch_on_change(event, error, done, opaque);
}

static void test_conn_watch_ambiguous_removal_recovery_limit(void)
{
    StubLayer layer;
    StubConnectionFrame frame;
    StubConnectionStream *stream;
    TestConnWatchResult result;
    OvStorage_LayerHandle *handle;
    int attempt, changes = 1;
    size_t index, events = 2, stream_count = 0;

    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    layer.row_count = 2;
    for (index = 0; index < layer.row_count; ++index) {
        strcpy(layer.rows[index].id, "shared");
        strcpy(layer.rows[index].target, index == 0 ? "a" : "b");
        layer.rows[index].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        layer.rows[index].expires_at_unix_ms = 1000;
    }
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    test_conn_watch_init(&result);
    ovstorage_watch_connections(handle, NULL, test_conn_watch_recovery_change, &result);
    test_conn_watch_recovery_wait(&result, changes, 0);
    assert(result.snapshot_count == 1 && result.event_len == events);
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    /* An unknown id in a complete retained table needs no reconciliation.
     * The following update must arrive on the same stream without a Snapshot. */
    memset(&frame, 0, sizeof(frame));
    frame.kind = 2;
    strcpy(frame.id, "missing");
    strcpy(frame.target, "a");
    ovstorage_c_source_stub_connections_push(&layer, frame);
    frame.kind = 1;
    strcpy(frame.id, "shared");
    strcpy(frame.target, "b");
    frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
    frame.expires_at_unix_ms = 2000;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    changes += 2;
    events += 2;
    test_conn_watch_recovery_wait(&result, changes, 0);
    assert(result.snapshot_count == 1 && result.event_len == events);
    assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Removed);
    assert(strcmp(result.events[2].id, "missing") == 0);
    assert(result.events[2].target[0] == '\0');
    assert(result.events[3].kind == OvStorage_ConnectionChangeKind_Updated);
    assert(strcmp(result.events[3].target, "b") == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    assert(layer.list_connections_calls == 1);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);

    /* Producer lag and ambiguous removals consume the same lifetime budget.
     * Each re-add restores the collision before the next id-only removal. */
    for (attempt = 0; attempt < 9; ++attempt) {
        frame.kind = 0;
        strcpy(frame.target, "a");
        frame.expires_at_unix_ms = 1000;
        if (attempt > 1) {
            ovstorage_c_source_stub_connections_push(&layer, frame);
            test_conn_watch_recovery_wait(&result, ++changes, 0);
            assert(result.event_len == events + 1);
            assert(result.events[events].kind == OvStorage_ConnectionChangeKind_Added);
            assert(strcmp(result.events[events].id, "shared") == 0);
            assert(strcmp(result.events[events].target, "a") == 0);
            ++events;
            assert(ovc_mutex_unlock(&result.mutex) == 0);
        }
        if (attempt == 4 || attempt == 8) {
            uint64_t deadline = ovc_monotonic_ns() + UINT64_C(1100000000);

            /* Idle time resets the backoff but cannot replenish the budget. */
            assert(ovc_mutex_lock(&result.mutex) == 0);
            for (;;) {
                uint64_t now = ovc_monotonic_ns();
                int status;

                if (now >= deadline) {
                    break;
                }
                status = ovc_cond_timedwait_ns(&result.changed, &result.mutex,
                                               deadline - now);
                assert(status == 0 || status == ETIMEDOUT);
            }
            assert(ovc_mutex_unlock(&result.mutex) == 0);
        }
        frame.kind = attempt == 0 ? 4 : 2;
        ovstorage_c_source_stub_connections_push(&layer, frame);
        changes += attempt == 0 || attempt == 8 ? 1 : 2;
        test_conn_watch_recovery_wait(&result, changes, attempt == 8);
        assert(result.event_len == events + (attempt == 8 ? 1 : 2));
        if (attempt == 0) {
            assert(result.events[events].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(strcmp(result.events[events].id, "shared") == 0);
            assert(strcmp(result.events[events].target, "a") == 0);
        } else {
            assert(result.events[events].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[events].id, "shared") == 0);
            assert(result.events[events].target[0] == '\0');
        }
        if (attempt < 8) {
            assert(result.events[events + 1].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(strcmp(result.events[events + 1].id, "shared") == 0);
            assert(strcmp(result.events[events + 1].target, "b") == 0);
            assert(result.events[events + 1].has_expires);
            assert(result.events[events + 1].expires == UINT64_C(2000000000));
        }
        events = result.event_len;
        assert(result.snapshot_count == (attempt < 8 ? attempt + 2 : 9));
        assert(ovc_mutex_unlock(&result.mutex) == 0);
        assert(ovc_mutex_lock(&layer.mutex) == 0);
        assert(layer.list_connections_calls == (attempt < 8 ? attempt + 2 : 9));
        assert(ovc_mutex_unlock(&layer.mutex) == 0);
    }
    ovstorage_layer_handle_destroy(handle);
    assert(result.terminal_count == 1);
    assert(result.terminal_status == OvStorage_Status_ResourceExhausted);
    assert(result.change_count == changes && result.change_after_terminal == 0);
    assert(layer.list_connections_calls == 9 && layer.drop_count == 1);
    assert(layer.connection_stream == NULL);
    for (stream = layer.connection_streams; stream != NULL;
         stream = stream->retained_next) {
        ++stream_count;
        assert(stream->drop_count == 1);
    }
    assert(stream_count == 9);
    test_conn_watch_destroy(&result);
    stub_layer_destroy(&layer);
}

static void test_conn_watch_coalesced_updates(int cancel_pending)
{
    StubLayer layer;
    StubConnectionFrame frame;
    StubConnectionStream *stream;
    TestConnWatchResult result;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    ovc_completion_latch release_callback;
    int seen[3] = {0, 0, 0};
    size_t index;

    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    layer.row_count = 3;
    for (index = 0; index < layer.row_count; ++index) {
        strcpy(layer.rows[index].id, index == 2 ? "q" : "shared");
        strcpy(layer.rows[index].target, index == 1 ? "b" : "a");
        layer.rows[index].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        layer.rows[index].expires_at_unix_ms = 1000;
    }
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    test_conn_watch_init(&result);
    assert(ovc_completion_latch_init(&release_callback) == 0);
    ovstorage_watch_connections(handle, token, test_conn_watch_on_change, &result);
    test_conn_watch_wait(&result, 1);
    assert(result.snapshot_count == 1 && result.event_len == 3);
    result.block_in_callback = &release_callback;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    stream = layer.connection_stream;
    frame = layer.rows[0];
    assert(stream != NULL);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    frame.kind = 1;
    frame.expires_at_unix_ms = 2000;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_conn_watch_wait(&result, 2);
    assert(result.events[3].expires == UINT64_C(2000000000));
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    /* The callback is blocked while the reader collects three independent
     * keys. Repeated ids under different targets must not share a slot. */
    for (index = 0; index < 45; ++index) {
        strcpy(frame.id, index % 3 == 2 ? "q" : "shared");
        strcpy(frame.target, index % 3 == 1 ? "b" : "a");
        frame.expires_at_unix_ms = 3000 + (int64_t)index;
        ovstorage_c_source_stub_connections_push(&layer, frame);
    }
    /* Entering the next pull proves all 45 updates reached the host queue. */
    test_stub_connections_wait_pull(stream, 47);
    assert(ovc_mutex_lock(&stream->mutex) == 0);
    assert(stream->head == 46 && stream->tail == 46);
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
    if (cancel_pending) {
        /* Distinct auth transitions cannot coalesce. Fill the host's 64-slot
         * queue and leave its reader waiting for space when cancellation lands. */
        strcpy(frame.id, "shared");
        strcpy(frame.target, "a");
        for (index = 0; index < 70; ++index) {
            frame.auth_tag = index % 2 == 0
                ? OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth
                : OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
            frame.reason = OvStoragePlugin_AuthReasonTag_NeverAuthenticated;
            ovstorage_c_source_stub_connections_push(&layer, frame);
            if (index == 59) {
                test_stub_connections_wait_pull(stream, 107);
            }
        }
        test_stub_connections_wait_pull(stream, 108);
        test_sleep_ns(&stream->mutex, &stream->changed, UINT64_C(10000000));
        assert(ovc_mutex_lock(&stream->mutex) == 0);
        assert(stream->next_count == 108 && stream->head == 108);
        assert(stream->tail == 116);
        assert(ovc_mutex_unlock(&stream->mutex) == 0);
    }
    test_conn_watch_wait(&result, 2);
    result.block_in_callback = NULL;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    if (cancel_pending) {
        ovstorage_cancel_token_cancel(token);
    }
    assert(ovc_completion_latch_complete(&release_callback) == 0);
    if (cancel_pending) {
        assert(ovc_completion_latch_wait(&result.terminal) == 0);
        ovstorage_layer_handle_destroy(handle);
        assert(result.terminal_status == OvStorage_Status_Cancelled);
        assert(result.change_count == 2 && result.event_len == 4);
    } else {
        test_conn_watch_wait(&result, 5);
        assert(result.snapshot_count == 1 && result.event_len == 7);
        for (index = 4; index < 7; ++index) {
            int key = strcmp(result.events[index].id, "q") == 0 ? 2 :
                      strcmp(result.events[index].target, "b") == 0 ? 1 : 0;

            assert(!seen[key]);
            seen[key] = 1;
            assert(result.events[index].kind == OvStorage_ConnectionChangeKind_Updated);
            assert(strcmp(result.events[index].id, key == 2 ? "q" : "shared") == 0);
            assert(strcmp(result.events[index].target, key == 1 ? "b" : "a") == 0);
            assert(result.events[index].has_expires);
            assert(result.events[index].expires ==
                   (UINT64_C(3042) + (uint64_t)key) * UINT64_C(1000000));
        }
        assert(seen[0] && seen[1] && seen[2]);
        assert(result.terminal_count == 0);
        assert(ovc_mutex_unlock(&result.mutex) == 0);

        /* Structural frames separate update runs. A Removed/re-add pair
         * cannot erase the update before it or merge it with the next row. */
        assert(ovc_completion_latch_destroy(&release_callback) == 0);
        assert(ovc_completion_latch_init(&release_callback) == 0);
        assert(ovc_mutex_lock(&result.mutex) == 0);
        result.block_in_callback = &release_callback;
        assert(ovc_mutex_unlock(&result.mutex) == 0);
        strcpy(frame.id, "shared");
        strcpy(frame.target, "a");
        frame.expires_at_unix_ms = 3500;
        ovstorage_c_source_stub_connections_push(&layer, frame);
        test_conn_watch_wait(&result, 6);
        assert(ovc_mutex_unlock(&result.mutex) == 0);
        strcpy(frame.id, "q");
        frame.expires_at_unix_ms = 4000;
        ovstorage_c_source_stub_connections_push(&layer, frame);
        frame.kind = 2;
        ovstorage_c_source_stub_connections_push(&layer, frame);
        frame.kind = 0;
        frame.expires_at_unix_ms = 5000;
        ovstorage_c_source_stub_connections_push(&layer, frame);
        frame.kind = 1;
        frame.expires_at_unix_ms = 6000;
        ovstorage_c_source_stub_connections_push(&layer, frame);
        frame.kind = 5;
        ovstorage_c_source_stub_connections_push(&layer, frame);
        test_stub_connections_wait_pull(stream, 49);
        test_conn_watch_wait(&result, 6);
        result.block_in_callback = NULL;
        assert(ovc_mutex_unlock(&result.mutex) == 0);
        assert(ovc_completion_latch_complete(&release_callback) == 0);
        assert(ovc_completion_latch_wait(&result.terminal) == 0);
        ovstorage_layer_handle_destroy(handle);
        assert(result.terminal_status == OvStorage_Status_Ok);
        assert(result.change_count == 10 && result.event_len == 12);
        assert(result.events[8].kind == OvStorage_ConnectionChangeKind_Updated);
        assert(result.events[8].expires == UINT64_C(4000000000));
        assert(result.events[9].kind == OvStorage_ConnectionChangeKind_Removed);
        assert(strcmp(result.events[9].id, "q") == 0);
        assert(strcmp(result.events[9].target, "a") == 0);
        assert(result.events[10].kind == OvStorage_ConnectionChangeKind_Added);
        assert(result.events[10].expires == UINT64_C(5000000000));
        assert(result.events[11].kind == OvStorage_ConnectionChangeKind_Updated);
        assert(result.events[11].expires == UINT64_C(6000000000));
    }
    assert(result.terminal_count == 1 && result.change_after_terminal == 0);
    assert(layer.list_connections_calls == 1 && layer.drop_count == 1);
    assert(stream->drop_count == 1);
    ovstorage_cancel_token_destroy(token);
    assert(ovc_completion_latch_destroy(&release_callback) == 0);
    test_conn_watch_destroy(&result);
    stub_layer_destroy(&layer);
}

int ovstorage_c_source_connection_watch_concurrency_contract(void)
{
    StubLayer layer;
    StubConnectionFrame frame;
    StubConnectionStream *old_stream, *replacement;
    TestConnWatchResult result;
    TestIoResult stat_result, read_result;
    OvStorage_StatOptions stat_options;
    OvStorage_ReadOptions read_options;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *token;
    ovc_thread producer;
    ovc_completion_latch release_callback;
    uint64_t last_expires[2] = {UINT64_C(1000000000), UINT64_C(1000000000)};
    int updates[2] = {0, 0};
    size_t index;

    test_conn_watch_initial_back_pressure();
    test_conn_watch_failed_initial_back_pressure();
    test_conn_watch_ambiguous_removal_commits();
    test_conn_watch_ambiguous_removal_recovery_limit();
    test_conn_watch_coalesced_updates(0);
    test_conn_watch_coalesced_updates(1);

    /* Producer pushes race the pump's delivery; each id keeps its own order. */
    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    layer.row_count = 2;
    for (index = 0; index < layer.row_count; ++index) {
        strcpy(layer.rows[index].id, index == 0 ? "p" : "q");
        strcpy(layer.rows[index].target, "a");
        layer.rows[index].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        layer.rows[index].expires_at_unix_ms = 1000;
    }
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    test_conn_watch_init(&result);
    ovstorage_watch_connections(handle, NULL, test_conn_watch_on_change, &result);
    test_conn_watch_wait(&result, 1);
    assert(result.event_len == 2 && result.snapshot_count == 1);
    assert(result.events[0].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(result.events[1].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_thread_create(&producer, test_conn_watch_push_updates, &layer) == 0);
    assert(ovc_thread_join(&producer) == 0);
    /* A terminal barrier drains every queued update, including coalesced rows. */
    memset(&frame, 0, sizeof(frame));
    frame.kind = 5;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    assert(ovc_completion_latch_wait(&result.terminal) == 0);
    assert(ovc_mutex_lock(&result.mutex) == 0);
    assert(result.event_len >= 4 && result.event_len <= 52);
    assert(result.snapshot_count == 1);
    for (index = 2; index < result.event_len; ++index) {
        int id = strcmp(result.events[index].id, "p") == 0 ? 0 : 1;

        assert(strcmp(result.events[index].id, id == 0 ? "p" : "q") == 0);
        assert(strcmp(result.events[index].target, "a") == 0);
        assert(result.events[index].kind == OvStorage_ConnectionChangeKind_Updated);
        assert(result.events[index].auth_kind == OvStorage_ConnectionAuthStateKind_Authenticated);
        assert(result.events[index].has_expires);
        assert(result.events[index].expires > last_expires[id]);
        assert(result.events[index].expires % UINT64_C(1000000) == 0);
        assert((result.events[index].expires / UINT64_C(1000000) - 1001 - (uint64_t)id) % 2 == 0);
        last_expires[id] = result.events[index].expires;
        ++updates[id];
    }
    assert(updates[0] > 0 && updates[0] <= 25);
    assert(updates[1] > 0 && updates[1] <= 25);
    assert(last_expires[0] == UINT64_C(1049000000));
    assert(last_expires[1] == UINT64_C(1050000000));
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Ok);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    ovstorage_layer_handle_destroy(handle);
    assert(result.change_count == 1 + updates[0] + updates[1]);
    assert(result.change_after_terminal == 0);
    assert(layer.drop_count == 1);
    test_conn_watch_destroy(&result);
    stub_layer_destroy(&layer);

    /* A blocked observer leaves both runtime workers available for I/O. */
    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    stub_connection_script_snapshot(&layer);
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    test_conn_watch_init(&result);
    assert(ovc_completion_latch_init(&release_callback) == 0);
    ovstorage_watch_connections(handle, token, test_conn_watch_on_change, &result);
    test_conn_watch_wait(&result, 1);
    assert(result.snapshot_count == 1 && result.event_len == 2);
    result.block_in_callback = &release_callback;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    old_stream = layer.connection_stream;
    assert(old_stream != NULL);
    frame = layer.rows[0];
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    frame.kind = 1;
    frame.expires_at_unix_ms = 2000;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_conn_watch_wait(&result, 2);
    assert(result.event_len == 3);
    assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Updated);
    assert(result.events[2].expires == UINT64_C(2000000000));
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    /* stub_stat and stub_read rendezvous, proving both workers can progress. */
    assert(ovc_runtime_worker_count() == 2);
    memset(&stat_options, 0, sizeof(stat_options));
    memset(&read_options, 0, sizeof(read_options));
    test_io_result_init(&stat_result);
    test_io_result_init(&read_result);
    ovstorage_stat(handle, "test://concurrent/object", &stat_options, NULL,
                   test_info_complete, &stat_result);
    ovstorage_read_bytes(handle, "test://concurrent/object", &read_options, NULL,
                         test_read_complete, &read_result);
    test_io_result_wait(&stat_result);
    test_io_result_wait(&read_result);
    assert(stat_result.status == OvStorage_Status_Ok && !stat_result.had_error);
    assert(stat_result.callback_count == 1 && stat_result.info != NULL);
    assert(read_result.status == OvStorage_Status_Ok && !read_result.had_error);
    assert(read_result.callback_count == 1 && read_result.info != NULL);
    assert(ovc_mutex_lock(&layer.barrier_mutex) == 0);
    if (layer.barrier_arrivals != 2 || layer.barrier_timed_out) {
        streams_fail_line(__func__, __LINE__);
        fprintf(stderr, "stat/read rendezvous did not finish within 5 s: "
                "barrier_arrivals=%d, expected=2, barrier_timed_out=%d\n",
                layer.barrier_arrivals, layer.barrier_timed_out);
        streams_fail();
    }
    assert(ovc_mutex_unlock(&layer.barrier_mutex) == 0);
    assert(ovc_mutex_lock(&release_callback.mutex) == 0);
    assert(!release_callback.completed);
    assert(ovc_mutex_unlock(&release_callback.mutex) == 0);
    test_conn_watch_wait(&result, 2);
    assert(result.terminal_count == 0 && result.snapshot_count == 1);
    assert(ovc_mutex_unlock(&result.mutex) == 0);

    /* Lag alone triggers a re-list: the final rows have no queued frames. */
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    frame.kind = 4;
    stub_connections_push_locked(&layer, frame);
    layer.rows[0].expires_at_unix_ms = 9000;
    strcpy(layer.rows[1].id, "final");
    layer.rows[1].reason = OvStoragePlugin_AuthReasonTag_RefreshTokenRevoked;
    assert(layer.list_connections_calls == 1);
    assert(ovc_mutex_lock(&old_stream->mutex) == 0);
    assert(old_stream->head >= 1 && old_stream->head <= 2);
    assert(old_stream->tail == 2);
    assert(old_stream->drop_count == 0);
    assert(ovc_mutex_unlock(&old_stream->mutex) == 0);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    test_conn_watch_wait(&result, 2);
    result.block_in_callback = NULL;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_completion_latch_complete(&release_callback) == 0);
    test_conn_watch_wait(&result, 3);
    assert(result.snapshot_count == 2 && result.event_len == 5);
    assert(result.events[3].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[3].id, "alpha") == 0);
    assert(strcmp(result.events[3].target, "a") == 0);
    assert(result.events[3].auth_kind == OvStorage_ConnectionAuthStateKind_Authenticated);
    assert(result.events[3].has_expires && result.events[3].expires == UINT64_C(9000000000));
    assert(result.events[4].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[4].id, "final") == 0);
    assert(strcmp(result.events[4].target, "b") == 0);
    assert(result.events[4].auth_kind == OvStorage_ConnectionAuthStateKind_AwaitingAuth);
    assert(result.events[4].reason == OvStorage_AuthReason_RefreshTokenRevoked);
    assert(result.terminal_count == 0);
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    assert(layer.list_connections_calls == 2);
    replacement = layer.connection_stream;
    assert(replacement != NULL && replacement != old_stream);
    assert(replacement->retained_next == old_stream);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    /* The old stream is reclaimed after the resync Snapshot callback returns. */
    test_stub_connections_wait_pull(replacement, 1);
    assert(ovc_mutex_lock(&old_stream->mutex) == 0);
    assert(old_stream->drop_count == 1 && old_stream->head == old_stream->tail);
    assert(ovc_mutex_unlock(&old_stream->mutex) == 0);
    frame.kind = 0;
    strcpy(frame.id, "replacement-added");
    frame.expires_at_unix_ms = 10000;
    ovstorage_c_source_stub_connections_push(&layer, frame);
    test_conn_watch_wait(&result, 4);
    assert(result.snapshot_count == 2 && result.event_len == 6);
    assert(result.events[5].kind == OvStorage_ConnectionChangeKind_Added);
    assert(strcmp(result.events[5].id, "replacement-added") == 0);
    assert(strcmp(result.events[5].target, "a") == 0);
    assert(result.events[5].has_expires && result.events[5].expires == UINT64_C(10000000000));
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    ovstorage_cancel_token_cancel(token);
    assert(ovc_completion_latch_wait(&result.terminal) == 0);
    ovstorage_layer_handle_destroy(handle);
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Cancelled);
    assert(result.snapshot_count == 2 && result.change_count == 4);
    assert(result.change_after_terminal == 0);
    assert(layer.list_connections_calls == 2 && layer.drop_count == 1);
    assert(old_stream->drop_count == 1 && replacement->drop_count == 1);
    ovstorage_cancel_token_destroy(token);
    assert(ovc_completion_latch_destroy(&release_callback) == 0);
    test_io_result_destroy(&stat_result);
    test_io_result_destroy(&read_result);
    test_conn_watch_destroy(&result);
    stub_layer_destroy(&layer);

    /* A snapshot-only resync honors cancellation from that Snapshot callback. */
    stub_layer_init(&layer, 0);
    layer.connections_mode = 1;
    stub_connection_script_snapshot(&layer);
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    token = ovstorage_cancel_token_create();
    assert(token != NULL);
    test_conn_watch_init(&result);
    ovstorage_watch_connections(handle, token, test_conn_watch_on_change, &result);
    test_conn_watch_wait(&result, 1);
    result.cancel_in_snapshot = token;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    assert(ovc_mutex_lock(&layer.mutex) == 0);
    old_stream = layer.connection_stream;
    assert(old_stream != NULL);
    layer.connections_mode = 2;
    strcpy(layer.rows[0].id, "final-snapshot-only");
    memset(&frame, 0, sizeof(frame));
    frame.kind = 4;
    stub_connections_push_locked(&layer, frame);
    assert(ovc_mutex_unlock(&layer.mutex) == 0);
    assert(ovc_completion_latch_wait(&result.terminal) == 0);
    ovstorage_layer_handle_destroy(handle);
    assert(result.terminal_count == 1 && result.terminal_status == OvStorage_Status_Cancelled);
    assert(result.snapshot_count == 2 && result.change_count == 2);
    assert(result.event_len == 4 && result.change_after_terminal == 0);
    assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(strcmp(result.events[2].id, "final-snapshot-only") == 0);
    assert(layer.list_connections_calls == 2 && layer.drop_count == 1);
    assert(old_stream->drop_count == 1 && old_stream->next_count == 1);
    assert(layer.connection_streams == old_stream);
    ovstorage_cancel_token_destroy(token);
    test_conn_watch_destroy(&result);
    stub_layer_destroy(&layer);
    return EXIT_SUCCESS;
}

typedef struct TestConnectionWatchResult {
    ovc_completion_latch completed;
    OvStorage_ConnectionList *snapshot;
    OvStorage_Status status;
    int changes;
    int terminals;
} TestConnectionWatchResult;

static void test_connection_watch_init(TestConnectionWatchResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_completion_latch_init(&result->completed) == 0);
}

static void test_connection_watch_terminal(
    OvStorage_Status status, const OvStorage_Error *error, void *opaque);

static void test_connection_watch_change(
    const OvStorage_ConnectionChangeEvent *event,
    const OvStorage_Error *error, bool done, void *opaque)
{
    TestConnectionWatchResult *result = (TestConnectionWatchResult *)opaque;

    if (done) {
        assert(event == NULL);
        test_connection_watch_terminal(
            error == NULL ? OvStorage_Status_Ok : error->code, error, opaque);
        return;
    }
    assert(event != NULL && error == NULL);

    assert(result->terminals == 0 && result->changes == 0);
    assert(event->kind == OvStorage_ConnectionChangeKind_Snapshot);
    assert(event->snapshot != NULL && event->connection == NULL);
    assert(event->removed_id == NULL && event->removed_owning_target == NULL);
    result->snapshot = event->snapshot;
    ++result->changes;
}

static void test_connection_watch_terminal(OvStorage_Status status,
                                            const OvStorage_Error *error,
                                            void *opaque)
{
    TestConnectionWatchResult *result = (TestConnectionWatchResult *)opaque;

    assert(result->terminals == 0);
    assert((status == OvStorage_Status_Ok) == (error == NULL));
    if (error != NULL) {
        assert(error->code == status);
    }
    result->status = status;
    ++result->terminals;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void test_connection_watch_destroy(TestConnectionWatchResult *result)
{
    ovstorage_connection_list_destroy(result->snapshot);
    assert(ovc_completion_latch_destroy(&result->completed) == 0);
}

typedef struct TestConnectionWatchLayer {
    StubLayer stub;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *cancel;
    int mode; /* 0 success, 1 shape mismatch, 2 invalid row, 3 cancel in list */
    int next_index;
    OvStoragePlugin_OnComplete complete;
    void *complete_data;
    TestConnectionWatchResult *closing_result;
} TestConnectionWatchLayer;

static uint32_t test_connection_watch_next(
    void *opaque, OvStoragePlugin_ConnectionChange *item,
    OvStoragePlugin_Error *error)
{
    StubConnectionStream *stream = (StubConnectionStream *)opaque;
    TestConnectionWatchLayer *layer = (TestConnectionWatchLayer *)stream->layer;
    OvStoragePlugin_Connection *connection;
    int index;

    if (layer->mode == 12) {
        return stub_connection_stream_next(opaque, item, error);
    }
    assert(ovc_mutex_lock(&stream->mutex) == 0);
    ++stream->next_count;
    assert(ovc_mutex_unlock(&stream->mutex) == 0);
    /* Replacement streams continue the same producer sequence. */
    index = layer->next_index++;
    memset(item, 0, sizeof(*item));
    if (layer->mode == 21) {
        OvStoragePlugin_Str id;

        if (index == 2) {
            return OvStoragePlugin_StreamStep_Ended;
        }
        id = test_owned_str("nulxrow");
        id.ptr[3] = '\0';
        if (index == 0) {
            connection = stub_connection_full(
                "unused", "embedded NUL", "left",
                OvStoragePlugin_ConnectionAuthStateTag_Anonymous,
                OvStoragePlugin_AuthReasonTag_NeverAuthenticated, -1);
            ovstorage_plugin_str_free(&connection->id.id);
            connection->id.id = id;
            item->tag = OvStoragePlugin_ConnectionChangeTag_Added;
            item->connection.present = true;
            item->connection.value = *connection;
            ovc_abi_free(connection);
        } else {
            item->tag = OvStoragePlugin_ConnectionChangeTag_Removed;
            item->removed_id.present = true;
            item->removed_id.value.id = id;
        }
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (layer->mode == 13) {
        memset(error, 0, sizeof(*error));
        error->code = OvStoragePlugin_ErrorCode_PermissionDenied;
        error->message_ptr = test_owned_str("stream denied").ptr;
        error->message_len = strlen("stream denied");
        return OvStoragePlugin_StreamStep_Failed;
    }
    if (layer->mode == 14) {
        item->tag = (OvStoragePlugin_ConnectionChangeTag)99;
    } else if (layer->mode == 15) {
        item->tag = OvStoragePlugin_ConnectionChangeTag_Added;
    } else if (layer->mode == 16) {
        item->tag = OvStoragePlugin_ConnectionChangeTag_Removed;
    } else if (layer->mode == 17) {
        item->tag = OvStoragePlugin_ConnectionChangeTag_Updated;
        item->connection.present = true;
    } else if (layer->mode == 18) {
        item->tag = OvStoragePlugin_ConnectionChangeTag_Snapshot;
        item->connections.ptr = ovc_abi_alloc(sizeof(*item->connections.ptr));
        assert(item->connections.ptr != NULL);
        memset(item->connections.ptr, 0, sizeof(*item->connections.ptr));
        item->connections.len = 1;
    } else if (layer->mode == 20) {
        return UINT32_C(99);
    } else if (layer->mode == 22) {
        /* A present Removed id with a missing byte buffer must fail the
         * dispatcher's filtered slice conversion, without a partial event. */
        item->tag = OvStoragePlugin_ConnectionChangeTag_Removed;
        item->removed_id.present = true;
        item->removed_id.value.id.len = 1;
    } else if (index == 14) {
        return OvStoragePlugin_StreamStep_Ended;
    } else if (index == 11) {
        item->tag = OvStoragePlugin_ConnectionChangeTag_Snapshot;
        connection = stub_connection_full(
            "shared", "replacement", "right",
            OvStoragePlugin_ConnectionAuthStateTag_Anonymous,
            OvStoragePlugin_AuthReasonTag_NeverAuthenticated, -1);
        item->connections.ptr = connection;
        item->connections.len = 1;
        assert(ovc_mutex_lock(&layer->stub.mutex) == 0);
        memset(&layer->stub.rows[0], 0, sizeof(layer->stub.rows[0]));
        strcpy(layer->stub.rows[0].id, "shared");
        strcpy(layer->stub.rows[0].display_name, "replacement");
        strcpy(layer->stub.rows[0].target, "right");
        layer->stub.rows[0].auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Anonymous;
        layer->stub.rows[0].expires_at_unix_ms = -1;
        layer->stub.row_count = 1;
        assert(ovc_mutex_unlock(&layer->stub.mutex) == 0);
    } else if (index == 2 || index == 3 || index == 6 || index == 7 ||
               index == 10 || index == 12 || index == 13) {
        item->tag = OvStoragePlugin_ConnectionChangeTag_Removed;
        item->removed_id.present = true;
        item->removed_id.value.id = test_owned_str(
            index < 4 ? "added" : index == 10 ? "targetless" :
            index == 13 ? "initial" : "shared");
        assert(ovc_mutex_lock(&layer->stub.mutex) == 0);
        if (index == 6) {
            /* The removed left row is absent when the watch re-lists. */
            layer->stub.rows[1] = layer->stub.rows[2];
            layer->stub.row_count = 2;
        } else if (index == 2 || index == 7 || index == 10) {
            layer->stub.row_count = 1;
        } else if (index == 12) {
            layer->stub.row_count = 0;
        }
        assert(ovc_mutex_unlock(&layer->stub.mutex) == 0);
    } else {
        StubConnectionFrame row;

        item->tag = index == 1 || index == 9
                        ? OvStoragePlugin_ConnectionChangeTag_Updated
                        : OvStoragePlugin_ConnectionChangeTag_Added;
        connection = stub_connection_full(
            index < 2 ? "added" : index < 8 ? "shared" : "targetless",
            "owned name", index >= 8 ? NULL : index == 5 ? "right" : "left",
            index == 1 ? OvStoragePlugin_ConnectionAuthStateTag_Authenticated
                       : OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth,
            OvStoragePlugin_AuthReasonTag_RefreshTokenRevoked, 1700000000123);
        item->connection.present = true;
        item->connection.value = *connection;
        memset(&row, 0, sizeof(row));
        strcpy(row.id, index < 2 ? "added" : index < 8 ? "shared" : "targetless");
        strcpy(row.display_name, "owned name");
        if (index < 8) {
            strcpy(row.target, index == 5 ? "right" : "left");
        }
        row.auth_tag = connection->auth_state.tag;
        row.reason = OvStoragePlugin_AuthReasonTag_RefreshTokenRevoked;
        row.expires_at_unix_ms = 1700000000123;
        assert(ovc_mutex_lock(&layer->stub.mutex) == 0);
        layer->stub.rows[index == 5 ? 2 : 1] = row;
        layer->stub.row_count = index == 5 ? 3 : 2;
        assert(ovc_mutex_unlock(&layer->stub.mutex) == 0);
        ovc_abi_free(connection);
    }
    return OvStoragePlugin_StreamStep_Yielded;
}

static void test_connection_watch_list_complete(int32_t status,
                                                 void *value,
                                                 OvStoragePlugin_Error *error,
                                                 void *opaque)
{
    TestConnectionWatchLayer *layer = (TestConnectionWatchLayer *)opaque;
    OvStoragePlugin_ListConnectionsResult *listing =
        (OvStoragePlugin_ListConnectionsResult *)value;

    assert(error == NULL);
    if (layer->mode == 1) {
        listing->snapshot.updates = false;
    } else if (layer->mode == 2) {
        ovc_abi_free(listing->snapshot.connections.ptr[0].id.id.ptr);
        memset(&listing->snapshot.connections.ptr[0].id, 0,
               sizeof(listing->snapshot.connections.ptr[0].id));
    } else if (layer->mode == 3) {
        ovstorage_cancel_token_cancel(layer->cancel);
    } else if (layer->mode == 0) {
        StubConnectionFrame end;

        memset(&end, 0, sizeof(end));
        end.kind = 5;
        ovstorage_c_source_stub_connections_push(&layer->stub, end);
    } else if (layer->mode >= 10) {
        listing->updates->next_fn = layer->mode == 19
                                       ? NULL : test_connection_watch_next;
    }
    layer->complete(status, value, error, layer->complete_data);
}

static void test_connection_watch_list(
    void *opaque, const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete complete, void *user_data)
{
    TestConnectionWatchLayer *layer = (TestConnectionWatchLayer *)opaque;

    layer->complete = complete;
    layer->complete_data = user_data;
    stub_list_connections(&layer->stub, request, cancel,
                          test_connection_watch_list_complete, layer);
}

static void test_connection_watch_layer_drop(void *opaque)
{
    TestConnectionWatchLayer *layer = (TestConnectionWatchLayer *)opaque;

    /* Teardown has marked the handle closing but still owns its storage. */
    if (layer->closing_result != NULL) {
        ovstorage_watch_connections(layer->handle, NULL,
                                    test_connection_watch_change,
                                    layer->closing_result);
        assert(layer->closing_result->terminals == 1);
        assert(layer->closing_result->changes == 0);
        assert(layer->closing_result->status == OvStorage_Status_Internal);
    }
    stub_layer_drop(&layer->stub);
}

static void test_connection_watch_snapshot(void)
{
    TestConnectionWatchResult result;
    TestConnectionWatchResult closing;
    TestConnectionWatchLayer layer;
    OvStorage_LayerHandle *handle;
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char root_url[3 * OVC_TEMP_DIR_PATH_MAX + 32];
    int mode;
    int written;

    assert(ovc_temp_dir_create("ovstorage-connection-watch", directory,
                               sizeof(directory)) == 0);
    written = test_file_url(root_url, sizeof(root_url), directory, "/");
    assert(written > 0 && (size_t)written < sizeof(root_url));
    handle = test_build_file_stack(root_url, 2);
    test_connection_watch_init(&result);
    ovstorage_watch_connections(handle, NULL, test_connection_watch_change, &result);
    assert(ovc_completion_latch_wait(&result.completed) == 0);
    ovstorage_layer_handle_destroy(handle);
    assert(result.status == OvStorage_Status_Ok && result.terminals == 1);
    assert(result.changes == 1 && result.snapshot->len == 1);
    assert(strcmp(result.snapshot->items[0].backend_kind, "file") == 0);
    test_connection_watch_destroy(&result);
    assert(rmdir(directory) == 0);

    for (mode = 0; mode < 5; ++mode) {
        memset(&layer, 0, sizeof(layer));
        stub_layer_init(&layer.stub, 0);
        layer.stub.connections_mode = 1;
        layer.stub.row_count = 2;
        strcpy(layer.stub.rows[0].id, "shared-id");
        strcpy(layer.stub.rows[0].target, "left");
        strcpy(layer.stub.rows[1].id, "targetless-id");
        layer.mode = mode;
        layer.cancel = ovstorage_cancel_token_create();
        assert(layer.cancel != NULL);
        layer.handle = stub_layer_public_handle(&layer.stub);
        assert(layer.handle != NULL);
        layer.stub.vtable.list_connections = test_connection_watch_list;
        layer.stub.vtable.drop = test_connection_watch_layer_drop;
        test_connection_watch_init(&result);
        test_connection_watch_init(&closing);
        layer.closing_result = &closing;
        if (mode == 4) {
            ovstorage_cancel_token_cancel(layer.cancel);
        }
        ovstorage_watch_connections(layer.handle, layer.cancel,
                                    test_connection_watch_change, &result);
        assert(ovc_completion_latch_wait(&result.completed) == 0);
        ovstorage_layer_handle_destroy(layer.handle);
        assert(result.terminals == 1);
        if (mode == 0) {
            assert(result.status == OvStorage_Status_Ok && result.changes == 1);
            assert(result.snapshot->len == 2);
            assert(strcmp(result.snapshot->items[0].id, "shared-id") == 0);
            assert(strcmp(result.snapshot->items[0].owning_target, "left") == 0);
            assert(result.snapshot->items[1].owning_target == NULL);
        } else {
            assert(result.changes == 0 && result.snapshot == NULL);
            assert(result.status == (mode >= 3 ? OvStorage_Status_Cancelled
                                              : OvStorage_Status_Internal));
        }
        if (mode == 4) {
            assert(layer.stub.list_connections_calls == 0);
        } else {
            assert(layer.stub.list_connections_calls == 1);
            assert(layer.stub.connection_streams->drop_count == 1);
            assert(layer.stub.connection_streams->next_count == (mode == 0 ? 1 : 0));
        }
        ovstorage_cancel_token_destroy(layer.cancel);
        test_connection_watch_destroy(&result);
        test_connection_watch_destroy(&closing);
        stub_layer_destroy(&layer.stub);
    }

    stub_layer_init(&layer.stub, 0);
    handle = stub_layer_public_handle(&layer.stub);
    assert(handle != NULL);
    for (mode = 0; mode < 2; ++mode) {
        test_connection_watch_init(&result);
        ovstorage_watch_connections(mode == 0 ? NULL : handle, NULL,
                                    mode == 0 ? test_connection_watch_change : NULL,
                                    &result);
        assert(result.changes == 0);
        assert(result.terminals == (mode == 0 ? 1 : 0));
        if (mode == 0) {
            assert(result.status == OvStorage_Status_InvalidArgument);
        }
        test_connection_watch_destroy(&result);
    }
    ovstorage_layer_handle_destroy(handle);
    assert(layer.stub.list_connections_calls == 0);
    stub_layer_destroy(&layer.stub);
}

typedef struct TestConnectionWatchLiveResult {
    TestConnectionWatchResult terminal;
    TestConnectionWatchLayer *layer;
    ovc_completion_latch ready;
    StubConnectionStream *initial_stream;
    OvStorage_ConnectionChangeEvent events[17];
    char ids[17][64];
    char targets[17][64];
    size_t count;
} TestConnectionWatchLiveResult;

static void test_connection_watch_live_terminal(
    OvStorage_Status status, const OvStorage_Error *error, void *opaque);

static void test_connection_watch_live_change(
    const OvStorage_ConnectionChangeEvent *event,
    const OvStorage_Error *error, bool done, void *opaque)
{
    TestConnectionWatchLiveResult *result = (TestConnectionWatchLiveResult *)opaque;
    size_t index;

    if (done) {
        assert(event == NULL);
        test_connection_watch_live_terminal(
            error == NULL ? OvStorage_Status_Ok : error->code, error, opaque);
        return;
    }
    assert(event != NULL && error == NULL);
    index = result->count++;

    assert(result->terminal.terminals == 0);
    assert(index < sizeof(result->events) / sizeof(result->events[0]));
    result->events[index] = *event;
    if (event->removed_id != NULL) {
        assert(strlen(event->removed_id) < sizeof(result->ids[index]));
        strcpy(result->ids[index], event->removed_id);
        result->events[index].removed_id = result->ids[index];
    }
    if (event->removed_owning_target != NULL) {
        assert(strlen(event->removed_owning_target) < sizeof(result->targets[index]));
        strcpy(result->targets[index], event->removed_owning_target);
        result->events[index].removed_owning_target = result->targets[index];
    }
    if (index == 0) {
        StubConnectionStream *stream = result->layer->stub.connection_streams;

        assert(event->kind == OvStorage_ConnectionChangeKind_Snapshot);
        assert(event->snapshot->len == 1);
        assert(ovc_mutex_lock(&stream->mutex) == 0);
        /* The reader may prefetch its first item, but its callback follows
         * this Snapshot on the delivery thread. */
        assert(stream->next_count <= 1);
        assert(ovc_mutex_unlock(&stream->mutex) == 0);
        result->initial_stream = stream;
        assert(ovc_completion_latch_complete(&result->ready) == 0);
    } else if (result->layer->mode == 11) {
        ovstorage_cancel_token_cancel(result->layer->cancel);
    }
}

static void test_connection_watch_live_terminal(
    OvStorage_Status status, const OvStorage_Error *error, void *opaque)
{
    TestConnectionWatchLiveResult *result = (TestConnectionWatchLiveResult *)opaque;

    test_connection_watch_terminal(status, error, &result->terminal);
}

static void test_connection_watch_live(void)
{
    int mode;

    /* End, callback cancellation, blocked-pull teardown, plugin failure,
     * malformed frames, invalid stream, invalid protocol step and NUL ids. */
    for (mode = 10; mode <= 22; ++mode) {
        TestConnectionWatchLayer layer;
        TestConnectionWatchLiveResult result;
        StubConnectionStream *stream;
        size_t index;

        memset(&layer, 0, sizeof(layer));
        memset(&result, 0, sizeof(result));
        stub_layer_init(&layer.stub, 0);
        layer.stub.connections_mode = 1;
        layer.stub.row_count = 1;
        strcpy(layer.stub.rows[0].id, "initial");
        strcpy(layer.stub.rows[0].target, "original");
        layer.mode = mode;
        layer.cancel = ovstorage_cancel_token_create();
        assert(layer.cancel != NULL);
        layer.handle = stub_layer_public_handle(&layer.stub);
        assert(layer.handle != NULL);
        layer.stub.vtable.list_connections = test_connection_watch_list;
        result.layer = &layer;
        test_connection_watch_init(&result.terminal);
        assert(ovc_completion_latch_init(&result.ready) == 0);
        ovstorage_watch_connections(layer.handle, layer.cancel,
                                    test_connection_watch_live_change, &result);
        assert(ovc_completion_latch_wait(&result.ready) == 0);
        stream = result.initial_stream;
        if (mode == 12) {
            assert(ovc_mutex_lock(&stream->mutex) == 0);
            while (stream->next_count == 0) {
                assert(ovc_cond_wait(&stream->changed, &stream->mutex) == 0);
            }
            assert(ovc_mutex_unlock(&stream->mutex) == 0);
            ovstorage_layer_handle_destroy(layer.handle);
            /* Destroy joins the pump, including its terminal callback. */
            assert(result.terminal.terminals == 1);
        } else {
            assert(ovc_completion_latch_wait(&result.terminal.completed) == 0);
            ovstorage_layer_handle_destroy(layer.handle);
        }
        assert(stream->drop_count == 1);
        assert(result.terminal.terminals == 1);
        assert(result.terminal.status ==
               (mode == 10 || mode == 12 || mode == 21 ? OvStorage_Status_Ok :
                mode == 11 ? OvStorage_Status_Cancelled :
                mode == 13 ? OvStorage_Status_PermissionDenied : OvStorage_Status_Internal));
        assert(result.count == (mode == 10 ? 17u : mode == 21 ? 3u :
                                mode == 11 ? 2u : 1u));
        assert(stream->next_count == (mode == 10 ? 7 : mode == 21 ? 3 :
                                      mode == 19 ? 0 : 1));
        if (mode == 10) {
            OvStorage_Connection *added = result.events[1].connection;
            OvStorage_Connection *updated = result.events[2].connection;
            StubConnectionStream *replacement = layer.stub.connection_streams;

            assert(layer.stub.list_connections_calls == 2);
            assert(replacement != stream && replacement->retained_next == stream);
            assert(replacement->next_count == 8 && replacement->drop_count == 1);

            /* Owned payloads remain readable after plugin and handle teardown. */
            assert(result.events[1].kind == OvStorage_ConnectionChangeKind_Added);
            assert(strcmp(added->id, "added") == 0);
            assert(strcmp(added->display_name, "owned name") == 0);
            assert(added->auth_state_kind == OvStorage_ConnectionAuthStateKind_AwaitingAuth);
            assert(added->awaiting_auth_reason == OvStorage_AuthReason_RefreshTokenRevoked);
            assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Updated);
            assert(updated->auth_state_kind == OvStorage_ConnectionAuthStateKind_Authenticated);
            assert(updated->has_authenticated_expires_at);
            assert(updated->authenticated_expires_at_unix_nanos == UINT64_C(1700000000123000000));
            assert(result.events[3].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[3].removed_id, "added") == 0);
            assert(strcmp(result.events[3].removed_owning_target, "left") == 0);
            assert(result.events[4].removed_owning_target == NULL);
            assert(result.events[7].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[7].removed_id, "shared") == 0);
            assert(result.events[7].removed_owning_target == NULL);
            assert(result.events[8].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(result.events[8].snapshot->len == 2);
            assert(strcmp(result.events[8].snapshot->items[0].id, "initial") == 0);
            assert(strcmp(result.events[8].snapshot->items[1].id, "shared") == 0);
            assert(strcmp(result.events[8].snapshot->items[1].owning_target, "right") == 0);
            assert(result.events[9].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[9].removed_id, "shared") == 0);
            assert(strcmp(result.events[9].removed_owning_target, "right") == 0);
            assert(result.events[10].connection->owning_target == NULL);
            assert(result.events[11].kind == OvStorage_ConnectionChangeKind_Updated);
            assert(result.events[12].removed_owning_target == NULL);
            assert(result.events[13].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[13].removed_id, "initial") == 0);
            assert(strcmp(result.events[13].removed_owning_target, "original") == 0);
            assert(result.events[14].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(strcmp(result.events[14].snapshot->items[0].display_name, "replacement") == 0);
            assert(strcmp(result.events[15].removed_id, "shared") == 0);
            assert(strcmp(result.events[15].removed_owning_target, "right") == 0);
            assert(strcmp(result.events[16].removed_id, "initial") == 0);
            assert(result.events[16].removed_owning_target == NULL);
        } else if (mode == 21) {
            assert(layer.stub.list_connections_calls == 1);
            assert(result.events[1].kind == OvStorage_ConnectionChangeKind_Added);
            assert(strcmp(result.events[1].connection->id, "nulrow") == 0);
            assert(strcmp(result.events[1].connection->owning_target, "left") == 0);
            assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[2].removed_id, "nulrow") == 0);
            assert(strcmp(result.events[2].removed_owning_target, "left") == 0);
        } else if (mode == 22) {
            assert(layer.stub.list_connections_calls == 1);
            assert(result.events[0].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(result.events[0].snapshot->len == 1);
        }
        for (index = 0; index < result.count; ++index) {
            ovstorage_connection_destroy(result.events[index].connection);
            ovstorage_connection_list_destroy(result.events[index].snapshot);
        }
        ovstorage_cancel_token_destroy(layer.cancel);
        assert(ovc_completion_latch_destroy(&result.ready) == 0);
        test_connection_watch_destroy(&result.terminal);
        stub_layer_destroy(&layer.stub);
    }
}

typedef enum TestConnectionResyncMode {
    TEST_CONNECTION_RESYNC_REPLACE,
    TEST_CONNECTION_RESYNC_END,
    TEST_CONNECTION_RESYNC_CANCEL,
    TEST_CONNECTION_RESYNC_DESTROY,
    TEST_CONNECTION_RESYNC_CANCEL_ERROR,
    TEST_CONNECTION_RESYNC_ERROR,
    TEST_CONNECTION_RESYNC_NONZERO_STATUS,
    TEST_CONNECTION_RESYNC_INVALID_SHAPE,
    TEST_CONNECTION_RESYNC_INVALID_ROW,
    TEST_CONNECTION_RESYNC_INVALID_STREAM,
    TEST_CONNECTION_RESYNC_MISSING_RESULT
} TestConnectionResyncMode;

typedef struct TestConnectionResyncLayer {
    TestConnectionWatchLayer watch;
    TestConnectionResyncMode mode;
    ovc_completion_latch started;
    ovc_thread thread;
    BlockingPullState *blocked;
    void *listing;
    OvStoragePlugin_OnComplete complete;
    void *complete_data;
} TestConnectionResyncLayer;

static void test_connection_resync_complete(
    int32_t status, void *value, OvStoragePlugin_Error *error, void *opaque)
{
    TestConnectionResyncLayer *layer = (TestConnectionResyncLayer *)opaque;
    OvStoragePlugin_ListConnectionsResult *listing =
        (OvStoragePlugin_ListConnectionsResult *)value;

    assert(status == OvStoragePlugin_FFI_STATUS_OK && error == NULL);
    if (layer->mode == TEST_CONNECTION_RESYNC_REPLACE ||
        layer->mode == TEST_CONNECTION_RESYNC_NONZERO_STATUS) {
        StubConnectionFrame frame = layer->watch.stub.rows[0];

        frame.kind = 1;
        strcpy(frame.display_name, "live update");
        ovstorage_c_source_stub_connections_push(&layer->watch.stub, frame);
        frame.kind = 2;
        ovstorage_c_source_stub_connections_push(&layer->watch.stub, frame);
        frame.kind = 5;
        ovstorage_c_source_stub_connections_push(&layer->watch.stub, frame);
        if (layer->mode == TEST_CONNECTION_RESYNC_NONZERO_STATUS) {
            /* A valid envelope without an error is success, regardless of status. */
            status = OvStoragePlugin_FFI_STATUS_ERR;
        }
    } else if (layer->mode == TEST_CONNECTION_RESYNC_ERROR ||
               layer->mode == TEST_CONNECTION_RESYNC_CANCEL_ERROR) {
        error = (OvStoragePlugin_Error *)ovc_abi_alloc(sizeof(*error));
        assert(error != NULL);
        memset(error, 0, sizeof(*error));
        error->code = OvStoragePlugin_ErrorCode_PermissionDenied;
        error->message_ptr = test_owned_str("resync denied").ptr;
        error->message_len = strlen("resync denied");
        /* An error is failure even with OK status. Returning the envelope
         * as well exercises defensive error cleanup. */
    } else if (layer->mode == TEST_CONNECTION_RESYNC_INVALID_SHAPE) {
        listing->snapshot.updates = false;
    } else if (layer->mode == TEST_CONNECTION_RESYNC_INVALID_ROW) {
        ovc_abi_free(listing->snapshot.connections.ptr[0].id.id.ptr);
        memset(&listing->snapshot.connections.ptr[0].id, 0,
               sizeof(listing->snapshot.connections.ptr[0].id));
    } else if (layer->mode == TEST_CONNECTION_RESYNC_INVALID_STREAM) {
        listing->updates->next_fn = NULL;
    } else if (layer->mode == TEST_CONNECTION_RESYNC_MISSING_RESULT) {
        ovstorage_plugin_list_connections_result_free(listing);
        value = NULL;
    }
    if (layer->blocked != NULL) {
        blocking_pull_drop(layer->blocked);
    }
    layer->complete(status, value, error, layer->complete_data);
}

static void test_connection_resync_finish(void *opaque)
{
    TestConnectionResyncLayer *layer = (TestConnectionResyncLayer *)opaque;

    (void)blocking_pull_next(layer->blocked);
    test_connection_resync_complete(OvStoragePlugin_FFI_STATUS_OK,
                                    layer->listing, NULL, layer);
}

static void test_connection_resync_hold(
    int32_t status, void *value, OvStoragePlugin_Error *error, void *opaque)
{
    TestConnectionResyncLayer *layer = (TestConnectionResyncLayer *)opaque;

    assert(status == OvStoragePlugin_FFI_STATUS_OK && error == NULL);
    layer->listing = value;
}

static void test_connection_resync_list(
    void *opaque, const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete complete, void *user_data)
{
    TestConnectionResyncLayer *layer = (TestConnectionResyncLayer *)opaque;

    assert(request->struct_size == sizeof(*request));
    if (layer->watch.stub.list_connections_calls == 0) {
        stub_list_connections(&layer->watch.stub, request, cancel,
                              complete, user_data);
        return;
    }
    layer->complete = complete;
    layer->complete_data = user_data;
    if (layer->mode == TEST_CONNECTION_RESYNC_CANCEL ||
        layer->mode == TEST_CONNECTION_RESYNC_DESTROY ||
        layer->mode == TEST_CONNECTION_RESYNC_CANCEL_ERROR) {
        /* Complete asynchronously after cancellation wakes the producer.
         * The pump must wait without occupying a runtime worker. */
        layer->blocked = blocking_pull_create(cancel, 1);
        stub_list_connections(&layer->watch.stub, request, cancel,
                              test_connection_resync_hold, layer);
        assert(ovc_thread_create(&layer->thread, test_connection_resync_finish,
                                layer) == 0);
        assert(ovc_completion_latch_complete(&layer->started) == 0);
        return;
    }
    if (layer->mode == TEST_CONNECTION_RESYNC_END) {
        layer->watch.stub.connections_mode = 2;
    }
    stub_list_connections(&layer->watch.stub, request, cancel,
                          test_connection_resync_complete, layer);
}

static void test_connection_resync_change(
    const OvStorage_ConnectionChangeEvent *event,
    const OvStorage_Error *error, bool done, void *opaque)
{
    TestConnectionWatchLiveResult *result = (TestConnectionWatchLiveResult *)opaque;
    TestConnectionResyncLayer *layer = (TestConnectionResyncLayer *)result->layer;

    if (!done) {
        test_connection_watch_live_change(event, error, false, opaque);
        return;
    }
    assert(event == NULL);
    if (layer->mode == TEST_CONNECTION_RESYNC_ERROR) {
        assert(error != NULL && strcmp(error->message, "resync denied") == 0);
    } else if (layer->mode >= TEST_CONNECTION_RESYNC_INVALID_SHAPE) {
        assert(error != NULL && strcmp(error->message,
               "could not convert a connection change event") == 0);
    }
    test_connection_watch_live_terminal(
        error == NULL ? OvStorage_Status_Ok : error->code, error, opaque);
}

static void test_connection_watch_resync(void)
{
    int mode;

    for (mode = TEST_CONNECTION_RESYNC_REPLACE;
         mode <= TEST_CONNECTION_RESYNC_MISSING_RESULT; ++mode) {
        TestConnectionResyncLayer layer;
        TestConnectionWatchLiveResult result;
        StubConnectionStream *old_stream;
        StubConnectionStream *replacement;
        StubConnectionFrame frame;
        size_t index;
        bool blocked = mode >= TEST_CONNECTION_RESYNC_CANCEL &&
                       mode <= TEST_CONNECTION_RESYNC_CANCEL_ERROR;
        bool replaced = mode == TEST_CONNECTION_RESYNC_REPLACE ||
                        mode == TEST_CONNECTION_RESYNC_NONZERO_STATUS;
        bool success = replaced || mode == TEST_CONNECTION_RESYNC_END;

        memset(&layer, 0, sizeof(layer));
        memset(&result, 0, sizeof(result));
        stub_layer_init(&layer.watch.stub, 0);
        layer.mode = (TestConnectionResyncMode)mode;
        layer.watch.stub.connections_mode = 1;
        layer.watch.stub.row_count = 1;
        strcpy(layer.watch.stub.rows[0].id, "initial");
        strcpy(layer.watch.stub.rows[0].target, "original");
        layer.watch.cancel = ovstorage_cancel_token_create();
        assert(layer.watch.cancel != NULL);
        layer.watch.handle = stub_layer_public_handle(&layer.watch.stub);
        assert(layer.watch.handle != NULL);
        layer.watch.stub.vtable.list_connections = test_connection_resync_list;
        result.layer = &layer.watch;
        test_connection_watch_init(&result.terminal);
        assert(ovc_completion_latch_init(&result.ready) == 0);
        assert(ovc_completion_latch_init(&layer.started) == 0);
        ovstorage_watch_connections(layer.watch.handle, layer.watch.cancel,
                                    test_connection_resync_change, &result);
        assert(ovc_completion_latch_wait(&result.ready) == 0);

        /* Hold the producer lock until both missed updates and the final
         * snapshot state are visible to the resync listing. */
        assert(ovc_mutex_lock(&layer.watch.stub.mutex) == 0);
        old_stream = layer.watch.stub.connection_streams;
        memset(&frame, 0, sizeof(frame));
        frame.kind = 4;
        stub_connections_push_locked(&layer.watch.stub, frame);
        frame = layer.watch.stub.rows[0];
        frame.kind = 1;
        strcpy(frame.display_name, "missed update");
        stub_connections_push_locked(&layer.watch.stub, frame);
        strcpy(frame.display_name, "final snapshot");
        frame.auth_tag = OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        frame.expires_at_unix_ms = 1700000000123;
        stub_connections_push_locked(&layer.watch.stub, frame);
        strcpy(layer.watch.stub.rows[0].target, "replacement");
        assert(ovc_mutex_unlock(&layer.watch.stub.mutex) == 0);

        if (blocked) {
            assert(ovc_completion_latch_wait(&layer.started) == 0);
            blocking_pull_wait_entered(layer.blocked);
            if (mode == TEST_CONNECTION_RESYNC_DESTROY) {
                ovstorage_layer_handle_destroy(layer.watch.handle);
            } else {
                ovstorage_cancel_token_cancel(layer.watch.cancel);
            }
        }
        assert(ovc_completion_latch_wait(&result.terminal.completed) == 0);
        if (mode != TEST_CONNECTION_RESYNC_DESTROY) {
            ovstorage_layer_handle_destroy(layer.watch.handle);
        }
        if (blocked) {
            assert(ovc_thread_join(&layer.thread) == 0);
            blocking_pull_assert_dropped_once(layer.blocked);
            blocking_pull_destroy(layer.blocked);
        }
        assert(result.terminal.terminals == 1);
        assert(result.terminal.status ==
               (success || mode == TEST_CONNECTION_RESYNC_DESTROY ? OvStorage_Status_Ok :
                blocked ? OvStorage_Status_Cancelled :
                mode == TEST_CONNECTION_RESYNC_ERROR ? OvStorage_Status_PermissionDenied :
                OvStorage_Status_Internal));
        assert(layer.watch.stub.list_connections_calls == 2);
        assert(old_stream->next_count == 1 && old_stream->drop_count == 1);
        assert(old_stream->head == 1 && old_stream->tail == 3);
        replacement = layer.watch.stub.connection_streams;
        if (mode == TEST_CONNECTION_RESYNC_END) {
            assert(replacement == old_stream);
        } else {
            assert(replacement != old_stream);
            assert(replacement->retained_next == old_stream);
            assert(replacement->drop_count == 1);
            assert(replacement->next_count ==
                   (replaced ? 3 : 0));
        }
        assert(result.count == (replaced ? 4u :
                                mode == TEST_CONNECTION_RESYNC_END ? 2u : 1u));
        assert(strcmp(result.events[0].snapshot->items[0].owning_target, "original") == 0);
        if (success) {
            const OvStorage_Connection *row;

            assert(result.events[1].kind == OvStorage_ConnectionChangeKind_Snapshot);
            assert(result.events[1].snapshot->len == 1);
            row = &result.events[1].snapshot->items[0];
            assert(strcmp(row->display_name, "final snapshot") == 0);
            assert(strcmp(row->owning_target, "replacement") == 0);
            assert(row->auth_state_kind == OvStorage_ConnectionAuthStateKind_Authenticated);
            assert(row->has_authenticated_expires_at);
            assert(row->authenticated_expires_at_unix_nanos == UINT64_C(1700000000123000000));
        }
        if (replaced) {
            assert(result.events[2].kind == OvStorage_ConnectionChangeKind_Updated);
            assert(strcmp(result.events[2].connection->display_name, "live update") == 0);
            assert(result.events[3].kind == OvStorage_ConnectionChangeKind_Removed);
            assert(strcmp(result.events[3].removed_id, "initial") == 0);
            assert(strcmp(result.events[3].removed_owning_target, "replacement") == 0);
        }
        for (index = 0; index < result.count; ++index) {
            ovstorage_connection_destroy(result.events[index].connection);
            ovstorage_connection_list_destroy(result.events[index].snapshot);
        }
        ovstorage_cancel_token_destroy(layer.watch.cancel);
        assert(ovc_completion_latch_destroy(&layer.started) == 0);
        assert(ovc_completion_latch_destroy(&result.ready) == 0);
        test_connection_watch_destroy(&result.terminal);
        stub_layer_destroy(&layer.watch.stub);
    }
}

int ovstorage_c_source_stream_concurrency(void)
{
    static const uint8_t expected[] = "two runtime workers live";
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    OvStorage_CancelToken *cancel;
    OvStorage_StatOptions stat_options;
    OvStorage_ReadOptions read_options;
    TestAuthResult auth;
    TestIoResult stat_result;
    TestIoResult read_result;
    BlockingPullState *pull;

    test_stub_connections();
    test_stub_connection_auth_slots();
    test_stub_connection_scripts();
    test_connection_watch_snapshot();
    test_connection_watch_live();
    test_connection_watch_resync();
    assert(ovc_runtime_worker_count() == 2);
    stub_layer_init(&layer, 1);
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    test_public_get_latest_version(handle);
    test_public_connection_operations(handle);
    test_public_write_stream(handle);
    test_public_write_stream_error(handle,
                                   1,
                                   OvStorage_Status_ObjectModified,
                                   "stream source changed");
    test_public_write_stream_error(handle,
                                   2,
                                   OvStorage_Status_NoRoute,
                                   "write stream producer failed");
    test_public_redirect_write(&layer, handle);
    cancel = ovstorage_cancel_token_create();
    assert(cancel != NULL);
    test_auth_result_init(&auth);
    ovstorage_authenticate_connection(handle,
                                      "stub",
                                      "concurrent",
                                      OvStorage_InteractiveAuthCapability_None,
                                      false,
                                      cancel,
                                      test_auth_complete,
                                      &auth);
    pull = layer.last_pull;
    assert(pull != NULL);
    blocking_pull_wait_entered(pull);

    memset(&stat_options, 0, sizeof(stat_options));
    memset(&read_options, 0, sizeof(read_options));
    test_io_result_init(&stat_result);
    test_io_result_init(&read_result);
    ovstorage_stat(handle,
                   "test://concurrent/object",
                   &stat_options,
                   NULL,
                   test_info_complete,
                   &stat_result);
    ovstorage_read_bytes(handle,
                         "test://concurrent/object",
                         &read_options,
                         NULL,
                         test_read_complete,
                         &read_result);
    test_io_result_wait(&stat_result);
    test_io_result_wait(&read_result);
    if (layer.barrier_arrivals != 2 || layer.barrier_timed_out) {
        streams_fail_line(__func__, __LINE__);
        fprintf(stderr, "stat/read rendezvous did not finish within 5 s: "
                "barrier_arrivals=%d, expected=2, barrier_timed_out=%d\n",
                layer.barrier_arrivals, layer.barrier_timed_out);
        streams_fail();
    }
    assert(stat_result.status == OvStorage_Status_Ok);
    assert(!stat_result.had_error);
    assert(stat_result.callback_count == 1);
    assert(stat_result.info != NULL);
    assert(read_result.status == OvStorage_Status_Ok);
    assert(!read_result.had_error);
    assert(read_result.callback_count == 1);
    assert(read_result.info != NULL);
    assert(read_result.bytes.len == sizeof(expected) - 1);
    assert(memcmp(read_result.bytes.data,
                  expected,
                  sizeof(expected) - 1) == 0);

    ovstorage_cancel_token_cancel(cancel);
    test_auth_result_wait(&auth);
    assert(auth.callback_count == 1);
    assert(auth.terminal_count == 1);
    assert(auth.terminal_had_error);
    assert(auth.terminal_error_code == OvStorage_Status_Cancelled);
    ovstorage_layer_handle_destroy(handle);
    assert(auth.callback_count == 1);
    assert(auth.event_count == 0);
    assert(auth.terminal_count == 1);
    assert(auth.terminal_had_error);
    assert(auth.terminal_error_code == OvStorage_Status_Cancelled);
    assert(!auth.bad_shape);
    blocking_pull_assert_dropped_once(pull);
    assert(layer.drop_count == 1);
    assert(ovc_runtime_worker_count() == 2);

    test_io_result_destroy(&stat_result);
    test_io_result_destroy(&read_result);
    test_auth_result_destroy(&auth);
    ovstorage_cancel_token_destroy(cancel);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
    return EXIT_SUCCESS;
}

static void test_auth_terminal_case(int failed_events,
                                    int cancelled,
                                    int succeeded,
                                    int stream_error,
                                    OvStorage_Status expected_code,
                                    const char *expected_name,
                                    const char *expected_message)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    TestAuthResult result;
    BlockingPullState *pull;
    int event_count = failed_events + cancelled + succeeded;

    stub_layer_init(&layer, 0);
    layer.yield_failed_events = failed_events;
    layer.yield_cancelled = cancelled;
    layer.yield_credentials_success = succeeded;
    layer.fail_auth = stream_error;
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);
    test_auth_result_init(&result);
    ovstorage_authenticate_connection(handle,
                                      "stub",
                                      "terminal",
                                      OvStorage_InteractiveAuthCapability_None,
                                      false,
                                      NULL,
                                      test_auth_complete,
                                      &result);
    pull = layer.last_pull;
    assert(pull != NULL);
    test_auth_result_wait(&result);
    /* Destroying the handle also waits for terminal cleanup, so these
     * assertions cover both the final fire and teardown without extra fires. */
    ovstorage_layer_handle_destroy(handle);
    assert(result.callback_count == event_count + 1);
    assert(result.event_count == event_count);
    assert(result.terminal_count == 1);
    assert(result.terminal_had_error == (expected_code != OvStorage_Status_Ok));
    assert(result.terminal_error_code == expected_code);
    assert(!result.bad_shape);
    if (expected_name != NULL) {
        assert(result.terminal_code_name != NULL);
        assert(strcmp(result.terminal_code_name, expected_name) == 0);
    }
    if (expected_message != NULL) {
        assert(strcmp(result.terminal_message, expected_message) == 0);
    }
    blocking_pull_assert_dropped_once(pull);
    assert(layer.drop_count == 1);
    test_auth_result_destroy(&result);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
}

int ovstorage_c_source_auth_terminal_contract(void)
{
    test_auth_terminal_case(0, 0, 0, 0, OvStorage_Status_Ok, NULL, NULL);
    /* Replacing a Failed event must release its copy; only the last event
     * decides the result when the stream ends normally. */
    test_auth_terminal_case(2, 0, 0, 0, OvStorage_Status_PermissionDenied,
                            "AuthRequired", "last auth failure");
    test_auth_terminal_case(1, 0, 1, 0, OvStorage_Status_Ok, NULL, NULL);
    test_auth_terminal_case(1, 1, 0, 0, OvStorage_Status_Cancelled,
                            "Cancelled", "authentication was cancelled");
    test_auth_terminal_case(1, 0, 0, 1, OvStorage_Status_Transient,
                            "Transient", "stub auth transient failure");
    return EXIT_SUCCESS;
}

int ovstorage_c_source_auth_terminal_after_failed_event(void)
{
    test_auth_terminal_case(1, 0, 0, 0, OvStorage_Status_PermissionDenied,
                            "AuthRequired", "last auth failure");
    return EXIT_SUCCESS;
}

int ovstorage_c_source_auth_terminal_after_cancelled_event(void)
{
    test_auth_terminal_case(0, 1, 0, 0, OvStorage_Status_Cancelled,
                            "Cancelled", "authentication was cancelled");
    return EXIT_SUCCESS;
}

int ovstorage_c_source_auth_terminal_after_succeeded_event(void)
{
    test_auth_terminal_case(0, 0, 1, 0, OvStorage_Status_Ok, NULL, "");
    return EXIT_SUCCESS;
}

/* End-to-end coverage for ovc_dispatch_secret_bundle_from_plugin (the
 * decode a Succeeded auth event's credentials go through) and its inverse,
 * ovc_dispatch_secret_bundle_copy (the encode update_connection_credentials
 * uses to hand a host SecretBundle back to a plugin). Every existing
 * credential test installs a public SecretBundle directly, bypassing the
 * decode entirely; this drives a real plugin auth flow to a Succeeded
 * event carrying one entry per SecretValue variant, takes the bundle
 * ovstorage_auth_event_take_succeeded_credentials hands back, forwards it
 * through update_connection_credentials, and asserts what the stub plugin
 * receives on the other side still matches -- proving the decode dropped
 * nothing (including the OAuth expiry's ms -> ns -> ms round trip)
 * without needing a bundle-inspection API the public surface doesn't
 * have. */
int ovstorage_c_source_auth_credentials_round_trip(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    TestAuthCredentialsResult auth_result;
    TestConnResult update_result;
    BlockingPullState *pull;
    OvStorage_SecretBundle *taken;

    stub_layer_init(&layer, 0);
    layer.yield_credentials_success = 1;
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);

    test_auth_credentials_result_init(&auth_result);
    ovstorage_authenticate_connection(handle,
                                      "stub",
                                      "cred-conn",
                                      OvStorage_InteractiveAuthCapability_None,
                                      false,
                                      NULL,
                                      test_auth_credentials_complete,
                                      &auth_result);
    pull = layer.last_pull;
    assert(pull != NULL);
    test_auth_credentials_result_wait(&auth_result);
    assert(auth_result.callback_count == 2);
    assert(auth_result.event_count == 1);
    assert(auth_result.terminal_count == 1);
    assert(!auth_result.terminal_had_error);
    assert(auth_result.terminal_error_code == OvStorage_Status_Ok);
    assert(!auth_result.bad_shape);
    assert(auth_result.succeeded_seen);
    taken = auth_result.taken_credentials;
    assert(taken != NULL);
    test_auth_credentials_result_destroy(&auth_result);

    test_conn_result_init(&update_result);
    ovstorage_update_connection_credentials(handle,
                                            "test://credentials-target",
                                            "cred-conn",
                                            &taken,
                                            NULL,
                                            test_conn_complete,
                                            &update_result);
    test_conn_result_wait(&update_result);
    assert(update_result.callback_count == 1);
    assert(update_result.status == OvStorage_Status_Ok);
    /* Per the ownership contract on OvStorage_SecretBundle**: the slot is
     * NULL exactly when the call took ownership, which a successful update
     * always does -- so this is not "probably freed", it is the documented
     * postcondition of status == Ok. */
    assert(taken == NULL);
    ovstorage_secret_bundle_destroy(taken);
    test_conn_result_destroy(&update_result);

    assert(ovc_mutex_lock(&layer.mutex) == 0);
    assert(layer.captured_update_credentials_present);
    stub_credentials_entries_assert_round_tripped(
        &layer.captured_update_credentials.entries);
    stub_secret_bundle_free(&layer.captured_update_credentials);
    layer.captured_update_credentials_present = 0;
    assert(ovc_mutex_unlock(&layer.mutex) == 0);

    ovstorage_layer_handle_destroy(handle);
    blocking_pull_assert_dropped_once(pull);
    assert(layer.drop_count == 1);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
    return EXIT_SUCCESS;
}

/* A present-but-empty plugin `SecretBundle` (`present == true`,
 * `entries.len == 0`) is a valid, explicit request to replace/clear
 * credentials -- distinct from the field being absent altogether
 * (`present == false`). `ovc_dispatch_secret_bundle_from_plugin` must
 * therefore hand back a real, non-NULL, zero-entry bundle for it rather
 * than collapsing it to NULL, the sentinel
 * `ovstorage_auth_event_take_succeeded_credentials` also uses for "no
 * credentials field was reported": collapsing the two would make the
 * caller skip the credentials update the plugin asked for. */
int ovstorage_c_source_auth_credentials_empty_bundle_present(void)
{
    StubLayer layer;
    OvStorage_LayerHandle *handle;
    TestAuthCredentialsResult auth_result;
    TestConnResult update_result;
    BlockingPullState *pull;
    OvStorage_SecretBundle *taken;

    stub_layer_init(&layer, 0);
    layer.yield_credentials_success_empty = 1;
    handle = stub_layer_public_handle(&layer);
    assert(handle != NULL);

    test_auth_credentials_result_init(&auth_result);
    ovstorage_authenticate_connection(handle,
                                      "stub",
                                      "cred-conn",
                                      OvStorage_InteractiveAuthCapability_None,
                                      false,
                                      NULL,
                                      test_auth_credentials_complete,
                                      &auth_result);
    pull = layer.last_pull;
    assert(pull != NULL);
    test_auth_credentials_result_wait(&auth_result);
    assert(auth_result.callback_count == 2);
    assert(auth_result.event_count == 1);
    assert(auth_result.terminal_count == 1);
    assert(!auth_result.terminal_had_error);
    assert(auth_result.terminal_error_code == OvStorage_Status_Ok);
    assert(!auth_result.bad_shape);
    assert(auth_result.succeeded_seen);
    taken = auth_result.taken_credentials;
    /* The crux of the contract: an empty-but-present bundle must decode to
     * a real bundle, not NULL. */
    assert(taken != NULL);
    test_auth_credentials_result_destroy(&auth_result);

    test_conn_result_init(&update_result);
    ovstorage_update_connection_credentials(handle,
                                            "test://credentials-target",
                                            "cred-conn",
                                            &taken,
                                            NULL,
                                            test_conn_complete,
                                            &update_result);
    test_conn_result_wait(&update_result);
    assert(update_result.callback_count == 1);
    assert(update_result.status == OvStorage_Status_Ok);
    assert(taken == NULL);
    ovstorage_secret_bundle_destroy(taken);
    test_conn_result_destroy(&update_result);

    assert(ovc_mutex_lock(&layer.mutex) == 0);
    assert(layer.captured_update_credentials_present);
    /* The empty bundle must reach the plugin as an empty entry list, not
     * be silently skipped -- the whole point of not collapsing it to
     * NULL earlier. */
    assert(layer.captured_update_credentials.entries.len == 0);
    stub_secret_bundle_free(&layer.captured_update_credentials);
    layer.captured_update_credentials_present = 0;
    assert(ovc_mutex_unlock(&layer.mutex) == 0);

    ovstorage_layer_handle_destroy(handle);
    blocking_pull_assert_dropped_once(pull);
    assert(layer.drop_count == 1);
    blocking_pull_destroy(pull);
    stub_layer_destroy(&layer);
    return EXIT_SUCCESS;
}

int ovstorage_c_source_inspect_contract(const char *fixture_path)
{
    static const char expected_kind[] = "cc-test-inspect";
    static const char expected_display_name[] = "C source inspect fixture";
    OvStorage_KindDescriptorList *descriptors;
    OvStorage_Error error;
    const char *value;
    size_t length;

    memset(&error, 0, sizeof(error));
    descriptors = NULL;
    assert(ovstorage_inspect_plugin(fixture_path,
                                    true,
                                    &descriptors,
                                    &error) == OvStorage_Status_Ok);
    assert(descriptors != NULL);
    assert(ovstorage_kind_descriptor_list_len(descriptors) == 1);
    assert(ovstorage_kind_descriptor_list_item_layer_type(descriptors, 0) ==
           (int32_t)OvStoragePlugin_LayerType_Backend);
    value = ovstorage_kind_descriptor_list_item_kind(descriptors, 0, &length);
    assert(value != NULL);
    assert(length == sizeof(expected_kind) - 1);
    assert(memcmp(value, expected_kind, length) == 0);
    value = ovstorage_kind_descriptor_list_item_display_name(descriptors,
                                                             0,
                                                             &length);
    assert(value != NULL);
    assert(length == sizeof(expected_display_name) - 1);
    assert(memcmp(value, expected_display_name, length) == 0);

    /* Contract note: this test intentionally inspects exactly once and makes
     * no unload assertion. Every successful call copies the descriptors but
     * pins another mapping until process exit. The distribution README's
     * "Header inventory" points to the frozen include/ovstorage.h contract;
     * its ovstorage_inspect_plugin warning is normative for that lifetime. */
    ovstorage_kind_descriptor_list_destroy(descriptors);
    ovstorage_error_clear(&error);
    return EXIT_SUCCESS;
}

#endif /* OVC_INSPECT_FIXTURE */
