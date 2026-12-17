/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Pins the authentication code names `ovstorage.h` promises are stable C ABI.
 *
 * `ovstorage_error_code_name` documents that the plugin code names
 * "AuthRequired", "AuthExpired" and "AuthCancelled" will never change, and
 * hosts match those exact spellings to tell a sign-in gap from a real
 * permission refusal behind the folded `OvStorage_Status_PermissionDenied`.
 * The names come from a hand-written table, so a variant rename or table edit
 * would break that promise silently; this driver catches it.
 *
 * Each case imports a stub Layer that reports one auth plugin code through
 * a failed stat, an AuthFailed connection row, and a Failed auth event.
 * Public API checks pin the folded status and promised literal on all three
 * surfaces, including auth_failed_code_name and as.failed.code_name, and
 * verify that the final auth callback preserves the Failed event's error.
 */

#include "../../../../ovstorage-c-source/src/internal.h"
#include "ovstorage.h"
#include "ovstorage_defaults.h"
#include "ovstorage_plugin.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Generous enough that a loaded CI runner never trips it, short enough that a
 * missing callback is reported rather than waited out until the job times
 * out. */
#define AUTH_CODE_TIMEOUT_NS UINT64_C(30000000000) /* 30s */

typedef struct {
    OvStoragePlugin_LayerVTableV1 vtable;
    OvStoragePlugin_ErrorCode code;
} AuthCodeStub;

typedef struct {
    ovc_completion_latch completed;
    int callback_count;
    OvStorage_Status status;
    OvStorage_Info *info;
    const char *code_name; /* static, process-lifetime */
} AuthCodeCompletion;

typedef struct {
    ovc_completion_latch completed;
    int callback_count;
    OvStorage_Status status;
    OvStorage_ConnectionList *list;
    int had_error;
} AuthCodeListCompletion;

typedef struct {
    OvStoragePlugin_ErrorCode code;
    bool yielded;
} AuthCodeStreamState;

typedef struct {
    ovc_completion_latch completed;
    const char *expected;
    int event_count;
    int terminal_count;
    int bad_shape;
} AuthCodeEventResult;

/*
 * Wait for `latch` with every wait bounded. A timeout aborts instead of
 * returning: the callback that never ran still holds a pointer into the
 * caller's stack frame, and a late completion would write into memory the
 * next case has reused.
 */
static int auth_code_latch_wait(ovc_completion_latch *latch,
                                const char *expected,
                                const char *operation)
{
    int result;
    int unlock_result;
    int completed;

    result = ovc_mutex_lock(&latch->mutex);
    if (result != 0) {
        return result;
    }
    while (!latch->completed && result == 0) {
        result = ovc_cond_timedwait_ns(&latch->condition, &latch->mutex,
                                       AUTH_CODE_TIMEOUT_NS);
    }
    completed = latch->completed;
    unlock_result = ovc_mutex_unlock(&latch->mutex);
    if (completed) {
        return unlock_result;
    }
    if (result == ETIMEDOUT) {
        fprintf(stderr, "%s: %s did not complete within %llus\n", expected,
                operation,
                (unsigned long long)(AUTH_CODE_TIMEOUT_NS /
                                     UINT64_C(1000000000)));
        fflush(stderr);
        abort();
    }
    return result != 0 ? result : unlock_result;
}

static OvStoragePlugin_Str auth_code_owned_str(const char *value)
{
    OvStoragePlugin_Str result;

    result.len = strlen(value);
    /* The dispatcher frees plugin payloads with the matching ABI allocator. */
    result.ptr = (char *)ovc_abi_alloc(result.len == 0 ? 1 : result.len);
    assert(result.ptr != NULL);
    if (result.len == 0) {
        result.ptr[0] = '\0';
    } else {
        memcpy(result.ptr, value, result.len);
    }
    return result;
}

static OvStoragePlugin_Error *auth_code_error(OvStoragePlugin_ErrorCode code)
{
    static const char message[] = "stub authentication failure";
    OvStoragePlugin_Error *error;

    error = (OvStoragePlugin_Error *)ovc_abi_alloc(sizeof(*error));
    if (error == NULL) {
        return NULL;
    }
    error->message_len = sizeof(message) - 1;
    error->message_ptr = (char *)ovc_abi_alloc(error->message_len);
    if (error->message_ptr == NULL) {
        ovc_abi_free(error);
        return NULL;
    }
    memcpy(error->message_ptr, message, error->message_len);
    error->code = code;
    error->context = NULL;
    error->next_action.present = false;
    return error;
}

static void auth_code_stat(void *state,
                           const OvStoragePlugin_StatRequest *request,
                           const OvStoragePlugin_CancelTokenFFI *cancel,
                           OvStoragePlugin_OnComplete on_complete,
                           void *user_data)
{
    AuthCodeStub *stub = (AuthCodeStub *)state;

    (void)cancel;
    ovstorage_plugin_stat_request_release(request);
    on_complete(OvStoragePlugin_FFI_STATUS_ERR,
                NULL,
                auth_code_error(stub->code),
                user_data);
}

static void auth_code_drop(void *state)
{
    (void)state;
}

static void auth_code_list_connections(
    void *state,
    const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    AuthCodeStub *stub = (AuthCodeStub *)state;
    OvStoragePlugin_ListConnectionsResult *result;
    OvStoragePlugin_Connection *connection;

    (void)cancel;
    ovstorage_plugin_list_connections_request_release(request);
    result = (OvStoragePlugin_ListConnectionsResult *)ovc_abi_alloc(
        sizeof(*result));
    assert(result != NULL);
    memset(result, 0, sizeof(*result));
    connection = (OvStoragePlugin_Connection *)ovc_abi_alloc(
        sizeof(*connection));
    assert(connection != NULL);
    memset(connection, 0, sizeof(*connection));
    connection->id.id = auth_code_owned_str("conn");
    connection->backend_kind = auth_code_owned_str("stub");
    connection->display_name = auth_code_owned_str("Auth code stub");
    connection->source.tag = OvStoragePlugin_ConnectionSourceTag_Runtime;
    connection->auth_state.tag = OvStoragePlugin_ConnectionAuthStateTag_AuthFailed;
    connection->auth_state.auth_failed.error_code = stub->code;
    connection->auth_state.auth_failed.error_message =
        auth_code_owned_str("stub authentication failure");
    connection->auth_state.auth_failed.attempts = 1;
    result->snapshot.connections.ptr = connection;
    result->snapshot.connections.len = 1;
    result->snapshot.updates = false;
    result->updates = NULL;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

static uint32_t auth_code_next(
    void *state,
    OvStoragePlugin_AuthEvent *out_event,
    OvStoragePlugin_Error *out_error)
{
    AuthCodeStreamState *stream = (AuthCodeStreamState *)state;

    (void)out_error;
    if (stream->yielded) {
        return OvStoragePlugin_StreamStep_Ended;
    }
    memset(out_event, 0, sizeof(*out_event));
    out_event->tag = OvStoragePlugin_AuthEventTag_Failed;
    out_event->failed.error_code = stream->code;
    out_event->failed.error_message =
        auth_code_owned_str("stub authentication failure");
    stream->yielded = true;
    return OvStoragePlugin_StreamStep_Yielded;
}

static void auth_code_stream_drop(void *state)
{
    ovc_abi_free(state);
}

static void auth_code_authenticate(
    void *state,
    const OvStoragePlugin_AuthenticateRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    AuthCodeStub *stub = (AuthCodeStub *)state;
    AuthCodeStreamState *stream_state;
    OvStoragePlugin_AuthEventStream *stream;

    (void)cancel;
    ovstorage_plugin_authenticate_request_release(request);
    stream_state = (AuthCodeStreamState *)ovc_abi_alloc(sizeof(*stream_state));
    assert(stream_state != NULL);
    stream_state->code = stub->code;
    stream_state->yielded = false;
    stream = (OvStoragePlugin_AuthEventStream *)ovc_abi_alloc(sizeof(*stream));
    assert(stream != NULL);
    stream->state = stream_state;
    stream->next_fn = auth_code_next;
    stream->drop_fn = auth_code_stream_drop;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, stream, NULL, user_data);
}

static void auth_code_on_info(OvStorage_Status status,
                              OvStorage_Info *info,
                              const OvStorage_Error *error,
                              void *user_data)
{
    AuthCodeCompletion *completion = (AuthCodeCompletion *)user_data;

    completion->status = status;
    completion->info = info;
    completion->code_name = ovstorage_error_code_name(error);
    ++completion->callback_count;
    (void)ovc_completion_latch_complete(&completion->completed);
}

static int auth_code_stat_case(OvStorage_LayerHandle *handle,
                               const char *expected)
{
    AuthCodeCompletion completion;
    int ok;

    memset(&completion, 0, sizeof(completion));
    completion.status = OvStorage_Status_Internal;
    if (ovc_completion_latch_init(&completion.completed) != 0) {
        return 0;
    }
    ovstorage_stat(handle, "stub://auth/a.bin", NULL, NULL,
                   auth_code_on_info, &completion);
    ok = auth_code_latch_wait(&completion.completed, expected, "stat") == 0;
    ok = ok && completion.callback_count == 1 &&
         completion.status == OvStorage_Status_PermissionDenied &&
         completion.info == NULL && completion.code_name != NULL &&
         strcmp(completion.code_name, expected) == 0;
    if (!ok) {
        fprintf(stderr,
                "%s: stat completed %d time(s) with status %d and code name "
                "%s; expected PermissionDenied and the stable name\n",
                expected,
                completion.callback_count,
                (int)completion.status,
                completion.code_name == NULL ? "(null)"
                                             : completion.code_name);
    }
    ovstorage_info_destroy(completion.info);
    (void)ovc_completion_latch_destroy(&completion.completed);
    return ok;
}

static void auth_code_on_list(OvStorage_Status status,
                              OvStorage_ConnectionList *list,
                              const OvStorage_Error *error,
                              void *user_data)
{
    AuthCodeListCompletion *completion = (AuthCodeListCompletion *)user_data;

    completion->status = status;
    completion->list = list;
    completion->had_error = error != NULL;
    ++completion->callback_count;
    (void)ovc_completion_latch_complete(&completion->completed);
}

static int auth_code_list_case(OvStorage_LayerHandle *handle,
                               const char *expected)
{
    AuthCodeListCompletion completion;
    const OvStorage_Connection *connection;
    int ok;

    memset(&completion, 0, sizeof(completion));
    completion.status = OvStorage_Status_Internal;
    if (ovc_completion_latch_init(&completion.completed) != 0) {
        return 0;
    }
    ovstorage_list_connections(handle, NULL, auth_code_on_list, &completion);
    ok = auth_code_latch_wait(&completion.completed, expected,
                              "list_connections") == 0;
    ok = ok && completion.callback_count == 1 &&
         completion.status == OvStorage_Status_Ok && !completion.had_error &&
         completion.list != NULL && completion.list->len == 1 &&
         completion.list->items != NULL;
    if (ok) {
        connection = &completion.list->items[0];
        ok = connection->auth_state_kind ==
                 OvStorage_ConnectionAuthStateKind_AuthFailed &&
             connection->auth_failed_code == OvStorage_Status_PermissionDenied &&
             connection->auth_failed_code_name != NULL &&
             strcmp(connection->auth_failed_code_name, expected) == 0;
    }
    if (!ok) {
        fprintf(stderr,
                "%s: list_connections did not return one AuthFailed row "
                "with PermissionDenied and the stable name\n", expected);
    }
    ovstorage_connection_list_destroy(completion.list);
    (void)ovc_completion_latch_destroy(&completion.completed);
    return ok;
}

static void auth_code_on_event(OvStorage_AuthEvent *event,
                               const OvStorage_Error *error,
                               bool done,
                               void *user_data)
{
    AuthCodeEventResult *result = (AuthCodeEventResult *)user_data;

    if (!done) {
        ++result->event_count;
        if (error != NULL || event == NULL ||
            event->kind != OvStorage_AuthEventKind_Failed ||
            event->as.failed.code != OvStorage_Status_PermissionDenied ||
            event->as.failed.code_name == NULL ||
            strcmp(event->as.failed.code_name, result->expected) != 0 ||
            event->as.failed.message == NULL ||
            strcmp(event->as.failed.message, "stub authentication failure") != 0) {
            result->bad_shape = 1;
        }
        ovstorage_auth_event_destroy(event);
        return;
    }
    ++result->terminal_count;
    if (event != NULL || error == NULL ||
        error->code != OvStorage_Status_PermissionDenied ||
        ovstorage_error_code_name(error) == NULL ||
        strcmp(ovstorage_error_code_name(error), result->expected) != 0 ||
        error->message == NULL ||
        strcmp(error->message, "stub authentication failure") != 0) {
        result->bad_shape = 1;
    }
    ovstorage_auth_event_destroy(event);
    (void)ovc_completion_latch_complete(&result->completed);
}

static int auth_code_event_case(OvStorage_LayerHandle *handle,
                                const char *expected)
{
    AuthCodeEventResult result;
    int ok;

    memset(&result, 0, sizeof(result));
    result.expected = expected;
    if (ovc_completion_latch_init(&result.completed) != 0) {
        return 0;
    }
    ovstorage_authenticate_connection(handle, "stub", "conn",
                                      OvStorage_InteractiveAuthCapability_None,
                                      false, NULL, auth_code_on_event, &result);
    ok = auth_code_latch_wait(&result.completed, expected,
                              "authenticate_connection") == 0;
    ok = ok && result.event_count == 1 && result.terminal_count == 1 &&
         !result.bad_shape;
    if (!ok) {
        fprintf(stderr,
                "%s: authenticate_connection delivered %d event(s), "
                "%d terminal fire(s), bad shape %d; expected one Failed "
                "event with PermissionDenied and the stable name, then the same error\n",
                expected, result.event_count, result.terminal_count,
                result.bad_shape);
    }
    (void)ovc_completion_latch_destroy(&result.completed);
    return ok;
}

static int auth_code_name_case(OvStoragePlugin_ErrorCode code,
                               const char *expected)
{
    AuthCodeStub stub;
    OvStoragePlugin_LayerHandle exported;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Error import_error;
    int ok;

    memset(&stub, 0, sizeof(stub));
    stub.vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    stub.vtable.drop = auth_code_drop;
    stub.vtable.stat = auth_code_stat;
    stub.vtable.list_connections = auth_code_list_connections;
    stub.vtable.authenticate_connection = auth_code_authenticate;
    stub.code = code;
    exported.state = &stub;
    exported.vtable = &stub.vtable;
    memset(&import_error, 0, sizeof(import_error));
    if (ovstorage_import_handle(exported, &handle, &import_error) !=
            OvStorage_Status_Ok ||
        handle == NULL) {
        fprintf(stderr, "%s: importing the stub Layer failed\n", expected);
        ovstorage_error_clear(&import_error);
        return 0;
    }

    ok = auth_code_stat_case(handle, expected);
    ok &= auth_code_list_case(handle, expected);
    ok &= auth_code_event_case(handle, expected);
    ovstorage_layer_handle_destroy(handle);
    return ok;
}

int ovstorage_c_source_auth_code_names_contract(void);

int ovstorage_c_source_auth_code_names_contract(void)
{
    int ok = 1;

    ok &= auth_code_name_case(OvStoragePlugin_ErrorCode_AuthRequired,
                              "AuthRequired");
    ok &= auth_code_name_case(OvStoragePlugin_ErrorCode_AuthExpired,
                              "AuthExpired");
    ok &= auth_code_name_case(OvStoragePlugin_ErrorCode_AuthCancelled,
                              "AuthCancelled");
    return ok ? 0 : 1;
}
