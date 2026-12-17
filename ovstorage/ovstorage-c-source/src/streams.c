/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dedicated-thread adapters for plugin blocking-pull streams.
 */

#include "internal.h"
#include "ovstorage_defaults.h"

#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif

/* Keep the C99 source promise while pinning the copied ABI at compile time. */
#define OVC_STREAM_JOIN_INNER(left, right) left##right
#define OVC_STREAM_JOIN(left, right) OVC_STREAM_JOIN_INNER(left, right)
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define OVC_STREAM_STATIC_ASSERT(condition, message) \
    _Static_assert(condition, message)
#else
#define OVC_STREAM_STATIC_ASSERT(condition, message)                       \
    typedef char OVC_STREAM_JOIN(ovc_stream_static_assert_at_line_,        \
                                 __LINE__)[(condition) ? 1 : -1]
#endif

OVC_STREAM_STATIC_ASSERT(OvStoragePlugin_StreamStep_Yielded == 0,
                         "StreamStep::Yielded changed");
OVC_STREAM_STATIC_ASSERT(OvStoragePlugin_StreamStep_Ended == 1,
                         "StreamStep::Ended changed");
OVC_STREAM_STATIC_ASSERT(OvStoragePlugin_StreamStep_Failed == 2,
                         "StreamStep::Failed changed");

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define OVC_STREAM_TYPE_MATCH(expression, type) \
    _Generic((expression), type: 1, default: 0)
OVC_STREAM_STATIC_ASSERT(
    OVC_STREAM_TYPE_MATCH(
        ((OvStoragePlugin_AuthEventStream *)0)->next_fn,
        uint32_t (*)(void *,
                                       OvStoragePlugin_AuthEvent *,
                                       OvStoragePlugin_Error *)),
    "AuthEventStream next_fn signature changed");
OVC_STREAM_STATIC_ASSERT(
    OVC_STREAM_TYPE_MATCH(
        ((OvStoragePlugin_BodyStream *)0)->next_fn,
        uint32_t (*)(void *,
                                       OvStoragePlugin_Bytes *,
                                       OvStoragePlugin_Error *)),
    "BodyStream next_fn signature changed");
OVC_STREAM_STATIC_ASSERT(
    OVC_STREAM_TYPE_MATCH(
        ((OvStoragePlugin_BackendChangeStream *)0)->next_fn,
        uint32_t (*)(void *,
                                       OvStoragePlugin_BackendChangeEvent *,
                                       OvStoragePlugin_Error *)),
    "BackendChangeStream next_fn signature changed");
#elif defined(__GNUC__) || defined(__clang__)
OVC_STREAM_STATIC_ASSERT(
    __builtin_types_compatible_p(
        __typeof__(((OvStoragePlugin_AuthEventStream *)0)->next_fn),
        uint32_t (*)(void *,
                                       OvStoragePlugin_AuthEvent *,
                                       OvStoragePlugin_Error *)),
    "AuthEventStream next_fn signature changed");
OVC_STREAM_STATIC_ASSERT(
    __builtin_types_compatible_p(
        __typeof__(((OvStoragePlugin_BodyStream *)0)->next_fn),
        uint32_t (*)(void *,
                                       OvStoragePlugin_Bytes *,
                                       OvStoragePlugin_Error *)),
    "BodyStream next_fn signature changed");
OVC_STREAM_STATIC_ASSERT(
    __builtin_types_compatible_p(
        __typeof__(((OvStoragePlugin_BackendChangeStream *)0)->next_fn),
        uint32_t (*)(void *,
                                       OvStoragePlugin_BackendChangeEvent *,
                                       OvStoragePlugin_Error *)),
    "BackendChangeStream next_fn signature changed");
OVC_STREAM_STATIC_ASSERT(
    __builtin_types_compatible_p(
        __typeof__(((OvStoragePlugin_ListEntryStream *)0)->next_fn),
        uint32_t (*)(void *,
                                       OvStoragePlugin_ObjectInfo *,
                                       OvStoragePlugin_Error *)),
    "ListEntryStream next_fn signature changed");
#endif

OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_AuthEventStream, state) == 0,
    "AuthEventStream state must remain first");
OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_AuthEventStream, next_fn) <
        offsetof(OvStoragePlugin_AuthEventStream, drop_fn),
    "AuthEventStream next_fn/drop_fn order changed");
OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_AuthEventStream, drop_fn) +
            sizeof(((OvStoragePlugin_AuthEventStream *)0)->drop_fn) ==
        sizeof(OvStoragePlugin_AuthEventStream),
    "AuthEventStream gained an unpinned tail");

OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_BodyStream, state) == 0,
    "BodyStream state must remain first");
OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_BodyStream, next_fn) <
        offsetof(OvStoragePlugin_BodyStream, drop_fn),
    "BodyStream next_fn/drop_fn order changed");
OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_BodyStream, drop_fn) +
            sizeof(((OvStoragePlugin_BodyStream *)0)->drop_fn) ==
        sizeof(OvStoragePlugin_BodyStream),
    "BodyStream gained an unpinned tail");

OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_ListEntryStream, state) == 0,
    "ListEntryStream state must remain first");
OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_ListEntryStream, next_fn) <
        offsetof(OvStoragePlugin_ListEntryStream, drop_fn),
    "ListEntryStream next_fn/drop_fn order changed");
OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_ListEntryStream, drop_fn) +
            sizeof(((OvStoragePlugin_ListEntryStream *)0)->drop_fn) ==
        sizeof(OvStoragePlugin_ListEntryStream),
    "ListEntryStream gained an unpinned tail");

OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_ConnectionChangeStream, state) == 0,
    "ConnectionChangeStream state must remain first");
OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_ConnectionChangeStream, next_fn) <
        offsetof(OvStoragePlugin_ConnectionChangeStream, drop_fn),
    "ConnectionChangeStream next_fn/drop_fn order changed");
OVC_STREAM_STATIC_ASSERT(
    offsetof(OvStoragePlugin_ConnectionChangeStream, drop_fn) +
            sizeof(((OvStoragePlugin_ConnectionChangeStream *)0)->drop_fn) ==
        sizeof(OvStoragePlugin_ConnectionChangeStream),
    "ConnectionChangeStream gained an unpinned tail");

typedef enum ovc_stream_kind {
    OVC_STREAM_KIND_AUTH = 0,
    OVC_STREAM_KIND_BYTES = 1,
    OVC_STREAM_KIND_BACKEND_CHANGE = 2,
    OVC_STREAM_KIND_LIST_ENTRY = 3,
    OVC_STREAM_KIND_CONNECTION_CHANGE = 4
} ovc_stream_kind;

typedef enum ovc_stream_readiness {
    OVC_STREAM_READINESS_PENDING = 0,
    OVC_STREAM_READINESS_PUBLISHED = 1,
    OVC_STREAM_READINESS_CANCELED = 2
} ovc_stream_readiness;

struct ovc_stream_cancel_scope {
    size_t references;
    ovstorage_cancel_token_t *producer;
    OvStoragePlugin_CancelTokenFFI parent;
    uint64_t parent_subscription;
    int has_parent;
    bool parent_callback_active;
    bool cleanup_deferred;
    ovc_runtime_task cleanup_task;
    /* Orders readiness publication against cancellation: exactly one of the
     * two transitions leaves PENDING, decided under `mutex`. */
    ovc_mutex mutex;
    ovc_stream_readiness readiness;
};

struct ovc_stream_pump {
    ovc_thread thread;
    ovc_mutex mutex;
    ovc_cond start_changed;
    int start_released;
    int close_requested;
    ovc_stream_kind kind;
    union {
        OvStoragePlugin_AuthEventStream *auth;
        OvStoragePlugin_BodyStream *bytes;
        OvStoragePlugin_BackendChangeStream *backend_change;
        OvStoragePlugin_ListEntryStream *list_entry;
        OvStoragePlugin_ConnectionChangeStream *connection_change;
    } stream;
    void *stream_owner;
    ovc_stream_reclaim_fn reclaim_stream;
    ovc_stream_cancel_scope *cancel_scope;
    union {
        ovc_auth_stream_item_fn auth;
        ovc_byte_stream_item_fn bytes;
        ovc_backend_change_stream_item_fn backend_change;
        ovc_list_entry_stream_item_fn list_entry;
        ovc_connection_change_stream_item_fn connection_change;
    } on_item;
    ovc_connection_change_stream_start_fn on_start;
    ovc_connection_change_stream_resync_fn on_resync;
    ovc_stream_terminal_fn on_terminal;
    void *user_data;
};

static void ovc_stream_sync_success(int result)
{
    if (result != 0) {
        abort();
    }
}

static volatile long ovc_stream_pump_live;

size_t ovc_stream_pump_live_count(void)
{
#if defined(_WIN32)
    return (size_t)InterlockedCompareExchange(&ovc_stream_pump_live, 0, 0);
#else
    return (size_t)__sync_fetch_and_add(&ovc_stream_pump_live, 0);
#endif
}

typedef struct ovc_pull_watch_bridge {
    ovc_mutex mutex;
    ovc_mutex delivery_mutex;
    size_t references;
    int cancel_queued;
    int terminal_sent;
    uint64_t cancel_subscription;
    ovc_runtime_task cancel_task;
    OvStoragePlugin_ChangeSink sink;
    OvStoragePlugin_CancelTokenFFI cancel;
    int has_cancel;
    OvStoragePlugin_OnComplete on_complete;
    void *user_data;
    OvStoragePlugin_BackendChangeStream *stream;
} ovc_pull_watch_bridge;

static OvStoragePlugin_Error *ovc_watch_bridge_error(
    OvStoragePlugin_ErrorCode code, const char *message)
{
    OvStoragePlugin_Error *error = ovc_abi_alloc(sizeof(*error));
    if (error == NULL) {
        abort();
    }
    memset(error, 0, sizeof(*error));
    error->code = code;
    error->message_len = strlen(message);
    error->message_ptr = ovc_abi_alloc(error->message_len);
    if (error->message_ptr == NULL) {
        abort();
    }
    memcpy(error->message_ptr, message, error->message_len);
    return error;
}

static bool ovc_watch_bridge_canceled(const ovc_pull_watch_bridge *bridge)
{
    return bridge->has_cancel &&
           bridge->cancel.is_canceled(bridge->cancel.state);
}

static void ovc_watch_bridge_reclaim(ovc_pull_watch_bridge *bridge)
{
    if (bridge->has_cancel && bridge->cancel_subscription != 0) {
        bridge->cancel.unregister_callback(bridge->cancel.state,
                                            bridge->cancel_subscription);
    }
    ovstorage_plugin_backend_change_stream_free(bridge->stream);
    bridge->stream = NULL;
}

static void ovc_watch_bridge_release(ovc_pull_watch_bridge *bridge)
{
    int last;
    ovc_stream_sync_success(ovc_mutex_lock(&bridge->mutex));
    last = --bridge->references == 0;
    ovc_stream_sync_success(ovc_mutex_unlock(&bridge->mutex));
    if (!last) {
        return;
    }
    if (bridge->has_cancel) {
        bridge->cancel.drop(bridge->cancel.state);
    }
    ovc_stream_sync_success(ovc_mutex_destroy(&bridge->delivery_mutex));
    ovc_stream_sync_success(ovc_mutex_destroy(&bridge->mutex));
    free(bridge);
}

static void ovc_watch_bridge_terminal(ovc_pull_watch_bridge *bridge,
                                      uint32_t step,
                                      OvStoragePlugin_Error *error)
{
    /* Cancellation waits for an executing sink callback, never for next_fn.
     * The sink contract requires consumers to return promptly. */
    ovc_stream_sync_success(ovc_mutex_lock(&bridge->delivery_mutex));
    if (!bridge->terminal_sent) {
        bridge->terminal_sent = 1;
        bridge->sink.on_terminal(bridge->sink.context, step, error);
    } else {
        ovstorage_plugin_error_free(error);
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&bridge->delivery_mutex));
}

static void ovc_watch_bridge_cancel_task(void *argument)
{
    ovc_pull_watch_bridge *bridge = argument;
    ovc_watch_bridge_terminal(bridge, OvStoragePlugin_StreamStep_Ended, NULL);
    ovc_watch_bridge_release(bridge);
}

static void ovc_watch_bridge_cancel(void *argument)
{
    ovc_pull_watch_bridge *bridge = argument;
    int submit = 0;
    /* Token callbacks only wake local work. In particular, an event callback
     * can cancel its token while holding delivery_mutex, and a terminal may
     * release another subscription on the same token. */
    ovc_stream_sync_success(ovc_mutex_lock(&bridge->mutex));
    if (!bridge->cancel_queued) {
        bridge->cancel_queued = 1;
        ++bridge->references;
        submit = 1;
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&bridge->mutex));
    if (submit) {
        ovc_stream_sync_success(ovc_runtime_submit_reserved(
            &bridge->cancel_task, ovc_watch_bridge_cancel_task, bridge));
    }
}

static void ovc_watch_bridge_thread(void *argument)
{
    ovc_pull_watch_bridge *bridge = argument;
    OvStoragePlugin_StreamStep terminal = OvStoragePlugin_StreamStep_Ended;
    OvStoragePlugin_Error *terminal_error = NULL;

    ovc_runtime_thread_enter();
#if defined(__linux__)
    (void)prctl(PR_SET_NAME, "ovc_watch_bridge", 0, 0, 0);
#elif defined(__APPLE__)
    (void)pthread_setname_np("ovc_watch_bridge");
#elif defined(_WIN32)
    {
        typedef HRESULT (WINAPI *ovc_set_thread_description_fn)(HANDLE, PCWSTR);
        FARPROC symbol = GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                       "SetThreadDescription");
        ovc_set_thread_description_fn set_description = NULL;
        memcpy(&set_description, &symbol, sizeof(set_description));
        if (set_description != NULL) {
            (void)set_description(GetCurrentThread(), L"ovc_watch_bridge");
        }
    }
#endif
    while (!ovc_watch_bridge_canceled(bridge)) {
        OvStoragePlugin_BackendChangeEvent event;
        OvStoragePlugin_Error error;
        uint32_t step;
        bool canceled;

        memset(&event, 0, sizeof(event));
        memset(&error, 0, sizeof(error));
        step = bridge->stream->next_fn(bridge->stream->state, &event, &error);
        canceled = ovc_watch_bridge_canceled(bridge);
        if (step == OvStoragePlugin_StreamStep_Yielded) {
            ovc_stream_sync_success(ovc_mutex_lock(&bridge->delivery_mutex));
            canceled = bridge->terminal_sent || ovc_watch_bridge_canceled(bridge);
            if (!canceled) {
                bridge->sink.on_event(bridge->sink.context, event);
            }
            ovc_stream_sync_success(ovc_mutex_unlock(&bridge->delivery_mutex));
            if (canceled) {
                ovstorage_plugin_backend_change_event_free(&event);
                break;
            }
            continue;
        }
        if (canceled) {
            if (step == OvStoragePlugin_StreamStep_Failed) {
                ovc_pval_error_clear(&error);
            }
            break;
        }
        if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_error = ovc_abi_alloc(sizeof(*terminal_error));
            if (terminal_error == NULL) {
                abort();
            }
            *terminal_error = error;
            terminal = OvStoragePlugin_StreamStep_Failed;
        } else if (step != OvStoragePlugin_StreamStep_Ended) {
            terminal_error = ovc_watch_bridge_error(
                OvStoragePlugin_ErrorCode_Internal, "invalid watch stream step");
            terminal = OvStoragePlugin_StreamStep_Failed;
        }
        break;
    }
    /* The derived stream owns its producer state through this blocking pull,
     * even if cancellation already released the receiver's Layer pin. */
    ovc_watch_bridge_reclaim(bridge);
    ovc_watch_bridge_terminal(bridge, terminal, terminal_error);
    ovc_watch_bridge_release(bridge);
}

static void ovc_watch_bridge_complete(OvStoragePlugin_FfiStatus status,
                                      void *result,
                                      OvStoragePlugin_Error *error,
                                      void *user_data)
{
    ovc_pull_watch_bridge *bridge = user_data;
    ovc_thread thread;

    if (status != OvStoragePlugin_FFI_STATUS_OK) {
        /* The failed open retains no sink state and forwards the error as-is. */
        ovc_watch_bridge_reclaim(bridge);
        bridge->on_complete(status, result, error, bridge->user_data);
        ovc_watch_bridge_release(bridge);
        return;
    }
    bridge->stream = result;
    if (bridge->stream == NULL || bridge->stream->next_fn == NULL ||
        bridge->stream->drop_fn == NULL) {
        ovc_watch_bridge_reclaim(bridge);
        bridge->on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                            ovc_watch_bridge_error(
                                OvStoragePlugin_ErrorCode_Internal,
                                "invalid pull watch stream"),
                            bridge->user_data);
        ovc_watch_bridge_release(bridge);
        return;
    }
    bridge->on_complete(OvStoragePlugin_FFI_STATUS_OK, NULL, NULL,
                        bridge->user_data);
    if (bridge->has_cancel) {
        bridge->cancel_subscription = bridge->cancel.register_callback(
            bridge->cancel.state, ovc_watch_bridge_cancel, bridge);
    }
    if (ovc_thread_create(&thread, ovc_watch_bridge_thread, bridge) != 0) {
        ovc_watch_bridge_reclaim(bridge);
        ovc_watch_bridge_terminal(
            bridge, OvStoragePlugin_StreamStep_Failed,
            ovc_watch_bridge_error(OvStoragePlugin_ErrorCode_Internal,
                                   "could not start watch bridge thread"));
        ovc_watch_bridge_release(bridge);
        return;
    }
    /* The worker owns bridge now. Detach only the stack-local thread handle. */
#if defined(_WIN32)
    if (!CloseHandle(thread.handle)) {
        abort();
    }
#else
    ovc_stream_sync_success(pthread_detach(thread.handle));
#endif
}

void ovc_pull_watch_bridge_start(
    const OvStoragePlugin_LayerVTableV1 *vtable,
    void *state,
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    const OvStoragePlugin_ChangeSink *sink,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_pull_watch_bridge *bridge;
    int initialized;
    if (sink == NULL || sink->struct_size < sizeof(*sink) ||
        sink->on_event == NULL || sink->on_terminal == NULL ||
        vtable == NULL || vtable->watch_directory == NULL) {
        ovstorage_plugin_watch_directory_request_release(request);
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                    ovc_watch_bridge_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                           "invalid pull watch bridge arguments"),
                    user_data);
        return;
    }
    bridge = calloc(1, sizeof(*bridge));
    if (bridge == NULL) {
        ovstorage_plugin_watch_directory_request_release(request);
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                    ovc_watch_bridge_error(OvStoragePlugin_ErrorCode_Internal,
                                           "could not allocate watch bridge"),
                    user_data);
        return;
    }
    initialized = ovc_mutex_init(&bridge->mutex);
    if (initialized == 0) {
        initialized = ovc_mutex_init(&bridge->delivery_mutex);
        if (initialized != 0) {
            ovc_stream_sync_success(ovc_mutex_destroy(&bridge->mutex));
        }
    }
    if (initialized != 0) {
        free(bridge);
        ovstorage_plugin_watch_directory_request_release(request);
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                    ovc_watch_bridge_error(OvStoragePlugin_ErrorCode_Internal,
                                           "could not initialize watch bridge"),
                    user_data);
        return;
    }
    bridge->references = 1;
    if (cancel != NULL && ovc_runtime_ensure(0) != 0) {
        ovc_watch_bridge_release(bridge);
        ovstorage_plugin_watch_directory_request_release(request);
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                    ovc_watch_bridge_error(OvStoragePlugin_ErrorCode_Internal,
                                           "could not start watch bridge runtime"),
                    user_data);
        return;
    }
    bridge->sink = *sink;
    bridge->on_complete = on_complete;
    bridge->user_data = user_data;
    if (cancel != NULL) {
        bridge->cancel = *cancel;
        bridge->cancel.state = cancel->clone(cancel->state);
        bridge->has_cancel = 1;
    }
    vtable->watch_directory(state, request,
                           bridge->has_cancel ? &bridge->cancel : NULL,
                           ovc_watch_bridge_complete, bridge);
}

/* C99/MSVC also gets a required compatible assignment at each launch. */
static void ovc_stream_pin_next_shapes(void)
{
    OvStoragePlugin_AuthEventNextFn auth_actual;
    OvStoragePlugin_BodyStreamNextFn bytes_actual;
    OvStoragePlugin_BackendChangeNextFn backend_change_actual;
    OvStoragePlugin_ListEntryNextFn list_entry_actual;
    OvStoragePlugin_ConnectionChangeNextFn connection_change_actual;
    uint32_t (*connection_change_exact)(
        void *, OvStoragePlugin_ConnectionChange *, OvStoragePlugin_Error *);
    uint32_t (*list_entry_exact)(
        void *, OvStoragePlugin_ObjectInfo *, OvStoragePlugin_Error *);
    uint32_t (*auth_exact)(
        void *, OvStoragePlugin_AuthEvent *, OvStoragePlugin_Error *);
    uint32_t (*bytes_exact)(
        void *, OvStoragePlugin_Bytes *, OvStoragePlugin_Error *);
    uint32_t (*backend_change_exact)(
        void *, OvStoragePlugin_BackendChangeEvent *, OvStoragePlugin_Error *);

    auth_actual = NULL;
    bytes_actual = NULL;
    backend_change_actual = NULL;
    list_entry_actual = NULL;
    connection_change_actual = NULL;
    auth_exact = auth_actual;
    bytes_exact = bytes_actual;
    backend_change_exact = backend_change_actual;
    list_entry_exact = list_entry_actual;
    connection_change_exact = connection_change_actual;
    (void)auth_exact;
    (void)bytes_exact;
    (void)backend_change_exact;
    (void)list_entry_exact;
    (void)connection_change_exact;
}

/* Record that cancellation reached the scope before readiness was claimed.
 * A PUBLISHED scope is left alone: cancellation then follows readiness. */
static void ovc_stream_cancel_scope_mark_canceled(
    ovc_stream_cancel_scope *scope)
{
    ovc_stream_sync_success(ovc_mutex_lock(&scope->mutex));
    if (scope->readiness == OVC_STREAM_READINESS_PENDING) {
        scope->readiness = OVC_STREAM_READINESS_CANCELED;
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&scope->mutex));
}

static void ovc_stream_cancel_scope_reclaim(void *argument)
{
    ovc_stream_cancel_scope *scope = (ovc_stream_cancel_scope *)argument;

    ovc_stream_cancel_scope_cancel(scope);
    if (scope->has_parent) {
        if (scope->parent_subscription != 0) {
            scope->parent.unregister_callback(
                scope->parent.state, scope->parent_subscription);
        }
        scope->parent.drop(scope->parent.state);
    }
    ovstorage_destroy_cancel_token(scope->producer);
    ovc_stream_sync_success(ovc_mutex_destroy(&scope->mutex));
    free(scope);
}

static void ovc_stream_forward_cancel(void *user_data)
{
    ovc_stream_cancel_scope *scope;
    bool reclaim;

    scope = (ovc_stream_cancel_scope *)user_data;
    if (scope != NULL) {
        ovc_stream_sync_success(ovc_mutex_lock(&scope->mutex));
        scope->parent_callback_active = true;
        ovc_stream_sync_success(ovc_mutex_unlock(&scope->mutex));
        ovc_stream_cancel_scope_mark_canceled(scope);
        ovstorage_request_cancellation(scope->producer);
        ovc_stream_sync_success(ovc_mutex_lock(&scope->mutex));
        scope->parent_callback_active = false;
        reclaim = scope->cleanup_deferred;
        ovc_stream_sync_success(ovc_mutex_unlock(&scope->mutex));
        if (reclaim) {
            /* Inline producer completion can release the last scope owner.
             * Unregister joins this callback, so reclamation must execute on
             * another thread after forwarding has finished using the scope. */
            ovc_stream_sync_success(ovc_runtime_submit_reserved(
                &scope->cleanup_task, ovc_stream_cancel_scope_reclaim, scope));
        }
    }
}

ovc_stream_cancel_scope *
ovc_stream_cancel_scope_create(const ovstorage_cancel_token_t *parent)
{
    ovc_stream_cancel_scope *scope;

    scope = (ovc_stream_cancel_scope *)calloc(1, sizeof(*scope));
    if (scope == NULL) {
        return NULL;
    }

    if (ovc_mutex_init(&scope->mutex) != 0) {
        free(scope);
        return NULL;
    }
    scope->readiness = OVC_STREAM_READINESS_PENDING;
    scope->references = 1;
    scope->producer = ovstorage_create_cancel_token();
    if (scope->producer == NULL) {
        ovc_stream_sync_success(ovc_mutex_destroy(&scope->mutex));
        free(scope);
        return NULL;
    }

    if (parent != NULL) {
        scope->parent = ovc_cancel_token_mint(parent);
        scope->has_parent = 1;
        scope->parent_subscription = scope->parent.register_callback(
            scope->parent.state, ovc_stream_forward_cancel, scope);
    }
    return scope;
}

OvStoragePlugin_CancelTokenFFI
ovc_stream_cancel_scope_mint_producer(
    const ovc_stream_cancel_scope *scope)
{
    if (scope == NULL || scope->producer == NULL) {
        abort();
    }
    return ovc_cancel_token_mint(scope->producer);
}

void ovc_stream_cancel_scope_cancel(ovc_stream_cancel_scope *scope)
{
    if (scope != NULL) {
        ovc_stream_cancel_scope_mark_canceled(scope);
        ovstorage_request_cancellation(scope->producer);
    }
}

bool ovc_stream_cancel_scope_is_canceled(
    const ovc_stream_cancel_scope *scope)
{
    return scope != NULL &&
           ovstorage_is_cancellation_requested(scope->producer);
}

bool ovc_stream_cancel_scope_claim_readiness(ovc_stream_cancel_scope *scope)
{
    bool claimed;

    if (scope == NULL) {
        return false;
    }
    ovc_stream_sync_success(ovc_mutex_lock(&scope->mutex));
    claimed = false;
    if (scope->readiness == OVC_STREAM_READINESS_PENDING) {
        /* The producer token is private to the scope, so a canceled token
         * here means a cancellation path this scope does not mark.  Treat it
         * the same way rather than publish readiness into a canceled scope. */
        if (ovstorage_is_cancellation_requested(scope->producer)) {
            scope->readiness = OVC_STREAM_READINESS_CANCELED;
        } else {
            scope->readiness = OVC_STREAM_READINESS_PUBLISHED;
            claimed = true;
        }
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&scope->mutex));
    return claimed;
}

void ovc_stream_cancel_scope_retain(ovc_stream_cancel_scope *scope)
{
    ovc_stream_sync_success(ovc_mutex_lock(&scope->mutex));
    if (scope->references == SIZE_MAX) {
        abort();
    }
    ++scope->references;
    ovc_stream_sync_success(ovc_mutex_unlock(&scope->mutex));
}

void ovc_stream_cancel_scope_destroy(ovc_stream_cancel_scope *scope)
{
    bool last;

    if (scope == NULL) {
        return;
    }
    ovc_stream_sync_success(ovc_mutex_lock(&scope->mutex));
    last = --scope->references == 0;
    if (last && scope->parent_callback_active) {
        scope->cleanup_deferred = true;
        last = false;
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&scope->mutex));
    if (last) {
        ovc_stream_cancel_scope_reclaim(scope);
    }
}

void *ovc_connection_watch_cancel_create(
    const ovstorage_cancel_token_t *parent)
{
    /* Parent forwarding can release the last owner through an inline
     * completion. Deferred reclamation needs the runtime in that case. */
    if (parent != NULL && ovc_runtime_ensure(0) != 0) {
        return NULL;
    }
    return ovc_stream_cancel_scope_create(parent);
}

const ovstorage_cancel_token_t *ovc_connection_watch_cancel_token(const void *owner)
{
    const ovc_stream_cancel_scope *scope =
        (const ovc_stream_cancel_scope *)owner;
    return scope != NULL ? scope->producer : NULL;
}

void ovc_connection_watch_cancel_destroy(void *owner)
{
    ovc_stream_cancel_scope_destroy((ovc_stream_cancel_scope *)owner);
}

int ovc_stream_pump_is_canceled(ovc_stream_pump *pump)
{
    int close_requested;

    ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
    close_requested = pump->close_requested;
    ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
    return close_requested ||
           ovc_stream_cancel_scope_is_canceled(pump->cancel_scope);
}

static void ovc_auth_stream_run(ovc_stream_pump *pump)
{
    OvStoragePlugin_Error error;
    OvStoragePlugin_Error *terminal_error;
    ovc_stream_terminal_reason terminal_reason;

    terminal_error = NULL;
    terminal_reason = OVC_STREAM_TERMINAL_ENDED;
    for (;;) {
        OvStoragePlugin_AuthEvent event;
        uint32_t step;
        int canceled;

        if (ovc_stream_pump_is_canceled(pump)) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }

        step = pump->stream.auth->next_fn(pump->stream.auth->state,
                                          &event,
                                          &error);
        canceled = ovc_stream_pump_is_canceled(pump);

        if (step == OvStoragePlugin_StreamStep_Yielded) {
            pump->on_item.auth(&event, !canceled, pump->user_data);
            if (canceled) {
                terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
                break;
            }
            continue;
        }

        if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_error = &error;
        }
        if (canceled) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }

        if (step == OvStoragePlugin_StreamStep_Ended) {
            terminal_reason = OVC_STREAM_TERMINAL_ENDED;
        } else if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_reason = OVC_STREAM_TERMINAL_FAILED;
        } else {
            terminal_error = NULL;
            terminal_reason = OVC_STREAM_TERMINAL_PROTOCOL_ERROR;
        }
        break;
    }

    /* The producer destructor drives drop_fn after the final next_fn return. */
    pump->reclaim_stream(pump->stream_owner);
    pump->on_terminal(terminal_reason, terminal_error, pump->user_data);
}

static void ovc_byte_stream_run(ovc_stream_pump *pump)
{
    OvStoragePlugin_Error error;
    OvStoragePlugin_Error *terminal_error;
    ovc_stream_terminal_reason terminal_reason;

    terminal_error = NULL;
    terminal_reason = OVC_STREAM_TERMINAL_ENDED;
    for (;;) {
        OvStoragePlugin_Bytes chunk;
        uint32_t step;
        int canceled;

        if (ovc_stream_pump_is_canceled(pump)) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }

        step = pump->stream.bytes->next_fn(pump->stream.bytes->state,
                                           &chunk,
                                           &error);
        canceled = ovc_stream_pump_is_canceled(pump);

        if (step == OvStoragePlugin_StreamStep_Yielded) {
            pump->on_item.bytes(&chunk, !canceled, pump->user_data);
            if (canceled) {
                terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
                break;
            }
            continue;
        }

        if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_error = &error;
        }
        if (canceled) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }

        if (step == OvStoragePlugin_StreamStep_Ended) {
            terminal_reason = OVC_STREAM_TERMINAL_ENDED;
        } else if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_reason = OVC_STREAM_TERMINAL_FAILED;
        } else {
            terminal_error = NULL;
            terminal_reason = OVC_STREAM_TERMINAL_PROTOCOL_ERROR;
        }
        break;
    }

    /* The producer destructor drives drop_fn after the final next_fn return. */
    pump->reclaim_stream(pump->stream_owner);
    pump->on_terminal(terminal_reason, terminal_error, pump->user_data);
}

static void ovc_backend_change_stream_run(ovc_stream_pump *pump)
{
    OvStoragePlugin_Error error;
    OvStoragePlugin_Error *terminal_error;
    ovc_stream_terminal_reason terminal_reason;

    terminal_error = NULL;
    terminal_reason = OVC_STREAM_TERMINAL_ENDED;
    for (;;) {
        OvStoragePlugin_BackendChangeEvent event;
        uint32_t step;
        int canceled;

        if (ovc_stream_pump_is_canceled(pump)) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }
        step = pump->stream.backend_change->next_fn(
            pump->stream.backend_change->state, &event, &error);
        canceled = ovc_stream_pump_is_canceled(pump);
        if (step == OvStoragePlugin_StreamStep_Yielded) {
            pump->on_item.backend_change(
                &event, !canceled, pump->user_data);
            if (canceled) {
                terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
                break;
            }
            continue;
        }
        if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_error = &error;
        }
        if (canceled) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }
        if (step == OvStoragePlugin_StreamStep_Ended) {
            terminal_reason = OVC_STREAM_TERMINAL_ENDED;
        } else if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_reason = OVC_STREAM_TERMINAL_FAILED;
        } else {
            terminal_error = NULL;
            terminal_reason = OVC_STREAM_TERMINAL_PROTOCOL_ERROR;
        }
        break;
    }
    pump->reclaim_stream(pump->stream_owner);
    pump->on_terminal(terminal_reason, terminal_error, pump->user_data);
}

static void ovc_list_entry_stream_run(ovc_stream_pump *pump)
{
    OvStoragePlugin_Error error;
    OvStoragePlugin_Error *terminal_error;
    ovc_stream_terminal_reason terminal_reason;

    terminal_error = NULL;
    terminal_reason = OVC_STREAM_TERMINAL_ENDED;
    for (;;) {
        OvStoragePlugin_ObjectInfo item;
        uint32_t step;
        int canceled;

        if (ovc_stream_pump_is_canceled(pump)) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }
        memset(&item, 0, sizeof(item));
        step = pump->stream.list_entry->next_fn(
            pump->stream.list_entry->state, &item, &error);
        canceled = ovc_stream_pump_is_canceled(pump);
        if (step == OvStoragePlugin_StreamStep_Yielded) {
            pump->on_item.list_entry(&item, !canceled, pump->user_data);
            if (canceled) {
                terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
                break;
            }
            continue;
        }
        if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_error = &error;
        }
        if (canceled) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }
        if (step == OvStoragePlugin_StreamStep_Ended) {
            terminal_reason = OVC_STREAM_TERMINAL_ENDED;
        } else if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_reason = OVC_STREAM_TERMINAL_FAILED;
        } else {
            terminal_error = NULL;
            terminal_reason = OVC_STREAM_TERMINAL_PROTOCOL_ERROR;
        }
        break;
    }
    pump->reclaim_stream(pump->stream_owner);
    pump->on_terminal(terminal_reason, terminal_error, pump->user_data);
}

enum { OVC_CONNECTION_CHANGE_QUEUE_CAPACITY = 64 };

typedef struct ovc_connection_change_frame {
    OvStoragePlugin_StreamStep step;
    OvStoragePlugin_ConnectionChange item;
    OvStoragePlugin_Error error;
} ovc_connection_change_frame;

typedef struct ovc_connection_change_queue {
    ovc_stream_pump *pump;
    ovc_connection_change_frame frames[OVC_CONNECTION_CHANGE_QUEUE_CAPACITY];
    size_t head;
    size_t len;
    int stopped;
    int barrier_pending;
} ovc_connection_change_queue;

static bool ovc_connection_change_str_equal(OvStoragePlugin_Str left,
                                            OvStoragePlugin_Str right)
{
    return left.len != SIZE_MAX && left.len == right.len &&
           (left.len == 0 ||
            (left.ptr != NULL && right.ptr != NULL &&
             memcmp(left.ptr, right.ptr, left.len) == 0));
}

static bool ovc_connection_change_same_key(
    const OvStoragePlugin_Connection *left,
    const OvStoragePlugin_Connection *right)
{
    return ovc_connection_change_str_equal(left->id.id, right->id.id) &&
           left->owning_target.present == right->owning_target.present &&
           (!left->owning_target.present ||
            ovc_connection_change_str_equal(left->owning_target.value,
                                            right->owning_target.value));
}

/* Preserve sign-in transitions while collapsing repeated states, including
 * credential-expiry refreshes. Never cross the newest queued state for a key. */
static bool ovc_connection_change_same_auth_state(
    const OvStoragePlugin_ConnectionAuthState *left,
    const OvStoragePlugin_ConnectionAuthState *right)
{
    if (left->tag != right->tag) {
        return false;
    }
    if (left->tag == OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth) {
        return left->awaiting_auth.reason.tag == right->awaiting_auth.reason.tag &&
               (left->awaiting_auth.reason.tag !=
                    OvStoragePlugin_AuthReasonTag_Unknown ||
                ovc_connection_change_str_equal(
                    left->awaiting_auth.reason.unknown_details,
                    right->awaiting_auth.reason.unknown_details));
    }
    if (left->tag == OvStoragePlugin_ConnectionAuthStateTag_AuthFailed) {
        return left->auth_failed.error_code == right->auth_failed.error_code &&
               ovc_connection_change_str_equal(left->auth_failed.error_message,
                                               right->auth_failed.error_message);
    }
    return left->tag == OvStoragePlugin_ConnectionAuthStateTag_Authenticated ||
           left->tag == OvStoragePlugin_ConnectionAuthStateTag_Anonymous;
}

static bool ovc_connection_change_is_update(
    const ovc_connection_change_frame *frame)
{
    const OvStoragePlugin_Connection *connection;

    if (frame->step != OvStoragePlugin_StreamStep_Yielded ||
        frame->item.tag != OvStoragePlugin_ConnectionChangeTag_Updated ||
        !frame->item.connection.present) {
        return false;
    }
    connection = &frame->item.connection.value;
    /* An incomplete row is a barrier: let conversion reject it before another
     * pull, rather than coalescing away its failure under an invalid key. */
    return connection->id.id.ptr != NULL &&
           connection->id.id.len != SIZE_MAX &&
           connection->backend_kind.ptr != NULL &&
           connection->backend_kind.len != SIZE_MAX &&
           connection->display_name.ptr != NULL &&
           connection->display_name.len != SIZE_MAX &&
           (!connection->owning_target.present ||
            (connection->owning_target.value.len != SIZE_MAX &&
             (connection->owning_target.value.ptr != NULL ||
              connection->owning_target.value.len == 0)));
}

static void ovc_connection_change_frame_clear(
    ovc_connection_change_frame *frame)
{
    if (frame->step == OvStoragePlugin_StreamStep_Yielded) {
        ovstorage_plugin_connection_change_free(&frame->item);
    } else if (frame->step == OvStoragePlugin_StreamStep_Failed ||
               frame->step == OvStoragePlugin_StreamStep_TransientError) {
        ovc_pval_error_clear(&frame->error);
    }
    memset(frame, 0, sizeof(*frame));
}

static void ovc_connection_change_queue_cancel(void *user_data)
{
    ovc_connection_change_queue *queue =
        (ovc_connection_change_queue *)user_data;
    ovc_stream_pump *pump = queue->pump;

    ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
    queue->stopped = 1;
    ovc_stream_sync_success(ovc_cond_broadcast(&pump->start_changed));
    ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
}

/* The producer and callback threads share this bounded queue. Only Updated
 * frames read ahead: every structural frame and lag signal waits for an ack,
 * keeping the reader out of next_fn while the callback thread replaces a
 * stream or changes the retained rows. Queue saturation parks only the reader. */
static void ovc_connection_change_stream_read(void *user_data)
{
    ovc_connection_change_queue *queue =
        (ovc_connection_change_queue *)user_data;
    ovc_stream_pump *pump = queue->pump;

    for (;;) {
        OvStoragePlugin_ConnectionChangeStream *stream;
        ovc_connection_change_frame frame;
        bool update;

        ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
        if (queue->stopped) {
            ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
            return;
        }
        stream = pump->stream.connection_change;
        ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
        memset(&frame, 0, sizeof(frame));
        if (stream == NULL) {
            frame.step = OvStoragePlugin_StreamStep_Ended;
        } else if (stream->next_fn == NULL || stream->drop_fn == NULL) {
            frame.step = (OvStoragePlugin_StreamStep)-1;
        } else {
            frame.step = stream->next_fn(stream->state, &frame.item,
                                         &frame.error);
        }
        update = ovc_connection_change_is_update(&frame);
        ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
        for (;;) {
            size_t index;
            bool replaced = false;

            if (queue->stopped) {
                ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
                ovc_connection_change_frame_clear(&frame);
                return;
            }
            if (update) {
                for (index = queue->len; index != 0; --index) {
                    ovc_connection_change_frame *pending = &queue->frames[
                        (queue->head + index - 1) %
                        OVC_CONNECTION_CHANGE_QUEUE_CAPACITY];
                    if (!ovc_connection_change_is_update(pending)) {
                        break;
                    }
                    if (ovc_connection_change_same_key(
                            &pending->item.connection.value,
                            &frame.item.connection.value)) {
                        if (ovc_connection_change_same_auth_state(
                                &pending->item.connection.value.auth_state,
                                &frame.item.connection.value.auth_state)) {
                            ovc_connection_change_frame_clear(pending);
                            *pending = frame;
                            replaced = true;
                        }
                        break;
                    }
                }
            }
            if (replaced) {
                break;
            }
            if (queue->len < OVC_CONNECTION_CHANGE_QUEUE_CAPACITY) {
                queue->frames[(queue->head + queue->len) %
                              OVC_CONNECTION_CHANGE_QUEUE_CAPACITY] = frame;
                ++queue->len;
                queue->barrier_pending = !update;
                ovc_stream_sync_success(ovc_cond_broadcast(&pump->start_changed));
                break;
            }
            ovc_stream_sync_success(
                ovc_cond_wait(&pump->start_changed, &pump->mutex));
        }
        while (queue->barrier_pending && !queue->stopped) {
            ovc_stream_sync_success(
                ovc_cond_wait(&pump->start_changed, &pump->mutex));
        }
        ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
    }
}

static void ovc_connection_change_queue_ack(ovc_connection_change_queue *queue)
{
    ovc_stream_pump *pump = queue->pump;

    ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
    queue->barrier_pending = 0;
    ovc_stream_sync_success(ovc_cond_broadcast(&pump->start_changed));
    ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
}

static ovc_stream_resync_outcome ovc_connection_change_resync_wait(
    ovc_connection_change_queue *queue, uint64_t *last_resync_ns,
    uint64_t *backoff_ns)
{
    const uint64_t initial_ns = UINT64_C(100000000);
    const uint64_t maximum_ns = UINT64_C(1000000000);
    ovc_stream_pump *pump = queue->pump;
    ovc_stream_resync_outcome outcome = OVC_STREAM_RESYNC_CONTINUE;
    uint64_t now;

    ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
    if (queue->stopped) {
        outcome = OVC_STREAM_RESYNC_CANCELED;
        goto done;
    }
    now = ovc_monotonic_ns();
    if (now == 0 || now < *last_resync_ns) {
        outcome = OVC_STREAM_RESYNC_FAILED;
        goto done;
    }
    if (*last_resync_ns == 0 || now - *last_resync_ns >= maximum_ns) {
        *backoff_ns = initial_ns;
    } else {
        /* Each replacement may yield before ending, so individual events do
         * not reset recovery backoff. The first resync after a stable interval
         * is immediate. Only this pump waits; cancellation wakes the queue. */
        while (now - *last_resync_ns < *backoff_ns) {
            int status = ovc_cond_timedwait_ns(
                &pump->start_changed, &pump->mutex,
                *backoff_ns - (now - *last_resync_ns));

            if (queue->stopped) {
                outcome = OVC_STREAM_RESYNC_CANCELED;
                goto done;
            }
            now = ovc_monotonic_ns();
            if ((status != 0 && status != ETIMEDOUT) ||
                now == 0 || now < *last_resync_ns) {
                outcome = OVC_STREAM_RESYNC_FAILED;
                goto done;
            }
        }
        *backoff_ns = *backoff_ns < maximum_ns / 2
                          ? *backoff_ns * 2 : maximum_ns;
    }
    *last_resync_ns = now;
done:
    ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
    return outcome;
}

static void ovc_connection_change_stream_run(ovc_stream_pump *pump)
{
    ovc_connection_change_queue queue;
    ovc_thread reader;
    OvStoragePlugin_CancelTokenFFI reader_cancel;
    uint64_t reader_subscription;
    OvStoragePlugin_Error error;
    OvStoragePlugin_Error terminal_error_storage;
    OvStoragePlugin_Error *terminal_error;
    ovc_stream_terminal_reason terminal_reason;
    int reader_started;
    int snapshot_ready;
    uint64_t last_resync_ns = 0;
    uint64_t backoff_ns = 0;
    unsigned recovery_attempts = 0;

    memset(&queue, 0, sizeof(queue));
    queue.pump = pump;
    reader_cancel = ovc_stream_cancel_scope_mint_producer(pump->cancel_scope);
    reader_subscription = reader_cancel.register_callback(
        reader_cancel.state, ovc_connection_change_queue_cancel, &queue);
    reader_started = 0;
    terminal_error = NULL;
    terminal_reason = OVC_STREAM_TERMINAL_ENDED;
    snapshot_ready = !ovc_stream_pump_is_canceled(pump) &&
                     ovc_stream_cancel_scope_claim_readiness(pump->cancel_scope);
    if (snapshot_ready && pump->stream.connection_change != NULL) {
        if (ovc_thread_create(&reader, ovc_connection_change_stream_read,
                               &queue) == 0) {
            reader_started = 1;
        } else {
            snapshot_ready = 0;
            memset(&terminal_error_storage, 0, sizeof(terminal_error_storage));
            terminal_error_storage.code = OvStoragePlugin_ErrorCode_Internal;
            terminal_error = &terminal_error_storage;
            terminal_reason = OVC_STREAM_TERMINAL_FAILED;
        }
    }
    /* Pulling may begin while this callback is blocked, but queued frames are
     * delivered only after the initial Snapshot callback returns. */
    pump->on_start(snapshot_ready, pump->user_data);
    for (;;) {
        ovc_connection_change_frame frame;
        OvStoragePlugin_StreamStep step;
        int canceled;
        bool resync = false;
        bool update;

        if (!snapshot_ready || ovc_stream_pump_is_canceled(pump)) {
            if (terminal_reason != OVC_STREAM_TERMINAL_FAILED) {
                terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            }
            break;
        }
        if (pump->stream.connection_change == NULL) {
            break;
        }
        ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
        while (queue.len == 0 && !queue.stopped) {
            ovc_stream_sync_success(
                ovc_cond_wait(&pump->start_changed, &pump->mutex));
        }
        if (queue.stopped) {
            ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }
        frame = queue.frames[queue.head];
        memset(&queue.frames[queue.head], 0, sizeof(queue.frames[queue.head]));
        queue.head = (queue.head + 1) % OVC_CONNECTION_CHANGE_QUEUE_CAPACITY;
        --queue.len;
        ovc_stream_sync_success(ovc_cond_broadcast(&pump->start_changed));
        ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
        step = frame.step;
        update = ovc_connection_change_is_update(&frame);
        error = frame.error;
        canceled = ovc_stream_pump_is_canceled(pump);
        if (step == OvStoragePlugin_StreamStep_Yielded) {
            resync = pump->on_item.connection_change(
                &frame.item, !canceled, pump->user_data);
            canceled = ovc_stream_pump_is_canceled(pump);
            if (canceled) {
                terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
                break;
            }
            if (!resync) {
                if (!update) {
                    ovc_connection_change_queue_ack(&queue);
                }
                continue;
            }
            if (update) {
                /* Read-ahead is allowed for Updated only; replacing its
                 * stream would race a pull already in progress. */
                terminal_reason = OVC_STREAM_TERMINAL_PROTOCOL_ERROR;
                break;
            }
        }
        if (step == OvStoragePlugin_StreamStep_Failed ||
            step == OvStoragePlugin_StreamStep_TransientError) {
            terminal_error = &error;
        }
        if (canceled) {
            terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            break;
        }
        if (step == OvStoragePlugin_StreamStep_TransientError || resync) {
            OvStoragePlugin_ConnectionChangeStream *replacement;
            ovc_stream_resync_outcome outcome;

            replacement = NULL;
            memset(&terminal_error_storage, 0, sizeof(terminal_error_storage));
            if (recovery_attempts == 8) {
                const char message[] = "connection watch recovery limit exceeded";

                /* Bound all resyncs for the entire watch, even when
                 * replacement streams yield events or stay idle long
                 * enough to reset the backoff. Row reconciliation requested
                 * by on_item shares the producer-error recovery budget. */
                if (terminal_error != NULL) {
                    ovc_pval_error_clear(terminal_error);
                }
                terminal_error_storage.code = OvStoragePlugin_ErrorCode_ResourceExhausted;
                terminal_error_storage.message_ptr = ovc_abi_alloc(sizeof(message) - 1);
                if (terminal_error_storage.message_ptr != NULL) {
                    terminal_error_storage.message_len = sizeof(message) - 1;
                    memcpy(terminal_error_storage.message_ptr, message,
                           terminal_error_storage.message_len);
                }
                terminal_error = &terminal_error_storage;
                terminal_reason = OVC_STREAM_TERMINAL_FAILED;
                break;
            }
            outcome = ovc_connection_change_resync_wait(
                &queue, &last_resync_ns, &backoff_ns);
            if (outcome == OVC_STREAM_RESYNC_CANCELED) {
                terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
                break;
            }
            if (outcome == OVC_STREAM_RESYNC_FAILED) {
                if (terminal_error != NULL) {
                    ovc_pval_error_clear(terminal_error);
                }
                terminal_error_storage.code = OvStoragePlugin_ErrorCode_Internal;
                terminal_error = &terminal_error_storage;
                terminal_reason = OVC_STREAM_TERMINAL_FAILED;
                break;
            }
            ++recovery_attempts;
            outcome = pump->on_resync(resync ? NULL : &error, pump->cancel_scope,
                                      &replacement, &terminal_error_storage,
                                      pump->user_data);
            /* The hook consumes the transient error, including on failure. */
            terminal_error = NULL;
            if (outcome == OVC_STREAM_RESYNC_CONTINUE) {
                ovc_connection_change_queue_ack(&queue);
                continue;
            }
            if (outcome == OVC_STREAM_RESYNC_REPLACE) {
                pump->reclaim_stream(pump->stream_owner);
                ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
                pump->stream.connection_change = replacement;
                pump->stream_owner = replacement;
                ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
                if (replacement == NULL) {
                    terminal_reason = ovc_stream_pump_is_canceled(pump)
                                          ? OVC_STREAM_TERMINAL_CANCELED
                                          : OVC_STREAM_TERMINAL_ENDED;
                    break;
                }
                ovc_connection_change_queue_ack(&queue);
                continue;
            }
            if (outcome == OVC_STREAM_RESYNC_CANCELED) {
                terminal_reason = OVC_STREAM_TERMINAL_CANCELED;
            } else if (outcome == OVC_STREAM_RESYNC_FAILED) {
                terminal_reason = OVC_STREAM_TERMINAL_FAILED;
                terminal_error = &terminal_error_storage;
            } else {
                terminal_reason = OVC_STREAM_TERMINAL_PROTOCOL_ERROR;
            }
            break;
        }
        if (step == OvStoragePlugin_StreamStep_Ended) {
            terminal_reason = OVC_STREAM_TERMINAL_ENDED;
        } else if (step == OvStoragePlugin_StreamStep_Failed) {
            terminal_reason = OVC_STREAM_TERMINAL_FAILED;
        } else {
            terminal_reason = OVC_STREAM_TERMINAL_PROTOCOL_ERROR;
        }
        break;
    }
    ovc_connection_change_queue_cancel(&queue);
    if (reader_started) {
        /* Interrupt a blocked plugin pull as well as queue waits. The owned
         * scope does not cancel the caller's token. Join before reclaiming. */
        ovc_stream_cancel_scope_cancel(pump->cancel_scope);
        ovc_stream_sync_success(ovc_thread_join(&reader));
    }
    if (reader_subscription != 0) {
        reader_cancel.unregister_callback(reader_cancel.state,
                                           reader_subscription);
    }
    reader_cancel.drop(reader_cancel.state);
    while (queue.len != 0) {
        ovc_connection_change_frame_clear(&queue.frames[queue.head]);
        queue.head = (queue.head + 1) % OVC_CONNECTION_CHANGE_QUEUE_CAPACITY;
        --queue.len;
    }
    if (pump->stream.connection_change != NULL) {
        pump->reclaim_stream(pump->stream_owner);
    }
    pump->on_terminal(terminal_reason, terminal_error, pump->user_data);
}

static void ovc_stream_pump_thread(void *argument)
{
    ovc_stream_pump *pump;

    pump = (ovc_stream_pump *)argument;
    ovc_runtime_thread_enter();
    ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
    while (!pump->start_released) {
        ovc_stream_sync_success(
            ovc_cond_wait(&pump->start_changed, &pump->mutex));
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));

    if (pump->kind == OVC_STREAM_KIND_AUTH) {
        ovc_auth_stream_run(pump);
    } else if (pump->kind == OVC_STREAM_KIND_BYTES) {
        ovc_byte_stream_run(pump);
    } else if (pump->kind == OVC_STREAM_KIND_LIST_ENTRY) {
        ovc_list_entry_stream_run(pump);
    } else if (pump->kind == OVC_STREAM_KIND_CONNECTION_CHANGE) {
        ovc_connection_change_stream_run(pump);
    } else {
        ovc_backend_change_stream_run(pump);
    }
}

static ovc_stream_pump *ovc_stream_pump_allocate(
    ovc_stream_kind kind,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_stream_terminal_fn on_terminal,
    void *user_data,
    int *out_error)
{
    ovc_stream_pump *pump;
    int result;

    pump = (ovc_stream_pump *)calloc(1, sizeof(*pump));
    if (pump == NULL) {
        *out_error = ENOMEM;
        return NULL;
    }

    result = ovc_mutex_init(&pump->mutex);
    if (result != 0) {
        free(pump);
        *out_error = result;
        return NULL;
    }
    result = ovc_cond_init(&pump->start_changed);
    if (result != 0) {
        ovc_stream_sync_success(ovc_mutex_destroy(&pump->mutex));
        free(pump);
        *out_error = result;
        return NULL;
    }

    pump->kind = kind;
    pump->stream_owner = stream_owner;
    pump->reclaim_stream = reclaim_stream;
    pump->cancel_scope = cancel_scope;
    pump->on_terminal = on_terminal;
    pump->user_data = user_data;
    *out_error = 0;
    return pump;
}

static int ovc_stream_pump_launch(ovc_stream_pump *pump,
                                  ovc_stream_pump **out_pump)
{
    int result;

    result = ovc_thread_create(&pump->thread,
                               ovc_stream_pump_thread,
                               pump);
    if (result != 0) {
        ovc_stream_sync_success(ovc_cond_destroy(&pump->start_changed));
        ovc_stream_sync_success(ovc_mutex_destroy(&pump->mutex));
        free(pump);
        return result;
    }

#if defined(_WIN32)
    (void)InterlockedIncrement(&ovc_stream_pump_live);
#else
    (void)__sync_add_and_fetch(&ovc_stream_pump_live, 1);
#endif
    *out_pump = pump;
    return 0;
}

int ovc_auth_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_AuthEventStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_auth_stream_item_fn on_event,
    ovc_stream_terminal_fn on_terminal,
    void *user_data)
{
    ovc_stream_pump *pump;
    int result;

    ovc_stream_pin_next_shapes();
    if (out_pump == NULL) {
        return EINVAL;
    }
    *out_pump = NULL;
    if (stream == NULL || stream_owner == NULL || stream->next_fn == NULL ||
        stream->drop_fn == NULL || reclaim_stream == NULL ||
        cancel_scope == NULL || on_event == NULL || on_terminal == NULL) {
        return EINVAL;
    }

    pump = ovc_stream_pump_allocate(OVC_STREAM_KIND_AUTH,
                                    stream_owner,
                                    reclaim_stream,
                                    cancel_scope,
                                    on_terminal,
                                    user_data,
                                    &result);
    if (pump == NULL) {
        return result;
    }
    pump->stream.auth = stream;
    pump->on_item.auth = on_event;
    return ovc_stream_pump_launch(pump, out_pump);
}

int ovc_byte_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_BodyStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_byte_stream_item_fn on_chunk,
    ovc_stream_terminal_fn on_terminal,
    void *user_data)
{
    ovc_stream_pump *pump;
    int result;

    ovc_stream_pin_next_shapes();
    if (out_pump == NULL) {
        return EINVAL;
    }
    *out_pump = NULL;
    if (stream == NULL || stream_owner == NULL || stream->next_fn == NULL ||
        stream->drop_fn == NULL || reclaim_stream == NULL ||
        cancel_scope == NULL || on_chunk == NULL || on_terminal == NULL) {
        return EINVAL;
    }

    pump = ovc_stream_pump_allocate(OVC_STREAM_KIND_BYTES,
                                    stream_owner,
                                    reclaim_stream,
                                    cancel_scope,
                                    on_terminal,
                                    user_data,
                                    &result);
    if (pump == NULL) {
        return result;
    }
    pump->stream.bytes = stream;
    pump->on_item.bytes = on_chunk;
    return ovc_stream_pump_launch(pump, out_pump);
}

int ovc_backend_change_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_BackendChangeStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_backend_change_stream_item_fn on_event,
    ovc_stream_terminal_fn on_terminal,
    void *user_data)
{
    ovc_stream_pump *pump;
    int result;

    ovc_stream_pin_next_shapes();
    if (out_pump == NULL) {
        return EINVAL;
    }
    *out_pump = NULL;
    if (stream == NULL || stream_owner == NULL || stream->next_fn == NULL ||
        stream->drop_fn == NULL || reclaim_stream == NULL ||
        cancel_scope == NULL || on_event == NULL || on_terminal == NULL) {
        return EINVAL;
    }
    pump = ovc_stream_pump_allocate(OVC_STREAM_KIND_BACKEND_CHANGE,
                                    stream_owner,
                                    reclaim_stream,
                                    cancel_scope,
                                    on_terminal,
                                    user_data,
                                    &result);
    if (pump == NULL) {
        return result;
    }
    pump->stream.backend_change = stream;
    pump->on_item.backend_change = on_event;
    return ovc_stream_pump_launch(pump, out_pump);
}

int ovc_list_entry_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_ListEntryStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_list_entry_stream_item_fn on_entry,
    ovc_stream_terminal_fn on_terminal,
    void *user_data)
{
    ovc_stream_pump *pump;
    int result;

    ovc_stream_pin_next_shapes();
    if (out_pump == NULL) {
        return EINVAL;
    }
    *out_pump = NULL;
    if (stream == NULL || stream_owner == NULL || stream->next_fn == NULL ||
        stream->drop_fn == NULL || reclaim_stream == NULL ||
        cancel_scope == NULL || on_entry == NULL || on_terminal == NULL) {
        return EINVAL;
    }
    pump = ovc_stream_pump_allocate(OVC_STREAM_KIND_LIST_ENTRY,
                                    stream_owner,
                                    reclaim_stream,
                                    cancel_scope,
                                    on_terminal,
                                    user_data,
                                    &result);
    if (pump == NULL) {
        return result;
    }
    pump->stream.list_entry = stream;
    pump->on_item.list_entry = on_entry;
    return ovc_stream_pump_launch(pump, out_pump);
}

int ovc_connection_change_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_ConnectionChangeStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_connection_change_stream_start_fn on_start,
    ovc_connection_change_stream_item_fn on_item,
    ovc_connection_change_stream_resync_fn on_resync,
    ovc_stream_terminal_fn on_terminal,
    void *user_data)
{
    ovc_stream_pump *pump;
    int result;

    ovc_stream_pin_next_shapes();
    if (out_pump == NULL) {
        return EINVAL;
    }
    *out_pump = NULL;
    if ((stream != NULL && stream_owner == NULL) ||
        (stream == NULL && stream_owner != NULL) || reclaim_stream == NULL ||
        cancel_scope == NULL || on_start == NULL ||
        on_item == NULL || on_resync == NULL ||
        on_terminal == NULL) {
        return EINVAL;
    }
    pump = ovc_stream_pump_allocate(OVC_STREAM_KIND_CONNECTION_CHANGE,
                                    stream_owner,
                                    reclaim_stream,
                                    cancel_scope,
                                    on_terminal,
                                    user_data,
                                    &result);
    if (pump == NULL) {
        return result;
    }
    pump->stream.connection_change = stream;
    pump->on_start = on_start;
    pump->on_item.connection_change = on_item;
    pump->on_resync = on_resync;
    return ovc_stream_pump_launch(pump, out_pump);
}

void ovc_connection_change_stream_pump_set_stream(
    ovc_stream_pump *pump,
    OvStoragePlugin_ConnectionChangeStream *stream,
    void *stream_owner)
{
    ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
    if (pump->start_released ||
        pump->kind != OVC_STREAM_KIND_CONNECTION_CHANGE ||
        pump->stream.connection_change != NULL || pump->stream_owner != NULL ||
        (stream == NULL) != (stream_owner == NULL)) {
        abort();
    }
    pump->stream.connection_change = stream;
    pump->stream_owner = stream_owner;
    ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
}

void ovc_stream_pump_arm(ovc_stream_pump *pump)
{
    if (pump == NULL) {
        return;
    }

    ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
    pump->start_released = 1;
    ovc_stream_sync_success(ovc_cond_broadcast(&pump->start_changed));
    ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
}

void ovc_stream_pump_cancel(ovc_stream_pump *pump)
{
    if (pump == NULL) {
        return;
    }

    ovc_stream_sync_success(ovc_mutex_lock(&pump->mutex));
    pump->close_requested = 1;
    pump->start_released = 1;
    ovc_stream_sync_success(ovc_cond_broadcast(&pump->start_changed));
    ovc_stream_sync_success(ovc_mutex_unlock(&pump->mutex));
    ovc_stream_cancel_scope_cancel(pump->cancel_scope);
}

static int ovc_stream_pump_is_current_thread(const ovc_stream_pump *pump)
{
#if defined(_WIN32)
    DWORD pump_thread_id;

    pump_thread_id = GetThreadId(pump->thread.handle);
    if (pump_thread_id == 0) {
        abort();
    }
    return pump_thread_id == GetCurrentThreadId();
#else
    return pthread_equal(pump->thread.handle, pthread_self()) != 0;
#endif
}

void ovc_stream_pump_destroy(ovc_stream_pump *pump)
{
    if (pump == NULL) {
        return;
    }
    if (ovc_stream_pump_is_current_thread(pump)) {
        /* See the non-reentrant destruction contract in internal.h. */
        abort();
    }

    ovc_stream_pump_cancel(pump);
    ovc_stream_sync_success(ovc_thread_join(&pump->thread));
    ovc_stream_cancel_scope_destroy(pump->cancel_scope);
    ovc_stream_sync_success(ovc_cond_destroy(&pump->start_changed));
    ovc_stream_sync_success(ovc_mutex_destroy(&pump->mutex));
    free(pump);
#if defined(_WIN32)
    (void)InterlockedDecrement(&ovc_stream_pump_live);
#else
    (void)__sync_sub_and_fetch(&ovc_stream_pump_live, 1);
#endif
}

static int ovc_updates_discard(void *stream,
                               void *stream_owner,
                               ovc_stream_reclaim_fn reclaim_stream,
                               int has_drop_fn)
{
    if (stream == NULL) {
        return 0;
    }
    if (stream_owner == NULL || !has_drop_fn || reclaim_stream == NULL) {
        return EINVAL;
    }

    /* Snapshot-only means there can be no concurrent next_fn here. */
    reclaim_stream(stream_owner);
    return 0;
}

int ovc_root_updates_discard(
    OvStoragePlugin_RootInfoChangeStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream)
{
    return ovc_updates_discard(stream,
                               stream_owner,
                               reclaim_stream,
                               stream != NULL && stream->drop_fn != NULL);
}

int ovc_connection_updates_discard(
    OvStoragePlugin_ConnectionChangeStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream)
{
    return ovc_updates_discard(stream,
                               stream_owner,
                               reclaim_stream,
                               stream != NULL && stream->drop_fn != NULL);
}

#if defined(OVC_STREAMS_TEST_MAIN)

#include <assert.h>
#include <string.h>

#if defined(NDEBUG)
#error "OVC_STREAMS_TEST_MAIN requires assertions to be enabled"
#endif

typedef struct ovc_stream_test_blocking_state {
    ovc_mutex mutex;
    ovc_cond changed;
    int entered;
    int wake;
    int sequence;
    int next_return_sequence;
    int drop_sequence;
    int drop_count;
    OvStoragePlugin_CancelTokenFFI producer_cancel;
    uint64_t producer_subscription;
} ovc_stream_test_blocking_state;

typedef struct ovc_stream_test_terminal_state {
    ovc_completion_latch completed;
    ovc_stream_terminal_reason reason;
    int terminal_count;
    int delivered_count;
    int discarded_count;
    int error_count;
} ovc_stream_test_terminal_state;

static void ovc_stream_test_wake(void *user_data)
{
    ovc_stream_test_blocking_state *state;

    state = (ovc_stream_test_blocking_state *)user_data;
    ovc_stream_sync_success(ovc_mutex_lock(&state->mutex));
    state->wake = 1;
    ovc_stream_sync_success(ovc_cond_broadcast(&state->changed));
    ovc_stream_sync_success(ovc_mutex_unlock(&state->mutex));
}

static uint32_t ovc_stream_test_blocking_next(
    void *opaque,
    OvStoragePlugin_Bytes *out_chunk,
    OvStoragePlugin_Error *out_error)
{
    ovc_stream_test_blocking_state *state;

    (void)out_error;
    state = (ovc_stream_test_blocking_state *)opaque;
    ovc_stream_sync_success(ovc_mutex_lock(&state->mutex));
    state->entered = 1;
    ovc_stream_sync_success(ovc_cond_broadcast(&state->changed));
    while (!state->wake) {
        ovc_stream_sync_success(
            ovc_cond_wait(&state->changed, &state->mutex));
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&state->mutex));

    out_chunk->ptr = (uint8_t *)malloc(1);
    assert(out_chunk->ptr != NULL);
    out_chunk->ptr[0] = 0x5a;
    out_chunk->len = 1;
    ovc_stream_sync_success(ovc_mutex_lock(&state->mutex));
    state->next_return_sequence = ++state->sequence;
    ovc_stream_sync_success(ovc_mutex_unlock(&state->mutex));
    return OvStoragePlugin_StreamStep_Yielded;
}

static void ovc_stream_test_blocking_drop(void *opaque)
{
    ovc_stream_test_blocking_state *state;

    state = (ovc_stream_test_blocking_state *)opaque;
    state->producer_cancel.unregister_callback(
        state->producer_cancel.state, state->producer_subscription);
    state->producer_cancel.drop(state->producer_cancel.state);

    ovc_stream_sync_success(ovc_mutex_lock(&state->mutex));
    assert(state->next_return_sequence != 0);
    state->drop_sequence = ++state->sequence;
    ++state->drop_count;
    ovc_stream_sync_success(ovc_mutex_unlock(&state->mutex));
}

static void ovc_stream_test_body_reclaim(void *owner)
{
    OvStoragePlugin_BodyStream *stream;

    stream = (OvStoragePlugin_BodyStream *)owner;
    stream->drop_fn(stream->state);
    free(stream);
}

static void ovc_stream_test_chunk(OvStoragePlugin_Bytes *chunk,
                                  bool deliver,
                                  void *user_data)
{
    ovc_stream_test_terminal_state *terminal;

    terminal = (ovc_stream_test_terminal_state *)user_data;
    assert(chunk->ptr != NULL);
    assert(chunk->len == 1);
    free(chunk->ptr);
    chunk->ptr = NULL;
    chunk->len = 0;
    if (deliver) {
        ++terminal->delivered_count;
    } else {
        ++terminal->discarded_count;
    }
}

static void ovc_stream_test_terminal(
    ovc_stream_terminal_reason reason,
    OvStoragePlugin_Error *error,
    void *user_data)
{
    ovc_stream_test_terminal_state *terminal;

    terminal = (ovc_stream_test_terminal_state *)user_data;
    if (error != NULL) {
        assert(error->message_ptr != NULL);
        assert(error->context == NULL);
        free(error->message_ptr);
        error->message_ptr = NULL;
        error->message_len = 0;
        ++terminal->error_count;
    }
    terminal->reason = reason;
    ++terminal->terminal_count;
    ovc_stream_sync_success(
        ovc_completion_latch_complete(&terminal->completed));
}

static void ovc_stream_test_blocking_state_init(
    ovc_stream_test_blocking_state *state,
    ovc_stream_cancel_scope *scope)
{
    OvStoragePlugin_CancelTokenFFI producer;

    memset(state, 0, sizeof(*state));
    ovc_stream_sync_success(ovc_mutex_init(&state->mutex));
    ovc_stream_sync_success(ovc_cond_init(&state->changed));

    producer = ovc_stream_cancel_scope_mint_producer(scope);
    state->producer_cancel = producer;
    state->producer_cancel.state = producer.clone(producer.state);
    state->producer_subscription = producer.register_callback(
        state->producer_cancel.state, ovc_stream_test_wake, state);
    producer.drop(producer.state);
}

static void ovc_stream_test_blocking_state_destroy(
    ovc_stream_test_blocking_state *state)
{
    ovc_stream_sync_success(ovc_cond_destroy(&state->changed));
    ovc_stream_sync_success(ovc_mutex_destroy(&state->mutex));
}

static void ovc_stream_test_wait_entered(
    ovc_stream_test_blocking_state *state)
{
    ovc_stream_sync_success(ovc_mutex_lock(&state->mutex));
    while (!state->entered) {
        ovc_stream_sync_success(
            ovc_cond_wait(&state->changed, &state->mutex));
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&state->mutex));
}

static ovc_stream_pump *ovc_stream_test_start_blocked(
    ovc_stream_test_blocking_state *state,
    ovc_stream_test_terminal_state *terminal,
    const ovstorage_cancel_token_t *parent)
{
    ovc_stream_cancel_scope *scope;
    OvStoragePlugin_BodyStream *stream;
    ovc_stream_pump *pump;

    scope = ovc_stream_cancel_scope_create(parent);
    assert(scope != NULL);
    ovc_stream_test_blocking_state_init(state, scope);

    stream = (OvStoragePlugin_BodyStream *)malloc(sizeof(*stream));
    assert(stream != NULL);
    stream->state = state;
    stream->next_fn = ovc_stream_test_blocking_next;
    stream->drop_fn = ovc_stream_test_blocking_drop;

    ovc_stream_sync_success(
        ovc_byte_stream_pump_start(&pump,
                                   stream,
                                   stream,
                                   ovc_stream_test_body_reclaim,
                                   scope,
                                   ovc_stream_test_chunk,
                                   ovc_stream_test_terminal,
                                   terminal));
    ovc_stream_pump_arm(pump);
    ovc_stream_test_wait_entered(state);
    return pump;
}

typedef struct ovc_stream_test_runtime_task_state {
    ovc_mutex mutex;
    ovc_completion_latch completed;
    int count;
} ovc_stream_test_runtime_task_state;

static void ovc_stream_test_runtime_task(void *argument)
{
    ovc_stream_test_runtime_task_state *state;
    int complete;

    state = (ovc_stream_test_runtime_task_state *)argument;
    ovc_stream_sync_success(ovc_mutex_lock(&state->mutex));
    ++state->count;
    complete = state->count == 2;
    ovc_stream_sync_success(ovc_mutex_unlock(&state->mutex));
    if (complete) {
        ovc_stream_sync_success(
            ovc_completion_latch_complete(&state->completed));
    }
}

static void ovc_stream_test_blocked_cancel_and_runtime(void)
{
    ovc_stream_test_blocking_state states[2];
    ovc_stream_test_terminal_state terminals[2];
    ovc_stream_pump *pumps[2];
    ovc_stream_test_runtime_task_state runtime_tasks;
    ovstorage_cancel_token_t *parent;
    size_t index;

    ovc_stream_sync_success(ovc_runtime_ensure(2));
    parent = ovstorage_create_cancel_token();
    assert(parent != NULL);
    memset(terminals, 0, sizeof(terminals));
    for (index = 0; index < 2; ++index) {
        ovc_stream_sync_success(
            ovc_completion_latch_init(&terminals[index].completed));
        pumps[index] = ovc_stream_test_start_blocked(
            &states[index], &terminals[index], index == 0 ? parent : NULL);
    }

    assert(ovc_stream_pump_live_count() == 2);
    memset(&runtime_tasks, 0, sizeof(runtime_tasks));
    ovc_stream_sync_success(ovc_mutex_init(&runtime_tasks.mutex));
    ovc_stream_sync_success(
        ovc_completion_latch_init(&runtime_tasks.completed));
    ovc_stream_sync_success(
        ovc_runtime_submit(ovc_stream_test_runtime_task, &runtime_tasks));
    ovc_stream_sync_success(
        ovc_runtime_submit(ovc_stream_test_runtime_task, &runtime_tasks));
    ovc_stream_sync_success(
        ovc_completion_latch_wait(&runtime_tasks.completed));
    assert(runtime_tasks.count == 2);

    /* Exercise both caller-token cancellation and handle-close cancellation. */
    ovstorage_request_cancellation(parent);
    ovc_stream_sync_success(
        ovc_completion_latch_wait(&terminals[0].completed));
    ovc_stream_pump_destroy(pumps[0]);
    ovstorage_destroy_cancel_token(parent);
    ovc_stream_pump_destroy(pumps[1]);

    for (index = 0; index < 2; ++index) {
        assert(states[index].drop_count == 1);
        assert(states[index].next_return_sequence <
               states[index].drop_sequence);
        assert(terminals[index].terminal_count == 1);
        assert(terminals[index].reason == OVC_STREAM_TERMINAL_CANCELED);
        assert(terminals[index].delivered_count == 0);
        assert(terminals[index].discarded_count == 1);
        ovc_stream_sync_success(
            ovc_completion_latch_destroy(&terminals[index].completed));
        ovc_stream_test_blocking_state_destroy(&states[index]);
    }

    ovc_stream_sync_success(
        ovc_completion_latch_destroy(&runtime_tasks.completed));
    ovc_stream_sync_success(ovc_mutex_destroy(&runtime_tasks.mutex));
}

typedef struct ovc_stream_test_body_state {
    int fail;
    int next_count;
    int drop_count;
} ovc_stream_test_body_state;

static uint32_t ovc_stream_test_body_next(
    void *opaque,
    OvStoragePlugin_Bytes *out_chunk,
    OvStoragePlugin_Error *out_error)
{
    ovc_stream_test_body_state *state;

    state = (ovc_stream_test_body_state *)opaque;
    if (state->next_count != 0) {
        ++state->next_count;
        return OvStoragePlugin_StreamStep_Ended;
    }
    ++state->next_count;

    if (state->fail) {
        memset(out_error, 0, sizeof(*out_error));
        out_error->code = OvStoragePlugin_ErrorCode_Internal;
        out_error->message_ptr = (char *)malloc(6);
        assert(out_error->message_ptr != NULL);
        memcpy(out_error->message_ptr, "failed", 6);
        out_error->message_len = 6;
        return OvStoragePlugin_StreamStep_Failed;
    }

    out_chunk->ptr = (uint8_t *)malloc(1);
    assert(out_chunk->ptr != NULL);
    out_chunk->ptr[0] = 0xa5;
    out_chunk->len = 1;
    return OvStoragePlugin_StreamStep_Yielded;
}

static void ovc_stream_test_body_drop(void *opaque)
{
    ovc_stream_test_body_state *state;

    state = (ovc_stream_test_body_state *)opaque;
    ++state->drop_count;
}

static void ovc_stream_test_body_delivery_and_failure(void)
{
    int fail;

    for (fail = 0; fail <= 1; ++fail) {
        ovc_stream_test_body_state state;
        ovc_stream_test_terminal_state terminal;
        ovc_stream_cancel_scope *scope;
        OvStoragePlugin_BodyStream *stream;
        ovc_stream_pump *pump;

        memset(&state, 0, sizeof(state));
        memset(&terminal, 0, sizeof(terminal));
        state.fail = fail;
        ovc_stream_sync_success(
            ovc_completion_latch_init(&terminal.completed));
        scope = ovc_stream_cancel_scope_create(NULL);
        assert(scope != NULL);
        stream = (OvStoragePlugin_BodyStream *)malloc(sizeof(*stream));
        assert(stream != NULL);
        stream->state = &state;
        stream->next_fn = ovc_stream_test_body_next;
        stream->drop_fn = ovc_stream_test_body_drop;

        ovc_stream_sync_success(
            ovc_byte_stream_pump_start(&pump,
                                       stream,
                                       stream,
                                       ovc_stream_test_body_reclaim,
                                       scope,
                                       ovc_stream_test_chunk,
                                       ovc_stream_test_terminal,
                                       &terminal));
        ovc_stream_pump_arm(pump);
        ovc_stream_sync_success(
            ovc_completion_latch_wait(&terminal.completed));
        ovc_stream_pump_destroy(pump);

        assert(state.drop_count == 1);
        assert(terminal.terminal_count == 1);
        if (fail) {
            assert(state.next_count == 1);
            assert(terminal.reason == OVC_STREAM_TERMINAL_FAILED);
            assert(terminal.delivered_count == 0);
            assert(terminal.error_count == 1);
        } else {
            assert(state.next_count == 2);
            assert(terminal.reason == OVC_STREAM_TERMINAL_ENDED);
            assert(terminal.delivered_count == 1);
            assert(terminal.error_count == 0);
        }
        ovc_stream_sync_success(
            ovc_completion_latch_destroy(&terminal.completed));
    }
}

typedef struct ovc_stream_test_auth_state {
    int next_count;
    int drop_count;
    /* The step returned after the second event: a raw value, so a test can
     * return one no StreamStep variant carries. */
    uint32_t final_step;
} ovc_stream_test_auth_state;

static uint32_t ovc_stream_test_auth_next(
    void *opaque,
    OvStoragePlugin_AuthEvent *out_event,
    OvStoragePlugin_Error *out_error)
{
    ovc_stream_test_auth_state *state;

    (void)out_error;
    state = (ovc_stream_test_auth_state *)opaque;
    if (state->next_count == 2) {
        return state->final_step;
    }
    memset(out_event, 0, sizeof(*out_event));
    out_event->tag = OvStoragePlugin_AuthEventTag_Progress;
    out_event->progress.message.ptr = (char *)malloc(4);
    assert(out_event->progress.message.ptr != NULL);
    memcpy(out_event->progress.message.ptr, "work", 4);
    out_event->progress.message.len = 4;
    ++state->next_count;
    return OvStoragePlugin_StreamStep_Yielded;
}

static void ovc_stream_test_auth_drop(void *opaque)
{
    ovc_stream_test_auth_state *state;

    state = (ovc_stream_test_auth_state *)opaque;
    ++state->drop_count;
}

static void ovc_stream_test_auth_reclaim(void *owner)
{
    OvStoragePlugin_AuthEventStream *stream;

    stream = (OvStoragePlugin_AuthEventStream *)owner;
    stream->drop_fn(stream->state);
    free(stream);
}

static void ovc_stream_test_event(OvStoragePlugin_AuthEvent *event,
                                  bool deliver,
                                  void *user_data)
{
    ovc_stream_test_terminal_state *terminal;

    assert(event->tag == OvStoragePlugin_AuthEventTag_Progress);
    assert(event->progress.message.ptr != NULL);
    assert(event->progress.message.len == 4);
    free(event->progress.message.ptr);
    event->progress.message.ptr = NULL;
    event->progress.message.len = 0;
    terminal = (ovc_stream_test_terminal_state *)user_data;
    if (deliver) {
        ++terminal->delivered_count;
    } else {
        ++terminal->discarded_count;
    }
}

/*
 * A plugin's next_fn returns a raw step. Ended closes the stream normally; a
 * value no StreamStep variant carries (7) ends it as a protocol error with
 * no error payload, after the events already yielded.
 */
static void ovc_stream_test_auth_multi_fire_with(
    uint32_t final_step, ovc_stream_terminal_reason expected)
{
    ovc_stream_test_auth_state state;
    ovc_stream_test_terminal_state terminal;
    ovc_stream_cancel_scope *scope;
    OvStoragePlugin_AuthEventStream *stream;
    ovc_stream_pump *pump;

    memset(&state, 0, sizeof(state));
    state.final_step = final_step;
    memset(&terminal, 0, sizeof(terminal));
    ovc_stream_sync_success(
        ovc_completion_latch_init(&terminal.completed));
    scope = ovc_stream_cancel_scope_create(NULL);
    assert(scope != NULL);
    stream = (OvStoragePlugin_AuthEventStream *)malloc(sizeof(*stream));
    assert(stream != NULL);
    stream->state = &state;
    stream->next_fn = ovc_stream_test_auth_next;
    stream->drop_fn = ovc_stream_test_auth_drop;

    ovc_stream_sync_success(
        ovc_auth_stream_pump_start(&pump,
                                   stream,
                                   stream,
                                   ovc_stream_test_auth_reclaim,
                                   scope,
                                   ovc_stream_test_event,
                                   ovc_stream_test_terminal,
                                   &terminal));
    assert(state.next_count == 0);
    assert(terminal.terminal_count == 0);
    ovc_stream_pump_arm(pump);
    ovc_stream_sync_success(
        ovc_completion_latch_wait(&terminal.completed));
    ovc_stream_pump_destroy(pump);

    assert(state.next_count == 2);
    assert(state.drop_count == 1);
    assert(terminal.delivered_count == 2);
    assert(terminal.discarded_count == 0);
    assert(terminal.terminal_count == 1);
    assert(terminal.reason == expected);
    assert(terminal.error_count == 0);
    ovc_stream_sync_success(
        ovc_completion_latch_destroy(&terminal.completed));
}

static void ovc_stream_test_auth_multi_fire(void)
{
    ovc_stream_test_auth_multi_fire_with(OvStoragePlugin_StreamStep_Ended,
                                         OVC_STREAM_TERMINAL_ENDED);
    ovc_stream_test_auth_multi_fire_with(7, OVC_STREAM_TERMINAL_PROTOCOL_ERROR);
}

typedef struct ovc_stream_test_discard_state {
    int next_count;
    int drop_count;
} ovc_stream_test_discard_state;

static uint32_t ovc_stream_test_root_next(
    void *opaque,
    OvStoragePlugin_RootInfoChange *out_item,
    OvStoragePlugin_Error *out_error)
{
    ovc_stream_test_discard_state *state;

    (void)out_item;
    (void)out_error;
    state = (ovc_stream_test_discard_state *)opaque;
    ++state->next_count;
    return OvStoragePlugin_StreamStep_Ended;
}

static void ovc_stream_test_discard_drop(void *opaque)
{
    ovc_stream_test_discard_state *state;

    state = (ovc_stream_test_discard_state *)opaque;
    ++state->drop_count;
}

static void ovc_stream_test_root_reclaim(void *owner)
{
    OvStoragePlugin_RootInfoChangeStream *stream;

    stream = (OvStoragePlugin_RootInfoChangeStream *)owner;
    stream->drop_fn(stream->state);
    free(stream);
}

static uint32_t ovc_stream_test_connection_next(
    void *opaque,
    OvStoragePlugin_ConnectionChange *out_item,
    OvStoragePlugin_Error *out_error)
{
    ovc_stream_test_discard_state *state;

    (void)out_item;
    (void)out_error;
    state = (ovc_stream_test_discard_state *)opaque;
    ++state->next_count;
    return OvStoragePlugin_StreamStep_Ended;
}

static void ovc_stream_test_connection_reclaim(void *owner)
{
    OvStoragePlugin_ConnectionChangeStream *stream;

    stream = (OvStoragePlugin_ConnectionChangeStream *)owner;
    stream->drop_fn(stream->state);
    free(stream);
}

static void ovc_stream_test_snapshot_discard(void)
{
    ovc_stream_test_discard_state state;
    OvStoragePlugin_RootInfoChangeStream *root_stream;
    OvStoragePlugin_ConnectionChangeStream *connection_stream;

    memset(&state, 0, sizeof(state));
    root_stream =
        (OvStoragePlugin_RootInfoChangeStream *)malloc(sizeof(*root_stream));
    assert(root_stream != NULL);
    root_stream->state = &state;
    root_stream->next_fn = ovc_stream_test_root_next;
    root_stream->drop_fn = ovc_stream_test_discard_drop;

    ovc_stream_sync_success(
        ovc_root_updates_discard(root_stream,
                                 root_stream,
                                 ovc_stream_test_root_reclaim));
    assert(state.next_count == 0);
    assert(state.drop_count == 1);

    connection_stream = (OvStoragePlugin_ConnectionChangeStream *)malloc(
        sizeof(*connection_stream));
    assert(connection_stream != NULL);
    connection_stream->state = &state;
    connection_stream->next_fn = ovc_stream_test_connection_next;
    connection_stream->drop_fn = ovc_stream_test_discard_drop;

    ovc_stream_sync_success(
        ovc_connection_updates_discard(
            connection_stream,
            connection_stream,
            ovc_stream_test_connection_reclaim));
    assert(state.next_count == 0);
    assert(state.drop_count == 2);
}

typedef struct ovc_watch_bridge_test {
    ovc_completion_latch terminal;
    ovc_completion_latch dropped;
    ovc_completion_latch entered;
    ovc_completion_latch release_pull;
    ovc_completion_latch bridge_released;
    OvStoragePlugin_OnComplete pending_complete;
    void *pending_data;
    OvStoragePlugin_CancelTokenFFI cancel;
    OvStoragePlugin_CancelTokenFFI cancel_source;
    OvStoragePlugin_Error *open_error;
    ovstorage_cancel_token_t *owner_cancel;
    uint64_t terminal_ns;
    int mode;
    int opens;
    int completions;
    int nexts;
    int events;
    int drops;
    int terminals;
} ovc_watch_bridge_test;

/* The bridge's retained token is released after both delivery paths retire.
 * Observe that release so a late second terminal cannot race test teardown. */
static bool ovc_watch_bridge_test_is_canceled(
    const OvStoragePlugin_AtomicCancelState *state)
{
    const ovc_watch_bridge_test *test = (const ovc_watch_bridge_test *)state;
    return test->cancel_source.is_canceled(test->cancel_source.state);
}

static uint64_t ovc_watch_bridge_test_register(
    const OvStoragePlugin_AtomicCancelState *state,
    void (*callback)(void *), void *data)
{
    const ovc_watch_bridge_test *test = (const ovc_watch_bridge_test *)state;
    return test->cancel_source.register_callback(
        test->cancel_source.state, callback, data);
}

static void ovc_watch_bridge_test_unregister(
    const OvStoragePlugin_AtomicCancelState *state, uint64_t subscription)
{
    const ovc_watch_bridge_test *test = (const ovc_watch_bridge_test *)state;
    assert(subscription != 0);
    test->cancel_source.unregister_callback(test->cancel_source.state,
                                             subscription);
}

static const OvStoragePlugin_AtomicCancelState *ovc_watch_bridge_test_clone(
    const OvStoragePlugin_AtomicCancelState *state)
{
    const ovc_watch_bridge_test *test = (const ovc_watch_bridge_test *)state;
    assert(test->cancel_source.clone(test->cancel_source.state) ==
           test->cancel_source.state);
    return state;
}

static void ovc_watch_bridge_test_cancel_drop(
    const OvStoragePlugin_AtomicCancelState *state)
{
    ovc_watch_bridge_test *test = (ovc_watch_bridge_test *)state;
    test->cancel_source.drop(test->cancel_source.state);
    ovc_stream_sync_success(
        ovc_completion_latch_complete(&test->bridge_released));
}

static void ovc_watch_bridge_test_wait_until(ovc_completion_latch *latch,
                                            uint64_t deadline)
{
    ovc_stream_sync_success(ovc_mutex_lock(&latch->mutex));
    while (!latch->completed) {
        uint64_t now = ovc_monotonic_ns();
        int result;
        assert(now < deadline);
        result = ovc_cond_timedwait_ns(&latch->condition, &latch->mutex,
                                       deadline - now);
        assert(result == 0 || result == ETIMEDOUT);
    }
    ovc_stream_sync_success(ovc_mutex_unlock(&latch->mutex));
}

static void ovc_watch_bridge_test_open(
    void *opaque, const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete complete, void *data)
{
    ovc_watch_bridge_test *test = opaque;
    ovstorage_plugin_watch_directory_request_release(request);
    ++test->opens;
    test->pending_complete = complete;
    test->pending_data = data;
    /* Borrow the bridge's retained cancellation handle until stream drop. */
    if (cancel != NULL) {
        test->cancel = *cancel;
    }
}

static uint32_t ovc_watch_bridge_test_next(
    void *opaque, OvStoragePlugin_BackendChangeEvent *event,
    OvStoragePlugin_Error *error)
{
    ovc_watch_bridge_test *test = opaque;
    assert(test->completions == 1);
    assert(!test->cancel.is_canceled(test->cancel.state));
    ++test->nexts;
    if (test->mode == 9 || test->mode == 10) {
        /* This producer ignores cancellation until the test releases next. */
        ovc_stream_sync_success(ovc_completion_latch_complete(&test->entered));
        ovc_stream_sync_success(ovc_completion_latch_wait(&test->release_pull));
    }
    if (test->mode == 6 || test->mode == 7) {
        ovstorage_request_cancellation(test->owner_cancel);
    }
    if (test->nexts <= 2 && test->mode != 7 && test->mode != 10) {
        memset(event, 0, sizeof(*event));
        event->tag = OvStoragePlugin_BackendChangeEventTag_Object;
        event->object.address.ptr = ovc_abi_alloc(1);
        assert(event->object.address.ptr != NULL);
        event->object.address.ptr[0] = (char)('0' + test->nexts);
        event->object.address.len = 1;
        return OvStoragePlugin_StreamStep_Yielded;
    }
    if (test->mode == 1 || test->mode == 7 || test->mode == 10) {
        OvStoragePlugin_Error *owned = ovc_watch_bridge_error(
            OvStoragePlugin_ErrorCode_Internal, "test failure");
        *error = *owned;
        ovc_abi_free(owned);
        return OvStoragePlugin_StreamStep_Failed;
    }
    return OvStoragePlugin_StreamStep_Ended;
}

static void ovc_watch_bridge_test_drop(void *opaque)
{
    ovc_watch_bridge_test *test = opaque;
    if (test->mode < 2) {
        assert(test->terminals == 0);
    }
    ++test->drops;
    ovc_stream_sync_success(ovc_completion_latch_complete(&test->dropped));
}

static void ovc_watch_bridge_test_complete(int32_t status, void *result,
                                          OvStoragePlugin_Error *error,
                                          void *opaque)
{
    ovc_watch_bridge_test *test = opaque;
    assert(result == NULL);
    assert(test->events == 0 && test->terminals == 0);
    ++test->completions;
    if (test->mode >= 3 && test->mode <= 5) {
        assert(status == OvStoragePlugin_FFI_STATUS_ERR);
        assert(error != NULL);
        if (test->mode == 3) {
            assert(error == test->open_error);
        } else {
            assert(error->code == OvStoragePlugin_ErrorCode_InvalidArgument);
            assert(error->message_len != 0);
        }
        ovstorage_plugin_error_free(error);
    } else {
        assert(status == OvStoragePlugin_FFI_STATUS_OK && error == NULL);
    }
}

static void ovc_watch_bridge_test_event(void *opaque,
                                       OvStoragePlugin_BackendChangeEvent event)
{
    ovc_watch_bridge_test *test = opaque;
    assert(test->completions == 1 && test->terminals == 0);
    /* Events arrive on the bridge thread, which this copy starts and marks. */
    assert(ovstorage_is_runtime_thread());
    ++test->events;
    assert(event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(event.object.address.len == 1);
    assert(event.object.address.ptr[0] == '0' + test->events);
    ovstorage_plugin_backend_change_event_free(&event);
    if (test->mode == 8) {
        ovstorage_request_cancellation(test->owner_cancel);
        assert(test->terminals == 0);
    }
}

static void ovc_watch_bridge_test_terminal(void *opaque,
                                          uint32_t step,
                                          OvStoragePlugin_Error *error)
{
    ovc_watch_bridge_test *test = opaque;
    assert(test->completions == 1);
    if (test->mode < 2) {
        assert(test->drops == 1);
    }
    assert(test->terminals == 0);
    ++test->terminals;
    test->terminal_ns = ovc_monotonic_ns();
    if (test->mode == 1) {
        assert(step == OvStoragePlugin_StreamStep_Failed);
        assert(error != NULL && error->code == OvStoragePlugin_ErrorCode_Internal);
        assert(error->message_len == strlen("test failure"));
        assert(memcmp(error->message_ptr, "test failure", error->message_len) == 0);
        ovstorage_plugin_error_free(error);
    } else {
        assert(step == OvStoragePlugin_StreamStep_Ended && error == NULL);
    }
    ovc_stream_sync_success(ovc_completion_latch_complete(&test->terminal));
}

static void ovc_watch_bridge_test_contracts(void)
{
    int mode;
    assert(OVSTORAGE_UNSUPPORTED_VTABLE.watch_directory_push ==
           ovstorage_plugin_watch_directory_push_bridge);
    assert(OVSTORAGE_PASSTHROUGH_VTABLE.watch_directory_push ==
           ovstorage_plugin_watch_directory_push_bridge);
    for (mode = 0; mode < 11; ++mode) {
        ovc_watch_bridge_test test = {0};
        OvStoragePlugin_LayerVTableV1 table = OVSTORAGE_UNSUPPORTED_VTABLE;
        OvStoragePlugin_LayerHandle owner = {&test, &table};
        OvStoragePlugin_WatchDirectoryRequest request = {0};
        OvStoragePlugin_ChangeSink sink = {0};
        OvStoragePlugin_CancelTokenFFI cancel;
        test.mode = mode;
        table.watch_directory = ovc_watch_bridge_test_open;
        request.struct_size = sizeof(request);
        request.prefix.ptr = ovc_abi_copy_bytes("test:/", 6);
        request.prefix.len = 6;
        assert(request.prefix.ptr != NULL);
        sink.struct_size = mode == 5 ? sizeof(size_t) : sizeof(sink);
        sink.context = &test;
        sink.on_event = ovc_watch_bridge_test_event;
        sink.on_terminal = ovc_watch_bridge_test_terminal;
        ovc_stream_sync_success(ovc_completion_latch_init(&test.terminal));
        ovc_stream_sync_success(ovc_completion_latch_init(&test.dropped));
        ovc_stream_sync_success(ovc_completion_latch_init(&test.entered));
        ovc_stream_sync_success(ovc_completion_latch_init(&test.release_pull));
        ovc_stream_sync_success(ovc_completion_latch_init(&test.bridge_released));
        test.owner_cancel = ovstorage_create_cancel_token();
        assert(test.owner_cancel != NULL);
        test.cancel_source = ovc_cancel_token_mint(test.owner_cancel);
        cancel.state = (const OvStoragePlugin_AtomicCancelState *)&test;
        cancel.is_canceled = ovc_watch_bridge_test_is_canceled;
        cancel.register_callback = ovc_watch_bridge_test_register;
        cancel.unregister_callback = ovc_watch_bridge_test_unregister;
        cancel.clone = ovc_watch_bridge_test_clone;
        cancel.drop = ovc_watch_bridge_test_cancel_drop;
        table.watch_directory_push(&owner, &request, &cancel,
                                    mode == 4 ? NULL : &sink,
                                    ovc_watch_bridge_test_complete, &test);
        /* The caller's sink storage and cancel handle need not survive open. */
        memset(&sink, 0, sizeof(sink));
        test.cancel_source.drop(test.cancel_source.state);
        memset(&cancel, 0, sizeof(cancel));
        if (mode == 2) {
            ovstorage_request_cancellation(test.owner_cancel);
        }
        if (mode < 6) {
            ovstorage_destroy_cancel_token(test.owner_cancel);
        }
        if (mode < 3 || mode >= 6) {
            OvStoragePlugin_BackendChangeStream *stream = ovc_abi_alloc(sizeof(*stream));
            assert(stream != NULL && test.opens == 1);
            stream->state = &test;
            stream->next_fn = ovc_watch_bridge_test_next;
            stream->drop_fn = ovc_watch_bridge_test_drop;
            test.pending_complete(OvStoragePlugin_FFI_STATUS_OK, stream, NULL,
                                  test.pending_data);
            if (mode == 9 || mode == 10) {
                uint64_t deadline;
                ovc_watch_bridge_test_wait_until(
                    &test.entered, ovc_monotonic_ns() + UINT64_C(5000000000));
                deadline = ovc_monotonic_ns() + UINT64_C(1000000000);
                ovstorage_request_cancellation(test.owner_cancel);
                ovc_watch_bridge_test_wait_until(&test.terminal, deadline);
                assert(test.terminal_ns <= deadline);
                assert(test.drops == 0 && test.nexts == 1);
                assert(test.events == 0 && test.terminals == 1);
                /* Return a late event or failure only after terminal delivery. */
                ovc_stream_sync_success(
                    ovc_completion_latch_complete(&test.release_pull));
            }
            ovc_stream_sync_success(ovc_completion_latch_wait(&test.terminal));
            ovc_stream_sync_success(ovc_completion_latch_wait(&test.dropped));
            ovc_stream_sync_success(
                ovc_completion_latch_wait(&test.bridge_released));
            assert(test.events == (mode == 8 ? 1 :
                                   mode == 2 || mode >= 6 ? 0 : 2));
            assert(test.terminals == 1 && test.drops == 1);
            if (mode >= 6) {
                assert(test.nexts == 1);
            }
        } else if (mode == 3) {
            test.open_error = ovc_watch_bridge_error(
                OvStoragePlugin_ErrorCode_Unsupported, "open failure");
            test.pending_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                                  test.open_error, test.pending_data);
        } else {
            assert(test.opens == 0);
        }
        assert(test.completions == 1);
        assert(mode < 3 || mode >= 6 ||
               (test.events == 0 && test.terminals == 0));
        if (mode >= 6) {
            ovstorage_destroy_cancel_token(test.owner_cancel);
        }
        ovc_stream_sync_success(ovc_completion_latch_destroy(&test.terminal));
        ovc_stream_sync_success(ovc_completion_latch_destroy(&test.dropped));
        ovc_stream_sync_success(ovc_completion_latch_destroy(&test.entered));
        ovc_stream_sync_success(ovc_completion_latch_destroy(&test.release_pull));
        ovc_stream_sync_success(ovc_completion_latch_destroy(&test.bridge_released));
        assert(ovc_stream_pump_live_count() == 0);
    }
}

int main(void)
{
    assert(ovc_stream_pump_live_count() == 0);
    ovc_stream_sync_success(ovc_runtime_ensure(2));
    ovc_watch_bridge_test_contracts();
    ovc_stream_test_blocked_cancel_and_runtime();
    ovc_stream_test_body_delivery_and_failure();
    ovc_stream_test_auth_multi_fire();
    ovc_stream_test_snapshot_discard();
    assert(ovc_stream_pump_live_count() == 0);
    return 0;
}

#endif /* OVC_STREAMS_TEST_MAIN */

#if defined(OVC_STREAM_TYPE_MATCH)
#undef OVC_STREAM_TYPE_MATCH
#endif
#undef OVC_STREAM_STATIC_ASSERT
#undef OVC_STREAM_JOIN
#undef OVC_STREAM_JOIN_INNER
