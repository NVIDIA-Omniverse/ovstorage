/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Process-global plugin host callbacks and the durable pure-C auth substrate.
 */

#include "internal.h"

#include "temp_dir.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <unistd.h>
#endif

typedef struct ovc_host_refresh_entry ovc_host_refresh_entry;

#if defined(_MSC_VER)
#define OVC_HOST_THREAD_LOCAL __declspec(thread)
#define OVC_HOST_HAS_THREAD_LOCAL 1
#elif defined(__GNUC__) || defined(__clang__)
#define OVC_HOST_THREAD_LOCAL __thread
#define OVC_HOST_HAS_THREAD_LOCAL 1
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define OVC_HOST_THREAD_LOCAL _Thread_local
#define OVC_HOST_HAS_THREAD_LOCAL 1
#else
#define OVC_HOST_HAS_THREAD_LOCAL 0
#endif

#if defined(__GNUC__) || defined(__clang__)
#define OVC_HOST_UNUSED __attribute__((unused))
#else
#define OVC_HOST_UNUSED
#endif

static void ovc_host_sync_success(int result);

#if !defined(_WIN32) && !defined(__GNUC__) && !defined(__clang__)
static ovc_mutex g_ovc_host_atomic_lock = OVC_MUTEX_INITIALIZER;
#endif

static inline OVC_HOST_UNUSED long ovc_host_atomic_long_load(
    const volatile long *value)
{
#if defined(_WIN32)
    return InterlockedCompareExchange((volatile long *)value, 0L, 0L);
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_val_compare_and_swap((volatile long *)value, 0L, 0L);
#else
    long result;
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_atomic_lock));
    result = *value;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_atomic_lock));
    return result;
#endif
}

static inline OVC_HOST_UNUSED long ovc_host_atomic_long_inc(volatile long *value)
{
#if defined(_WIN32)
    return InterlockedIncrement(value);
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_add_and_fetch(value, 1L);
#else
    long result;
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_atomic_lock));
    result = ++*value;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_atomic_lock));
    return result;
#endif
}

static inline OVC_HOST_UNUSED long ovc_host_atomic_long_dec(volatile long *value)
{
#if defined(_WIN32)
    return InterlockedDecrement(value);
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_sub_and_fetch(value, 1L);
#else
    long result;
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_atomic_lock));
    result = --*value;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_atomic_lock));
    return result;
#endif
}

static inline void *ovc_host_atomic_ptr_load(void *volatile *value)
{
#if defined(_WIN32)
    return InterlockedCompareExchangePointer(value, NULL, NULL);
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_val_compare_and_swap(value, NULL, NULL);
#else
    void *result;
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_atomic_lock));
    result = *value;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_atomic_lock));
    return result;
#endif
}

static inline void *ovc_host_atomic_ptr_exchange(void *volatile *value,
                                               void *replacement)
{
#if defined(_WIN32)
    return InterlockedExchangePointer(value, replacement);
#elif defined(__GNUC__) || defined(__clang__)
    __sync_synchronize();
    return __sync_lock_test_and_set(value, replacement);
#else
    void *result;
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_atomic_lock));
    result = *value;
    *value = replacement;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_atomic_lock));
    return result;
#endif
}

static inline void ovc_host_atomic_ptr_store(void *volatile *value,
                                            void *replacement)
{
    (void)ovc_host_atomic_ptr_exchange(value, replacement);
}

/* Registrations and replay serialize on the registry mutex; hot-path readers
 * never take it. Readers validate an acquisition epoch before loading and
 * pinning a binding. Replacement publishes the binding, switches epochs,
 * then drains only the retired epoch and the old binding's active callbacks.
 * New-epoch acquisitions cannot extend the old binding's drain. Epoch cells
 * have static lifetime so even a delayed, unvalidated reader can retry safely.
 * Refusals for the retiring binding remain visible until those readers drain.
 * A sink calling back into ovstorage can deadlock on the registry mutex, which
 * the public header forbids; the setter detects same-thread sink re-entrancy.
 */
typedef struct ovc_host_metrics_binding {
    ovstorage_plugin_metrics_sink_t sink;
    void *sink_state;
    volatile long active;
} ovc_host_metrics_binding;

static ovc_host_metrics_binding *volatile g_ovc_host_metrics_binding;
typedef struct ovc_host_metrics_epoch {
    volatile long readers;
} ovc_host_metrics_epoch;

static ovc_host_metrics_epoch g_ovc_host_metrics_epochs[2];
static ovc_host_metrics_epoch *volatile g_ovc_host_metrics_epoch =
    &g_ovc_host_metrics_epochs[0];
#if defined(OVC_HOST_CALLBACKS_TEST_MAIN)
static void (*g_ovc_host_test_metrics_acquire_hook)(ovc_host_metrics_binding *binding);
#endif
#if OVC_HOST_HAS_THREAD_LOCAL
static OVC_HOST_THREAD_LOCAL size_t g_ovc_host_metrics_sink_depth;
#else
#error "The C host requires thread-local storage for plugin metrics re-entrancy detection"
#endif

typedef struct ovc_host_metrics_instrument {
    char *name;
    size_t name_len;
    uint32_t kind;
    char *unit;
    size_t unit_len;
    char *description;
    size_t description_len;
    double *boundaries;
    size_t boundary_count;
    int has_advice;
    void *volatile refused_by;
    void *volatile retiring_refused_by;
} ovc_host_metrics_instrument;

#if defined(_MSC_VER)
#pragma warning(push)
/* C4200 flags a C99 flexible array member as an extension even under
   /std:c11 on MSVC 14.44, the toolset the release binaries are built with. */
#pragma warning(disable : 4200)
#endif
typedef struct ovc_host_metrics_block {
    struct ovc_host_metrics_block *retired_next;
    size_t capacity;
    ovc_host_metrics_instrument *volatile entries[];
} ovc_host_metrics_block;
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

static ovc_mutex g_ovc_host_metrics_registry_mutex = OVC_MUTEX_INITIALIZER;
static ovc_host_metrics_block *volatile g_ovc_host_metrics_block;
static size_t g_ovc_host_metrics_count;
/* Blocks and instruments live for this runtime copy's lifetime. Retaining old
   blocks keeps readers valid across growth without a hot-path registry lock. */
static ovc_host_metrics_block *g_ovc_host_metrics_retired;

typedef struct ovc_host_slice {
    const char *ptr;
    size_t len;
} ovc_host_slice;

typedef struct ovc_host_key_view {
    ovc_host_slice backend_kind;
    ovc_host_slice connection_id;
    ovc_host_slice field;
} ovc_host_key_view;

struct ovc_host_refresh_entry {
    char *backend_kind;
    size_t backend_kind_len;
    char *connection_id;
    size_t connection_id_len;
    ovc_cond changed;
    int in_progress;
    int has_success;
    uint64_t last_success_ns;
    ovc_host_refresh_entry *next;
};

/* The address of this object is the callback-table identity token. */
static unsigned char g_ovc_host_state;

static ovc_mutex g_ovc_host_lifecycle_mutex = OVC_MUTEX_INITIALIZER;
static ovc_cond g_ovc_host_lifecycle_changed = OVC_COND_INITIALIZER;
static size_t g_ovc_host_active_callbacks;
static int g_ovc_host_closing;
static int g_ovc_host_cleaned;

#if OVC_HOST_HAS_THREAD_LOCAL
static OVC_HOST_THREAD_LOCAL size_t g_ovc_host_callback_depth;
#endif

static ovc_mutex g_ovc_host_secret_mutex = OVC_MUTEX_INITIALIZER;
static ovc_cred_store *g_ovc_host_cred_store;

static ovc_mutex g_ovc_host_refresh_mutex = OVC_MUTEX_INITIALIZER;
static ovc_host_refresh_entry *g_ovc_host_refreshes;
static int g_ovc_host_refresh_closing;

static ovc_mutex g_ovc_host_init_mutex = OVC_MUTEX_INITIALIZER;
static char *g_ovc_host_auth_dir;
static char *g_ovc_host_credential_namespace;
static int g_ovc_host_cleanup_registered;

static ovc_mutex g_ovc_host_log_mutex = OVC_MUTEX_INITIALIZER;
/* Serializes emission and keeps borrowed sink state alive through dispatch. */
static ovc_mutex g_ovc_host_log_dispatch_mutex = OVC_MUTEX_INITIALIZER;
static ovstorage_plugin_log_level_t g_ovc_host_log_level =
    OVSTORAGE_PLUGIN_LOG_LEVEL_WARN;
static ovstorage_plugin_log_sink_t g_ovc_host_log_sink;
static void *g_ovc_host_log_sink_state;
static int g_ovc_host_log_sampled;

#if defined(OVC_HOST_CALLBACKS_TEST_MAIN) && defined(NDEBUG)
#error "OVC_HOST_CALLBACKS_TEST_MAIN requires assertions to be enabled"
#endif

static OvStoragePlugin_Error *ovc_host_secret_get(
    void *host_state,
    const OvStoragePlugin_SecretKey *key,
    OvStoragePlugin_Optional_SecretBytes *out_value);
static OvStoragePlugin_Error *ovc_host_secret_put(
    void *host_state,
    const OvStoragePlugin_SecretKey *key,
    const OvStoragePlugin_SecretBytes *value);
static OvStoragePlugin_Error *ovc_host_secret_delete(
    void *host_state,
    const OvStoragePlugin_SecretKey *key);
static OvStoragePlugin_Error *ovc_host_auth_refresh_lock(
    void *host_state,
    const OvStoragePlugin_Str *backend_kind,
    const OvStoragePlugin_ConnectionId *connection_id,
    uint64_t freshness_window_ms,
    void *refresh_state,
    OvStoragePlugin_HostRefreshFn refresh_fn);
static OvStoragePlugin_Error *ovc_host_auth_refresh_try_lock(
    void *host_state,
    const OvStoragePlugin_Str *backend_kind,
    const OvStoragePlugin_ConnectionId *connection_id,
    uint64_t freshness_window_ms,
    uint64_t lock_timeout_ms,
    void *refresh_state,
    OvStoragePlugin_HostRefreshFn refresh_fn,
    bool *out_acquired);
static void ovc_host_log(void *host_state,
                         uint8_t level,
                         const OvStoragePlugin_Str *target,
                         const OvStoragePlugin_Str *message);
static void ovc_host_process_cleanup(void);
static void ovc_host_token_rotated(void *host_state,
                                   const OvStoragePlugin_ConnectionKey *key,
                                   const OvStoragePlugin_Str *realm,
                                   uint64_t generation,
                                   uint64_t expires_at_unix_nanos,
                                   uint32_t reason);

static OvStoragePlugin_Error *ovc_host_metrics_register_instrument(
    void *host_state,
    const OvStoragePlugin_InstrumentDescriptorV1 *descriptor,
    uint64_t *out_instrument);
static void ovc_host_metrics_add(
    void *host_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count,
    const void *trace_context);
static void ovc_host_metrics_observe(
    void *host_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count,
    const void *trace_context);
static void ovc_host_metrics_set(
    void *host_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count);

static const OvStoragePlugin_HostMetricsSinkV1 g_ovc_host_metrics_table = {
    .struct_size = sizeof(OvStoragePlugin_HostMetricsSinkV1),
    .register_instrument = ovc_host_metrics_register_instrument,
    .add = ovc_host_metrics_add,
    .observe = ovc_host_metrics_observe,
    .set = ovc_host_metrics_set,
};

/* Advertise the full table, including the token-change report. */
#define OVC_HOST_CALLBACKS_ADVERTISED_SIZE \
    (offsetof(OvStoragePlugin_HostCallbacks, token_rotated) + \
     sizeof(((OvStoragePlugin_HostCallbacks *)0)->token_rotated))

typedef char ovc_host_callbacks_advertised_size_check
    [(OVC_HOST_CALLBACKS_ADVERTISED_SIZE ==
      sizeof(OvStoragePlugin_HostCallbacks)) ? 1 : -1];

static const OvStoragePlugin_HostCallbacks g_ovc_host_callbacks = {
    .struct_size = OVC_HOST_CALLBACKS_ADVERTISED_SIZE,
    .host_state = &g_ovc_host_state,
    .secret_get = ovc_host_secret_get,
    .secret_put = ovc_host_secret_put,
    .secret_delete = ovc_host_secret_delete,
    .auth_refresh_lock_with_refresh = ovc_host_auth_refresh_lock,
    .host_kind = UINT32_C(0), /* OvStoragePlugin_HostKindV1_Library */
    .log = ovc_host_log,
    /* Legacy counter and tracer slots are absent; metrics uses its own table. */
    .counter = NULL,
    .tracer = NULL,
    .metrics = &g_ovc_host_metrics_table,
    .auth_refresh_lock_try_with_refresh = ovc_host_auth_refresh_try_lock,
    .token_rotated = ovc_host_token_rotated,
};

static void ovc_host_sync_success(int result)
{
    if (result != 0) {
        abort();
    }
}

static void *ovc_host_allocate(size_t byte_count)
{
    return malloc(byte_count == 0 ? 1 : byte_count);
}

/*
 * Values adopted by the Rust plugin codec use the shared ABI allocator pair
 * (ovc_abi_alloc/ovc_abi_free in plat.c — malloc/free on POSIX and the
 * process heap on Win32).  Internal map/path allocations remain ordinary C
 * allocations.
 */

static void *ovc_host_copy_bytes(const void *bytes, size_t byte_count)
{
    unsigned char *copy;

    copy = (unsigned char *)ovc_host_allocate(byte_count);
    if (copy == NULL) {
        return NULL;
    }
    if (byte_count != 0) {
        memcpy(copy, bytes, byte_count);
    } else {
        copy[0] = 0;
    }
    return copy;
}

static char *ovc_host_duplicate_c_string(const char *value)
{
    size_t length;
    char *copy;

    length = strlen(value);
    if (length == SIZE_MAX) {
        errno = ENOMEM;
        return NULL;
    }
    copy = (char *)malloc(length + 1);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, value, length + 1);
    return copy;
}

static OvStoragePlugin_Error *ovc_host_plugin_error(
    OvStoragePlugin_ErrorCode code,
    const char *message)
{
    OvStoragePlugin_Error *error;
    size_t message_len;

    message_len = strlen(message);
    error = (OvStoragePlugin_Error *)ovc_abi_alloc(sizeof(*error));
    if (error == NULL) {
        abort();
    }
    error->message_ptr =
        (char *)ovc_abi_copy_bytes(message, message_len);
    if (error->message_ptr == NULL) {
        ovc_abi_free(error);
        abort();
    }
    error->code = code;
    error->message_len = message_len;
    error->context = NULL;
    error->next_action.present = false;
    return error;
}

static ovstorage_status_t ovc_host_public_result(ovstorage_error_t *out_error,
                                                ovstorage_status_t status,
                                                const char *message)
{
    if (out_error != NULL) {
        free(out_error->message);
        out_error->code = status;
        out_error->message = NULL;
        out_error->code_name = ovc_status_code_name(status);
        if (status != OVSTORAGE_STATUS_OK && message != NULL) {
            out_error->message = ovc_host_duplicate_c_string(message);
        }
    }
    return status;
}

static int ovc_host_utf8_valid(const char *value, size_t length)
{
    return ovc_utf8_is_valid(value, length);
}

static int ovc_host_slice_valid(const OvStoragePlugin_Str *value,
                                int require_nonempty,
                                ovc_host_slice *out_slice)
{
    if (value == NULL || value->ptr == NULL ||
        (require_nonempty && value->len == 0) ||
        !ovc_host_utf8_valid(value->ptr, value->len)) {
        return 0;
    }
    out_slice->ptr = value->ptr;
    out_slice->len = value->len;
    return 1;
}

static int ovc_host_key_view_from_ffi(
    const OvStoragePlugin_SecretKey *key,
    ovc_host_key_view *out_key)
{
    return key != NULL &&
           ovc_host_slice_valid(&key->backend_kind, 0,
                                &out_key->backend_kind) &&
           ovc_host_slice_valid(&key->connection_id.id, 1,
                                &out_key->connection_id) &&
           ovc_host_slice_valid(&key->field, 0, &out_key->field);
}

static int ovc_host_refresh_key_from_ffi(
    const OvStoragePlugin_Str *backend_kind,
    const OvStoragePlugin_ConnectionId *connection_id,
    ovc_host_slice *out_backend_kind,
    ovc_host_slice *out_connection_id)
{
    return connection_id != NULL &&
           ovc_host_slice_valid(backend_kind, 0, out_backend_kind) &&
           ovc_host_slice_valid(&connection_id->id, 1, out_connection_id);
}

static int ovc_host_slice_equal(const char *stored,
                                size_t stored_len,
                                ovc_host_slice value)
{
    return stored_len == value.len &&
           (stored_len == 0 || memcmp(stored, value.ptr, stored_len) == 0);
}

static int ovc_host_operation_enter(void)
{
    int entered;

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_lifecycle_mutex));
    entered = !g_ovc_host_closing &&
              g_ovc_host_active_callbacks != SIZE_MAX;
#if OVC_HOST_HAS_THREAD_LOCAL
    entered = entered && g_ovc_host_callback_depth != SIZE_MAX;
#endif
    if (entered) {
        ++g_ovc_host_active_callbacks;
#if OVC_HOST_HAS_THREAD_LOCAL
        ++g_ovc_host_callback_depth;
#endif
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_lifecycle_mutex));
    return entered;
}

static int ovc_host_callback_enter(void *host_state)
{
    if (host_state != &g_ovc_host_state || !ovc_host_operation_enter()) {
        return 0;
    }
    ovc_runtime_thread_enter();
    return 1;
}

static void ovc_host_operation_leave(void)
{
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_lifecycle_mutex));
    if (g_ovc_host_active_callbacks == 0) {
        abort();
    }
#if OVC_HOST_HAS_THREAD_LOCAL
    if (g_ovc_host_callback_depth == 0) {
        abort();
    }
    --g_ovc_host_callback_depth;
#endif
    --g_ovc_host_active_callbacks;
    if (g_ovc_host_closing) {
        ovc_host_sync_success(
            ovc_cond_broadcast(&g_ovc_host_lifecycle_changed));
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_lifecycle_mutex));
}

static void ovc_host_callback_leave(void)
{
    ovc_runtime_thread_leave();
    ovc_host_operation_leave();
}

static ovc_host_metrics_binding *ovc_host_metrics_acquire(void)
{
    ovc_host_metrics_binding *binding = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_binding);
    ovc_host_metrics_epoch *epoch;

    if (binding == NULL) {
        return NULL;
    }
    for (;;) {
        epoch = ovc_host_atomic_ptr_load(
            (void *volatile *)&g_ovc_host_metrics_epoch);
        ovc_host_atomic_long_inc(&epoch->readers);
        if (epoch == ovc_host_atomic_ptr_load(
                (void *volatile *)&g_ovc_host_metrics_epoch)) {
            break;
        }
        ovc_host_atomic_long_dec(&epoch->readers);
    }
    /* The first binding load is only the no-sink fast path. Reload after
     * validating the epoch: a delayed reader may have crossed replacements,
     * including reuse of the same epoch cell, before incrementing its count. */
    binding = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_binding);
    if (binding != NULL) {
#if defined(OVC_HOST_CALLBACKS_TEST_MAIN)
        if (g_ovc_host_test_metrics_acquire_hook != NULL) {
            g_ovc_host_test_metrics_acquire_hook(binding);
        }
#endif
        ovc_host_atomic_long_inc(&binding->active);
    }
    ovc_host_atomic_long_dec(&epoch->readers);
    return binding;
}

static void ovc_host_metrics_release(ovc_host_metrics_binding *binding)
{
    ovc_host_atomic_long_dec(&binding->active);
}

/* A sink call is a host callback: mark it, whichever thread delivers it. */
static inline void ovc_host_metrics_sink_enter(void)
{
#if OVC_HOST_HAS_THREAD_LOCAL
    ++g_ovc_host_metrics_sink_depth;
#endif
    ovc_runtime_thread_enter();
}

static inline void ovc_host_metrics_sink_leave(void)
{
    ovc_runtime_thread_leave();
#if OVC_HOST_HAS_THREAD_LOCAL
    --g_ovc_host_metrics_sink_depth;
#endif
}

static ovc_host_metrics_instrument *ovc_host_metrics_lookup(
    uint64_t handle)
{
    ovc_host_metrics_block *block = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_block);

    if (block == NULL || handle == 0 || handle > block->capacity) {
        return NULL;
    }
    return ovc_host_atomic_ptr_load(
        (void *volatile *)&block->entries[handle - 1]);
}

enum {
    OVC_HOST_METRICS_ADD,
    OVC_HOST_METRICS_OBSERVE,
    OVC_HOST_METRICS_SET
};

static int ovc_host_metrics_kind_accepts(uint32_t kind, int op)
{
    switch (op) {
    case OVC_HOST_METRICS_ADD:
        return kind == OvStoragePlugin_InstrumentKindV1_Counter ||
               kind == OvStoragePlugin_InstrumentKindV1_UpDownCounter;
    case OVC_HOST_METRICS_OBSERVE:
        return kind == OvStoragePlugin_InstrumentKindV1_Histogram;
    case OVC_HOST_METRICS_SET:
        return kind == OvStoragePlugin_InstrumentKindV1_Gauge;
    default:
        return 0;
    }
}

/* Called under the registry mutex for both initial notification and replay. */
static bool ovc_host_metrics_notify_binding(
    ovc_host_metrics_binding *binding,
    const ovc_host_metrics_instrument *entry, uint64_t handle)
{
    OvStoragePlugin_HistogramAdviceV1 advice = {
        sizeof(advice), entry->boundaries, entry->boundary_count
    };
    OvStoragePlugin_InstrumentDescriptorV1 descriptor = {
        sizeof(descriptor),
        {entry->name, entry->name_len},
        entry->kind,
        {entry->unit, entry->unit_len},
        {entry->description, entry->description_len},
        entry->has_advice ? &advice : NULL
    };
    bool accepted;

    if (binding->sink.register_instrument == NULL) {
        return true;
    }
    ovc_host_metrics_sink_enter();
    accepted = binding->sink.register_instrument(
        binding->sink_state, handle, &descriptor);
    ovc_host_metrics_sink_leave();
    return accepted;
}

/* Called under the registry mutex, before the handle becomes visible. */
static void ovc_host_metrics_notify_registered(
    ovc_host_metrics_instrument *entry, uint64_t handle)
{
    ovc_host_metrics_binding *binding = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_binding);

    if (binding != NULL &&
        !ovc_host_metrics_notify_binding(binding, entry, handle)) {
        ovc_host_atomic_ptr_store(&entry->refused_by, binding);
    }
}

static OvStoragePlugin_Error *ovc_host_metrics_register_instrument(
    void *host_state,
    const OvStoragePlugin_InstrumentDescriptorV1 *descriptor,
    uint64_t *out_instrument)
{
    OvStoragePlugin_Error *error = NULL;
    const char *invalid_message;
    OvStoragePlugin_Str unit_value;
    OvStoragePlugin_Str description_value;
    ovc_host_slice name;
    ovc_host_slice unit;
    ovc_host_slice description;
    const double *boundaries = NULL;
    size_t boundary_count = 0;
    size_t index;
    ovc_host_metrics_block *block;
    ovc_host_metrics_instrument *entry;

    if (!ovc_host_callback_enter(host_state)) {
        return ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_Internal,
            "host callback invoked with invalid or closing host state");
    }
    if (out_instrument == NULL || descriptor == NULL) {
        invalid_message = "metric descriptor or output pointer is null";
        goto invalid;
    }
    /* Read only the leading size until the entire descriptor is covered. */
    if (descriptor->struct_size < sizeof(*descriptor)) {
        invalid_message = "metric descriptor struct_size is too small";
        goto invalid;
    }
    unit_value = descriptor->unit;
    description_value = descriptor->description;
    if (unit_value.ptr == NULL && unit_value.len == 0) {
        unit_value.ptr = "";
    }
    if (description_value.ptr == NULL && description_value.len == 0) {
        description_value.ptr = "";
    }
    if (!ovc_host_slice_valid(&descriptor->name, 1, &name) ||
        !ovc_host_slice_valid(&unit_value, 0, &unit) ||
        !ovc_host_slice_valid(&description_value, 0, &description)) {
        invalid_message = "metric name must be nonempty and strings valid UTF-8";
        goto invalid;
    }
    if (descriptor->kind > OvStoragePlugin_InstrumentKindV1_Gauge) {
        invalid_message = "metric has unknown instrument kind";
        goto invalid;
    }
    if (descriptor->kind == OvStoragePlugin_InstrumentKindV1_Histogram) {
        const OvStoragePlugin_HistogramAdviceV1 *advice =
            descriptor->histogram_advice;
        if (advice != NULL) {
            if (advice->struct_size < sizeof(*advice)) {
                invalid_message = "metric histogram advice struct_size is too small";
                goto invalid;
            }
            boundary_count = advice->count;
            if (boundary_count != 0) {
                boundaries = advice->boundaries;
                if (boundaries == NULL) {
                    invalid_message = "metric histogram advice has a null boundary array";
                    goto invalid;
                }
                if (boundary_count > SIZE_MAX / sizeof(*boundaries)) {
                    invalid_message = "metric histogram advice boundary count is too large";
                    goto invalid;
                }
                for (index = 0; index < boundary_count; ++index) {
                    if (!isfinite(boundaries[index]) ||
                        (index != 0 && boundaries[index - 1] >= boundaries[index])) {
                        invalid_message = "metric histogram advice must be finite and strictly ascending";
                        goto invalid;
                    }
                }
            }
        }
    }

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_metrics_registry_mutex));
    block = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_block);
    for (index = 0; index < g_ovc_host_metrics_count; ++index) {
        size_t boundary_index;
        bool boundaries_equal;
        entry = ovc_host_atomic_ptr_load(
            (void *volatile *)&block->entries[index]);
        if (!ovc_host_slice_equal(entry->name, entry->name_len, name)) {
            continue;
        }
        boundaries_equal = entry->boundary_count == boundary_count;
        for (boundary_index = 0;
             boundaries_equal && boundary_index < boundary_count;
             ++boundary_index) {
            boundaries_equal =
                entry->boundaries[boundary_index] == boundaries[boundary_index];
        }
        if (entry->kind != descriptor->kind ||
            !ovc_host_slice_equal(entry->unit, entry->unit_len, unit) ||
            !ovc_host_slice_equal(entry->description, entry->description_len,
                                  description) ||
            entry->has_advice != (boundary_count != 0) ||
            !boundaries_equal) {
            char message[512];
            (void)snprintf(message, sizeof(message),
                "metric `%.*s` is already registered as kind %u with unit `%.*s`",
                (int)(entry->name_len > 200 ? 200 : entry->name_len),
                entry->name, (unsigned int)entry->kind,
                (int)(entry->unit_len > 200 ? 200 : entry->unit_len), entry->unit);
            error = ovc_host_plugin_error(
                OvStoragePlugin_ErrorCode_InvalidArgument, message);
        } else {
            *out_instrument = (uint64_t)index + 1;
        }
        goto unlock;
    }
    if (block == NULL || g_ovc_host_metrics_count == block->capacity) {
        size_t capacity = 64;
        ovc_host_metrics_block *replacement;
        if (block != NULL) {
            if (block->capacity > SIZE_MAX / 2) {
                goto exhausted_locked;
            }
            capacity = block->capacity * 2;
        }
        if (capacity > (SIZE_MAX - sizeof(*replacement)) /
                       sizeof(replacement->entries[0])) {
            goto exhausted_locked;
        }
        replacement = calloc(1, sizeof(*replacement) +
                                 capacity * sizeof(replacement->entries[0]));
        if (replacement == NULL) {
            goto exhausted_locked;
        }
        replacement->capacity = capacity;
        for (index = 0; index < g_ovc_host_metrics_count; ++index) {
            ovc_host_atomic_ptr_store(
                (void *volatile *)&replacement->entries[index],
                ovc_host_atomic_ptr_load(
                    (void *volatile *)&block->entries[index]));
        }
        block = ovc_host_atomic_ptr_exchange(
            (void *volatile *)&g_ovc_host_metrics_block, replacement);
        if (block != NULL) {
            block->retired_next = g_ovc_host_metrics_retired;
            g_ovc_host_metrics_retired = block;
        }
        block = replacement;
    }
    entry = calloc(1, sizeof(*entry));
    if (entry == NULL) {
        goto exhausted_locked;
    }
    entry->name = ovc_host_copy_bytes(name.ptr, name.len);
    entry->name_len = name.len;
    entry->kind = descriptor->kind;
    entry->unit = ovc_host_copy_bytes(unit.ptr, unit.len);
    entry->unit_len = unit.len;
    entry->description = ovc_host_copy_bytes(description.ptr, description.len);
    entry->description_len = description.len;
    entry->boundary_count = boundary_count;
    entry->has_advice = boundary_count != 0;
    ovc_host_atomic_ptr_store(&entry->refused_by, NULL);
    ovc_host_atomic_ptr_store(&entry->retiring_refused_by, NULL);
    if (boundary_count != 0) {
        entry->boundaries = malloc(boundary_count * sizeof(*boundaries));
        if (entry->boundaries != NULL) {
            memcpy(entry->boundaries, boundaries,
                   boundary_count * sizeof(*boundaries));
        }
    }
    if (entry->name == NULL || entry->unit == NULL ||
        entry->description == NULL ||
        (boundary_count != 0 && entry->boundaries == NULL)) {
        free(entry->name);
        free(entry->unit);
        free(entry->description);
        free(entry->boundaries);
        free(entry);
        goto exhausted_locked;
    }
    ovc_host_metrics_notify_registered(
        entry, (uint64_t)g_ovc_host_metrics_count + 1);
    ovc_host_atomic_ptr_store(
        (void *volatile *)&block->entries[g_ovc_host_metrics_count], entry);
    ++g_ovc_host_metrics_count;
    *out_instrument = (uint64_t)g_ovc_host_metrics_count;
unlock:
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_metrics_registry_mutex));
done:
    ovc_host_callback_leave();
    return error;

exhausted_locked:
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_metrics_registry_mutex));
    error = ovc_host_plugin_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                                   "metric registry allocation failed");
    goto done;
invalid:
    error = ovc_host_plugin_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                   invalid_message);
    goto done;
}

static void ovc_host_metrics_add(
    void *host_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count,
    const void *trace_context)
{
    ovc_host_metrics_binding *binding;
    ovc_host_metrics_instrument *entry;

    (void)trace_context;
    if (host_state != &g_ovc_host_state) {
        return;
    }
    binding = ovc_host_metrics_acquire();
    if (binding == NULL) {
        return;
    }
    entry = ovc_host_metrics_lookup(instrument);
    if (entry != NULL &&
        ovc_host_metrics_kind_accepts(entry->kind, OVC_HOST_METRICS_ADD) &&
        isfinite(value) && (label_count == 0 || labels != NULL) &&
        !(entry->kind == OvStoragePlugin_InstrumentKindV1_Counter && value < 0.0) &&
        ovc_host_atomic_ptr_load(&entry->refused_by) != binding &&
        ovc_host_atomic_ptr_load(&entry->retiring_refused_by) != binding &&
        binding->sink.add != NULL) {
        ovc_host_metrics_sink_enter();
        binding->sink.add(binding->sink_state, instrument, value,
                           label_count ? labels : NULL, label_count, NULL);
        ovc_host_metrics_sink_leave();
    }
    ovc_host_metrics_release(binding);
}

static void ovc_host_metrics_observe(
    void *host_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count,
    const void *trace_context)
{
    ovc_host_metrics_binding *binding;
    ovc_host_metrics_instrument *entry;

    (void)trace_context;
    if (host_state != &g_ovc_host_state) {
        return;
    }
    binding = ovc_host_metrics_acquire();
    if (binding == NULL) {
        return;
    }
    entry = ovc_host_metrics_lookup(instrument);
    if (entry != NULL &&
        ovc_host_metrics_kind_accepts(entry->kind, OVC_HOST_METRICS_OBSERVE) &&
        isfinite(value) && (label_count == 0 || labels != NULL) &&
        ovc_host_atomic_ptr_load(&entry->refused_by) != binding &&
        ovc_host_atomic_ptr_load(&entry->retiring_refused_by) != binding &&
        binding->sink.observe != NULL) {
        ovc_host_metrics_sink_enter();
        binding->sink.observe(binding->sink_state, instrument, value,
                               label_count ? labels : NULL, label_count, NULL);
        ovc_host_metrics_sink_leave();
    }
    ovc_host_metrics_release(binding);
}

static void ovc_host_metrics_set(
    void *host_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count)
{
    ovc_host_metrics_binding *binding;
    ovc_host_metrics_instrument *entry;

    if (host_state != &g_ovc_host_state) {
        return;
    }
    binding = ovc_host_metrics_acquire();
    if (binding == NULL) {
        return;
    }
    entry = ovc_host_metrics_lookup(instrument);
    if (entry != NULL &&
        ovc_host_metrics_kind_accepts(entry->kind, OVC_HOST_METRICS_SET) &&
        isfinite(value) && (label_count == 0 || labels != NULL) &&
        ovc_host_atomic_ptr_load(&entry->refused_by) != binding &&
        ovc_host_atomic_ptr_load(&entry->retiring_refused_by) != binding &&
        binding->sink.set != NULL) {
        ovc_host_metrics_sink_enter();
        binding->sink.set(binding->sink_state, instrument, value,
                           label_count ? labels : NULL, label_count);
        ovc_host_metrics_sink_leave();
    }
    ovc_host_metrics_release(binding);
}

ovstorage_status_t ovstorage_set_plugin_metrics_options(
    const ovstorage_plugin_metrics_options_t *options, ovstorage_error_t *out_error)
{
    ovc_host_metrics_binding *binding = NULL;
    ovc_host_metrics_binding *old;
    ovc_host_metrics_epoch *epoch;
    ovc_host_metrics_block *block;
    size_t index;

#if OVC_HOST_HAS_THREAD_LOCAL
    if (g_ovc_host_metrics_sink_depth != 0) {
        return ovc_host_public_result(out_error, OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "plugin metrics options cannot be changed from inside a metrics sink callback");
    }
#endif
    if (options != NULL) {
        size_t struct_size;
        if (options->sink == NULL) {
            return ovc_host_public_result(out_error,
                OVSTORAGE_STATUS_INVALID_ARGUMENT, "plugin metrics sink is null");
        }
        struct_size = options->sink->struct_size;
        if (struct_size < sizeof(size_t)) {
            return ovc_host_public_result(out_error,
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "plugin metrics sink struct_size is too small");
        }
        binding = calloc(1, sizeof(*binding));
        if (binding == NULL) {
            return ovc_host_public_result(out_error,
                OVSTORAGE_STATUS_RESOURCE_EXHAUSTED,
                "plugin metrics binding allocation failed");
        }
        memcpy(&binding->sink, options->sink,
               struct_size < sizeof(binding->sink)
                   ? struct_size : sizeof(binding->sink));
        /* A byte prefix may end inside a function pointer. Only complete
         * slots are callable, including when a future table adds fields. */
        if (struct_size < offsetof(ovstorage_plugin_metrics_sink_t, register_instrument) +
                          sizeof(binding->sink.register_instrument)) {
            binding->sink.register_instrument = NULL;
        }
        if (struct_size < offsetof(ovstorage_plugin_metrics_sink_t, add) +
                          sizeof(binding->sink.add)) {
            binding->sink.add = NULL;
        }
        if (struct_size < offsetof(ovstorage_plugin_metrics_sink_t, observe) +
                          sizeof(binding->sink.observe)) {
            binding->sink.observe = NULL;
        }
        if (struct_size < offsetof(ovstorage_plugin_metrics_sink_t, set) +
                          sizeof(binding->sink.set)) {
            binding->sink.set = NULL;
        }
        binding->sink.struct_size = sizeof(binding->sink);
        binding->sink_state = options->sink_state;
    }

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_metrics_registry_mutex));
    block = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_block);
    for (index = 0; index < g_ovc_host_metrics_count; ++index) {
        ovc_host_metrics_instrument *entry = ovc_host_atomic_ptr_load(
            (void *volatile *)&block->entries[index]);
        bool accepted = binding == NULL ||
            ovc_host_metrics_notify_binding(binding, entry, (uint64_t)index + 1);
        /* Preserve the old refusal before publishing the replay's result:
         * old readers can still run until publication and the ensuing drain. */
        ovc_host_atomic_ptr_store(&entry->retiring_refused_by,
            ovc_host_atomic_ptr_load(&entry->refused_by));
        ovc_host_atomic_ptr_store(&entry->refused_by, accepted ? NULL : binding);
    }
    old = ovc_host_atomic_ptr_exchange(
        (void *volatile *)&g_ovc_host_metrics_binding, binding);
    /* Publish before switching epochs so a reader of the new epoch cannot
     * load the retired binding. Only pre-switch acquisitions need draining. */
    epoch = ovc_host_atomic_ptr_load((void *volatile *)&g_ovc_host_metrics_epoch);
    (void)ovc_host_atomic_ptr_exchange(
        (void *volatile *)&g_ovc_host_metrics_epoch,
        epoch == &g_ovc_host_metrics_epochs[0]
            ? &g_ovc_host_metrics_epochs[1] : &g_ovc_host_metrics_epochs[0]);
    while (ovc_host_atomic_long_load(&epoch->readers) != 0) {
        ovc_sleep_ns(50000);
    }
    if (old != NULL) {
        while (ovc_host_atomic_long_load(&old->active) != 0) {
            ovc_sleep_ns(50000);
        }
    }
    for (index = 0; index < g_ovc_host_metrics_count; ++index) {
        ovc_host_metrics_instrument *entry = ovc_host_atomic_ptr_load(
            (void *volatile *)&block->entries[index]);
        ovc_host_atomic_ptr_store(&entry->retiring_refused_by, NULL);
    }
    free(old);
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_metrics_registry_mutex));
    return ovc_host_public_result(out_error, OVSTORAGE_STATUS_OK, NULL);
}

static OvStoragePlugin_Error *ovc_host_cred_error(
    const char *op,
    const ovc_cred_error *store_error)
{
    OvStoragePlugin_ErrorCode code;
    char message[sizeof(store_error->message) + 32];

    switch (store_error->status) {
    case OVC_CRED_UNAVAILABLE:
    case OVC_CRED_CORRUPT:
    case OVC_CRED_NEWER_FORMAT:
        code = OvStoragePlugin_ErrorCode_StateRootUnavailable;
        break;
    case OVC_CRED_LOCKED:
        code = OvStoragePlugin_ErrorCode_Transient;
        break;
    case OVC_CRED_INVALID:
        code = OvStoragePlugin_ErrorCode_InvalidArgument;
        break;
    case OVC_CRED_NOMEM:
        code = OvStoragePlugin_ErrorCode_ResourceExhausted;
        break;
    case OVC_CRED_OK:
    default:
        code = OvStoragePlugin_ErrorCode_Internal;
        break;
    }
    (void)snprintf(message,
                   sizeof(message),
                   "%s: %s",
                   op,
                   store_error->message);
    return ovc_host_plugin_error(code, message);
}

/* Called with g_ovc_host_secret_mutex held. */
static int ovc_host_cred_store_ensure_open(ovc_cred_error *store_error)
{
    char *auth_dir;
    char *credential_namespace;
    ovc_cred_store *store;
    int initialized;
    int opened;

    if (g_ovc_host_cred_store != NULL) {
        return 1;
    }

    auth_dir = NULL;
    credential_namespace = NULL;
    initialized = 0;
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_init_mutex));
    if (g_ovc_host_auth_dir != NULL &&
        g_ovc_host_credential_namespace != NULL) {
        initialized = 1;
        auth_dir = ovc_host_duplicate_c_string(g_ovc_host_auth_dir);
        if (auth_dir != NULL) {
            credential_namespace = ovc_host_duplicate_c_string(
                g_ovc_host_credential_namespace);
        }
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_init_mutex));

    if (!initialized) {
        store_error->status = OVC_CRED_INVALID;
        (void)snprintf(store_error->message,
                       sizeof(store_error->message),
                       "credential store substrate is not initialized");
        return 0;
    }
    if (auth_dir == NULL || credential_namespace == NULL) {
        free(credential_namespace);
        free(auth_dir);
        store_error->status = OVC_CRED_NOMEM;
        (void)snprintf(store_error->message,
                       sizeof(store_error->message),
                       "out of memory copying credential store settings");
        return 0;
    }

    store = NULL;
    opened = ovc_cred_store_open(auth_dir,
                                 credential_namespace,
                                 &store,
                                 store_error);
    free(credential_namespace);
    free(auth_dir);
    if (!opened) {
        return 0;
    }
    g_ovc_host_cred_store = store;
    return 1;
}

static void ovc_host_cred_record_from_view(
    const ovc_host_key_view *view,
    ovc_cred_record *record)
{
    memset(record, 0, sizeof(*record));
    record->backend_kind = (uint8_t *)(void *)view->backend_kind.ptr;
    record->backend_kind_len = view->backend_kind.len;
    record->connection_id = (uint8_t *)(void *)view->connection_id.ptr;
    record->connection_id_len = view->connection_id.len;
    record->field = (uint8_t *)(void *)view->field.ptr;
    record->field_len = view->field.len;
}

static OvStoragePlugin_Error *ovc_host_secret_get(
    void *host_state,
    const OvStoragePlugin_SecretKey *key,
    OvStoragePlugin_Optional_SecretBytes *out_value)
{
    ovc_host_key_view view;
    ovc_cred_record record;
    ovc_cred_error store_error;
    uint8_t *copy;
    size_t copy_len;
    int found;
    int succeeded;
    OvStoragePlugin_Error *error;

    if (!ovc_host_callback_enter(host_state)) {
        return ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_Internal,
            "host callback invoked with invalid or closing host state");
    }

    error = NULL;
    if (out_value == NULL) {
        error = ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "secret_get: out_value pointer is null");
        goto done;
    }
    memset(out_value, 0, sizeof(*out_value));
    if (!ovc_host_key_view_from_ffi(key, &view)) {
        error = ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "secret_get: key is null, malformed, or not UTF-8");
        goto done;
    }

    copy = NULL;
    copy_len = 0;
    found = 0;
    ovc_host_cred_record_from_view(&view, &record);
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_secret_mutex));
    succeeded = ovc_host_cred_store_ensure_open(&store_error) &&
                ovc_cred_store_get(g_ovc_host_cred_store,
                                   &record,
                                   &copy,
                                   &copy_len,
                                   &found,
                                   &store_error);
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_secret_mutex));

    if (!succeeded) {
        error = ovc_host_cred_error("secret_get", &store_error);
        goto done;
    }
    if (found) {
        out_value->present = true;
        out_value->value.bytes.ptr = copy;
        out_value->value.bytes.len = copy_len;
    }

done:
    ovc_host_callback_leave();
    return error;
}

static OvStoragePlugin_Error *ovc_host_secret_put(
    void *host_state,
    const OvStoragePlugin_SecretKey *key,
    const OvStoragePlugin_SecretBytes *value)
{
    ovc_host_key_view view;
    ovc_cred_record record;
    ovc_cred_error store_error;
    int succeeded;
    OvStoragePlugin_Error *error;

    if (!ovc_host_callback_enter(host_state)) {
        return ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_Internal,
            "host callback invoked with invalid or closing host state");
    }

    error = NULL;
    if (!ovc_host_key_view_from_ffi(key, &view)) {
        error = ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "secret_put: key is null, malformed, or not UTF-8");
        goto done;
    }
    if (value == NULL || value->bytes.ptr == NULL) {
        error = ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "secret_put: value pointer is null or malformed");
        goto done;
    }

    ovc_host_cred_record_from_view(&view, &record);
    record.value = value->bytes.ptr;
    record.value_len = value->bytes.len;
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_secret_mutex));
    succeeded = ovc_host_cred_store_ensure_open(&store_error) &&
                ovc_cred_store_put(g_ovc_host_cred_store,
                                   &record,
                                   &store_error);
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_secret_mutex));
    if (!succeeded) {
        error = ovc_host_cred_error("secret_put", &store_error);
    }

done:
    ovc_host_callback_leave();
    return error;
}

static OvStoragePlugin_Error *ovc_host_secret_delete(
    void *host_state,
    const OvStoragePlugin_SecretKey *key)
{
    ovc_host_key_view view;
    ovc_cred_record record;
    ovc_cred_error store_error;
    int succeeded;
    OvStoragePlugin_Error *error;

    if (!ovc_host_callback_enter(host_state)) {
        return ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_Internal,
            "host callback invoked with invalid or closing host state");
    }

    error = NULL;
    if (!ovc_host_key_view_from_ffi(key, &view)) {
        error = ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "secret_delete: key is null, malformed, or not UTF-8");
        goto done;
    }

    ovc_host_cred_record_from_view(&view, &record);
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_secret_mutex));
    succeeded = ovc_host_cred_store_ensure_open(&store_error) &&
                ovc_cred_store_delete(g_ovc_host_cred_store,
                                      &record,
                                      &store_error);
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_secret_mutex));
    if (!succeeded) {
        error = ovc_host_cred_error("secret_delete", &store_error);
    }

done:
    ovc_host_callback_leave();
    return error;
}

static ovc_host_refresh_entry *ovc_host_refresh_find(
    ovc_host_slice backend_kind,
    ovc_host_slice connection_id)
{
    ovc_host_refresh_entry *entry;

    for (entry = g_ovc_host_refreshes; entry != NULL; entry = entry->next) {
        if (ovc_host_slice_equal(entry->backend_kind,
                                 entry->backend_kind_len,
                                 backend_kind) &&
            ovc_host_slice_equal(entry->connection_id,
                                 entry->connection_id_len,
                                 connection_id)) {
            return entry;
        }
    }
    return NULL;
}

static void ovc_host_refresh_entry_destroy(ovc_host_refresh_entry *entry)
{
    if (entry == NULL) {
        return;
    }
    ovc_host_sync_success(ovc_cond_destroy(&entry->changed));
    free(entry->connection_id);
    free(entry->backend_kind);
    free(entry);
}

static ovc_host_refresh_entry *ovc_host_refresh_entry_create(
    ovc_host_slice backend_kind,
    ovc_host_slice connection_id)
{
    ovc_host_refresh_entry *entry;
    int result;

    entry = (ovc_host_refresh_entry *)calloc(1, sizeof(*entry));
    if (entry == NULL) {
        return NULL;
    }
    entry->backend_kind = (char *)ovc_host_copy_bytes(backend_kind.ptr,
                                                       backend_kind.len);
    entry->connection_id = (char *)ovc_host_copy_bytes(connection_id.ptr,
                                                        connection_id.len);
    if (entry->backend_kind == NULL || entry->connection_id == NULL) {
        free(entry->connection_id);
        free(entry->backend_kind);
        free(entry);
        return NULL;
    }
    entry->backend_kind_len = backend_kind.len;
    entry->connection_id_len = connection_id.len;
    result = ovc_cond_init(&entry->changed);
    if (result != 0) {
        free(entry->connection_id);
        free(entry->backend_kind);
        free(entry);
        errno = result;
        return NULL;
    }
    return entry;
}

static uint64_t ovc_host_freshness_ns(uint64_t freshness_window_ms)
{
    if (freshness_window_ms >
        UINT64_MAX / UINT64_C(1000000)) {
        return UINT64_MAX;
    }
    return freshness_window_ms * UINT64_C(1000000);
}

static int ovc_host_monotonic_now(uint64_t *out_now)
{
    uint64_t now;

    errno = 0;
    now = ovc_monotonic_ns();
    if (now == 0 && errno != 0) {
        return 0;
    }
    *out_now = now;
    return 1;
}

static int ovc_host_refresh_is_fresh(const ovc_host_refresh_entry *entry,
                                     uint64_t freshness_window_ns)
{
    uint64_t now;

    if (freshness_window_ns == 0 || !entry->has_success ||
        !ovc_host_monotonic_now(&now)) {
        return 0;
    }
    if (now < entry->last_success_ns) {
        return 1;
    }
    return now - entry->last_success_ns < freshness_window_ns;
}

static OvStoragePlugin_Error *ovc_host_auth_refresh_lock_impl(
    void *host_state,
    const OvStoragePlugin_Str *backend_kind,
    const OvStoragePlugin_ConnectionId *connection_id,
    uint64_t freshness_window_ms,
    void *refresh_state,
    OvStoragePlugin_HostRefreshFn refresh_fn,
    bool *out_acquired,
    uint64_t lock_timeout_ms)
{
    ovc_host_slice backend_kind_view;
    ovc_host_slice connection_id_view;
    ovc_host_refresh_entry *candidate;
    ovc_host_refresh_entry *entry;
    OvStoragePlugin_Error *refresh_error;
    uint64_t freshness_window_ns;
    uint64_t refreshed_at;
    uint64_t deadline;
    uint64_t now;
    uint64_t remaining;
    int have_refreshed_at;
    int wait_result;

    if (!ovc_host_callback_enter(host_state)) {
        return ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_Internal,
            "host callback invoked with invalid or closing host state");
    }
    if (!ovc_host_refresh_key_from_ffi(backend_kind,
                                       connection_id,
                                       &backend_kind_view,
                                       &connection_id_view) ||
        refresh_fn == NULL) {
        refresh_error = ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "auth refresh lock: key or refresh callback is malformed");
        ovc_host_callback_leave();
        return refresh_error;
    }

    freshness_window_ns = ovc_host_freshness_ns(freshness_window_ms);
    deadline = 0;
    if (out_acquired != NULL) {
        if (!ovc_host_monotonic_now(&now)) {
            ovc_host_callback_leave();
            return ovc_host_plugin_error(
                OvStoragePlugin_ErrorCode_Internal,
                "auth refresh lock: monotonic clock failed");
        }
        remaining = ovc_host_freshness_ns(lock_timeout_ms);
        deadline = remaining > UINT64_MAX - now ? UINT64_MAX : now + remaining;
    }
    candidate = NULL;
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_refresh_mutex));
    if (g_ovc_host_refresh_closing) {
        refresh_error = ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_Internal,
            "auth refresh lock: auth substrate is shutting down");
        ovc_host_sync_success(
            ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
        ovc_host_callback_leave();
        return refresh_error;
    }
    entry = ovc_host_refresh_find(backend_kind_view, connection_id_view);
    if (entry == NULL) {
        ovc_host_sync_success(
            ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
        candidate = ovc_host_refresh_entry_create(backend_kind_view,
                                                  connection_id_view);
        if (candidate == NULL) {
            refresh_error = ovc_host_plugin_error(
                OvStoragePlugin_ErrorCode_ResourceExhausted,
                "auth refresh lock: failed to allocate lock state");
            ovc_host_callback_leave();
            return refresh_error;
        }
        ovc_host_sync_success(
            ovc_mutex_lock(&g_ovc_host_refresh_mutex));
        if (g_ovc_host_refresh_closing) {
            refresh_error = ovc_host_plugin_error(
                OvStoragePlugin_ErrorCode_Internal,
                "auth refresh lock: auth substrate is shutting down");
            ovc_host_sync_success(
                ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
            ovc_host_refresh_entry_destroy(candidate);
            ovc_host_callback_leave();
            return refresh_error;
        }
        entry = ovc_host_refresh_find(backend_kind_view,
                                      connection_id_view);
        if (entry == NULL) {
            entry = candidate;
            candidate = NULL;
            entry->next = g_ovc_host_refreshes;
            g_ovc_host_refreshes = entry;
        }
    }
    ovc_host_refresh_entry_destroy(candidate);

    for (;;) {
        if (g_ovc_host_refresh_closing) {
            refresh_error = ovc_host_plugin_error(
                OvStoragePlugin_ErrorCode_Internal,
                "auth refresh lock: auth substrate is shutting down");
            ovc_host_sync_success(
                ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
            ovc_host_callback_leave();
            return refresh_error;
        }
        if (entry->in_progress) {
            if (out_acquired != NULL) {
                if (!ovc_host_monotonic_now(&now)) {
                    ovc_host_sync_success(
                        ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
                    ovc_host_callback_leave();
                    return ovc_host_plugin_error(
                        OvStoragePlugin_ErrorCode_Internal,
                        "auth refresh lock: monotonic clock failed");
                }
                if (now >= deadline) {
                    ovc_host_sync_success(
                        ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
                    ovc_host_callback_leave();
                    return NULL;
                }
                remaining = deadline - now;
                /* Keep platform-relative timeouts representable and re-check
                 * the single monotonic deadline after spurious wakeups. */
                if (remaining > UINT64_C(100000000)) {
                    remaining = UINT64_C(100000000);
                }
                wait_result = ovc_cond_timedwait_ns(
                    &entry->changed, &g_ovc_host_refresh_mutex, remaining);
            } else {
                wait_result = ovc_cond_wait(
                    &entry->changed, &g_ovc_host_refresh_mutex);
            }
            if (wait_result != 0 && wait_result != ETIMEDOUT) {
                refresh_error = ovc_host_plugin_error(
                    OvStoragePlugin_ErrorCode_Internal,
                    "auth refresh lock: condition wait failed");
                ovc_host_sync_success(
                    ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
                ovc_host_callback_leave();
                return refresh_error;
            }
            continue;
        }
        if (out_acquired != NULL) {
            *out_acquired = true;
        }
        if (ovc_host_refresh_is_fresh(entry, freshness_window_ns)) {
            ovc_host_sync_success(
                ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
            ovc_host_callback_leave();
            return NULL;
        }
        entry->in_progress = 1;
        break;
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_refresh_mutex));

    refresh_error = refresh_fn(refresh_state);
    refreshed_at = 0;
    have_refreshed_at = 0;
    if (refresh_error == NULL) {
        have_refreshed_at = ovc_host_monotonic_now(&refreshed_at);
    }

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_refresh_mutex));
    entry->in_progress = 0;
    if (refresh_error == NULL) {
        if (have_refreshed_at) {
            entry->last_success_ns = refreshed_at;
            entry->has_success = 1;
        } else {
            entry->has_success = 0;
        }
    }
    ovc_host_sync_success(ovc_cond_broadcast(&entry->changed));
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_refresh_mutex));

    ovc_host_callback_leave();
    return refresh_error;
}

static OvStoragePlugin_Error *ovc_host_auth_refresh_lock(
    void *host_state,
    const OvStoragePlugin_Str *backend_kind,
    const OvStoragePlugin_ConnectionId *connection_id,
    uint64_t freshness_window_ms,
    void *refresh_state,
    OvStoragePlugin_HostRefreshFn refresh_fn)
{
    return ovc_host_auth_refresh_lock_impl(
        host_state, backend_kind, connection_id, freshness_window_ms,
        refresh_state, refresh_fn, NULL, 0);
}

static OvStoragePlugin_Error *ovc_host_auth_refresh_try_lock(
    void *host_state,
    const OvStoragePlugin_Str *backend_kind,
    const OvStoragePlugin_ConnectionId *connection_id,
    uint64_t freshness_window_ms,
    uint64_t lock_timeout_ms,
    void *refresh_state,
    OvStoragePlugin_HostRefreshFn refresh_fn,
    bool *out_acquired)
{
    if (out_acquired == NULL) {
        return ovc_host_plugin_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "auth refresh lock: acquired output is null");
    }
    *out_acquired = false;
    return ovc_host_auth_refresh_lock_impl(
        host_state, backend_kind, connection_id, freshness_window_ms,
        refresh_state, refresh_fn, out_acquired, lock_timeout_ms);
}

static const char *ovc_host_log_level(uint8_t level)
{
    switch (level) {
    case 0:
        return "TRACE";
    case 1:
        return "DEBUG";
    case 3:
        return "WARN";
    case 4:
        return "ERROR";
    case 2:
    default:
        return "INFO";
    }
}

static ovstorage_plugin_log_level_t ovc_host_log_normalize_level(uint8_t level)
{
    if (level <= (uint8_t)OVSTORAGE_PLUGIN_LOG_LEVEL_ERROR) {
        return (ovstorage_plugin_log_level_t)level;
    }
    /* A future producer level remains visible at the ordinary Info threshold. */
    return OVSTORAGE_PLUGIN_LOG_LEVEL_INFO;
}

static int ovc_host_log_ascii_equal(const char *value,
                                    size_t value_len,
                                    const char *expected)
{
    size_t index;

    if (value_len != strlen(expected)) {
        return 0;
    }
    for (index = 0; index < value_len; ++index) {
        unsigned char character;
        unsigned char expected_character;

        character = (unsigned char)value[index];
        expected_character = (unsigned char)expected[index];
        if (character >= 'A' && character <= 'Z') {
            character = (unsigned char)(character - 'A' + 'a');
        }
        if (character != expected_character) {
            return 0;
        }
    }
    return 1;
}

static int ovc_host_log_parse_level(const char *value,
                                    size_t value_len,
                                    ovstorage_plugin_log_level_t *out_level)
{
    if (ovc_host_log_ascii_equal(value, value_len, "off") ||
        ovc_host_log_ascii_equal(value, value_len, "0")) {
        *out_level = (ovstorage_plugin_log_level_t)5;
    } else if (ovc_host_log_ascii_equal(value, value_len, "trace") ||
               ovc_host_log_ascii_equal(value, value_len, "5")) {
        *out_level = OVSTORAGE_PLUGIN_LOG_LEVEL_TRACE;
    } else if (ovc_host_log_ascii_equal(value, value_len, "debug") ||
               ovc_host_log_ascii_equal(value, value_len, "4")) {
        *out_level = OVSTORAGE_PLUGIN_LOG_LEVEL_DEBUG;
    } else if (ovc_host_log_ascii_equal(value, value_len, "info") ||
               ovc_host_log_ascii_equal(value, value_len, "3")) {
        *out_level = OVSTORAGE_PLUGIN_LOG_LEVEL_INFO;
    } else if (ovc_host_log_ascii_equal(value, value_len, "warn") ||
               ovc_host_log_ascii_equal(value, value_len, "2")) {
        *out_level = OVSTORAGE_PLUGIN_LOG_LEVEL_WARN;
    } else if (ovc_host_log_ascii_equal(value, value_len, "error") ||
               ovc_host_log_ascii_equal(value, value_len, "1")) {
        *out_level = OVSTORAGE_PLUGIN_LOG_LEVEL_ERROR;
    } else {
        return 0;
    }
    return 1;
}

static int ovc_host_log_target_valid(const char *value, size_t value_len)
{
    size_t index;

    if (value_len == 0) {
        return 0;
    }
    for (index = 0; index < value_len; ++index) {
        unsigned char character = (unsigned char)value[index];

        if (!(character >= 'a' && character <= 'z') &&
            !(character >= 'A' && character <= 'Z') &&
            !(character >= '0' && character <= '9') &&
            character != '_' && character != '-' && character != ':') {
            return 0;
        }
    }
    return 1;
}

static int ovc_host_log_env_level(const char *value,
                                  ovstorage_plugin_log_level_t *out_level)
{
    const char *directive;
    ovstorage_plugin_log_level_t result;
    int found;

    if (value == NULL) {
        return 0;
    }
    result = OVSTORAGE_PLUGIN_LOG_LEVEL_WARN;
    found = 0;
    directive = value;
    for (;;) {
        const char *delimiter = directive;
        const char *end;
        const char *equals = NULL;
        ovstorage_plugin_log_level_t level;

        while (*delimiter != '\0' && *delimiter != ',') {
            if (*delimiter == '=') {
                equals = delimiter;
            }
            ++delimiter;
        }
        end = delimiter;
        while (directive != end && (*directive == ' ' || *directive == '\t')) {
            ++directive;
        }
        while (end != directive && (end[-1] == ' ' || end[-1] == '\t')) {
            --end;
        }
        if (equals != NULL && (equals < directive || equals >= end)) {
            equals = NULL;
        }
        if (directive == end) {
            if (*delimiter == '\0') {
                break;
            }
            directive = delimiter + 1;
            continue;
        }
        if (equals == NULL) {
            if (!ovc_host_log_parse_level(directive, (size_t)(end - directive), &level)) {
                if (!ovc_host_log_target_valid(directive, (size_t)(end - directive))) {
                    return 0;
                }
                level = OVSTORAGE_PLUGIN_LOG_LEVEL_TRACE;
            }
        } else if (!ovc_host_log_target_valid(directive, (size_t)(equals - directive)) ||
                   !ovc_host_log_parse_level(equals + 1, (size_t)(end - equals - 1), &level)) {
            return 0;
        }
        if (!found || level < result) {
            result = level;
        }
        found = 1;

        if (*delimiter == '\0') {
            break;
        }
        directive = delimiter + 1;
    }
    if (found) {
        *out_level = result;
    }
    return found;
}

static ovstorage_plugin_log_level_t ovc_host_log_fallback_level(void)
{
    char *value;
    ovstorage_plugin_log_level_t level;

    value = ovc_env_dup("OVSTORAGE_LOG");
    if (ovc_host_log_env_level(value, &level)) {
        free(value);
        return level;
    }
    free(value);
    value = ovc_env_dup("RUST_LOG");
    if (ovc_host_log_env_level(value, &level)) {
        free(value);
        return level;
    }
    free(value);
    return OVSTORAGE_PLUGIN_LOG_LEVEL_WARN;
}

static void ovc_host_log_slice(const OvStoragePlugin_Str *value,
                               const char *fallback)
{
    if (value == NULL || value->ptr == NULL) {
        (void)fputs(fallback, stderr);
    } else if (value->len != 0) {
        (void)fwrite(value->ptr, 1, value->len, stderr);
    }
}

static void ovc_host_log_dispatch(uint8_t level,
                                  const OvStoragePlugin_Str *target,
                                  const OvStoragePlugin_Str *message)
{
    ovstorage_plugin_log_level_t normalized_level;
    ovstorage_plugin_log_sink_t sink;
    void *sink_state;

    normalized_level = ovc_host_log_normalize_level(level);
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_log_dispatch_mutex));
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_log_mutex));
    if (!g_ovc_host_log_sampled) {
        g_ovc_host_log_level = ovc_host_log_fallback_level();
        g_ovc_host_log_sampled = 1;
    }
    if (normalized_level < g_ovc_host_log_level) {
        ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_log_mutex));
        ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_log_dispatch_mutex));
        return;
    }
    sink = g_ovc_host_log_sink;
    sink_state = g_ovc_host_log_sink_state;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_log_mutex));
    if (sink != NULL) {
        sink(sink_state,
             normalized_level,
             target == NULL || target->ptr == NULL ? "plugin" : target->ptr,
             target == NULL || target->ptr == NULL ? sizeof("plugin") - 1 : target->len,
             message == NULL || message->ptr == NULL ? "<unreadable message>" : message->ptr,
             message == NULL || message->ptr == NULL ? sizeof("<unreadable message>") - 1 : message->len);
    } else {
        (void)fprintf(stderr, "ovstorage plugin [%s] ",
                      ovc_host_log_level(level));
        ovc_host_log_slice(target, "plugin");
        (void)fputs(": ", stderr);
        ovc_host_log_slice(message, "<unreadable message>");
        (void)fputc('\n', stderr);
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_log_dispatch_mutex));
}

static void ovc_host_log(void *host_state,
                         uint8_t level,
                         const OvStoragePlugin_Str *target,
                         const OvStoragePlugin_Str *message)
{
    if (!ovc_host_callback_enter(host_state)) {
        return;
    }
    ovc_host_log_dispatch(level, target, message);
    ovc_host_callback_leave();
}

static void *volatile g_ovc_token_publisher;

void ovc_host_set_token_publisher(const ovc_token_publisher *publisher)
{
    ovc_host_atomic_ptr_store(&g_ovc_token_publisher, (void *)publisher);
}

/* A plugin reports a token change, typically under its own per-key lock.
 * The key is copied and queued for the watchers; no watcher callback runs
 * here, so a watcher that reads the token back cannot deadlock against the
 * reporting plugin. */
static void ovc_host_token_rotated(void *host_state,
                                   const OvStoragePlugin_ConnectionKey *key,
                                   const OvStoragePlugin_Str *realm,
                                   uint64_t generation,
                                   uint64_t expires_at_unix_nanos,
                                   uint32_t reason)
{
    const ovc_token_publisher *publisher;
    const char *realm_bytes = NULL;
    size_t realm_len = 0;

    if (!ovc_host_callback_enter(host_state)) {
        return;
    }
    publisher = (const ovc_token_publisher *)ovc_host_atomic_ptr_load(
        &g_ovc_token_publisher);
    if (publisher != NULL && key != NULL &&
        (key->target.ptr != NULL || key->target.len == 0) &&
        (key->id.ptr != NULL || key->id.len == 0)) {
        /* The realm names the connection instance the change belongs to; a
         * malformed view is attributed to no realm. */
        if (realm != NULL && realm->ptr != NULL) {
            realm_bytes = realm->ptr;
            realm_len = realm->len;
        }
        publisher->publish(key->target.ptr,
                           key->target.len,
                           key->id.ptr,
                           key->id.len,
                           realm_bytes,
                           realm_len,
                           generation,
                           expires_at_unix_nanos,
                           reason);
    }
    ovc_host_callback_leave();
}

void ovc_host_log_emit(ovstorage_plugin_log_level_t level,
                       const char *target,
                       const char *message)
{
    /* ABI string views use mutable pointers; dispatch only reads these bytes. */
    OvStoragePlugin_Str target_view = {(char *)target, strlen(target)};
    OvStoragePlugin_Str message_view = {(char *)message, strlen(message)};

    ovc_host_log_dispatch((uint8_t)level, &target_view, &message_view);
}

ovstorage_status_t ovstorage_set_plugin_log_options(
    const ovstorage_plugin_log_options_t *options,
    ovstorage_error_t *out_error)
{
    if (options != NULL &&
        (options->level < OVSTORAGE_PLUGIN_LOG_LEVEL_TRACE ||
         options->level > OVSTORAGE_PLUGIN_LOG_LEVEL_ERROR)) {
        return ovc_host_public_result(out_error,
                                      OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                      "plugin log options have an invalid level");
    }
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_log_dispatch_mutex));
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_log_mutex));
    if (options == NULL) {
        g_ovc_host_log_sink = NULL;
        g_ovc_host_log_sink_state = NULL;
        g_ovc_host_log_level = ovc_host_log_fallback_level();
        g_ovc_host_log_sampled = 1;
    } else {
        g_ovc_host_log_level = options->level;
        g_ovc_host_log_sink = options->sink;
        g_ovc_host_log_sink_state = options->sink_state;
        g_ovc_host_log_sampled = 1;
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_log_mutex));
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_log_dispatch_mutex));
    return ovc_host_public_result(out_error, OVSTORAGE_STATUS_OK, NULL);
}

/* `name`'s value, but only when it is set, non-empty, absolute and UTF-8.
 *
 * The XDG base-directory spec requires an absolute path and says a relative
 * value must be ignored; it treats an empty value as unset. Honouring either
 * would put the auth directory somewhere that moves with the working
 * directory. LOCALAPPDATA gets the same treatment. */
static char *ovc_host_env_absolute_dup(const char *name)
{
    char *value;

    errno = 0;
    value = ovc_env_dup(name);
    if (value == NULL) {
        return NULL;
    }
    if (value[0] == '\0' || !ovc_path_is_absolute(value) ||
        !ovc_host_utf8_valid(value, strlen(value))) {
        free(value);
        return NULL;
    }
    return value;
}

/* The per-user data directory, or NULL when the environment names no home.
 *
 * Resolves the same variables in the same order as the Rust hosts'
 * `ovstorage::auth::default_state_root`, so a C embedder and a CLI running as
 * one OS user address one auth directory. The C credential store lives in
 * `c-credentials/` beside the Rust host's `auth.sqlite`; the directory is
 * shared, but their credential bytes and formats are not interoperable. */
static char *ovc_host_platform_data_dir(void)
{
#if defined(_WIN32)
    return ovc_host_env_absolute_dup("LOCALAPPDATA");
#elif defined(__APPLE__)
    char *home;
    char *library;
    char *result;

    home = ovc_host_env_absolute_dup("HOME");
    if (home == NULL) {
        return NULL;
    }
    library = ovc_path_join(home, "Library");
    free(home);
    if (library == NULL) {
        return NULL;
    }
    result = ovc_path_join(library, "Application Support");
    free(library);
    return result;
#else
    char *data;
    char *home;
    char *local;
    char *result;

    data = ovc_host_env_absolute_dup("XDG_DATA_HOME");
    if (data != NULL) {
        return data;
    }
    home = ovc_host_env_absolute_dup("HOME");
    if (home == NULL) {
        return NULL;
    }
    local = ovc_path_join(home, ".local");
    free(home);
    if (local == NULL) {
        return NULL;
    }
    result = ovc_path_join(local, "share");
    free(local);
    return result;
#endif
}

/* `<platform data dir>/ovstorage/auth`, or NULL when there is no data dir. */
static char *ovc_host_platform_auth_dir(void)
{
    char *base;
    char *scoped;
    char *result;

    base = ovc_host_platform_data_dir();
    if (base == NULL) {
        return NULL;
    }
    scoped = ovc_path_join(base, "ovstorage");
    free(base);
    if (scoped == NULL) {
        return NULL;
    }
    result = ovc_path_join(scoped, "auth");
    free(scoped);
    return result;
}

static ovstorage_status_t ovc_host_default_auth_dir(char **out_path,
                                                   const char **out_message)
{
    char *configured;
    char *temp_root;
    char *scoped;
    char child[64];
    int child_length;

    errno = 0;
    configured = ovc_env_dup("OVSTORAGE_AUTH_DIR");
    if (configured == NULL && errno != 0) {
        *out_message = "failed to read OVSTORAGE_AUTH_DIR";
        return OVSTORAGE_STATUS_INTERNAL;
    }
    if (configured != NULL) {
        size_t length;

        length = strlen(configured);
        if (length == 0) {
            free(configured);
            *out_message = "OVSTORAGE_AUTH_DIR must not be empty";
            return OVSTORAGE_STATUS_INVALID_ARGUMENT;
        }
        if (!ovc_host_utf8_valid(configured, length)) {
            free(configured);
            *out_message = "OVSTORAGE_AUTH_DIR must be valid UTF-8";
            return OVSTORAGE_STATUS_INVALID_ARGUMENT;
        }
        /* Same rule as XDG_DATA_HOME and LOCALAPPDATA above: a relative value
         * would be re-resolved against the working directory on every open,
         * so a secret stored before a chdir would vanish after it and two
         * processes given the same value from different directories would
         * take different lock files. The shared predicate is the one that
         * knows Win32: `C:dir` (drive-relative) and `\dir` (root-relative)
         * both move with the working directory and are refused. */
        if (!ovc_path_is_absolute(configured)) {
            free(configured);
            *out_message = "OVSTORAGE_AUTH_DIR must be an absolute path";
            return OVSTORAGE_STATUS_INVALID_ARGUMENT;
        }
        *out_path = ovc_host_duplicate_c_string(configured);
        free(configured);
        if (*out_path == NULL) {
            *out_message = "failed to copy OVSTORAGE_AUTH_DIR";
            return OVSTORAGE_STATUS_INTERNAL;
        }
        return OVSTORAGE_STATUS_OK;
    }

    /* The durable per-user path, shared with every other host. Only when the
     * environment names no home at all does this fall back to a directory
     * under the shared temporary directory, scoped to the user id so two
     * accounts on one host do not collide -- and NOT to the process id, which
     * would evaporate on restart and, being recycled, would let a later
     * process adopt a dead one's state. The result is
     * `<temp>/ovstorage-<uid>/auth` on POSIX and `<temp>/ovstorage/auth` on
     * Windows: the same path the Rust resolver's `temp_fallback().join("auth")`
     * produces, so a C embedder and a CLI started without a home still
     * address one directory. */
    *out_path = ovc_host_platform_auth_dir();
    if (*out_path != NULL) {
        return OVSTORAGE_STATUS_OK;
    }

    temp_root = ovc_temp_root_dup();
#if defined(_WIN32)
    /* The Windows temporary directory is already per-user, so the plain name
     * is user-scoped there without a suffix. */
    child_length = snprintf(child, sizeof(child), "ovstorage");
#else
    /* GetTempPathW already yields UTF-8; only the POSIX $TMPDIR arm carries a
     * byte string the process never validated. */
    if (temp_root != NULL && !ovc_host_utf8_valid(temp_root,
                                                  strlen(temp_root))) {
        free(temp_root);
        *out_message = "the process temporary directory must be valid UTF-8";
        return OVSTORAGE_STATUS_INTERNAL;
    }
    child_length = snprintf(child,
                            sizeof(child),
                            "ovstorage-%lu",
                            (unsigned long)getuid());
#endif
    if (temp_root == NULL || child_length < 0 ||
        (size_t)child_length >= sizeof(child)) {
        free(temp_root);
        *out_message = "failed to resolve the process temporary directory";
        return OVSTORAGE_STATUS_INTERNAL;
    }
    scoped = ovc_path_join(temp_root, child);
    free(temp_root);
    if (scoped == NULL) {
        *out_message = "failed to resolve the process auth directory";
        return OVSTORAGE_STATUS_INTERNAL;
    }
    /* The `auth` leaf is what puts the C store beside the Rust hosts'
     * `auth.sqlite` in this arm too; without it the store lands one level
     * above where every Rust host looks. */
    *out_path = ovc_path_join(scoped, "auth");
    free(scoped);
    if (*out_path == NULL) {
        *out_message = "failed to resolve the process auth directory";
        return OVSTORAGE_STATUS_INTERNAL;
    }
    return OVSTORAGE_STATUS_OK;
}

static ovstorage_status_t ovc_host_resolve_auth_dir(
    const char *explicit_auth_dir,
    char **out_path,
    const char **out_message)
{
    size_t length;

    *out_path = NULL;
    if (explicit_auth_dir == NULL) {
        return ovc_host_default_auth_dir(out_path, out_message);
    }
    length = strlen(explicit_auth_dir);
    if (length == 0) {
        *out_message = "auth_dir must not be empty";
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    }
    if (!ovc_host_utf8_valid(explicit_auth_dir, length)) {
        *out_message = "auth_dir must be valid UTF-8";
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    }
    /* The store keeps this string and re-opens paths under it for the life
     * of the process, so it must not move with the working directory. On
     * Win32 the shared predicate refuses drive-relative and root-relative
     * forms as well, which a bare `path[1] == ':'` check would admit. */
    if (!ovc_path_is_absolute(explicit_auth_dir)) {
        *out_message = "auth_dir must be an absolute path";
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    }
    *out_path = ovc_host_duplicate_c_string(explicit_auth_dir);
    if (*out_path == NULL) {
        *out_message = "failed to copy auth_dir";
        return OVSTORAGE_STATUS_INTERNAL;
    }
    return OVSTORAGE_STATUS_OK;
}

static ovstorage_status_t ovc_host_install_substrate(
    char *resolved_dir,
    char *resolved_namespace,
    int require_same,
    int *out_created,
    const char **out_message)
{
    ovstorage_status_t status;

    status = OVSTORAGE_STATUS_OK;
    if (out_created != NULL) {
        *out_created = 0;
    }
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_init_mutex));
    if (g_ovc_host_auth_dir != NULL) {
        if (require_same &&
            (strcmp(g_ovc_host_auth_dir, resolved_dir) != 0 ||
             strcmp(g_ovc_host_credential_namespace,
                    resolved_namespace) != 0)) {
            status = OVSTORAGE_STATUS_UNSUPPORTED;
            *out_message =
                "the process-global auth substrate is already pinned to a "
                "different auth_dir or credential_namespace";
        }
    } else {
        if (!g_ovc_host_cleanup_registered) {
            if (atexit(ovc_host_process_cleanup) != 0) {
                status = OVSTORAGE_STATUS_INTERNAL;
                *out_message = "failed to register auth substrate cleanup";
            } else {
                g_ovc_host_cleanup_registered = 1;
            }
        }
        if (status == OVSTORAGE_STATUS_OK) {
            g_ovc_host_auth_dir = resolved_dir;
            resolved_dir = NULL;
            g_ovc_host_credential_namespace = resolved_namespace;
            resolved_namespace = NULL;
            if (out_created != NULL) {
                *out_created = 1;
            }
        }
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_init_mutex));
    free(resolved_dir);
    free(resolved_namespace);
    return status;
}

/* The one credential authority this copy mints. Its address is the token
 * every authority-gated call compares against; it carries no state. */
struct OvStorage_CredentialAuthority {
    unsigned char unused;
};

static ovstorage_credential_authority_t g_ovc_host_authority;
static int g_ovc_host_authority_minted; /* Protected by g_ovc_host_init_mutex. */

bool ovc_credential_authority_is_valid(
    const ovstorage_credential_authority_t *authority)
{
    int minted;

    if (authority != &g_ovc_host_authority) {
        return false;
    }
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_init_mutex));
    minted = g_ovc_host_authority_minted;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_init_mutex));
    return minted != 0;
}

static ovstorage_status_t ovc_host_init_auth_substrate(
    const ovstorage_init_auth_substrate_options_t *options,
    int *out_created,
    ovstorage_error_t *out_error)
{
    const char *explicit_auth_dir;
    const char *explicit_namespace;
    const char *message;
    char *resolved_dir;
    char *resolved_namespace;
    ovstorage_status_t status;

    explicit_auth_dir = NULL;
    explicit_namespace = NULL;
    message = NULL;
    resolved_dir = NULL;
    resolved_namespace = NULL;
    status = OVSTORAGE_STATUS_OK;
    if (!ovc_host_operation_enter()) {
        return ovc_host_public_result(
            out_error,
            OVSTORAGE_STATUS_INTERNAL,
            "the process-global auth substrate is shutting down");
    }
    if (options != NULL) {
        /*
         * Pinning is one-shot and process-global.  An options struct that
         * names neither setting carries no request, so reject it rather than
         * pin the defaults on the caller's behalf and make their later
         * explicit call fail with Unsupported. Callers that want both
         * defaults pass options == NULL.
         */
        if (options->auth_dir == NULL &&
            options->credential_namespace == NULL) {
            status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
            message =
                "init_auth_substrate options.auth_dir and "
                "options.credential_namespace must not both be NULL; "
                "pass options = NULL for the default auth_dir and "
                "credential_namespace";
            goto done;
        }
        explicit_auth_dir = options->auth_dir;
        explicit_namespace = options->credential_namespace;
    }

    if (explicit_namespace != NULL &&
        !ovc_cred_namespace_valid(explicit_namespace)) {
        status = OVSTORAGE_STATUS_INVALID_ARGUMENT;
        message =
            "credential_namespace must be 1-64 bytes of "
            "[A-Za-z0-9._-] and start with an ASCII alphanumeric character";
        goto done;
    }
    resolved_namespace = ovc_host_duplicate_c_string(
        explicit_namespace != NULL ? explicit_namespace : "default");
    if (resolved_namespace == NULL) {
        status = OVSTORAGE_STATUS_INTERNAL;
        message = "failed to copy credential_namespace";
        goto done;
    }

    status = ovc_host_resolve_auth_dir(explicit_auth_dir,
                                       &resolved_dir,
                                       &message);
    if (status == OVSTORAGE_STATUS_OK) {
        status = ovc_host_install_substrate(resolved_dir,
                                            resolved_namespace,
                                            1,
                                            out_created,
                                            &message);
        resolved_dir = NULL;
        resolved_namespace = NULL;
    }

done:
    free(resolved_dir);
    free(resolved_namespace);
    ovc_host_operation_leave();
    return ovc_host_public_result(out_error, status, message);
}

ovstorage_status_t ovstorage_initialize_auth_substrate(
    const ovstorage_init_auth_substrate_options_t *options,
    ovstorage_error_t *out_error)
{
    return ovc_host_init_auth_substrate(options, NULL, out_error);
}

ovstorage_status_t ovstorage_initialize_auth_substrate_with_authority(
    const ovstorage_init_auth_substrate_options_t *options,
    ovstorage_credential_authority_t **out_authority,
    ovstorage_error_t *out_error)
{
    ovstorage_status_t status;
    int created;
    int initialized;

    if (out_authority == NULL) {
        return ovc_host_public_result(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "init_auth_substrate_with_authority needs out_authority");
    }
    *out_authority = NULL;
    /* An existing substrate answers AlreadyInitialized before any option
     * is examined: this call never pins, re-pins, or validates against it. */
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_init_mutex));
    initialized = g_ovc_host_auth_dir != NULL;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_init_mutex));
    if (initialized) {
        return ovc_host_public_result(
            out_error,
            OVSTORAGE_STATUS_ALREADY_INITIALIZED,
            "the process-global auth substrate is already initialized; "
            "no credential authority was minted");
    }
    created = 0;
    status = ovc_host_init_auth_substrate(options, &created, out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_init_mutex));
    if (created && !g_ovc_host_authority_minted) {
        g_ovc_host_authority_minted = 1;
        *out_authority = &g_ovc_host_authority;
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_init_mutex));
    if (*out_authority == NULL) {
        /* A concurrent initializer created the substrate first. */
        return ovc_host_public_result(
            out_error,
            OVSTORAGE_STATUS_ALREADY_INITIALIZED,
            "the process-global auth substrate is already initialized; "
            "no credential authority was minted");
    }
    return OVSTORAGE_STATUS_OK;
}

ovstorage_status_t ovc_auth_substrate_auto_init(ovstorage_error_t *out_error)
{
    const char *message;
    char *resolved_dir;
    char *resolved_namespace;
    ovstorage_status_t status;
    int initialized;

    message = NULL;
    resolved_dir = NULL;
    resolved_namespace = NULL;
    status = OVSTORAGE_STATUS_OK;
    if (!ovc_host_operation_enter()) {
        return ovc_host_public_result(
            out_error,
            OVSTORAGE_STATUS_INTERNAL,
            "the process-global auth substrate is shutting down");
    }
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_init_mutex));
    initialized = g_ovc_host_auth_dir != NULL;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_init_mutex));
    if (initialized) {
        goto done;
    }

    resolved_namespace = ovc_host_duplicate_c_string("default");
    if (resolved_namespace == NULL) {
        status = OVSTORAGE_STATUS_INTERNAL;
        message = "failed to copy credential_namespace";
        goto done;
    }
    status = ovc_host_resolve_auth_dir(NULL, &resolved_dir, &message);
    if (status == OVSTORAGE_STATUS_OK) {
        /* Another explicit initializer wins without becoming a conflict. */
        status = ovc_host_install_substrate(resolved_dir,
                                            resolved_namespace,
                                            0,
                                            NULL,
                                            &message);
        resolved_dir = NULL;
        resolved_namespace = NULL;
    }

done:
    free(resolved_dir);
    free(resolved_namespace);
    ovc_host_operation_leave();
    return ovc_host_public_result(out_error, status, message);
}

const OvStoragePlugin_HostCallbacks *ovc_host_callbacks_get(void)
{
    if (ovc_auth_substrate_auto_init(NULL) != OVSTORAGE_STATUS_OK) {
        return NULL;
    }
    return &g_ovc_host_callbacks;
}

static void ovc_host_process_cleanup(void)
{
    ovc_host_refresh_entry *entry;
    ovc_host_refresh_entry *refreshes;
    size_t callbacks_on_this_thread;

    callbacks_on_this_thread = 0;
#if OVC_HOST_HAS_THREAD_LOCAL
    callbacks_on_this_thread = g_ovc_host_callback_depth;
#endif

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_lifecycle_mutex));
    if (g_ovc_host_cleaned) {
        ovc_host_sync_success(
            ovc_mutex_unlock(&g_ovc_host_lifecycle_mutex));
        return;
    }
    g_ovc_host_closing = 1;
    if (g_ovc_host_active_callbacks < callbacks_on_this_thread) {
        abort();
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_lifecycle_mutex));

    /* Wake refresh waiters before draining active callbacks. */
    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_refresh_mutex));
    g_ovc_host_refresh_closing = 1;
    for (entry = g_ovc_host_refreshes; entry != NULL; entry = entry->next) {
        ovc_host_sync_success(ovc_cond_broadcast(&entry->changed));
    }
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_refresh_mutex));

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_lifecycle_mutex));
    /*
     * exit() does not return to a callback that invoked it.  Waiting for that
     * same stack would deadlock the atexit handler, so drain only callbacks on
     * other threads before clearing process state.
     */
    while (g_ovc_host_active_callbacks > callbacks_on_this_thread) {
        ovc_host_sync_success(
            ovc_cond_wait(&g_ovc_host_lifecycle_changed,
                          &g_ovc_host_lifecycle_mutex));
    }
    g_ovc_host_cleaned = 1;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_lifecycle_mutex));

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_secret_mutex));
    ovc_cred_store_close(g_ovc_host_cred_store);
    g_ovc_host_cred_store = NULL;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_secret_mutex));

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_refresh_mutex));
    refreshes = g_ovc_host_refreshes;
    g_ovc_host_refreshes = NULL;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_refresh_mutex));
    while (refreshes != NULL) {
        ovc_host_refresh_entry *next;

        next = refreshes->next;
        refreshes->next = NULL;
        ovc_host_refresh_entry_destroy(refreshes);
        refreshes = next;
    }

    ovc_host_sync_success(ovc_mutex_lock(&g_ovc_host_init_mutex));
    free(g_ovc_host_auth_dir);
    g_ovc_host_auth_dir = NULL;
    free(g_ovc_host_credential_namespace);
    g_ovc_host_credential_namespace = NULL;
    ovc_host_sync_success(ovc_mutex_unlock(&g_ovc_host_init_mutex));
}

#if defined(OVC_HOST_CALLBACKS_TEST_MAIN)

#include <assert.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#define OVC_HOST_TEST_THREAD_COUNT 12
#define OVC_HOST_TEST_MAX_EXPECTED_RELEASES 4

typedef struct ovc_host_test_refresh_state {
    ovc_mutex mutex;
    ovc_cond changed;
    size_t ready;
    size_t calling;
    size_t invocations;
    int start;
    int release;
    const OvStoragePlugin_HostCallbacks *callbacks;
    OvStoragePlugin_Str backend_kind;
    OvStoragePlugin_ConnectionId connection_id;
} ovc_host_test_refresh_state;

typedef struct ovc_host_test_refresh_call {
    ovc_host_test_refresh_state *state;
    OvStoragePlugin_Error *error;
} ovc_host_test_refresh_call;

typedef struct ovc_host_test_error_refresh_state {
    OvStoragePlugin_Error *expected;
    size_t invocations;
} ovc_host_test_error_refresh_state;

static size_t g_ovc_host_test_zeroed_releases;
static size_t g_ovc_host_test_expected_release_lengths[
    OVC_HOST_TEST_MAX_EXPECTED_RELEASES];
static size_t g_ovc_host_test_expected_release_count;
static size_t g_ovc_host_test_expected_release_index;
static char g_ovc_host_test_auth_dir[512];

static void ovc_host_test_set_env(const char *name, const char *value)
{
#if defined(_WIN32)
    wchar_t *wide_name;
    wchar_t *wide_value;

    wide_name = ovc_utf8_to_wide(name);
    assert(wide_name != NULL);
    wide_value = value == NULL ? NULL : ovc_utf8_to_wide(value);
    assert(value == NULL || wide_value != NULL);
    if (SetEnvironmentVariableW(wide_name, wide_value) == 0) {
        assert(value == NULL && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    }
    free(wide_value);
    free(wide_name);
#else
    if (value == NULL) {
        assert(unsetenv(name) == 0);
    } else {
        assert(setenv(name, value, 1) == 0);
    }
#endif
}

static OvStoragePlugin_Str ovc_host_test_str(const char *value)
{
    OvStoragePlugin_Str result;

    memcpy(&result.ptr, &value, sizeof(result.ptr));
    result.len = strlen(value);
    return result;
}

static void ovc_host_test_plugin_error_destroy(
    OvStoragePlugin_Error *error)
{
    if (error == NULL) {
        return;
    }
    assert(error->message_ptr != NULL);
    assert(error->context == NULL);
    ovc_pval_error_clear(error);
    ovc_abi_free(error);
}

static void ovc_host_test_cred_error_mapping(void)
{
    static const struct {
        ovc_cred_status status;
        OvStoragePlugin_ErrorCode code;
    } cases[] = {
        {OVC_CRED_UNAVAILABLE,
         OvStoragePlugin_ErrorCode_StateRootUnavailable},
        {OVC_CRED_CORRUPT,
         OvStoragePlugin_ErrorCode_StateRootUnavailable},
        {OVC_CRED_NEWER_FORMAT,
         OvStoragePlugin_ErrorCode_StateRootUnavailable},
        {OVC_CRED_LOCKED, OvStoragePlugin_ErrorCode_Transient},
        {OVC_CRED_INVALID, OvStoragePlugin_ErrorCode_InvalidArgument},
        {OVC_CRED_NOMEM, OvStoragePlugin_ErrorCode_ResourceExhausted},
    };
    static const char expected[] = "secret_put: test path: test reason";
    ovc_cred_error store_error;
    OvStoragePlugin_Error *error;
    size_t index;

    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        store_error.status = cases[index].status;
        (void)snprintf(store_error.message,
                       sizeof(store_error.message),
                       "test path: test reason");
        error = ovc_host_cred_error("secret_put", &store_error);
        assert(error != NULL);
        assert(error->code == (uint32_t)cases[index].code);
        assert(error->message_len == strlen(expected));
        assert(memcmp(error->message_ptr,
                      expected,
                      strlen(expected)) == 0);
        ovc_host_test_plugin_error_destroy(error);
    }
}

static void ovc_host_test_secret_destroy(
    OvStoragePlugin_SecretBytes *secret)
{
    size_t allocation_len;

    assert(secret->bytes.ptr != NULL);
    allocation_len = secret->bytes.len == 0 ? 1 : secret->bytes.len;
    ovc_secure_zero(secret->bytes.ptr, allocation_len);
    ovc_abi_free(secret->bytes.ptr);
    secret->bytes.ptr = NULL;
    secret->bytes.len = 0;
}

static void ovc_host_test_observe_secret_release(const uint8_t *value,
                                                 size_t length)
{
    size_t index;

    assert(value != NULL);
    assert(length != 0);
    assert(g_ovc_host_test_expected_release_index <
           g_ovc_host_test_expected_release_count);
    assert(length ==
           g_ovc_host_test_expected_release_lengths
               [g_ovc_host_test_expected_release_index]);
    for (index = 0; index < length; ++index) {
        assert(value[index] == 0);
    }
    ++g_ovc_host_test_expected_release_index;
    ++g_ovc_host_test_zeroed_releases;
}

static size_t ovc_host_test_expect_releases(const size_t *lengths,
                                            size_t count)
{
    assert(g_ovc_host_test_expected_release_index ==
           g_ovc_host_test_expected_release_count);
    assert(count <= OVC_HOST_TEST_MAX_EXPECTED_RELEASES);
    if (count != 0) {
        memcpy(g_ovc_host_test_expected_release_lengths,
               lengths,
               count * sizeof(lengths[0]));
    }
    g_ovc_host_test_expected_release_count = count;
    g_ovc_host_test_expected_release_index = 0;
    return g_ovc_host_test_zeroed_releases;
}

static void ovc_host_test_assert_expected_releases(size_t before)
{
    assert(g_ovc_host_test_expected_release_index ==
           g_ovc_host_test_expected_release_count);
    assert(g_ovc_host_test_zeroed_releases ==
           before + g_ovc_host_test_expected_release_count);
    g_ovc_host_test_expected_release_count = 0;
    g_ovc_host_test_expected_release_index = 0;
}

static int ovc_host_test_path_exists(const char *path)
{
#if defined(_WIN32)
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
#else
    return access(path, F_OK) == 0;
#endif
}

static int ovc_host_test_auth_dir_exists(void)
{
    return ovc_host_test_path_exists(g_ovc_host_test_auth_dir);
}

static void ovc_host_test_assert_store_exists(void)
{
    char *credential_dir;
    char *stem;
    char *record_path;
    char record_name[OVC_CRED_NAMESPACE_MAX * 2 + sizeof(".creds")];

    credential_dir = ovc_path_join(g_ovc_host_test_auth_dir,
                                   "c-credentials");
    assert(credential_dir != NULL);
    stem = ovc_cred_namespace_file_stem("host-callbacks-suite");
    assert(stem != NULL);
    (void)snprintf(record_name, sizeof(record_name), "%s.creds", stem);
    record_path = ovc_path_join(credential_dir, record_name);
    assert(record_path != NULL);
    assert(ovc_host_test_auth_dir_exists());
    assert(ovc_host_test_path_exists(credential_dir));
    assert(ovc_host_test_path_exists(record_path));
#if !defined(_WIN32)
    {
        struct stat info;

        assert(stat(g_ovc_host_test_auth_dir, &info) == 0);
        assert(S_ISDIR(info.st_mode));
        assert((info.st_mode & 0777) == 0700);
        assert(stat(credential_dir, &info) == 0);
        assert(S_ISDIR(info.st_mode));
        assert((info.st_mode & 0777) == 0700);
        assert(stat(record_path, &info) == 0);
        assert(S_ISREG(info.st_mode));
        assert((info.st_mode & 0777) == 0600);
    }
#endif
    free(record_path);
    free(stem);
    free(credential_dir);
}

static void ovc_host_test_remove_store(void)
{
    char *credential_dir;
    char *stem;
    char *record_path;
    char *lock_path;
    char record_name[OVC_CRED_NAMESPACE_MAX * 2 + sizeof(".creds")];
    char lock_name[OVC_CRED_NAMESPACE_MAX * 2 + sizeof(".lock")];

    credential_dir = ovc_path_join(g_ovc_host_test_auth_dir,
                                   "c-credentials");
    assert(credential_dir != NULL);
    stem = ovc_cred_namespace_file_stem("host-callbacks-suite");
    assert(stem != NULL);
    (void)snprintf(record_name, sizeof(record_name), "%s.creds", stem);
    (void)snprintf(lock_name, sizeof(lock_name), "%s.lock", stem);
    record_path = ovc_path_join(credential_dir, record_name);
    lock_path = ovc_path_join(credential_dir, lock_name);
    assert(record_path != NULL);
    assert(lock_path != NULL);
    OVC_TEST_WAITING_OUT_HOLDS(assert(ovc_file_unlink(record_path) == 0));
    OVC_TEST_WAITING_OUT_HOLDS(assert(ovc_file_unlink(lock_path) == 0));
    OVC_TEST_WAITING_OUT_HOLDS(assert(ovc_dir_remove(credential_dir) == 0));
    OVC_TEST_WAITING_OUT_HOLDS(
        assert(ovc_dir_remove(g_ovc_host_test_auth_dir) == 0));
    free(lock_path);
    free(record_path);
    free(stem);
    free(credential_dir);
}

static const OvStoragePlugin_HostCallbacks *ovc_host_test_init(void)
{
    ovstorage_init_auth_substrate_options_t options;
    ovstorage_error_t error;
    const OvStoragePlugin_HostCallbacks *callbacks;
    char oversized_namespace[OVC_CRED_NAMESPACE_MAX + 2];
    char leaf[128];
    char *saved_auth_dir;
    char *temp_root;
    char *joined;
    int path_length;

    memset(&options, 0, sizeof(options));
    memset(&error, 0, sizeof(error));

    /* An empty default override fails before the process-global substrate is
     * pinned. Restoring the environment and pinning a valid explicit path
     * below proves the failed auto-init does not poison the process. */
    errno = 0;
    saved_auth_dir = ovc_env_dup("OVSTORAGE_AUTH_DIR");
    assert(saved_auth_dir != NULL || errno == 0);
    ovc_host_test_set_env("OVSTORAGE_AUTH_DIR", "");
    assert(ovc_auth_substrate_auto_init(&error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);
    assert(strstr(error.message, "must not be empty") != NULL);
    /* A relative override is refused for the same reason the platform
     * variables ignore a relative value: it would move with the working
     * directory, and two processes would take different lock files. */
    ovc_host_test_set_env("OVSTORAGE_AUTH_DIR", "relative-auth-dir");
    assert(ovc_auth_substrate_auto_init(&error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);
    assert(strstr(error.message, "absolute") != NULL);
#if defined(_WIN32)
    /* Drive-relative (`C:dir`) and root-relative (`\dir`) paths also move
     * with the working directory; only a drive qualifier followed by a
     * separator, or a UNC path, counts as absolute. */
    ovc_host_test_set_env("OVSTORAGE_AUTH_DIR", "C:ovstorage\\auth");
    assert(ovc_auth_substrate_auto_init(&error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);
    assert(strstr(error.message, "absolute") != NULL);
    ovc_host_test_set_env("OVSTORAGE_AUTH_DIR", "\\ovstorage\\auth");
    assert(ovc_auth_substrate_auto_init(&error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);
    assert(strstr(error.message, "absolute") != NULL);
#endif
    ovc_host_test_set_env("OVSTORAGE_AUTH_DIR", saved_auth_dir);
    free(saved_auth_dir);

    /*
     * A zero-initialized options struct names neither setting. Pinning is
     * one-shot and process-global, so it is rejected instead of quietly
     * pinning the defaults: the explicit call further down must still be able
     * to succeed.
     */
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);

    options.auth_dir = "";
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);
    assert(strstr(error.message, "must not be empty") != NULL);
    options.auth_dir = NULL;

    options.credential_namespace = "../x";
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    options.credential_namespace = "";
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    options.credential_namespace = ".hidden";
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    memset(oversized_namespace, 'a', sizeof(oversized_namespace) - 1);
    oversized_namespace[sizeof(oversized_namespace) - 1] = '\0';
    options.credential_namespace = oversized_namespace;
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);

    /* A relative auth_dir is refused (below), so the suite's own directory
     * is an absolute, process-scoped leaf under the temporary root. */
    path_length = snprintf(leaf,
                           sizeof(leaf),
                           "ovstorage-host-callbacks-test-auth-%lu-%p",
#if defined(_WIN32)
                           (unsigned long)GetCurrentProcessId(),
#else
                           (unsigned long)getpid(),
#endif
                           (void *)&g_ovc_host_test_auth_dir);
    assert(path_length > 0);
    assert((size_t)path_length < sizeof(leaf));
    temp_root = ovc_temp_root_dup();
    assert(temp_root != NULL);
    joined = ovc_path_join(temp_root, leaf);
    assert(joined != NULL);
    path_length = snprintf(g_ovc_host_test_auth_dir,
                           sizeof(g_ovc_host_test_auth_dir),
                           "%s",
                           joined);
    assert(path_length > 0);
    assert((size_t)path_length < sizeof(g_ovc_host_test_auth_dir));
    free(joined);
    free(temp_root);
    assert(!ovc_host_test_auth_dir_exists());

    /* The same leaf given relative is refused before anything is pinned:
     * a relative directory would move with the working directory. The
     * namespace is valid here so the directory is the only thing at fault. */
    options.credential_namespace = "host-callbacks-suite";
    options.auth_dir = leaf;
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);
    assert(strstr(error.message, "absolute") != NULL);
#if defined(_WIN32)
    /* `C:ovstorage\auth` is drive C's current directory plus a relative
     * tail, and `\ovstorage\auth` is root-relative to the current drive:
     * both are exactly what the absolute-path rule exists to refuse. */
    options.auth_dir = "C:ovstorage\\auth";
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);
    assert(strstr(error.message, "absolute") != NULL);
    options.auth_dir = "\\ovstorage\\auth";
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.message != NULL);
    assert(strstr(error.message, "absolute") != NULL);
#endif

    options.auth_dir = g_ovc_host_test_auth_dir;
    options.credential_namespace = "host-callbacks-suite";
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_OK);
    assert(!ovc_host_test_auth_dir_exists());
    assert(error.code == OVSTORAGE_STATUS_OK);
    assert(error.message == NULL);

    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_OK);
    options.credential_namespace = "other";
    assert(ovstorage_initialize_auth_substrate(&options, &error) ==
           OVSTORAGE_STATUS_UNSUPPORTED);
    assert(error.code == OVSTORAGE_STATUS_UNSUPPORTED);
    assert(error.message != NULL);

    /* Load-time auto-init preserves the earlier explicit directory and namespace. */
    assert(ovc_auth_substrate_auto_init(&error) == OVSTORAGE_STATUS_OK);
    assert(error.message == NULL);

    callbacks = ovc_host_callbacks_get();
    assert(callbacks != NULL);
    /* Counter and tracer are optional null slots inside the advertised table. */
    assert(callbacks->struct_size == sizeof(*callbacks));
    assert(offsetof(OvStoragePlugin_HostCallbacks, counter) <
           offsetof(OvStoragePlugin_HostCallbacks, tracer));
    assert(callbacks->host_state != NULL);
    assert(callbacks->secret_get != NULL);
    assert(callbacks->secret_put != NULL);
    assert(callbacks->secret_delete != NULL);
    assert(callbacks->auth_refresh_lock_with_refresh != NULL);
    assert(callbacks->auth_refresh_lock_try_with_refresh != NULL);
    assert(callbacks->counter == NULL);
    assert(callbacks->tracer == NULL);
    assert(callbacks->host_kind == UINT32_C(0));
    assert(callbacks->log != NULL);
    assert(callbacks->metrics != NULL);
    assert(callbacks->metrics->struct_size >=
           offsetof(OvStoragePlugin_HostMetricsSinkV1, set) +
           sizeof(callbacks->metrics->set));
    assert(callbacks->metrics->register_instrument != NULL);
    assert(callbacks->metrics->add != NULL);
    assert(callbacks->metrics->observe != NULL);
    assert(callbacks->metrics->set != NULL);

    free(error.message);
    return callbacks;
}

static void ovc_host_test_metrics_invalid(
    const OvStoragePlugin_HostCallbacks *callbacks,
    const OvStoragePlugin_InstrumentDescriptorV1 *descriptor,
    uint64_t *out_instrument)
{
    OvStoragePlugin_Error *error = callbacks->metrics->register_instrument(
        callbacks->host_state, descriptor, out_instrument);
    assert(error != NULL);
    assert(error->code == OvStoragePlugin_ErrorCode_InvalidArgument);
    ovc_host_test_plugin_error_destroy(error);
}

static void ovc_host_test_metrics_registry(
    const OvStoragePlugin_HostCallbacks *callbacks)
{
    const OvStoragePlugin_HostMetricsSinkV1 *metrics = callbacks->metrics;
    OvStoragePlugin_InstrumentDescriptorV1 descriptor = {0};
    OvStoragePlugin_InstrumentDescriptorV1 counter;
    OvStoragePlugin_HistogramAdviceV1 advice = {0};
    OvStoragePlugin_Error *error;
    double boundaries[] = {1.0, 1.0};
    char histogram_name[] = "registry.histogram";
    char histogram_unit[] = "s";
    char histogram_description[] = "latency";
    uint64_t first = 0;
    uint64_t repeated = 0;
    uint64_t histogram = 0;
    uint64_t empty_histogram = 0;
    uint64_t handle = 0;
    size_t index;
    ovc_host_metrics_block *old_block;
    ovc_host_metrics_instrument *entry;

    descriptor.struct_size = sizeof(descriptor);
    descriptor.name = ovc_host_test_str("registry.counter");
    descriptor.kind = OvStoragePlugin_InstrumentKindV1_Counter;
    /* Non-histogram kinds ignore even truncated advice. */
    descriptor.histogram_advice = &advice;
    counter = descriptor;
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &first) == NULL);
    assert(first != 0);
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &repeated) == NULL);
    assert(first == repeated);
    descriptor.unit = ovc_host_test_str("");
    descriptor.description = ovc_host_test_str("");
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &repeated) == NULL);
    assert(first == repeated);

    descriptor.histogram_advice = NULL;
    descriptor.kind = OvStoragePlugin_InstrumentKindV1_Histogram;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor = counter;
    descriptor.unit = ovc_host_test_str("By");
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor = counter;
    descriptor.description = ovc_host_test_str("different");
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor = counter;
    descriptor.kind = 99;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);

    ovc_host_test_metrics_invalid(callbacks, NULL, &handle);
    ovc_host_test_metrics_invalid(callbacks, &counter, NULL);
    descriptor = counter;
    descriptor.struct_size = sizeof(size_t);
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor = counter;
    descriptor.name = ovc_host_test_str("");
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor.name.ptr = NULL;
    descriptor.name.len = 1;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor.name = ovc_host_test_str("\xff");
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor = counter;
    descriptor.unit = ovc_host_test_str("\xff");
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor = counter;
    descriptor.description = ovc_host_test_str("\xff");
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor = counter;
    descriptor.unit.len = 1;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    descriptor = counter;
    descriptor.description.len = 1;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    error = metrics->register_instrument(NULL, &counter, &handle);
    assert(error != NULL && error->code == OvStoragePlugin_ErrorCode_Internal);
    ovc_host_test_plugin_error_destroy(error);

    descriptor = counter;
    descriptor.name = ovc_host_test_str(histogram_name);
    descriptor.unit = ovc_host_test_str(histogram_unit);
    descriptor.description = ovc_host_test_str(histogram_description);
    descriptor.kind = OvStoragePlugin_InstrumentKindV1_Histogram;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    advice.struct_size = sizeof(advice);
    advice.count = 2;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    advice.boundaries = boundaries;
    advice.count = SIZE_MAX / sizeof(*boundaries) + 1;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    advice.count = 2;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    boundaries[1] = 0.0;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    boundaries[1] = INFINITY;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    boundaries[1] = NAN;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    boundaries[0] = -INFINITY;
    boundaries[1] = 2.0;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    boundaries[0] = 1.0;
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &histogram) == NULL);
    assert(histogram != 0 && histogram != first);
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &repeated) == NULL);
    assert(histogram == repeated);
    boundaries[1] = 3.0;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    advice.count = 1;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);
    advice.count = 0;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &handle);

    descriptor.name = ovc_host_test_str("registry.empty_histogram");
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &empty_histogram) == NULL);
    descriptor.histogram_advice = NULL;
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &repeated) == NULL);
    assert(empty_histogram == repeated);

    /* Histogram schemas compare boundary values, including signed zero. */
    descriptor.name = ovc_host_test_str("registry.signed_zero_histogram");
    descriptor.histogram_advice = &advice;
    advice.count = 2;
    boundaries[0] = -0.0;
    boundaries[1] = 1.0;
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &handle) == NULL);
    boundaries[0] = 0.0;
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &repeated) == NULL);
    assert(handle == repeated);
    boundaries[1] = 2.0;
    ovc_host_test_metrics_invalid(callbacks, &descriptor, &repeated);

    /* Inputs are borrowed only during registration. */
    histogram_name[0] = 'X';
    histogram_unit[0] = 'X';
    histogram_description[0] = 'X';
    entry = ovc_host_metrics_lookup(histogram);
    assert(entry != NULL);
    assert(entry->name_len == strlen("registry.histogram"));
    assert(memcmp(entry->name, "registry.histogram", entry->name_len) == 0);
    assert(entry->unit_len == 1 && entry->unit[0] == 's');
    assert(entry->description_len == strlen("latency"));
    assert(memcmp(entry->description, "latency", entry->description_len) == 0);
    assert(entry->has_advice && entry->boundary_count == 2);
    assert(entry->boundaries[0] == 1.0 && entry->boundaries[1] == 2.0);
    assert(ovc_host_atomic_ptr_load(&entry->refused_by) == NULL);

    old_block = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_block);
    for (index = 0; index < 130; ++index) {
        char name[64];
        (void)snprintf(name, sizeof(name), "registry.growth.%u", (unsigned)index);
        descriptor = counter;
        descriptor.name = ovc_host_test_str(name);
        descriptor.kind = index % 2 == 0
            ? OvStoragePlugin_InstrumentKindV1_UpDownCounter
            : OvStoragePlugin_InstrumentKindV1_Gauge;
        assert(metrics->register_instrument(callbacks->host_state,
                                            &descriptor, &handle) == NULL);
        assert(handle != 0);
        assert(ovc_host_metrics_lookup(handle)->kind == descriptor.kind);
    }
    assert(ovc_host_atomic_ptr_load((void *volatile *)&g_ovc_host_metrics_block)
           != old_block);
    assert(ovc_host_atomic_ptr_load(
        (void *volatile *)&old_block->entries[histogram - 1]) == entry);
    assert(ovc_host_metrics_lookup(histogram) == entry);
    assert(ovc_host_metrics_lookup(0) == NULL);
    assert(ovc_host_metrics_lookup(UINT64_MAX) == NULL);
    assert(ovc_host_metrics_lookup(handle + 1) == NULL);
    assert(metrics->register_instrument(callbacks->host_state,
                                        &counter, &repeated) == NULL);
    assert(first == repeated);

    for (index = 0; index < 4; ++index) {
        assert(ovc_host_metrics_kind_accepts((uint32_t)index,
            OVC_HOST_METRICS_ADD) == (index == 0 || index == 1));
        assert(ovc_host_metrics_kind_accepts((uint32_t)index,
            OVC_HOST_METRICS_OBSERVE) == (index == 2));
        assert(ovc_host_metrics_kind_accepts((uint32_t)index,
            OVC_HOST_METRICS_SET) == (index == 3));
    }
    assert(!ovc_host_metrics_kind_accepts(99, OVC_HOST_METRICS_ADD));
    assert(!ovc_host_metrics_kind_accepts(0, -1));
    metrics->add(callbacks->host_state, first, 1.0, NULL, 0, NULL);
    metrics->observe(callbacks->host_state, histogram, 1.0, NULL, 0, NULL);
    metrics->set(callbacks->host_state, handle, 1.0, NULL, 0);
    metrics->add(NULL, first, 1.0, NULL, 0, NULL);
    metrics->observe(NULL, histogram, 1.0, NULL, 0, NULL);
    metrics->set(NULL, handle, 1.0, NULL, 0);
}

typedef struct ovc_host_test_metrics_capture {
    size_t registrations;
    uint64_t refuse;
    size_t calls[3];
    uint64_t instrument;
    double value;
    const OvStoragePlugin_MetricLabelV1 *labels;
    size_t label_count;
    int check_reentrant;
    /* Sink calls that ran on a thread not marked as a runtime thread. */
    size_t off_runtime_thread;
} ovc_host_test_metrics_capture;

static void ovc_host_test_metrics_reentrant(void)
{
#if OVC_HOST_HAS_THREAD_LOCAL
    ovstorage_error_t error = {0};
    ovstorage_plugin_metrics_options_t options = {NULL, NULL};
    void *binding = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_binding);

    assert(ovstorage_set_plugin_metrics_options(NULL, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(error.code == OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(strcmp(error.message,
        "plugin metrics options cannot be changed from inside a metrics sink callback") == 0);
    assert(ovstorage_set_plugin_metrics_options(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    assert(strcmp(error.message,
        "plugin metrics options cannot be changed from inside a metrics sink callback") == 0);
    assert(ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_binding) == binding);
    free(error.message);
#endif
}

static bool ovc_host_test_metrics_registered(
    void *sink_state, uint64_t instrument,
    const OvStoragePlugin_InstrumentDescriptorV1 *descriptor)
{
    ovc_host_test_metrics_capture *capture = sink_state;
    ovc_host_metrics_instrument *entry = ovc_host_metrics_lookup(instrument);

    if (!ovstorage_is_runtime_thread()) {
        ++capture->off_runtime_thread;
    }
    assert(instrument == ++capture->registrations);
    assert(descriptor->struct_size == sizeof(*descriptor));
    assert(descriptor->name.ptr != NULL && descriptor->name.len != 0);
    if (entry != NULL) {
        assert(descriptor->kind == entry->kind);
        assert(descriptor->name.len == entry->name_len);
        assert(memcmp(descriptor->name.ptr, entry->name, entry->name_len) == 0);
        assert(descriptor->unit.len == entry->unit_len);
        assert(memcmp(descriptor->unit.ptr, entry->unit, entry->unit_len) == 0);
        assert(descriptor->description.len == entry->description_len);
        assert(memcmp(descriptor->description.ptr, entry->description,
                      entry->description_len) == 0);
        assert((descriptor->histogram_advice != NULL) == entry->has_advice);
        if (entry->has_advice) {
            assert(descriptor->histogram_advice->struct_size ==
                   sizeof(*descriptor->histogram_advice));
            assert(descriptor->histogram_advice->count == entry->boundary_count);
            assert(memcmp(descriptor->histogram_advice->boundaries,
                          entry->boundaries,
                          entry->boundary_count * sizeof(double)) == 0);
        }
    }
    if (capture->check_reentrant) {
        ovc_host_test_metrics_reentrant();
    }
    return instrument != capture->refuse;
}

static void ovc_host_test_metrics_record(
    void *sink_state, int op, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count)
{
    ovc_host_test_metrics_capture *capture = sink_state;
    if (!ovstorage_is_runtime_thread()) {
        ++capture->off_runtime_thread;
    }
    assert(instrument != capture->refuse);
    assert(isfinite(value));
    assert((label_count == 0) == (labels == NULL));
    ++capture->calls[op];
    capture->instrument = instrument;
    capture->value = value;
    capture->labels = labels;
    capture->label_count = label_count;
    if (capture->check_reentrant) {
        ovc_host_test_metrics_reentrant();
    }
}

static void ovc_host_test_metrics_added(
    void *sink_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count,
    const void *trace_context)
{
    assert(trace_context == NULL);
    ovc_host_test_metrics_record(sink_state, OVC_HOST_METRICS_ADD,
                                instrument, value, labels, label_count);
}

static void ovc_host_test_metrics_observed(
    void *sink_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count,
    const void *trace_context)
{
    assert(trace_context == NULL);
    ovc_host_test_metrics_record(sink_state, OVC_HOST_METRICS_OBSERVE,
                                instrument, value, labels, label_count);
}

static void ovc_host_test_metrics_set(
    void *sink_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count)
{
    ovc_host_test_metrics_record(sink_state, OVC_HOST_METRICS_SET,
                                instrument, value, labels, label_count);
}

static const ovstorage_plugin_metrics_sink_t g_ovc_host_test_metrics_sink = {
    sizeof(ovstorage_plugin_metrics_sink_t),
    ovc_host_test_metrics_registered,
    ovc_host_test_metrics_added,
    ovc_host_test_metrics_observed,
    ovc_host_test_metrics_set
};

static void ovc_host_test_metrics_binding(
    const OvStoragePlugin_HostCallbacks *callbacks, uint64_t handles[4])
{
    static const char *const names[] = {
        "binding.counter", "binding.up_down", "binding.histogram", "binding.gauge"
    };
    static const double nonfinite_values[] = {NAN, INFINITY, -INFINITY};
    const OvStoragePlugin_HostMetricsSinkV1 *metrics = callbacks->metrics;
    OvStoragePlugin_InstrumentDescriptorV1 descriptor = {0};
    OvStoragePlugin_MetricLabelV1 label = {
        {"key", 3}, {"value", 5}
    };
    ovstorage_plugin_metrics_sink_t sink = g_ovc_host_test_metrics_sink;
    ovc_host_test_metrics_capture first = {0};
    ovc_host_test_metrics_capture second = {0};
    ovstorage_plugin_metrics_options_t options = {&sink, &first};
    ovstorage_error_t error = {0};
    uint64_t later;
    uint64_t repeated;
    size_t index;

    descriptor.struct_size = sizeof(descriptor);
    for (index = 0; index < 4; ++index) {
        descriptor.name = ovc_host_test_str(names[index]);
        descriptor.kind = (uint32_t)index;
        assert(metrics->register_instrument(callbacks->host_state,
                                            &descriptor, &handles[index]) == NULL);
    }
    first.refuse = handles[0];
    first.check_reentrant = 1;
    assert(ovstorage_set_plugin_metrics_options(&options, &error) ==
           OVSTORAGE_STATUS_OK);
    assert(first.registrations == g_ovc_host_metrics_count);
    /* The table is copied, and invalid options preserve the installed sink. */
    memset(&sink, 0, sizeof(sink));
    assert(ovstorage_set_plugin_metrics_options(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    sink.struct_size = sizeof(size_t) - 1;
    assert(ovstorage_set_plugin_metrics_options(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);
    options.sink = NULL;
    assert(ovstorage_set_plugin_metrics_options(&options, &error) ==
           OVSTORAGE_STATUS_INVALID_ARGUMENT);

    metrics->add(callbacks->host_state, handles[0], 1.0, NULL, 0, NULL);
    assert(first.calls[OVC_HOST_METRICS_ADD] == 0);
    metrics->add(callbacks->host_state, handles[1], -2.0, &label, 1, &first);
    assert(first.calls[OVC_HOST_METRICS_ADD] == 1);
    assert(first.instrument == handles[1] && first.value == -2.0);
    assert(first.labels == &label && first.label_count == 1);
    metrics->observe(callbacks->host_state, handles[2], 3.0, &label, 0, &first);
    assert(first.calls[OVC_HOST_METRICS_OBSERVE] == 1);
    assert(first.instrument == handles[2] && first.value == 3.0);
    assert(first.labels == NULL && first.label_count == 0);
    metrics->set(callbacks->host_state, handles[3], -4.0, &label, 1);
    assert(first.calls[OVC_HOST_METRICS_SET] == 1);
    assert(first.instrument == handles[3] && first.value == -4.0);
    assert(first.labels == &label && first.label_count == 1);
    /* Every sink call so far came from this unmarked thread and saw the mark. */
    assert(first.off_runtime_thread == 0);
    assert(!ovstorage_is_runtime_thread());

    for (index = 0; index < 4; ++index) {
        uint64_t invalid = index == 0 ? 0 :
            index == 1 ? UINT64_MAX : (uint64_t)g_ovc_host_metrics_count + 1;
        metrics->add(NULL, handles[index], 1.0, NULL, 0, NULL);
        metrics->observe(NULL, handles[index], 1.0, NULL, 0, NULL);
        metrics->set(NULL, handles[index], 1.0, NULL, 0);
        metrics->add(callbacks->host_state, invalid, 1.0, NULL, 0, NULL);
        metrics->observe(callbacks->host_state, invalid, 1.0, NULL, 0, NULL);
        metrics->set(callbacks->host_state, invalid, 1.0, NULL, 0);
        if (index >= 2) {
            metrics->add(callbacks->host_state, handles[index], 1.0, NULL, 0, NULL);
        }
        if (index != 2) {
            metrics->observe(callbacks->host_state, handles[index], 1.0, NULL, 0, NULL);
        }
        if (index != 3) {
            metrics->set(callbacks->host_state, handles[index], 1.0, NULL, 0);
        }
    }
    assert(first.calls[0] == 1 && first.calls[1] == 1 && first.calls[2] == 1);

    descriptor.name = ovc_host_test_str("binding.later");
    descriptor.kind = OvStoragePlugin_InstrumentKindV1_Counter;
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &later) == NULL);
    assert(first.registrations == g_ovc_host_metrics_count);
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &repeated) == NULL);
    assert(later == repeated && first.registrations == g_ovc_host_metrics_count);
    metrics->add(callbacks->host_state, later, -1.0, NULL, 0, NULL);
    assert(first.calls[0] == 1);
    metrics->add(callbacks->host_state, later, 0.0, &label, 0, &first);
    assert(first.calls[0] == 2 && first.value == 0.0);

    for (index = 0; index < sizeof(nonfinite_values) / sizeof(nonfinite_values[0]);
         ++index) {
        double value = nonfinite_values[index];
        metrics->add(callbacks->host_state, later, value, &label, 1, NULL);
        metrics->add(callbacks->host_state, handles[1], value, &label, 1, NULL);
        metrics->observe(callbacks->host_state, handles[2], value, &label, 1, NULL);
        metrics->set(callbacks->host_state, handles[3], value, &label, 1);
    }
    metrics->add(callbacks->host_state, later, 1.0, NULL, 1, NULL);
    metrics->add(callbacks->host_state, handles[1], 1.0, NULL, 1, NULL);
    metrics->observe(callbacks->host_state, handles[2], 1.0, NULL, 1, NULL);
    metrics->set(callbacks->host_state, handles[3], 1.0, NULL, 1);
    assert(first.calls[0] == 2 && first.calls[1] == 1 && first.calls[2] == 1);

    first.refuse = (uint64_t)g_ovc_host_metrics_count + 1;
    descriptor.name = ovc_host_test_str("binding.later_refused");
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &later) == NULL);
    assert(later == first.refuse && first.registrations == g_ovc_host_metrics_count);
    assert(metrics->register_instrument(callbacks->host_state,
                                        &descriptor, &repeated) == NULL);
    assert(later == repeated && first.registrations == g_ovc_host_metrics_count);
    metrics->add(callbacks->host_state, later, 1.0, NULL, 0, NULL);
    assert(first.calls[0] == 2);

    second.refuse = handles[2];
    second.check_reentrant = 1;
    options.sink = &g_ovc_host_test_metrics_sink;
    options.sink_state = &second;
    assert(ovstorage_set_plugin_metrics_options(&options, &error) ==
           OVSTORAGE_STATUS_OK);
    assert(error.code == OVSTORAGE_STATUS_OK && error.message == NULL);
    assert(second.registrations == g_ovc_host_metrics_count);
    metrics->add(callbacks->host_state, handles[0], 1.0, NULL, 0, NULL);
    metrics->observe(callbacks->host_state, handles[2], 1.0, NULL, 0, NULL);
    assert(second.calls[0] == 1 && second.calls[1] == 0);
    assert(first.calls[0] == 2 && first.calls[1] == 1);
    assert(ovstorage_set_plugin_metrics_options(NULL, &error) == OVSTORAGE_STATUS_OK);
    metrics->add(callbacks->host_state, handles[0], 1.0, NULL, 0, NULL);
    metrics->observe(callbacks->host_state, handles[2], 1.0, NULL, 0, NULL);
    metrics->set(callbacks->host_state, handles[3], 1.0, NULL, 0);
    assert(second.calls[0] == 1 && second.calls[1] == 0 && second.calls[2] == 0);

    /* Exercise every byte boundary, including partial function pointers and
     * tables whose actual allocation contains only the advertised prefix. */
    for (index = sizeof(size_t); index < sizeof(sink); ++index) {
        void *prefix = malloc(index);
        assert(prefix != NULL);
        memset(&first, 0, sizeof(first));
        sink = g_ovc_host_test_metrics_sink;
        sink.struct_size = index;
        memcpy(prefix, &sink, index);
        options.sink = prefix;
        options.sink_state = &first;
        assert(ovstorage_set_plugin_metrics_options(&options, NULL) == OVSTORAGE_STATUS_OK);
        free(prefix);
        assert(first.registrations ==
            (index >= offsetof(ovstorage_plugin_metrics_sink_t, register_instrument) +
                      sizeof(sink.register_instrument) ? g_ovc_host_metrics_count : 0));
        metrics->add(callbacks->host_state, handles[0], 1.0, NULL, 0, NULL);
        metrics->observe(callbacks->host_state, handles[2], 1.0, NULL, 0, NULL);
        metrics->set(callbacks->host_state, handles[3], 1.0, NULL, 0);
        assert(first.calls[0] == (size_t)(index >=
            offsetof(ovstorage_plugin_metrics_sink_t, add) + sizeof(sink.add)));
        assert(first.calls[1] == (size_t)(index >=
            offsetof(ovstorage_plugin_metrics_sink_t, observe) + sizeof(sink.observe)));
        assert(first.calls[2] == (size_t)(index >=
            offsetof(ovstorage_plugin_metrics_sink_t, set) + sizeof(sink.set)));
        assert(ovstorage_set_plugin_metrics_options(NULL, NULL) == OVSTORAGE_STATUS_OK);
    }
    {
        struct {
            ovstorage_plugin_metrics_sink_t sink;
            unsigned char tail[16];
        } extended = {0};
        memset(&first, 0, sizeof(first));
        extended.sink = g_ovc_host_test_metrics_sink;
        extended.sink.struct_size = sizeof(extended);
        options.sink = &extended.sink;
        assert(ovstorage_set_plugin_metrics_options(&options, NULL) == OVSTORAGE_STATUS_OK);
        assert(first.registrations == g_ovc_host_metrics_count);
        metrics->set(callbacks->host_state, handles[3], 1.0, NULL, 0);
        assert(first.calls[2] == 1);
        assert(ovstorage_set_plugin_metrics_options(NULL, NULL) == OVSTORAGE_STATUS_OK);
    }
    free(error.message);
}

typedef struct ovc_host_test_metrics_gate {
    ovc_mutex mutex;
    ovc_cond changed;
    int entered;
    int release;
    volatile long setter_done;
    ovc_host_test_metrics_capture capture;
    uint64_t block_registration;
    const OvStoragePlugin_HostCallbacks *callbacks;
    uint64_t instrument;
    const ovstorage_plugin_metrics_options_t *options;
} ovc_host_test_metrics_gate;

static void ovc_host_test_metrics_gate_init(ovc_host_test_metrics_gate *gate)
{
    memset(gate, 0, sizeof(*gate));
    ovc_host_sync_success(ovc_mutex_init(&gate->mutex));
    ovc_host_sync_success(ovc_cond_init(&gate->changed));
}

static void ovc_host_test_metrics_gate_destroy(ovc_host_test_metrics_gate *gate)
{
    ovc_host_sync_success(ovc_cond_destroy(&gate->changed));
    ovc_host_sync_success(ovc_mutex_destroy(&gate->mutex));
}

static void ovc_host_test_metrics_block(ovc_host_test_metrics_gate *gate)
{
    ovc_host_sync_success(ovc_mutex_lock(&gate->mutex));
    gate->entered = 1;
    ovc_host_sync_success(ovc_cond_broadcast(&gate->changed));
    while (!gate->release) {
        ovc_host_sync_success(ovc_cond_wait(&gate->changed, &gate->mutex));
    }
    ovc_host_sync_success(ovc_mutex_unlock(&gate->mutex));
}

static void ovc_host_test_metrics_wait_entered(ovc_host_test_metrics_gate *gate)
{
    ovc_host_sync_success(ovc_mutex_lock(&gate->mutex));
    while (!gate->entered) {
        ovc_host_sync_success(ovc_cond_wait(&gate->changed, &gate->mutex));
    }
    ovc_host_sync_success(ovc_mutex_unlock(&gate->mutex));
}

static void ovc_host_test_metrics_unblock(ovc_host_test_metrics_gate *gate)
{
    ovc_host_sync_success(ovc_mutex_lock(&gate->mutex));
    gate->release = 1;
    ovc_host_sync_success(ovc_cond_broadcast(&gate->changed));
    ovc_host_sync_success(ovc_mutex_unlock(&gate->mutex));
}

static bool ovc_host_test_metrics_replay_blocked(
    void *sink_state, uint64_t instrument,
    const OvStoragePlugin_InstrumentDescriptorV1 *descriptor)
{
    ovc_host_test_metrics_gate *gate = sink_state;
    bool accepted = ovc_host_test_metrics_registered(
        &gate->capture, instrument, descriptor);
    if (instrument == gate->block_registration) {
        ovc_host_test_metrics_block(gate);
    }
    return accepted;
}

static void ovc_host_test_metrics_add_blocked(
    void *sink_state, uint64_t instrument, double value,
    const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count,
    const void *trace_context)
{
    ovc_host_test_metrics_gate *gate = sink_state;
    ovc_host_test_metrics_added(&gate->capture, instrument, value,
                               labels, label_count, trace_context);
    ovc_host_test_metrics_block(gate);
    ovc_host_test_metrics_reentrant();
}

static void ovc_host_test_metrics_setter_thread(void *argument)
{
    ovc_host_test_metrics_gate *gate = argument;
    assert(ovstorage_set_plugin_metrics_options(gate->options, NULL) ==
           OVSTORAGE_STATUS_OK);
    ovc_host_atomic_long_inc(&gate->setter_done);
}

static void ovc_host_test_metrics_emit_thread(void *argument)
{
    ovc_host_test_metrics_gate *gate = argument;
    gate->callbacks->metrics->add(gate->callbacks->host_state,
        gate->instrument, 1.0, NULL, 0, NULL);
}

typedef struct ovc_host_test_metrics_acquisitions {
    ovc_host_metrics_binding *old_binding;
    ovc_host_test_metrics_gate old_acquire;
    ovc_host_test_metrics_gate new_acquire;
} ovc_host_test_metrics_acquisitions;

static ovc_host_test_metrics_acquisitions *g_ovc_host_test_metrics_acquisitions;

static void ovc_host_test_metrics_acquire_blocked(ovc_host_metrics_binding *binding)
{
    ovc_host_test_metrics_acquisitions *acquisitions =
        g_ovc_host_test_metrics_acquisitions;
    assert(binding != NULL);
    ovc_host_test_metrics_block(binding == acquisitions->old_binding
        ? &acquisitions->old_acquire : &acquisitions->new_acquire);
}

static void ovc_host_test_metrics_acquisition_drain(
    const OvStoragePlugin_HostCallbacks *callbacks, uint64_t instrument)
{
    ovc_host_test_metrics_acquisitions acquisitions = {0};
    ovc_host_test_metrics_gate old_callback;
    ovc_host_test_metrics_capture new_capture = {0};
    ovstorage_plugin_metrics_sink_t sink = {0};
    ovstorage_plugin_metrics_options_t options = {&sink, &old_callback};
    ovstorage_plugin_metrics_options_t replacement = {
        &g_ovc_host_test_metrics_sink, &new_capture
    };
    ovc_host_metrics_epoch *old_epoch;
    ovc_host_metrics_epoch *new_epoch;
    ovc_thread old_emitter;
    ovc_thread new_emitter;
    ovc_thread setter;
    uint64_t deadline;

    ovc_host_test_metrics_gate_init(&old_callback);
    ovc_host_test_metrics_gate_init(&acquisitions.old_acquire);
    ovc_host_test_metrics_gate_init(&acquisitions.new_acquire);
    old_callback.callbacks = callbacks;
    old_callback.instrument = instrument;
    old_callback.options = &replacement;
    acquisitions.new_acquire.callbacks = callbacks;
    acquisitions.new_acquire.instrument = instrument;
    sink.struct_size = sizeof(sink);
    sink.add = ovc_host_test_metrics_add_blocked;
    assert(ovstorage_set_plugin_metrics_options(&options, NULL) == OVSTORAGE_STATUS_OK);
    acquisitions.old_binding = ovc_host_atomic_ptr_load(
        (void *volatile *)&g_ovc_host_metrics_binding);
    old_epoch = ovc_host_atomic_ptr_load((void *volatile *)&g_ovc_host_metrics_epoch);
    g_ovc_host_test_metrics_acquisitions = &acquisitions;
    g_ovc_host_test_metrics_acquire_hook = ovc_host_test_metrics_acquire_blocked;

    assert(ovc_thread_create(&old_emitter, ovc_host_test_metrics_emit_thread,
                             &old_callback) == 0);
    ovc_host_test_metrics_wait_entered(&acquisitions.old_acquire);
    assert(ovc_host_atomic_long_load(&old_epoch->readers) == 1);
    assert(ovc_host_atomic_long_load(&acquisitions.old_binding->active) == 0);
    assert(ovc_thread_create(&setter, ovc_host_test_metrics_setter_thread,
                             &old_callback) == 0);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    do {
        new_epoch = ovc_host_atomic_ptr_load(
            (void *volatile *)&g_ovc_host_metrics_epoch);
        assert(ovc_monotonic_ns() < deadline);
        if (new_epoch == old_epoch) {
            ovc_sleep_ns(50000);
        }
    } while (new_epoch == old_epoch);

    /* The new acquisition stays parked while the setter drains the old
     * acquisition and then its callback, and must not delay completion. */
    assert(ovc_thread_create(&new_emitter, ovc_host_test_metrics_emit_thread,
                             &acquisitions.new_acquire) == 0);
    ovc_host_test_metrics_wait_entered(&acquisitions.new_acquire);
    assert(ovc_host_atomic_long_load(&new_epoch->readers) == 1);
    assert(ovc_host_atomic_long_load(&old_epoch->readers) == 1);
    assert(ovc_host_atomic_long_load(&old_callback.setter_done) == 0);
    ovc_host_test_metrics_unblock(&acquisitions.old_acquire);
    ovc_host_test_metrics_wait_entered(&old_callback);
    assert(ovc_host_atomic_long_load(&old_epoch->readers) == 0);
    assert(ovc_host_atomic_long_load(&acquisitions.old_binding->active) == 1);
    assert(ovc_host_atomic_long_load(&old_callback.setter_done) == 0);
    ovc_host_test_metrics_unblock(&old_callback);
    assert(ovc_thread_join(&old_emitter) == 0);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    while (ovc_host_atomic_long_load(&old_callback.setter_done) == 0) {
        assert(ovc_monotonic_ns() < deadline);
        ovc_sleep_ns(50000);
    }
    assert(ovc_thread_join(&setter) == 0);
    assert(ovc_host_atomic_long_load(&new_epoch->readers) == 1);
    assert(new_capture.calls[0] == 0);
    ovc_host_test_metrics_unblock(&acquisitions.new_acquire);
    assert(ovc_thread_join(&new_emitter) == 0);
    assert(old_callback.capture.calls[0] == 1 && new_capture.calls[0] == 1);
    g_ovc_host_test_metrics_acquire_hook = NULL;
    g_ovc_host_test_metrics_acquisitions = NULL;
    assert(ovstorage_set_plugin_metrics_options(NULL, NULL) == OVSTORAGE_STATUS_OK);
    ovc_host_test_metrics_gate_destroy(&acquisitions.new_acquire);
    ovc_host_test_metrics_gate_destroy(&acquisitions.old_acquire);
    ovc_host_test_metrics_gate_destroy(&old_callback);
}

static void ovc_host_test_metrics_concurrent(
    const OvStoragePlugin_HostCallbacks *callbacks, const uint64_t handles[4])
{
    ovc_host_test_metrics_capture old_capture = {0};
    ovc_host_test_metrics_gate gate;
    ovstorage_plugin_metrics_sink_t sink = {0};
    ovstorage_plugin_metrics_options_t options = {&g_ovc_host_test_metrics_sink, &old_capture};
    ovstorage_plugin_metrics_options_t replacement;
    ovc_thread setter;
    ovc_thread emitter;
    int replace;

    old_capture.refuse = handles[0];
    assert(ovstorage_set_plugin_metrics_options(&options, NULL) == OVSTORAGE_STATUS_OK);
    ovc_host_test_metrics_gate_init(&gate);
    gate.block_registration = handles[1];
    sink.struct_size = sizeof(sink);
    sink.register_instrument = ovc_host_test_metrics_replay_blocked;
    replacement.sink = &sink;
    replacement.sink_state = &gate;
    gate.options = &replacement;
    assert(ovc_thread_create(&setter, ovc_host_test_metrics_setter_thread, &gate) == 0);
    ovc_host_test_metrics_wait_entered(&gate);
    /* Replay has rewritten the earlier counter's refusal, but the published
     * old sink must still refuse it while continuing to receive accepted adds. */
    callbacks->metrics->add(callbacks->host_state, handles[0], 1.0, NULL, 0, NULL);
    callbacks->metrics->add(callbacks->host_state, handles[1], -1.0, NULL, 0, NULL);
    assert(old_capture.calls[0] == 1 && old_capture.instrument == handles[1]);
    ovc_host_test_metrics_unblock(&gate);
    assert(ovc_thread_join(&setter) == 0);
    assert(gate.capture.registrations == g_ovc_host_metrics_count);
    assert(ovstorage_set_plugin_metrics_options(NULL, NULL) == OVSTORAGE_STATUS_OK);
    ovc_host_test_metrics_gate_destroy(&gate);

    for (replace = 0; replace < 2; ++replace) {
        ovc_host_metrics_binding *old;
        uint64_t deadline;
        ovc_host_test_metrics_gate_init(&gate);
        gate.callbacks = callbacks;
        gate.instrument = handles[0];
        sink.register_instrument = NULL;
        sink.add = ovc_host_test_metrics_add_blocked;
        options.sink = &sink;
        options.sink_state = &gate;
        assert(ovstorage_set_plugin_metrics_options(&options, NULL) == OVSTORAGE_STATUS_OK);
        old = ovc_host_atomic_ptr_load((void *volatile *)&g_ovc_host_metrics_binding);
        assert(ovc_thread_create(&emitter, ovc_host_test_metrics_emit_thread, &gate) == 0);
        ovc_host_test_metrics_wait_entered(&gate);
        memset(&old_capture, 0, sizeof(old_capture));
        replacement.sink = &g_ovc_host_test_metrics_sink;
        replacement.sink_state = &old_capture;
        gate.options = replace ? &replacement : NULL;
        assert(ovc_thread_create(&setter, ovc_host_test_metrics_setter_thread, &gate) == 0);
        deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
        while (ovc_host_atomic_ptr_load(
                   (void *volatile *)&g_ovc_host_metrics_binding) == old) {
            assert(ovc_monotonic_ns() < deadline);
            ovc_sleep_ns(50000);
        }
        assert(ovc_host_atomic_long_load(&gate.setter_done) == 0);
        assert(ovc_host_atomic_long_load(&old->active) == 1);
        ovc_host_test_metrics_unblock(&gate);
        assert(ovc_thread_join(&emitter) == 0);
        assert(ovc_thread_join(&setter) == 0);
        assert(ovc_host_atomic_long_load(&gate.setter_done) == 1);
        assert(gate.capture.calls[0] == 1);
        assert(ovstorage_set_plugin_metrics_options(NULL, NULL) == OVSTORAGE_STATUS_OK);
        ovc_host_test_metrics_gate_destroy(&gate);
    }
}

static void ovc_host_test_secret_round_trip(
    const OvStoragePlugin_HostCallbacks *callbacks)
{
    static const uint8_t first_expected[] = {0xde, 0xad, 0xbe, 0xef};
    static uint8_t second[] = {0x73, 0x65, 0x63, 0x72, 0x65, 0x74};
    uint8_t first[sizeof(first_expected)];
    uint8_t empty_sentinel;
    OvStoragePlugin_SecretKey key;
    OvStoragePlugin_SecretBytes value;
    OvStoragePlugin_Optional_SecretBytes output;
    OvStoragePlugin_Error *error;
    size_t expected_releases[2];
    size_t releases;

    key.backend_kind = ovc_host_test_str("s3");
    key.connection_id.id = ovc_host_test_str("connection-1");
    key.field = ovc_host_test_str("refresh-token");
    memcpy(first, first_expected, sizeof(first));

    memset(&output, 0xa5, sizeof(output));
    releases = ovc_host_test_expect_releases(NULL, 0);
    error = callbacks->secret_get(callbacks->host_state, &key, &output);
    assert(error == NULL);
    assert(!output.present);
    ovc_host_test_assert_expected_releases(releases);

    value.bytes.ptr = (uint8_t *)first;
    value.bytes.len = sizeof(first);
    expected_releases[0] = sizeof(first);
    releases = ovc_host_test_expect_releases(expected_releases, 1);
    error = callbacks->secret_put(callbacks->host_state, &key, &value);
    assert(error == NULL);
    ovc_host_test_assert_expected_releases(releases);
    ovc_host_test_assert_store_exists();
    memset(first, 0, sizeof(first));

    expected_releases[0] = sizeof(first_expected);
    releases = ovc_host_test_expect_releases(expected_releases, 1);
    error = callbacks->secret_get(callbacks->host_state, &key, &output);
    assert(error == NULL);
    ovc_host_test_assert_expected_releases(releases);
    assert(output.present);
    assert(output.value.bytes.len == sizeof(first_expected));
    assert(memcmp(output.value.bytes.ptr,
                  first_expected,
                  sizeof(first_expected)) == 0);
    ovc_host_test_secret_destroy(&output.value);

    expected_releases[0] = sizeof(first_expected);
    expected_releases[1] = sizeof(second);
    releases = ovc_host_test_expect_releases(expected_releases, 2);
    value.bytes.ptr = second;
    value.bytes.len = sizeof(second);
    error = callbacks->secret_put(callbacks->host_state, &key, &value);
    assert(error == NULL);
    ovc_host_test_assert_expected_releases(releases);

    expected_releases[0] = sizeof(second);
    releases = ovc_host_test_expect_releases(expected_releases, 1);
    error = callbacks->secret_get(callbacks->host_state, &key, &output);
    assert(error == NULL);
    ovc_host_test_assert_expected_releases(releases);
    assert(output.present);
    assert(output.value.bytes.len == sizeof(second));
    assert(memcmp(output.value.bytes.ptr, second, sizeof(second)) == 0);
    ovc_host_test_secret_destroy(&output.value);

    expected_releases[0] = sizeof(second);
    releases = ovc_host_test_expect_releases(expected_releases, 1);
    error = callbacks->secret_delete(callbacks->host_state, &key);
    assert(error == NULL);
    ovc_host_test_assert_expected_releases(releases);
    releases = ovc_host_test_expect_releases(NULL, 0);
    error = callbacks->secret_get(callbacks->host_state, &key, &output);
    assert(error == NULL);
    assert(!output.present);
    ovc_host_test_assert_expected_releases(releases);
    releases = ovc_host_test_expect_releases(NULL, 0);
    assert(callbacks->secret_delete(callbacks->host_state, &key) == NULL);
    ovc_host_test_assert_expected_releases(releases);

    /* Empty secrets still use the ABI's non-null one-byte sentinel. */
    empty_sentinel = 0;
    value.bytes.ptr = &empty_sentinel;
    value.bytes.len = 0;
    expected_releases[0] = 1;
    releases = ovc_host_test_expect_releases(expected_releases, 1);
    assert(callbacks->secret_put(callbacks->host_state, &key, &value) ==
           NULL);
    ovc_host_test_assert_expected_releases(releases);
    releases = ovc_host_test_expect_releases(expected_releases, 1);
    assert(callbacks->secret_get(callbacks->host_state, &key, &output) ==
           NULL);
    ovc_host_test_assert_expected_releases(releases);
    assert(output.present);
    assert(output.value.bytes.ptr != NULL);
    assert(output.value.bytes.len == 0);
    ovc_host_test_secret_destroy(&output.value);
    releases = ovc_host_test_expect_releases(expected_releases, 1);
    assert(callbacks->secret_delete(callbacks->host_state, &key) == NULL);
    ovc_host_test_assert_expected_releases(releases);

    key.connection_id.id = ovc_host_test_str("");
    releases = ovc_host_test_expect_releases(NULL, 0);
    error = callbacks->secret_get(callbacks->host_state, &key, &output);
    assert(error != NULL);
    assert(error->code == OvStoragePlugin_ErrorCode_InvalidArgument);
    ovc_host_test_plugin_error_destroy(error);
    ovc_host_test_assert_expected_releases(releases);
}

static OvStoragePlugin_Error *ovc_host_test_refresh(void *opaque)
{
    ovc_host_test_refresh_state *state;

    state = (ovc_host_test_refresh_state *)opaque;
    ovc_host_sync_success(ovc_mutex_lock(&state->mutex));
    ++state->invocations;
    ovc_host_sync_success(ovc_cond_broadcast(&state->changed));
    while (!state->release) {
        ovc_host_sync_success(
            ovc_cond_wait(&state->changed, &state->mutex));
    }
    ovc_host_sync_success(ovc_mutex_unlock(&state->mutex));
    return NULL;
}

static void ovc_host_test_refresh_caller(void *opaque)
{
    ovc_host_test_refresh_call *call;
    ovc_host_test_refresh_state *state;

    call = (ovc_host_test_refresh_call *)opaque;
    state = call->state;
    ovc_host_sync_success(ovc_mutex_lock(&state->mutex));
    ++state->ready;
    ovc_host_sync_success(ovc_cond_broadcast(&state->changed));
    while (!state->start) {
        ovc_host_sync_success(
            ovc_cond_wait(&state->changed, &state->mutex));
    }
    ++state->calling;
    ovc_host_sync_success(ovc_cond_broadcast(&state->changed));
    ovc_host_sync_success(ovc_mutex_unlock(&state->mutex));

    call->error = state->callbacks->auth_refresh_lock_with_refresh(
        state->callbacks->host_state,
        &state->backend_kind,
        &state->connection_id,
        UINT64_MAX,
        state,
        ovc_host_test_refresh);
}

static OvStoragePlugin_Error *ovc_host_test_error_refresh(void *opaque)
{
    ovc_host_test_error_refresh_state *state;

    state = (ovc_host_test_error_refresh_state *)opaque;
    ++state->invocations;
    return state->expected;
}

static OvStoragePlugin_Error *ovc_host_test_count_refresh(void *opaque)
{
    size_t *count;

    count = (size_t *)opaque;
    ++*count;
    return NULL;
}

static void ovc_host_test_refresh_coalescing(
    const OvStoragePlugin_HostCallbacks *callbacks)
{
    ovc_host_test_refresh_state state;
    ovc_host_test_refresh_call calls[OVC_HOST_TEST_THREAD_COUNT];
    ovc_thread threads[OVC_HOST_TEST_THREAD_COUNT];
    ovc_host_test_error_refresh_state failed;
    OvStoragePlugin_ConnectionId failed_connection;
    OvStoragePlugin_Str other_backend_kind;
    OvStoragePlugin_Error *error;
    size_t other_backend_refresh;
    size_t success_after_failure;
    size_t index;

    memset(&state, 0, sizeof(state));
    memset(calls, 0, sizeof(calls));
    ovc_host_sync_success(ovc_mutex_init(&state.mutex));
    ovc_host_sync_success(ovc_cond_init(&state.changed));
    state.callbacks = callbacks;
    state.backend_kind = ovc_host_test_str("nucleus");
    state.connection_id.id = ovc_host_test_str("connection-refresh");

    for (index = 0; index < OVC_HOST_TEST_THREAD_COUNT; ++index) {
        calls[index].state = &state;
        ovc_host_sync_success(
            ovc_thread_create(&threads[index],
                              ovc_host_test_refresh_caller,
                              &calls[index]));
    }

    ovc_host_sync_success(ovc_mutex_lock(&state.mutex));
    while (state.ready != OVC_HOST_TEST_THREAD_COUNT) {
        ovc_host_sync_success(
            ovc_cond_wait(&state.changed, &state.mutex));
    }
    state.start = 1;
    ovc_host_sync_success(ovc_cond_broadcast(&state.changed));
    while (state.calling != OVC_HOST_TEST_THREAD_COUNT ||
           state.invocations == 0) {
        ovc_host_sync_success(
            ovc_cond_wait(&state.changed, &state.mutex));
    }
    assert(state.invocations == 1);

    /* Backend kind is part of the refresh key, not just connection id. */
    other_backend_kind = ovc_host_test_str("s3");
    other_backend_refresh = 0;
    error = callbacks->auth_refresh_lock_with_refresh(
        callbacks->host_state,
        &other_backend_kind,
        &state.connection_id,
        UINT64_MAX,
        &other_backend_refresh,
        ovc_host_test_count_refresh);
    assert(error == NULL);
    assert(other_backend_refresh == 1);
    state.release = 1;
    ovc_host_sync_success(ovc_cond_broadcast(&state.changed));
    ovc_host_sync_success(ovc_mutex_unlock(&state.mutex));

    for (index = 0; index < OVC_HOST_TEST_THREAD_COUNT; ++index) {
        ovc_host_sync_success(ovc_thread_join(&threads[index]));
        assert(calls[index].error == NULL);
    }
    assert(state.invocations == 1);

    /* A later caller inside the same window also skips. */
    error = callbacks->auth_refresh_lock_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &state.connection_id,
        UINT64_MAX,
        &state,
        ovc_host_test_refresh);
    assert(error == NULL);
    assert(state.invocations == 1);

    /* A zero window is always stale. */
    error = callbacks->auth_refresh_lock_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &state.connection_id,
        0,
        &state,
        ovc_host_test_refresh);
    assert(error == NULL);
    assert(state.invocations == 2);

    /* A plugin error is returned unchanged and does not mark freshness. */
    memset(&failed, 0, sizeof(failed));
    failed.expected = ovc_host_plugin_error(
        OvStoragePlugin_ErrorCode_Transient, "refresh failed");
    failed_connection.id = ovc_host_test_str("connection-refresh-failed");
    error = callbacks->auth_refresh_lock_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &failed_connection,
        UINT64_MAX,
        &failed,
        ovc_host_test_error_refresh);
    assert(error == failed.expected);
    assert(failed.invocations == 1);
    ovc_host_test_plugin_error_destroy(error);

    success_after_failure = 0;
    error = callbacks->auth_refresh_lock_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &failed_connection,
        UINT64_MAX,
        &success_after_failure,
        ovc_host_test_count_refresh);
    assert(error == NULL);
    assert(success_after_failure == 1);

    ovc_host_sync_success(ovc_cond_destroy(&state.changed));
    ovc_host_sync_success(ovc_mutex_destroy(&state.mutex));
}

static void ovc_host_test_bounded_refresh(
    const OvStoragePlugin_HostCallbacks *callbacks)
{
    ovc_host_test_refresh_state state;
    ovc_host_test_refresh_call call;
    ovc_thread thread;
    OvStoragePlugin_Error *error;
    OvStoragePlugin_ConnectionId failed_connection;
    ovc_host_test_error_refresh_state failed;
    size_t invocations;
    uint64_t started;
    uint64_t finished;
    bool acquired;

    memset(&state, 0, sizeof(state));
    memset(&call, 0, sizeof(call));
    ovc_host_sync_success(ovc_mutex_init(&state.mutex));
    ovc_host_sync_success(ovc_cond_init(&state.changed));
    state.callbacks = callbacks;
    state.backend_kind = ovc_host_test_str("nucleus");
    state.connection_id.id = ovc_host_test_str("connection-bounded-refresh");
    state.start = 1;
    call.state = &state;
    ovc_host_sync_success(
        ovc_thread_create(&thread, ovc_host_test_refresh_caller, &call));
    ovc_host_sync_success(ovc_mutex_lock(&state.mutex));
    while (state.invocations == 0) {
        ovc_host_sync_success(
            ovc_cond_wait(&state.changed, &state.mutex));
    }
    ovc_host_sync_success(ovc_mutex_unlock(&state.mutex));

    /* The bounded slot shares the legacy holder's key. It must return while
     * that holder remains inside its grant, without invoking another grant. */
    invocations = 0;
    acquired = true;
    assert(ovc_host_monotonic_now(&started));
    error = callbacks->auth_refresh_lock_try_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &state.connection_id,
        UINT64_MAX,
        20,
        &invocations,
        ovc_host_test_count_refresh,
        &acquired);
    assert(ovc_host_monotonic_now(&finished));
    assert(error == NULL);
    assert(!acquired);
    assert(invocations == 0);
    assert(finished - started >= UINT64_C(20000000));
    assert(finished - started < UINT64_C(5000000000));

    acquired = true;
    assert(ovc_host_monotonic_now(&started));
    error = callbacks->auth_refresh_lock_try_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &state.connection_id,
        0,
        0,
        &invocations,
        ovc_host_test_count_refresh,
        &acquired);
    assert(ovc_host_monotonic_now(&finished));
    assert(error == NULL);
    assert(!acquired);
    assert(invocations == 0);
    assert(finished - started < UINT64_C(5000000000));

    ovc_host_sync_success(ovc_mutex_lock(&state.mutex));
    assert(state.invocations == 1);
    state.release = 1;
    ovc_host_sync_success(ovc_cond_broadcast(&state.changed));
    ovc_host_sync_success(ovc_mutex_unlock(&state.mutex));
    ovc_host_sync_success(ovc_thread_join(&thread));
    assert(call.error == NULL);

    /* Acquisition reports true even when freshness skips the callback. */
    acquired = false;
    error = callbacks->auth_refresh_lock_try_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &state.connection_id,
        UINT64_MAX,
        0,
        &invocations,
        ovc_host_test_count_refresh,
        &acquired);
    assert(error == NULL);
    assert(acquired);
    assert(invocations == 0);

    acquired = false;
    error = callbacks->auth_refresh_lock_try_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &state.connection_id,
        0,
        0,
        &invocations,
        ovc_host_test_count_refresh,
        &acquired);
    assert(error == NULL);
    assert(acquired);
    assert(invocations == 1);

    /* Callback errors leave the key stale. */
    memset(&failed, 0, sizeof(failed));
    failed.expected = ovc_host_plugin_error(
        OvStoragePlugin_ErrorCode_Transient, "bounded refresh failed");
    failed_connection.id = ovc_host_test_str("connection-bounded-failed");
    acquired = false;
    error = callbacks->auth_refresh_lock_try_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &failed_connection,
        UINT64_MAX,
        UINT64_MAX,
        &failed,
        ovc_host_test_error_refresh,
        &acquired);
    assert(error == failed.expected);
    assert(failed.invocations == 1);
    ovc_host_test_plugin_error_destroy(error);
    error = callbacks->auth_refresh_lock_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &failed_connection,
        UINT64_MAX,
        &invocations,
        ovc_host_test_count_refresh);
    assert(error == NULL);
    assert(invocations == 2);

    acquired = true;
    error = callbacks->auth_refresh_lock_try_with_refresh(
        callbacks->host_state,
        NULL,
        &state.connection_id,
        0,
        0,
        &invocations,
        ovc_host_test_count_refresh,
        &acquired);
    assert(error != NULL);
    assert(error->code == OvStoragePlugin_ErrorCode_InvalidArgument);
    assert(!acquired);
    assert(invocations == 2);
    ovc_host_test_plugin_error_destroy(error);
    error = callbacks->auth_refresh_lock_try_with_refresh(
        callbacks->host_state,
        &state.backend_kind,
        &state.connection_id,
        0,
        0,
        &invocations,
        ovc_host_test_count_refresh,
        NULL);
    assert(error != NULL);
    assert(error->code == OvStoragePlugin_ErrorCode_InvalidArgument);
    assert(invocations == 2);
    ovc_host_test_plugin_error_destroy(error);

    ovc_host_sync_success(ovc_cond_destroy(&state.changed));
    ovc_host_sync_success(ovc_mutex_destroy(&state.mutex));
}

static void ovc_host_test_teardown_zeroes(
    const OvStoragePlugin_HostCallbacks *callbacks)
{
    static uint8_t secret[] = {1, 2, 3, 4, 5};
    OvStoragePlugin_SecretKey key;
    OvStoragePlugin_SecretBytes value;
    OvStoragePlugin_Optional_SecretBytes output;
    OvStoragePlugin_Error *error;
    ovstorage_error_t public_error;
    size_t expected_releases[1];
    size_t releases;

    key.backend_kind = ovc_host_test_str("s3");
    key.connection_id.id = ovc_host_test_str("connection-at-exit");
    key.field = ovc_host_test_str("secret");
    value.bytes.ptr = secret;
    value.bytes.len = sizeof(secret);
    expected_releases[0] = sizeof(secret);
    releases = ovc_host_test_expect_releases(expected_releases, 1);
    assert(callbacks->secret_put(callbacks->host_state, &key, &value) ==
           NULL);
    ovc_host_test_assert_expected_releases(releases);
    ovc_host_test_assert_store_exists();

    releases = ovc_host_test_expect_releases(NULL, 0);
    ovc_host_process_cleanup();
    ovc_host_test_assert_expected_releases(releases);
    ovc_host_test_assert_store_exists();

    memset(&public_error, 0, sizeof(public_error));
    assert(ovc_auth_substrate_auto_init(&public_error) ==
           OVSTORAGE_STATUS_INTERNAL);
    assert(public_error.code == OVSTORAGE_STATUS_INTERNAL);
    assert(public_error.message != NULL);
    free(public_error.message);
    assert(ovc_host_callbacks_get() == NULL);

    error = callbacks->secret_get(callbacks->host_state, &key, &output);
    assert(error != NULL);
    assert(error->code == OvStoragePlugin_ErrorCode_Internal);
    ovc_host_test_plugin_error_destroy(error);
}

/* The no-home fallback lands where the Rust hosts' resolver lands:
 * `<temp>/ovstorage-<uid>/auth` on POSIX and `<temp>/ovstorage/auth` on
 * Windows. `temp_fallback().join("auth")` in `auth/state_root.rs` is the other
 * half of this contract; a C embedder and a CLI started without a home must
 * still address one directory. Runs before anything pins the substrate, and
 * restores every variable it clears. */
static void ovc_host_test_default_auth_dir_fallback(void)
{
    static const char *const names[] = {
        "OVSTORAGE_AUTH_DIR",
        "HOME",
        "XDG_DATA_HOME",
        "LOCALAPPDATA",
    };
    char *saved[sizeof(names) / sizeof(names[0])];
    char *temp_root;
    char *scoped;
    char *expected;
    char *resolved;
    const char *message;
    char child[64];
    size_t index;

    for (index = 0; index < sizeof(names) / sizeof(names[0]); ++index) {
        errno = 0;
        saved[index] = ovc_env_dup(names[index]);
        assert(saved[index] != NULL || errno == 0);
        ovc_host_test_set_env(names[index], NULL);
    }

    temp_root = ovc_temp_root_dup();
    assert(temp_root != NULL);
#if defined(_WIN32)
    assert(snprintf(child, sizeof(child), "ovstorage") > 0);
#else
    assert(snprintf(child,
                    sizeof(child),
                    "ovstorage-%lu",
                    (unsigned long)getuid()) > 0);
#endif
    scoped = ovc_path_join(temp_root, child);
    assert(scoped != NULL);
    expected = ovc_path_join(scoped, "auth");
    assert(expected != NULL);

    resolved = NULL;
    message = NULL;
    assert(ovc_host_default_auth_dir(&resolved, &message) ==
           OVSTORAGE_STATUS_OK);
    assert(resolved != NULL);
    assert(strcmp(resolved, expected) == 0);

    free(resolved);
    free(expected);
    free(scoped);
    free(temp_root);
    for (index = 0; index < sizeof(names) / sizeof(names[0]); ++index) {
        ovc_host_test_set_env(names[index], saved[index]);
        free(saved[index]);
    }
}

int main(void)
{
    const OvStoragePlugin_HostCallbacks *callbacks;
    uint64_t metric_handles[4];

    ovc_host_test_default_auth_dir_fallback();
    ovc_host_test_cred_error_mapping();
    ovc_cred_test_set_release_observer(
        ovc_host_test_observe_secret_release);
    callbacks = ovc_host_test_init();
    ovc_host_test_metrics_registry(callbacks);
    ovc_host_test_metrics_binding(callbacks, metric_handles);
    ovc_host_test_metrics_concurrent(callbacks, metric_handles);
    ovc_host_test_metrics_acquisition_drain(callbacks, metric_handles[0]);
    ovc_host_test_secret_round_trip(callbacks);
    ovc_host_test_refresh_coalescing(callbacks);
    ovc_host_test_bounded_refresh(callbacks);
    ovc_host_test_teardown_zeroes(callbacks);
    ovc_cred_test_set_release_observer(NULL);
    ovc_host_test_remove_store();
    assert(!ovc_host_test_auth_dir_exists());
    return 0;
}

#endif /* OVC_HOST_CALLBACKS_TEST_MAIN */
