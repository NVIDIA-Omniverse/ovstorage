/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "../../../../ovstorage-c-source/src/internal.h"
#include "ovstorage_defaults.h"

#include <assert.h>
#include <string.h>

#if defined(NDEBUG)
#error "the C cache cancellation contract requires assertions"
#endif

typedef struct CacheCancelResult {
    ovc_completion_latch completed;
    OvStorage_Status expected;
    size_t callbacks;
} CacheCancelResult;

typedef struct CacheCancelLayer {
    size_t calls;
    /* When set, the slot cancels this token while the sweep runs. */
    OvStorage_CancelToken *cancel_during;
} CacheCancelLayer;

typedef struct CacheCancelGate {
    ovc_mutex mutex;
    ovc_cond changed;
    uint32_t entered;
    uint32_t exited;
    bool release;
} CacheCancelGate;

static OvStoragePlugin_Error *cache_cancel_invalidate(
    void *state,
    const OvStoragePlugin_Str *prefix)
{
    CacheCancelLayer *layer = (CacheCancelLayer *)state;
    const char address[] = "test://cached/subtree";

    assert(prefix->len == sizeof(address) - 1);
    assert(memcmp(prefix->ptr, address, sizeof(address) - 1) == 0);
    ++layer->calls;
    if (layer->cancel_during != NULL) {
        ovstorage_cancel_token_cancel(layer->cancel_during);
    }
    return NULL;
}

static void cache_cancel_complete(OvStorage_Status status,
                                   const OvStorage_Error *error,
                                   void *user_data)
{
    CacheCancelResult *result = (CacheCancelResult *)user_data;

    assert(status == result->expected);
    if (status == OvStorage_Status_Cancelled) {
        assert(error != NULL);
        assert(error->code == OvStorage_Status_Cancelled);
    } else {
        assert(error == NULL);
    }
    ++result->callbacks;
    assert(ovc_completion_latch_complete(&result->completed) == 0);
}

static void cache_cancel_block_worker(void *argument)
{
    CacheCancelGate *gate = (CacheCancelGate *)argument;

    assert(ovc_mutex_lock(&gate->mutex) == 0);
    ++gate->entered;
    assert(ovc_cond_broadcast(&gate->changed) == 0);
    while (!gate->release) {
        assert(ovc_cond_timedwait_ns(&gate->changed, &gate->mutex,
                                    UINT64_C(10000000000)) == 0);
    }
    ++gate->exited;
    assert(ovc_cond_broadcast(&gate->changed) == 0);
    assert(ovc_mutex_unlock(&gate->mutex) == 0);
}

int ovstorage_c_source_cache_invalidation_cancellation(void)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle layer;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_Error error = {0};
    CacheCancelLayer state = {0};
    unsigned int scenario;

    vtable.invalidate_cached_metadata_subtree = cache_cancel_invalidate;
    layer.state = &state;
    layer.vtable = &vtable;
    assert(ovstorage_import_handle(layer, &handle, &error) ==
           OvStorage_Status_Ok);
    assert(handle != NULL);

    /* Exercise pre-cancelled, queued cancellation, live token, NULL token,
     * and a cancel that lands while the sweep runs. */
    for (scenario = 0; scenario < 5; ++scenario) {
        CacheCancelResult result = {0};
        CacheCancelGate gate = {0};
        OvStorage_CancelToken *cancel = NULL;
        uint32_t workers = ovc_runtime_worker_count();
        uint32_t index;
        size_t before = state.calls;

        assert(workers > 0);
        result.expected = scenario < 2 || scenario == 4
                              ? OvStorage_Status_Cancelled
                              : OvStorage_Status_Ok;
        assert(ovc_completion_latch_init(&result.completed) == 0);
        if (scenario != 3) {
            cancel = ovstorage_cancel_token_create();
            assert(cancel != NULL);
        }
        if (scenario == 0) {
            ovstorage_cancel_token_cancel(cancel);
        }
        if (scenario == 4) {
            state.cancel_during = cancel;
        }
        if (scenario == 1) {
            assert(ovc_mutex_init(&gate.mutex) == 0);
            assert(ovc_cond_init(&gate.changed) == 0);
            for (index = 0; index < workers; ++index) {
                assert(ovc_runtime_submit(cache_cancel_block_worker, &gate) == 0);
            }
            assert(ovc_mutex_lock(&gate.mutex) == 0);
            while (gate.entered != workers) {
                assert(ovc_cond_timedwait_ns(&gate.changed, &gate.mutex,
                                            UINT64_C(10000000000)) == 0);
            }
            assert(ovc_mutex_unlock(&gate.mutex) == 0);
        }

        ovstorage_invalidate_cached_metadata_subtree(handle,
                                            "test://cached/subtree",
                                            cancel,
                                            cache_cancel_complete,
                                            &result);
        if (scenario == 1) {
            ovstorage_cancel_token_cancel(cancel);
        }
        /* Queued work owns its token even after the caller releases theirs;
         * the mid-sweep slot still cancels through the caller's pointer. */
        if (scenario != 4) {
            ovstorage_cancel_token_destroy(cancel);
        }

        if (scenario == 1) {
            assert(ovc_mutex_lock(&gate.mutex) == 0);
            gate.release = true;
            assert(ovc_cond_broadcast(&gate.changed) == 0);
            while (gate.exited != workers) {
                assert(ovc_cond_timedwait_ns(&gate.changed, &gate.mutex,
                                            UINT64_C(10000000000)) == 0);
            }
            assert(ovc_mutex_unlock(&gate.mutex) == 0);
            assert(ovc_cond_destroy(&gate.changed) == 0);
            assert(ovc_mutex_destroy(&gate.mutex) == 0);
        }
        assert(ovc_completion_latch_wait(&result.completed) == 0);
        assert(result.callbacks == 1);
        /* A mid-sweep cancel reports Cancelled for a sweep that did run. */
        assert(state.calls == before + (scenario < 2 ? 0 : 1));
        if (scenario == 4) {
            state.cancel_during = NULL;
            ovstorage_cancel_token_destroy(cancel);
        }
        assert(ovc_completion_latch_destroy(&result.completed) == 0);
    }

    /* A NULL `on_complete` is fire-and-forget: the sweep still runs, and no
     * callback fires. Handle destruction drains in-flight work, so the count
     * is settled by the time it returns. */
    {
        size_t before = state.calls;

        ovstorage_invalidate_cached_metadata_subtree(handle,
                                            "test://cached/subtree",
                                            NULL,
                                            NULL,
                                            NULL);
        ovstorage_layer_handle_destroy(handle);
        assert(state.calls == before + 1);
    }

    ovstorage_error_clear(&error);
    return 0;
}
