/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* A route check on a root with associated services makes the C host list the
 * root's connections to stamp each service with its publisher's realm. This
 * drives that path through the core Router over a mini-v2 child that publishes
 * a service, with the root's synchronous lookup answering ready and with it
 * declining. A ready reply that carries services still finishes on the async
 * path, since stamping needs the listing, so the two shapes enter that path
 * from different host branches. The test counts update-stream bridge threads
 * through the plugin metrics sink. A route check must stamp the right realm
 * and start none; a connection watch, the positive control, must. */

/* internal.h must precede every libc header in this translation unit. */
#include "../../../../ovstorage-c-source/src/internal.h"

#include "ovstorage.h"
#include "ovstorage_plugin.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BRIDGE_COUNTER "ovstorage_plugin_bridge_threads_started_total"
#define CONNECTION_BRIDGE "ovs-v2-conn-update"
#define SERVICE_REALM "discovery:https://mini.example/"
#define ROUTE_CHECKS 100
/* How long any one wait may take before the contract fails with its reason
 * instead of hanging the suite. */
#define WAIT_BUDGET_NS (UINT64_C(30) * UINT64_C(1000000000))

typedef struct Fixture {
    ovc_mutex mutex;
    ovc_cond changed;
    /* The metrics sink's instrument id for the bridge counter, once seen. */
    int counter_known;
    uint64_t counter_instrument;
    /* Connection-update bridge threads started, as reported by the sink. */
    double connection_bridges;
    /* One route check's outcome. */
    int done;
    OvStorage_Status status;
    int realm_ok;
    char message[512];
    /* The watch control. */
    int watch_snapshot;
    int watch_done;
    /* A callback outlived its wait, so it may still run against this fixture:
     * teardown leaks the fixture rather than freeing what the callback holds. */
    int abandoned;
    OvStorage_Plugin *core;
    OvStorage_Plugin *mini;
    OvStorage_Registry *registry;
    OvStorage_StackConfig *config;
    OvStorage_LayerHandle *root;
    OvStorage_Error error;
} Fixture;

static int str_equals(OvStoragePlugin_Str value, const char *expected)
{
    size_t len = strlen(expected);
    return value.len == len && (len == 0 || memcmp(value.ptr, expected, len) == 0);
}

static bool on_register(void *state, uint64_t instrument,
                        const OvStoragePlugin_InstrumentDescriptorV1 *descriptor)
{
    Fixture *f = (Fixture *)state;
    if (str_equals(descriptor->name, BRIDGE_COUNTER)) {
        (void)ovc_mutex_lock(&f->mutex);
        f->counter_known = 1;
        f->counter_instrument = instrument;
        (void)ovc_mutex_unlock(&f->mutex);
    }
    return true;
}

static void on_add(void *state, uint64_t instrument, double value,
                   const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count,
                   const void *trace_context)
{
    Fixture *f = (Fixture *)state;
    size_t i;
    (void)trace_context;
    (void)ovc_mutex_lock(&f->mutex);
    if (f->counter_known && instrument == f->counter_instrument) {
        for (i = 0; i < label_count; ++i) {
            if (str_equals(labels[i].key, "thread") &&
                str_equals(labels[i].value, CONNECTION_BRIDGE)) {
                f->connection_bridges += value;
            }
        }
    }
    (void)ovc_cond_broadcast(&f->changed);
    (void)ovc_mutex_unlock(&f->mutex);
}

static double connection_bridges(Fixture *f)
{
    double count;
    (void)ovc_mutex_lock(&f->mutex);
    count = f->connection_bridges;
    (void)ovc_mutex_unlock(&f->mutex);
    return count;
}

static uint64_t deadline_from_now(void)
{
    return ovc_monotonic_ns() + WAIT_BUDGET_NS;
}

/* One bounded wait on `f->changed`, with `f->mutex` held. Returns 0 once
 * `deadline` has passed, so callers re-check their predicate and give up. */
static int wait_before(Fixture *f, uint64_t deadline)
{
    uint64_t now = ovc_monotonic_ns();
    int rc;
    if (now >= deadline) return 0;
    rc = ovc_cond_timedwait_ns(&f->changed, &f->mutex, deadline - now);
    return rc == 0 || rc == ETIMEDOUT;
}

static void on_root_info(OvStorage_Status status, OvStorage_RootInfo *info,
                         const OvStorage_Error *error, void *user_data)
{
    Fixture *f = (Fixture *)user_data;
    (void)ovc_mutex_lock(&f->mutex);
    f->status = status;
    f->realm_ok = info != NULL && info->services_len == 1 &&
        info->services[0].auth_realm != NULL &&
        strcmp(info->services[0].auth_realm, SERVICE_REALM) == 0;
    if (error != NULL && error->message != NULL) {
        (void)snprintf(f->message, sizeof(f->message), "%s", error->message);
    }
    ovstorage_root_info_destroy(info);
    f->done = 1;
    (void)ovc_cond_broadcast(&f->changed);
    (void)ovc_mutex_unlock(&f->mutex);
}

static int route_check(Fixture *f)
{
    uint64_t deadline;
    int ok;
    (void)ovc_mutex_lock(&f->mutex);
    f->done = 0;
    f->realm_ok = 0;
    f->message[0] = '\0';
    (void)ovc_mutex_unlock(&f->mutex);
    deadline = deadline_from_now();
    ovstorage_root_info_for(f->root, "mini://svc/object.usd", NULL, on_root_info, f);
    (void)ovc_mutex_lock(&f->mutex);
    while (!f->done && wait_before(f, deadline)) {
    }
    if (!f->done) {
        fprintf(stderr, "route check: no reply within the wait budget\n");
        f->abandoned = 1;
        (void)ovc_mutex_unlock(&f->mutex);
        return 0;
    }
    ok = f->status == OvStorage_Status_Ok && f->realm_ok;
    if (!ok) {
        fprintf(stderr, "route check status=%d realm_ok=%d: %s\n",
                (int)f->status, f->realm_ok, f->message);
    }
    (void)ovc_mutex_unlock(&f->mutex);
    return ok;
}

static void on_watch(const OvStorage_ConnectionChangeEvent *event,
                     const OvStorage_Error *error, bool done, void *user_data)
{
    Fixture *f = (Fixture *)user_data;
    (void)error;
    if (event != NULL) {
        ovstorage_connection_list_destroy(event->snapshot);
        ovstorage_connection_destroy(event->connection);
    }
    (void)ovc_mutex_lock(&f->mutex);
    if (event != NULL && event->kind == OvStorage_ConnectionChangeKind_Snapshot) {
        f->watch_snapshot = 1;
    }
    if (done) f->watch_done = 1;
    (void)ovc_cond_broadcast(&f->changed);
    (void)ovc_mutex_unlock(&f->mutex);
}

/* Following the Router's update stream drains its child's, which starts the
 * child's bridge thread: the counter moves when it should. */
static int watch_starts_a_bridge(Fixture *f, double before)
{
    OvStorage_CancelToken *cancel = ovstorage_cancel_token_create();
    uint64_t deadline;
    int started;
    if (cancel == NULL) return 0;
    (void)ovc_mutex_lock(&f->mutex);
    f->watch_snapshot = 0;
    f->watch_done = 0;
    (void)ovc_mutex_unlock(&f->mutex);
    deadline = deadline_from_now();
    ovstorage_watch_connections(f->root, cancel, on_watch, f);
    (void)ovc_mutex_lock(&f->mutex);
    while (!f->watch_done && (!f->watch_snapshot || f->connection_bridges <= before) &&
           wait_before(f, deadline)) {
    }
    started = f->watch_snapshot && f->connection_bridges > before;
    if (!started) {
        fprintf(stderr, "watch: snapshot=%d done=%d, %.0f bridge threads started\n",
                f->watch_snapshot, f->watch_done, f->connection_bridges - before);
    }
    (void)ovc_mutex_unlock(&f->mutex);
    ovstorage_cancel_token_cancel(cancel);
    deadline = deadline_from_now();
    (void)ovc_mutex_lock(&f->mutex);
    while (!f->watch_done && wait_before(f, deadline)) {
    }
    if (!f->watch_done) {
        fprintf(stderr, "watch: no terminal callback within the wait budget after cancel\n");
        f->abandoned = 1;
        (void)ovc_mutex_unlock(&f->mutex);
        return 0;
    }
    (void)ovc_mutex_unlock(&f->mutex);
    ovstorage_cancel_token_destroy(cancel);
    return started;
}

static int build(Fixture *f, int sync_root_info)
{
    char toml[2048];
    ovstorage_layer_handle_destroy(f->root);
    f->root = NULL;
    ovstorage_stack_config_destroy(f->config);
    f->config = NULL;
    (void)snprintf(toml, sizeof(toml),
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"svc\"]\n"
        "[ovstorage.layers.svc]\nkind = \"mini-v2\"\nroot = \"mini://seed/\"\n"
        "sync_root_info = %s\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"svc\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://svc/\"\n"
        "realm = \"" SERVICE_REALM "\"\nservice_kind = \"probe\"\n",
        sync_root_info ? "true" : "false");
    return ovstorage_stack_config_from_toml_str(toml, &f->config, &f->error) ==
               OvStorage_Status_Ok &&
           ovstorage_stack_build_from_config(f->config, f->registry, NULL, &f->root,
                                             &f->error) == OvStorage_Status_Ok &&
           f->root != NULL;
}

/* Which host branch a route check takes is decided by the root's synchronous
 * slot: a ready reply, or a decline to the deferred path. Ask that slot
 * directly through an exported handle, so a shape that silently takes the
 * other branch fails here instead of passing as the shape it claims. */
enum { SYNC_DECLINED, SYNC_READY, SYNC_BAD };

static int sync_slot_probe(Fixture *f)
{
    static const char address[] = "mini://svc/object.usd";
    OvStoragePlugin_LayerHandle exported;
    OvStoragePlugin_RootInfoForRequest request;
    OvStoragePlugin_RootInfo *info = NULL;
    OvStoragePlugin_Error *error = NULL;
    int outcome;

    memset(&exported, 0, sizeof(exported));
    if (ovstorage_export_handle(f->root, &exported, &f->error) != OvStorage_Status_Ok) {
        return SYNC_BAD;
    }
    if (exported.vtable->root_info_for_cached == NULL) {
        fprintf(stderr, "sync slot: the exported root has no root_info_for_cached\n");
        exported.vtable->drop(exported.state);
        return SYNC_BAD;
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.url.ptr = (char *)address;
    request.url.len = sizeof(address) - 1;
    if (!exported.vtable->root_info_for_cached(exported.state, &request, &info, &error)) {
        outcome = SYNC_DECLINED;
    } else if (error == NULL && info != NULL && info->services.len == 1) {
        outcome = SYNC_READY;
    } else {
        fprintf(stderr, "sync slot: a ready reply with error=%d services=%zu\n",
                error != NULL, info != NULL ? info->services.len : (size_t)0);
        outcome = SYNC_BAD;
    }
    if (info != NULL) {
        ovstorage_plugin_root_info_free(info);
        ovc_abi_free(info);
    }
    ovstorage_plugin_error_free(error);
    exported.vtable->drop(exported.state);
    return outcome;
}

/* The deferred shape always declines. The immediate shape may also decline
 * while a lock its slot must not wait on is briefly held (the Router's root
 * watcher rebuilding after the connection was added), so a decline is retried
 * within the wait budget; an error or a malformed ready reply fails at once. */
static int sync_slot_is(Fixture *f, int expect_ready)
{
    uint64_t deadline = deadline_from_now();
    int outcome = sync_slot_probe(f);
    if (!expect_ready) {
        if (outcome != SYNC_DECLINED) fprintf(stderr, "sync slot: expected a decline\n");
        return outcome == SYNC_DECLINED;
    }
    while (outcome == SYNC_DECLINED && ovc_monotonic_ns() < deadline) {
        (void)ovc_mutex_lock(&f->mutex);
        (void)ovc_cond_timedwait_ns(&f->changed, &f->mutex, UINT64_C(1000000));
        (void)ovc_mutex_unlock(&f->mutex);
        outcome = sync_slot_probe(f);
    }
    if (outcome == SYNC_DECLINED) {
        fprintf(stderr, "sync slot: still declining after the wait budget\n");
    }
    return outcome == SYNC_READY;
}

#define REQUIRE(condition, code, reason) do { \
    if (!(condition)) { \
        result = (code); \
        fprintf(stderr, "router route-check threads C contract (%d): %s\n", \
                result, (reason)); \
        goto cleanup; \
    } \
} while (0)

int ovstorage_c_source_router_route_check_threads_contract(const char *core_plugin,
                                                          const char *mini_plugin)
{
    OvStorage_PluginMetricsSink sink = {sizeof(sink), on_register, on_add, NULL, NULL};
    OvStorage_PluginMetricsOptions options;
    Fixture *f = (Fixture *)calloc(1, sizeof(*f));
    int sink_installed = 0;
    int result = 0;
    int shape;
    int i;

    if (f == NULL) return 1;
    if (ovc_mutex_init(&f->mutex) != 0) {
        free(f);
        return 1;
    }
    if (ovc_cond_init(&f->changed) != 0) {
        (void)ovc_mutex_destroy(&f->mutex);
        free(f);
        return 1;
    }
    options.sink = &sink;
    options.sink_state = f;
    REQUIRE(ovstorage_set_plugin_metrics_options(&options, &f->error) == OvStorage_Status_Ok,
            2, "install the plugin metrics sink");
    sink_installed = 1;
    f->registry = ovstorage_registry_create();
    REQUIRE(f->registry != NULL &&
                ovstorage_load_plugin(core_plugin, false, &f->core, &f->error) ==
                    OvStorage_Status_Ok &&
                ovstorage_registry_add_plugin(f->registry, f->core, &f->error) ==
                    OvStorage_Status_Ok &&
                ovstorage_load_plugin(mini_plugin, true, &f->mini, &f->error) ==
                    OvStorage_Status_Ok &&
                ovstorage_registry_add_plugin(f->registry, f->mini, &f->error) ==
                    OvStorage_Status_Ok,
            3, "load the core and mini-v2 plugins");

    for (shape = 0; shape < 2; ++shape) {
        double before;
        int code = 10 * (shape + 1);
        REQUIRE(build(f, shape), code, shape ? "build the immediate-reply stack"
                                              : "build the deferred-reply stack");
        REQUIRE(sync_slot_is(f, shape), code + 4,
                shape ? "the root's synchronous slot answers ready"
                      : "the root's synchronous slot declines");
        before = connection_bridges(f);
        for (i = 0; i < ROUTE_CHECKS; ++i) {
            REQUIRE(route_check(f), code + 1,
                    "a route check answers with the publisher's realm");
        }
        if (connection_bridges(f) != before) {
            fprintf(stderr, "%s: %.0f connection-update bridge threads started over %d route checks\n",
                    shape ? "immediate" : "deferred", connection_bridges(f) - before,
                    ROUTE_CHECKS);
        }
        REQUIRE(connection_bridges(f) == before, code + 2,
                "route checks start no connection-update bridge thread");
        REQUIRE(watch_starts_a_bridge(f, before), code + 3,
                "a connection watch starts the child's bridge thread");
    }

cleanup:
    if (result != 0 && f->error.message != NULL) fprintf(stderr, "%s\n", f->error.message);
    if (f->abandoned) {
        /* A callback may still run against `f` and the handles it reaches, and
         * the metrics sink still reports into it: leak them all. */
        return result;
    }
    ovstorage_layer_handle_destroy(f->root);
    ovstorage_stack_config_destroy(f->config);
    ovstorage_registry_destroy(f->registry);
    ovstorage_plugin_destroy(f->mini);
    ovstorage_plugin_destroy(f->core);
    ovstorage_error_clear(&f->error);
    if (sink_installed &&
        ovstorage_set_plugin_metrics_options(NULL, &f->error) != OvStorage_Status_Ok &&
        result == 0) {
        result = 90;
    }
    ovstorage_error_clear(&f->error);
    (void)ovc_cond_destroy(&f->changed);
    (void)ovc_mutex_destroy(&f->mutex);
    free(f);
    return result;
}
