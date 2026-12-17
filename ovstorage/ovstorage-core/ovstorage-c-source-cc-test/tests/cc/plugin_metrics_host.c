/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "../../../../ovstorage-c-source/src/internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include "windows_posix_compat.h"
#else
#include <dlfcn.h>
#include <pthread.h>
#endif

#define OVC_PM_SCENARIO_REACH_SINK 1
#define OVC_PM_SCENARIO_REPLAY_AFTER_LOAD 2
#define OVC_PM_SCENARIO_RESET 3
#define OVC_PM_SCENARIO_REFUSE_HISTOGRAM 4
#define OVC_PM_SCENARIO_REGISTER_CONFLICT 5
#define OVC_PM_SCENARIO_RESET_WAITS 6
#define OVC_PM_SCENARIO_REENTRANT_SETTER 7
#define OVC_PM_SCENARIO_CONCURRENT_ADDS 8

typedef struct {
    uint64_t handle;
    OvStoragePlugin_InstrumentKindV1 kind;
    char name[128];
    size_t name_len;
    char unit[128];
    size_t unit_len;
    char description[128];
    size_t description_len;
    double boundaries[8];
    size_t boundary_count;
    int has_advice;
} Registration;

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    Registration registrations[8];
    size_t registration_count;
    int invalid_descriptor;
    size_t add_count;
    size_t observe_count;
    size_t set_count;
    double add_value_sum;
    double last_observe_value;
    double last_set_value;
    uint64_t last_add_instrument;
    uint64_t last_observe_instrument;
    uint64_t last_set_instrument;
    int add_label_ok;
    int observe_label_ok;
    int add_trace_null;
    int observe_trace_null;
    int refuse_histogram;
    int park_in_add;
    int setter_inside_add;
    int parked;
    int release;
    int setter_started;
    int setter_returned;
    int release_seen_at_return;
    OvStorage_Status setter_status;
    OvStorage_Status inner_setter_status[2];
    size_t max_in_flight;
    size_t in_flight;
} Capture;

typedef OvStoragePlugin_Error *(*EmitFn)(void);
typedef OvStoragePlugin_Error *(*AddFn)(double value);
typedef OvStoragePlugin_Error *(*RegisterConflictFn)(void);
typedef void (*HandlesFn)(uint64_t *counter, uint64_t *histogram);

typedef struct {
    OvStorage_Plugin *plugin;
    OvStorage_Error error;
    void *image;
    EmitFn emit;
    AddFn add;
    RegisterConflictFn register_conflict;
    HandlesFn handles;
} Fixture;

static void broadcast(pthread_cond_t *cond)
{
#if defined(_WIN32)
    WakeAllConditionVariable(cond);
#else
    (void)pthread_cond_broadcast(cond);
#endif
}

static int copy_string(char dest[128], size_t *len, OvStoragePlugin_Str source)
{
    *len = source.len;
    if (source.len >= 128 || (source.len != 0 && source.ptr == NULL)) return 0;
    if (source.len != 0) memcpy(dest, source.ptr, source.len);
    dest[source.len] = '\0';
    return 1;
}

static bool capture_register(void *state, uint64_t instrument,
                             const OvStoragePlugin_InstrumentDescriptorV1 *d)
{
    Capture *c = state;
    Registration *r;
    bool accepted;

    (void)pthread_mutex_lock(&c->mutex);
    accepted = !(c->refuse_histogram && d != NULL &&
                 d->kind == OvStoragePlugin_InstrumentKindV1_Histogram);
    if (d == NULL || d->struct_size < sizeof(*d) || c->registration_count >= 8) {
        c->invalid_descriptor = 1;
        ++c->registration_count;
        (void)pthread_mutex_unlock(&c->mutex);
        return false;
    }
    r = &c->registrations[c->registration_count++];
    r->handle = instrument;
    r->kind = d->kind;
    if (!copy_string(r->name, &r->name_len, d->name) ||
        !copy_string(r->unit, &r->unit_len, d->unit) ||
        !copy_string(r->description, &r->description_len, d->description)) {
        c->invalid_descriptor = 1;
    }
    r->has_advice = d->histogram_advice != NULL;
    if (r->has_advice) {
        const OvStoragePlugin_HistogramAdviceV1 *advice = d->histogram_advice;
        if (advice->struct_size < sizeof(*advice)) {
            c->invalid_descriptor = 1;
        } else {
            r->boundary_count = advice->count;
            if (advice->count > 8 || (advice->count != 0 && advice->boundaries == NULL)) {
                c->invalid_descriptor = 1;
            } else if (advice->count != 0) {
                memcpy(r->boundaries, advice->boundaries, advice->count * sizeof(double));
            }
        }
    }
    (void)pthread_mutex_unlock(&c->mutex);
    return accepted;
}

static int labels_ok(const OvStoragePlugin_MetricLabelV1 *labels, size_t count)
{
    return count == 1 && labels != NULL &&
           labels[0].key.len == 7 && labels[0].key.ptr != NULL &&
           memcmp(labels[0].key.ptr, "outcome", 7) == 0 &&
           labels[0].value.len == 2 && labels[0].value.ptr != NULL &&
           memcmp(labels[0].value.ptr, "ok", 2) == 0;
}

static void capture_add(void *state, uint64_t instrument, double value,
                        const OvStoragePlugin_MetricLabelV1 *labels,
                        size_t label_count, const void *trace_context)
{
    Capture *c = state;
    int setter_inside_add;
    OvStorage_Status inner_status[2] = {OvStorage_Status_Ok, OvStorage_Status_Ok};
    (void)pthread_mutex_lock(&c->mutex);
    ++c->in_flight;
    if (c->in_flight > c->max_in_flight) c->max_in_flight = c->in_flight;
    if (c->park_in_add) {
        c->parked = 1;
        broadcast(&c->cond);
        while (!c->release) (void)pthread_cond_wait(&c->cond, &c->mutex);
    }
    setter_inside_add = c->setter_inside_add;
    (void)pthread_mutex_unlock(&c->mutex);
    if (setter_inside_add) {
        OvStorage_Error error = {0};
        OvStorage_PluginMetricsSink sink = {
            sizeof(sink), capture_register, capture_add, NULL, NULL
        };
        OvStorage_PluginMetricsOptions options = {&sink, c};
        inner_status[0] = ovstorage_set_plugin_metrics_options(NULL, &error);
        ovstorage_error_clear(&error);
        inner_status[1] = ovstorage_set_plugin_metrics_options(&options, &error);
        ovstorage_error_clear(&error);
    }
    (void)pthread_mutex_lock(&c->mutex);
    if (setter_inside_add) {
        c->inner_setter_status[0] = inner_status[0];
        c->inner_setter_status[1] = inner_status[1];
    }
    ++c->add_count;
    c->add_value_sum += value;
    c->last_add_instrument = instrument;
    c->add_label_ok = labels_ok(labels, label_count);
    c->add_trace_null = trace_context == NULL;
    --c->in_flight;
    (void)pthread_mutex_unlock(&c->mutex);
}

static void capture_observe(void *state, uint64_t instrument, double value,
                            const OvStoragePlugin_MetricLabelV1 *labels,
                            size_t label_count, const void *trace_context)
{
    Capture *c = state;
    (void)pthread_mutex_lock(&c->mutex);
    ++c->observe_count;
    c->last_observe_value = value;
    c->last_observe_instrument = instrument;
    c->observe_label_ok = labels_ok(labels, label_count);
    c->observe_trace_null = trace_context == NULL;
    (void)pthread_mutex_unlock(&c->mutex);
}

static void capture_set(void *state, uint64_t instrument, double value,
                        const OvStoragePlugin_MetricLabelV1 *labels, size_t label_count)
{
    Capture *c = state;
    (void)labels;
    (void)label_count;
    (void)pthread_mutex_lock(&c->mutex);
    ++c->set_count;
    c->last_set_instrument = instrument;
    c->last_set_value = value;
    (void)pthread_mutex_unlock(&c->mutex);
}

static OvStorage_Status install_sink(Capture *c)
{
    OvStorage_PluginMetricsSink sink = {
        sizeof(sink), capture_register, capture_add, capture_observe, capture_set
    };
    OvStorage_PluginMetricsOptions options = {&sink, c};
    OvStorage_Error error = {0};
    OvStorage_Status status = ovstorage_set_plugin_metrics_options(&options, &error);
    if (status != OvStorage_Status_Ok) {
        fprintf(stderr, "install metrics sink: %s\n", error.message != NULL ? error.message : "failed");
    }
    ovstorage_error_clear(&error);
    return status;
}

static int fixture_load(Fixture *f, const char *path)
{
    void *symbol;
    if (ovstorage_load_plugin(path, true, &f->plugin, &f->error) != OvStorage_Status_Ok ||
        f->plugin == NULL) {
        fprintf(stderr, "load metrics fixture: %s\n",
                f->error.message != NULL ? f->error.message : "failed");
        return 10;
    }
    f->image = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (f->image == NULL) {
        fprintf(stderr, "open metrics fixture exports: %s\n", dlerror());
        return 11;
    }
#define RESOLVE(field, suffix, code) do { \
    symbol = dlsym(f->image, "ovstorage_test_plugin_metrics_" suffix); \
    if (symbol == NULL || sizeof(f->field) != sizeof(symbol)) { \
        fprintf(stderr, "resolve metrics fixture export: %s\n", suffix); \
        return code; \
    } \
    memcpy(&f->field, &symbol, sizeof(f->field)); \
} while (0)
    RESOLVE(emit, "emit", 12);
    RESOLVE(add, "add", 13);
    RESOLVE(register_conflict, "register_conflict", 14);
    RESOLVE(handles, "handles", 15);
#undef RESOLVE
    return 0;
}

static int fixture_error_ok(OvStoragePlugin_Error *error, const char *operation)
{
    if (error == NULL) return 1;
    fprintf(stderr, "metrics fixture %s returned an error\n", operation);
    ovstorage_plugin_error_free(error);
    return 0;
}

static int string_matches(const char *actual, size_t len, const char *expected)
{
    return len == strlen(expected) && memcmp(actual, expected, len) == 0;
}

/* Call with the capture mutex held. Registration order may differ on replay. */
static int registrations_ok(const Capture *c, uint64_t counter, uint64_t histogram)
{
    const Registration *requests = NULL;
    const Registration *duration = NULL;
    size_t i;
    if (c->invalid_descriptor || c->registration_count != 2 ||
        counter == 0 || histogram == 0 || counter == histogram) return 0;
    for (i = 0; i < c->registration_count; ++i) {
        const Registration *r = &c->registrations[i];
        if (string_matches(r->name, r->name_len, "ovstorage.test.requests")) requests = r;
        if (string_matches(r->name, r->name_len, "ovstorage.test.duration")) duration = r;
    }
    return requests != NULL && duration != NULL &&
           requests->handle == counter && requests->kind == OvStoragePlugin_InstrumentKindV1_Counter &&
           string_matches(requests->unit, requests->unit_len, "{request}") &&
           string_matches(requests->description, requests->description_len, "requests handled by the fixture") &&
           !requests->has_advice && requests->boundary_count == 0 &&
           duration->handle == histogram && duration->kind == OvStoragePlugin_InstrumentKindV1_Histogram &&
           string_matches(duration->unit, duration->unit_len, "s") &&
           string_matches(duration->description, duration->description_len, "fixture request duration") &&
           duration->has_advice && duration->boundary_count == 3 &&
           duration->boundaries[0] == 0.1 && duration->boundaries[1] == 0.5 &&
           duration->boundaries[2] == 1.0;
}

static int delivery_ok(Capture *c, Fixture *f)
{
    uint64_t counter = 0;
    uint64_t histogram = 0;
    int ok;
    f->handles(&counter, &histogram);
    (void)pthread_mutex_lock(&c->mutex);
    ok = registrations_ok(c, counter, histogram) &&
         c->add_count == 1 && c->observe_count == 1 && c->set_count == 0 &&
         c->add_value_sum == 2.0 && c->last_observe_value == 0.25 &&
         c->last_add_instrument == counter && c->last_observe_instrument == histogram &&
         c->add_label_ok && c->observe_label_ok && c->add_trace_null && c->observe_trace_null;
    (void)pthread_mutex_unlock(&c->mutex);
    return ok;
}

static int reach_sink(Capture *c, Fixture *f, const char *path)
{
    int result;
    if (install_sink(c) != OvStorage_Status_Ok) return 101;
    result = fixture_load(f, path);
    if (result != 0) return result;
    if (!fixture_error_ok(f->emit(), "emit")) return 102;
    if (!delivery_ok(c, f)) {
        fprintf(stderr, "metrics delivery: descriptors, handles or measurements differ\n");
        return 103;
    }
    return 0;
}

static int replay_after_load(Capture *c, Fixture *f, const char *path)
{
    uint64_t counter = 0;
    uint64_t histogram = 0;
    int ok;
    int result = fixture_load(f, path);
    if (result != 0) return result;
    if (!fixture_error_ok(f->emit(), "emit without sink")) return 201;
    (void)pthread_mutex_lock(&c->mutex);
    ok = c->registration_count == 0 && c->add_count == 0 &&
         c->observe_count == 0 && c->set_count == 0;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) {
        fprintf(stderr, "metrics reached an uninstalled sink\n");
        return 202;
    }
    f->handles(&counter, &histogram);
    if (install_sink(c) != OvStorage_Status_Ok) return 203;
    (void)pthread_mutex_lock(&c->mutex);
    ok = registrations_ok(c, counter, histogram) && c->add_count == 0 &&
         c->observe_count == 0 && c->set_count == 0;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) {
        fprintf(stderr, "metrics setter did not synchronously replay only the registrations\n");
        return 204;
    }
    if (!fixture_error_ok(f->emit(), "emit after replay")) return 205;
    if (!delivery_ok(c, f)) {
        fprintf(stderr, "metrics emitted after replay did not reach the sink intact\n");
        return 206;
    }
    return 0;
}

static int without_sink(Capture *c, Fixture *f, const char *path)
{
    int ok;
    int result = fixture_load(f, path);
    if (result != 0) return result;
    if (!fixture_error_ok(f->emit(), "emit without sink")) return 301;
    (void)pthread_mutex_lock(&c->mutex);
    ok = c->registration_count == 0 && c->add_count == 0 &&
         c->observe_count == 0 && c->set_count == 0;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) {
        fprintf(stderr, "metrics reached an uninstalled probe capture\n");
        return 302;
    }
    if (install_sink(c) != OvStorage_Status_Ok) return 303;
    if (!fixture_error_ok(f->emit(), "emit with sink")) return 304;
    if (!delivery_ok(c, f)) return 305;
    if (ovstorage_set_plugin_metrics_options(NULL, &f->error) != OvStorage_Status_Ok) return 306;
    if (!fixture_error_ok(f->emit(), "emit after reset")) return 307;
    if (!delivery_ok(c, f)) {
        fprintf(stderr, "metrics changed the capture after sink reset\n");
        return 308;
    }
    return 0;
}

static int refuse_histogram(Capture *c, Fixture *f, const char *path)
{
    Capture accepting;
    uint64_t counter = 0;
    uint64_t histogram = 0;
    int ok;
    int result;
    c->refuse_histogram = 1;
    if (install_sink(c) != OvStorage_Status_Ok) return 401;
    result = fixture_load(f, path);
    if (result != 0) return result;
    if (!fixture_error_ok(f->emit(), "emit with refusing sink")) return 402;
    f->handles(&counter, &histogram);
    (void)pthread_mutex_lock(&c->mutex);
    ok = registrations_ok(c, counter, histogram) &&
         c->add_count == 1 && c->observe_count == 0 && c->set_count == 0 &&
         c->add_value_sum == 2.0 && c->last_add_instrument == counter;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) {
        fprintf(stderr, "refusing sink did not receive only the counter measurement\n");
        return 403;
    }
    if (ovstorage_set_plugin_metrics_options(NULL, &f->error) != OvStorage_Status_Ok) return 404;
    memset(&accepting, 0, sizeof(accepting));
    if (pthread_mutex_init(&accepting.mutex, NULL) != 0) return 405;
    if (install_sink(&accepting) != OvStorage_Status_Ok) {
        result = 406;
        goto cleanup;
    }
    (void)pthread_mutex_lock(&accepting.mutex);
    ok = registrations_ok(&accepting, counter, histogram) &&
         accepting.add_count == 0 && accepting.observe_count == 0 && accepting.set_count == 0;
    (void)pthread_mutex_unlock(&accepting.mutex);
    if (!ok) {
        fprintf(stderr, "replacement sink did not receive both registrations on replay\n");
        result = 407;
        goto cleanup;
    }
    if (!fixture_error_ok(f->emit(), "emit with accepting sink")) {
        result = 408;
        goto cleanup;
    }
    if (!delivery_ok(&accepting, f)) {
        fprintf(stderr, "histogram refusal persisted into the replacement sink\n");
        result = 409;
        goto cleanup;
    }
    (void)pthread_mutex_lock(&c->mutex);
    ok = registrations_ok(c, counter, histogram) &&
         c->add_count == 1 && c->observe_count == 0 && c->set_count == 0;
    (void)pthread_mutex_unlock(&c->mutex);
    result = ok ? 0 : 410;

cleanup:
    if (ovstorage_set_plugin_metrics_options(NULL, NULL) != OvStorage_Status_Ok) {
        fprintf(stderr, "could not reset accepting metrics sink\n");
        if (result == 0) result = 411;
    }
    (void)pthread_mutex_destroy(&accepting.mutex);
    return result;
}

static int register_conflict(Capture *c, Fixture *f, const char *path)
{
    OvStoragePlugin_Error *error;
    uint64_t counter = 0;
    uint64_t histogram = 0;
    int ok;
    int result;
    if (install_sink(c) != OvStorage_Status_Ok) return 501;
    result = fixture_load(f, path);
    if (result != 0) return result;
    if (!fixture_error_ok(f->emit(), "emit before conflict")) return 502;
    if (!delivery_ok(c, f)) return 503;
    f->handles(&counter, &histogram);
    error = f->register_conflict();
    ok = error != NULL && error->code == OvStoragePlugin_ErrorCode_InvalidArgument;
    if (error != NULL) ovstorage_plugin_error_free(error);
    if (!ok) {
        fprintf(stderr, "conflicting metrics registration did not return InvalidArgument\n");
        return 504;
    }
    if (!delivery_ok(c, f)) {
        fprintf(stderr, "conflicting metrics registration changed the capture\n");
        return 505;
    }
    if (!fixture_error_ok(f->emit(), "emit after conflict")) return 506;
    (void)pthread_mutex_lock(&c->mutex);
    ok = registrations_ok(c, counter, histogram) &&
         c->add_count == 2 && c->observe_count == 2 && c->set_count == 0 &&
         c->add_value_sum == 4.0 && c->last_observe_value == 0.25 &&
         c->last_add_instrument == counter && c->last_observe_instrument == histogram &&
         c->add_label_ok && c->observe_label_ok && c->add_trace_null && c->observe_trace_null;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) {
        fprintf(stderr, "original metrics handles did not work after conflicting registration\n");
        return 507;
    }
    return 0;
}

typedef struct {
    AddFn add;
    size_t iterations;
    int failed;
    pthread_mutex_t *start_mutex;
    pthread_cond_t *start_cond;
    int *start;
} AddCall;

static void *add_metrics(void *state)
{
    AddCall *call = state;
    size_t i;
    if (call->start_mutex != NULL) {
        (void)pthread_mutex_lock(call->start_mutex);
        while (!*call->start) {
            (void)pthread_cond_wait(call->start_cond, call->start_mutex);
        }
        (void)pthread_mutex_unlock(call->start_mutex);
    }
    for (i = 0; i < call->iterations; ++i) {
        if (!fixture_error_ok(call->add(1.0), "thread add")) call->failed = 1;
    }
    return NULL;
}

static void *reset_metrics(void *state)
{
    Capture *c = state;
    OvStorage_Error error = {0};
    OvStorage_Status status;
    (void)pthread_mutex_lock(&c->mutex);
    c->setter_started = 1;
    broadcast(&c->cond);
    (void)pthread_mutex_unlock(&c->mutex);
    status = ovstorage_set_plugin_metrics_options(NULL, &error);
    ovstorage_error_clear(&error);
    (void)pthread_mutex_lock(&c->mutex);
    c->setter_status = status;
    c->setter_returned = 1;
    c->release_seen_at_return = c->release;
    (void)pthread_mutex_unlock(&c->mutex);
    return NULL;
}

static int reset_waits(Capture *c, Fixture *f, const char *path)
{
    pthread_t add_thread;
    pthread_t setter_thread;
    AddCall call = {0};
    int setter_created;
    int returned_early = 0;
    int ok;
    int result = fixture_load(f, path);
    if (result != 0) return result;
    c->park_in_add = 1;
    if (install_sink(c) != OvStorage_Status_Ok) return 601;
    call.add = f->add;
    call.iterations = 1;
    if (pthread_create(&add_thread, NULL, add_metrics, &call) != 0) return 602;
    (void)pthread_mutex_lock(&c->mutex);
    while (!c->parked) (void)pthread_cond_wait(&c->cond, &c->mutex);
    (void)pthread_mutex_unlock(&c->mutex);
    setter_created = pthread_create(&setter_thread, NULL, reset_metrics, c) == 0;
    if (setter_created) {
        (void)pthread_mutex_lock(&c->mutex);
        while (!c->setter_started) (void)pthread_cond_wait(&c->cond, &c->mutex);
        (void)pthread_mutex_unlock(&c->mutex);
        ovc_sleep_ns(100 * UINT64_C(1000000));
    }
    (void)pthread_mutex_lock(&c->mutex);
    returned_early = c->setter_returned;
    c->release = 1;
    broadcast(&c->cond);
    (void)pthread_mutex_unlock(&c->mutex);
    (void)pthread_join(add_thread, NULL);
    if (setter_created) (void)pthread_join(setter_thread, NULL);
    if (!setter_created) return 603;
    (void)pthread_mutex_lock(&c->mutex);
    ok = !returned_early && c->setter_returned && c->release_seen_at_return &&
         c->setter_status == OvStorage_Status_Ok && c->add_count == 1 && !call.failed;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) {
        fprintf(stderr, "metrics reset did not wait for the parked add to finish\n");
        return 604;
    }
    return 0;
}

static int reentrant_setter(Capture *c, Fixture *f, const char *path)
{
    int ok;
    int result = fixture_load(f, path);
    if (result != 0) return result;
    c->setter_inside_add = 1;
    if (install_sink(c) != OvStorage_Status_Ok) return 701;
    if (!fixture_error_ok(f->emit(), "emit with reentrant setter")) return 702;
    (void)pthread_mutex_lock(&c->mutex);
    ok = c->inner_setter_status[0] == OvStorage_Status_InvalidArgument &&
         c->inner_setter_status[1] == OvStorage_Status_InvalidArgument &&
         c->add_count == 1 && c->observe_count == 1;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) {
        fprintf(stderr, "metrics setter inside add did not reject reset and replacement\n");
        return 703;
    }
    if (!fixture_error_ok(f->emit(), "emit after reentrant setter")) return 704;
    (void)pthread_mutex_lock(&c->mutex);
    ok = c->add_count == 2 && c->observe_count == 2 &&
         c->inner_setter_status[0] == OvStorage_Status_InvalidArgument &&
         c->inner_setter_status[1] == OvStorage_Status_InvalidArgument;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) {
        fprintf(stderr, "reentrant metrics setter changed the installed sink\n");
        return 705;
    }
    if (ovstorage_set_plugin_metrics_options(NULL, &f->error) != OvStorage_Status_Ok) return 706;
    return 0;
}

static int concurrent_adds(Capture *c, Fixture *f, const char *path)
{
    pthread_mutex_t start_mutex;
    pthread_cond_t start_cond;
    pthread_t threads[8];
    AddCall calls[8];
    size_t created = 0;
    size_t i;
    int start = 0;
    int ok;
    int result = fixture_load(f, path);
    if (result != 0) return result;
    if (install_sink(c) != OvStorage_Status_Ok) return 801;
    /* Publish the fixture's plain static handle before any worker can read it. */
    if (!fixture_error_ok(f->add(1.0), "warm-up add")) return 802;
    (void)pthread_mutex_lock(&c->mutex);
    c->add_count = 0;
    c->add_value_sum = 0.0;
    c->max_in_flight = 0;
    (void)pthread_mutex_unlock(&c->mutex);
    if (pthread_mutex_init(&start_mutex, NULL) != 0) return 803;
    if (pthread_cond_init(&start_cond, NULL) != 0) {
        (void)pthread_mutex_destroy(&start_mutex);
        return 804;
    }
    memset(calls, 0, sizeof(calls));
    for (i = 0; i < 8; ++i) {
        calls[i].add = f->add;
        calls[i].iterations = 1000;
        calls[i].start_mutex = &start_mutex;
        calls[i].start_cond = &start_cond;
        calls[i].start = &start;
        if (pthread_create(&threads[i], NULL, add_metrics, &calls[i]) != 0) break;
        ++created;
    }
    (void)pthread_mutex_lock(&start_mutex);
    start = 1;
    broadcast(&start_cond);
    (void)pthread_mutex_unlock(&start_mutex);
    ok = created == 8;
    for (i = 0; i < created; ++i) {
        (void)pthread_join(threads[i], NULL);
        if (calls[i].failed) ok = 0;
    }
    (void)pthread_cond_destroy(&start_cond);
    (void)pthread_mutex_destroy(&start_mutex);
    (void)pthread_mutex_lock(&c->mutex);
    ok = ok && c->add_count == 8000 && c->add_value_sum == 8000.0;
    fprintf(stderr, "concurrent metrics adds: count=%zu sum=%.1f max_in_flight=%zu\n",
            c->add_count, c->add_value_sum, c->max_in_flight);
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) return 805;
    if (ovstorage_set_plugin_metrics_options(NULL, &f->error) != OvStorage_Status_Ok) return 806;
    if (!fixture_error_ok(f->add(1.0), "add after concurrent sink reset")) return 807;
    (void)pthread_mutex_lock(&c->mutex);
    ok = c->add_count == 8000 && c->add_value_sum == 8000.0;
    (void)pthread_mutex_unlock(&c->mutex);
    if (!ok) return 808;
    return 0;
}

int ovstorage_c_source_plugin_metrics_contract(const char *fixture_path, int scenario)
{
    Capture capture;
    Fixture fixture;
    int mutex_initialized = 0;
    int cond_initialized = 0;
    int result = 1;
    memset(&capture, 0, sizeof(capture));
    memset(&fixture, 0, sizeof(fixture));
    if (ovstorage_set_plugin_metrics_options(NULL, &fixture.error) != OvStorage_Status_Ok) {
        fprintf(stderr, "could not reset metrics sink before scenario %d\n", scenario);
        goto cleanup;
    }
    if (pthread_mutex_init(&capture.mutex, NULL) != 0) {
        fprintf(stderr, "could not initialize metrics capture mutex\n");
        result = 2;
        goto cleanup;
    }
    mutex_initialized = 1;
    if (pthread_cond_init(&capture.cond, NULL) != 0) {
        fprintf(stderr, "could not initialize metrics capture condition variable\n");
        result = 4;
        goto cleanup;
    }
    cond_initialized = 1;
    switch (scenario) {
    case OVC_PM_SCENARIO_REACH_SINK:
        result = reach_sink(&capture, &fixture, fixture_path);
        break;
    case OVC_PM_SCENARIO_REPLAY_AFTER_LOAD:
        result = replay_after_load(&capture, &fixture, fixture_path);
        break;
    case OVC_PM_SCENARIO_RESET:
        result = without_sink(&capture, &fixture, fixture_path);
        break;
    case OVC_PM_SCENARIO_REFUSE_HISTOGRAM:
        result = refuse_histogram(&capture, &fixture, fixture_path);
        break;
    case OVC_PM_SCENARIO_REGISTER_CONFLICT:
        result = register_conflict(&capture, &fixture, fixture_path);
        break;
    case OVC_PM_SCENARIO_RESET_WAITS:
        result = reset_waits(&capture, &fixture, fixture_path);
        break;
    case OVC_PM_SCENARIO_REENTRANT_SETTER:
        result = reentrant_setter(&capture, &fixture, fixture_path);
        break;
    case OVC_PM_SCENARIO_CONCURRENT_ADDS:
        result = concurrent_adds(&capture, &fixture, fixture_path);
        break;
    default:
        fprintf(stderr, "plugin metrics scenario %d is not implemented\n", scenario);
        result = 90;
        break;
    }

cleanup:
    if (ovstorage_set_plugin_metrics_options(NULL, NULL) != OvStorage_Status_Ok) {
        fprintf(stderr, "could not reset metrics sink during cleanup\n");
        if (result == 0) result = 3;
    }
    if (fixture.plugin != NULL) ovstorage_plugin_destroy(fixture.plugin);
    if (fixture.image != NULL) dlclose(fixture.image);
    ovstorage_error_clear(&fixture.error);
    if (cond_initialized) (void)pthread_cond_destroy(&capture.cond);
    if (mutex_initialized) (void)pthread_mutex_destroy(&capture.mutex);
    return result;
}

#if defined(OVC_PLUGIN_METRICS_MAIN)
int main(int argc, char **argv)
{
    int scenario;
    int result;
    if (argc != 3) {
        fprintf(stderr, "usage: %s FIXTURE {1..8|all}\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[2], "all") == 0) {
        for (scenario = 1; scenario <= 8; ++scenario) {
            result = ovstorage_c_source_plugin_metrics_contract(argv[1], scenario);
            if (result != 0) {
                fprintf(stderr, "plugin metrics scenario %d failed: %d\n", scenario, result);
                return result;
            }
        }
        return 0;
    }
    if (argv[2][0] < '1' || argv[2][0] > '8' || argv[2][1] != '\0') {
        fprintf(stderr, "invalid plugin metrics scenario: %s\n", argv[2]);
        return 1;
    }
    scenario = argv[2][0] - '0';
    result = ovstorage_c_source_plugin_metrics_contract(argv[1], scenario);
    if (result != 0) {
        fprintf(stderr, "plugin metrics scenario %d failed: %d\n", scenario, result);
    }
    return result;
}
#endif
