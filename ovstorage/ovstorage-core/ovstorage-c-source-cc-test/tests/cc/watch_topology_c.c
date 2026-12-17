/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. */
/* SPDX-License-Identifier: Apache-2.0 */

#include "../../../../ovstorage-c-source/src/internal.h"
#include "../../../../ovstorage-c-source/src/temp_dir.h"
#include "file_url.h"

#include <assert.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <time.h>
#endif
#if defined(_WIN32)
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#else
#include <unistd.h>
#endif

#if defined(NDEBUG)
#error "watch topology tests require assertions"
#endif

#if defined(_WIN32) && defined(OVC_WATCH_TOPOLOGY_DLL)
#define OVC_TOPOLOGY_EXPORT __declspec(dllexport)
#else
#define OVC_TOPOLOGY_EXPORT
#endif

size_t ovc_stream_pump_live_count(void);
size_t ovc_file_watch_test_scan_round(void);
size_t ovc_file_watch_scan_count(void);
int ovc_file_watch_test_source_mode(const char *native_path, bool recursive);
/* The caller owns the fixture paths through host teardown. */
int ovstorage_c_source_watch_topology_run(
    const OvStorage_LayerHandle *, const char *, size_t, size_t,
    size_t (*)(void), size_t (*)(void), size_t (*)(void), size_t (*)(void));
int ovstorage_c_source_watch_topology_builtin(void);
OVC_TOPOLOGY_EXPORT int ovstorage_c_source_watch_topology_imported(
    OvStoragePlugin_LayerHandle, size_t (*)(void));
OVC_TOPOLOGY_EXPORT OvStoragePlugin_LayerHandle
ovstorage_c_source_watch_topology_export(void);

#define PATH_SIZE (OVC_TEMP_DIR_PATH_MAX + 64)
#define URL_SIZE (3 * PATH_SIZE + 16)
#define SECOND_NS UINT64_C(1000000000)
#define POLL_MS 50
/* A liveness bound, not a performance budget: each wait below observes its
 * count directly, so the bound only turns a hang into a failure that names
 * the watches still waiting. */
#define LIVENESS_NS (30 * SECOND_NS)

typedef struct Subscriber Subscriber;

typedef struct Topology {
    ovc_mutex mutex;
    ovc_cond changed;
    Subscriber *subscribers;
    size_t subscriber_count;
    size_t directories;
    size_t opened;
    size_t created;
    size_t terminals;
    bool warmed;
    uint64_t cancel_started_ns;
    uint64_t cancel_returned_ns;
    uint64_t first_terminal_ns;
    uint64_t last_terminal_ns;
} Topology;

struct Subscriber {
    Topology *topology;
    OvStorage_CancelToken *cancel;
    char expected[URL_SIZE];
    bool opened;
    bool created;
    bool terminal;
    /* Written by the test thread before its cancel call. */
    uint64_t cancel_ns;
    /* Written by the delivering thread under the topology mutex. */
    uint64_t terminal_ns;
};

typedef enum Stage {
    STAGE_OPENED,
    STAGE_CREATED,
    STAGE_TERMINAL
} Stage;

static const char *stage_name(Stage stage)
{
    switch (stage) {
    case STAGE_OPENED:
        return "Opened";
    case STAGE_CREATED:
        return "Created";
    default:
        return "cancel terminal";
    }
}

static size_t *stage_counter(Topology *topology, Stage stage)
{
    switch (stage) {
    case STAGE_OPENED:
        return &topology->opened;
    case STAGE_CREATED:
        return &topology->created;
    default:
        return &topology->terminals;
    }
}

static bool stage_reached(const Subscriber *subscriber, Stage stage)
{
    switch (stage) {
    case STAGE_OPENED:
        return subscriber->opened;
    case STAGE_CREATED:
        return subscriber->created;
    default:
        return subscriber->terminal;
    }
}

#if defined(__linux__) || defined(_WIN32)
/* OVSTORAGE_C_WATCH_IDLE_CHECK set in the environment. */
static bool idle_check_requested(void)
{
#if defined(_WIN32)
    return GetEnvironmentVariableA("OVSTORAGE_C_WATCH_IDLE_CHECK", NULL, 0) != 0;
#else
    return getenv("OVSTORAGE_C_WATCH_IDLE_CHECK") != NULL;
#endif
}

static void pause_ms(unsigned ms)
{
#if defined(_WIN32)
    Sleep(ms);
#else
    struct timespec pause = {(time_t)(ms / 1000U),
                             (long)(ms % 1000U) * 1000000L};
    while (nanosleep(&pause, &pause) != 0) {
        assert(errno == EINTR);
    }
#endif
}
#endif

static uint64_t elapsed_ms(uint64_t from, uint64_t to)
{
    return from == 0 || to < from ? 0 : (to - from) / UINT64_C(1000000);
}

/* Called with the topology locked. Names every watch still short of `stage`
 * with its last observed state, so a failure says which deliveries are
 * missing rather than only how many. While waiting for cancel terminals it
 * lists every watch, delivered or not, with its cancel call and terminal
 * offsets, so a failure also shows whether delivery was late or absent. */
static void report_missing(Topology *topology, Stage stage)
{
    uint64_t now = ovc_monotonic_ns();
    uint64_t start = topology->cancel_started_ns;
    size_t i;
    fprintf(stderr,
            "watch topology timeout waiting for %s: opened=%zu created=%zu "
            "terminals=%zu of %zu watches\n",
            stage_name(stage), topology->opened, topology->created,
            topology->terminals, topology->subscriber_count);
    if (start != 0) {
        fprintf(stderr,
                "watch topology cancellation: cancel calls took %" PRIu64
                " ms; first terminal at +%" PRIu64 " ms, last at +%" PRIu64
                " ms, now +%" PRIu64 " ms after the first cancel call\n",
                elapsed_ms(start, topology->cancel_returned_ns),
                elapsed_ms(start, topology->first_terminal_ns),
                elapsed_ms(start, topology->last_terminal_ns),
                elapsed_ms(start, now));
    }
    for (i = 0; i < topology->subscriber_count; ++i) {
        const Subscriber *subscriber = &topology->subscribers[i];
        bool reached = stage_reached(subscriber, stage);
        if (stage != STAGE_TERMINAL) {
            if (!reached) {
                fprintf(stderr,
                        "  watch %zu (d%zu): opened=%d created=%d missing %s\n",
                        i, i % topology->directories, subscriber->opened,
                        subscriber->created, stage_name(stage));
            }
        } else if (reached) {
            fprintf(stderr,
                    "  watch %zu (d%zu): cancel called at +%" PRIu64
                    " ms, terminal at +%" PRIu64 " ms (%" PRIu64 " ms later)\n",
                    i, i % topology->directories,
                    elapsed_ms(start, subscriber->cancel_ns),
                    elapsed_ms(start, subscriber->terminal_ns),
                    elapsed_ms(subscriber->cancel_ns, subscriber->terminal_ns));
        } else {
            fprintf(stderr,
                    "  watch %zu (d%zu): opened=%d created=%d, cancel called "
                    "at +%" PRIu64 " ms, terminal MISSING\n",
                    i, i % topology->directories, subscriber->opened,
                    subscriber->created, elapsed_ms(start, subscriber->cancel_ns));
        }
    }
}

static void tick(Topology *topology)
{
    int rc = ovc_cond_timedwait_ns(&topology->changed, &topology->mutex,
                                   UINT64_C(1000000));
    assert(rc == 0 || rc == ETIMEDOUT);
}

/* Every watch reaches `stage` exactly once; the count is observed, and the
 * liveness bound starts when the step that should produce it has returned. */
static void wait_stage(Topology *topology, Stage stage)
{
    const size_t *counter = stage_counter(topology, stage);
    uint64_t deadline = ovc_monotonic_ns() + LIVENESS_NS;
    assert(ovc_mutex_lock(&topology->mutex) == 0);
    while (*counter < topology->subscriber_count) {
        if (ovc_monotonic_ns() >= deadline) {
            report_missing(topology, stage);
            abort();
        }
        tick(topology);
    }
    assert(*counter == topology->subscriber_count);
    assert(ovc_mutex_unlock(&topology->mutex) == 0);
}

static void file_url(char *out, const char *path)
{
    char encoded[3 * PATH_SIZE + 1];
    int n;
    assert(test_file_url_path(path, encoded, sizeof(encoded)) == 0);
    n = snprintf(out, URL_SIZE, "file://%s", encoded);
    assert(n > 0 && (size_t)n < URL_SIZE);
}

static void directory_path(char *out, const char *root, size_t index)
{
    int n = snprintf(out, PATH_SIZE, "%s/d%zu", root, index);
    assert(n > 0 && (size_t)n < PATH_SIZE);
}

static void object_path(char *out, const char *root, size_t index)
{
    int n = snprintf(out, PATH_SIZE, "%s/d%zu/created", root, index);
    assert(n > 0 && (size_t)n < PATH_SIZE);
}

static void on_stat(OvStorage_Status status, OvStorage_Info *info,
                     const OvStorage_Error *error, void *context)
{
    Topology *topology = context;
    assert(status == OvStorage_Status_Ok && error == NULL && info != NULL);
    ovstorage_info_destroy(info);
    assert(ovc_mutex_lock(&topology->mutex) == 0);
    topology->warmed = true;
    assert(ovc_cond_broadcast(&topology->changed) == 0);
    assert(ovc_mutex_unlock(&topology->mutex) == 0);
}

static void on_watch(const OvStorage_BackendChangeEvent *event,
                      const OvStorage_Error *error, bool done, void *context)
{
    Subscriber *subscriber = context;
    Topology *topology = subscriber->topology;
    assert(ovc_mutex_lock(&topology->mutex) == 0);
    assert(!subscriber->terminal);
    if (done) {
        assert(event == NULL && error != NULL);
        assert(error->code == OvStorage_Status_Cancelled);
        assert(subscriber->opened && subscriber->created);
        subscriber->terminal = true;
        subscriber->terminal_ns = ovc_monotonic_ns();
        ++topology->terminals;
        if (topology->first_terminal_ns == 0) {
            topology->first_terminal_ns = subscriber->terminal_ns;
        }
        topology->last_terminal_ns = subscriber->terminal_ns;
    } else {
        assert(event != NULL && error == NULL);
        if (event->kind == OvStorage_BackendChangeEventKind_Opened) {
            assert(!subscriber->opened);
            subscriber->opened = true;
            ++topology->opened;
        } else {
            assert(subscriber->opened);
            assert(event->kind == OvStorage_BackendChangeEventKind_Object);
            assert(event->address != NULL);
            assert(strcmp(event->address, subscriber->expected) == 0);
            if (event->change_kind == OvStorage_ChangeKind_Created) {
                assert(!subscriber->created);
                subscriber->created = true;
                ++topology->created;
            }
        }
    }
    assert(ovc_cond_broadcast(&topology->changed) == 0);
    assert(ovc_mutex_unlock(&topology->mutex) == 0);
}

/* The watches add exactly the hub's scheduler and its scanners, which every
 * caller pins to two with OVSTORAGE_C_WATCH_SCAN_THREADS, and no pump.
 * `thread_count` counts the threads ovstorage's C runtime started
 * (ovc_thread_live_count), not the process's: the host, the loader and the
 * operating system's thread pool add threads to the process at any time.
 * The hub starts with the first watch, after the baseline, and its threads
 * live until its Layer is destroyed, so a count below baseline plus the hub
 * means the counter missed threads the runtime started. */
#define WATCH_HUB_THREADS 3

static void assert_thread_bound(size_t baseline, size_t (*thread_count)(void),
                                size_t (*pump_count)(void))
{
    size_t current = thread_count();
    if (current != baseline + WATCH_HUB_THREADS || pump_count() != 0) {
        fprintf(stderr,
                "watch topology: ovstorage threads baseline=%zu current=%zu "
                "pumps=%zu\n",
                baseline, current, pump_count());
        abort();
    }
}

/* The two checks bound different owners and neither replaces the other.
 * assert_thread_bound: this C runtime's threads are exactly the baseline
 * plus the hub. assert_no_fan_out: the ovstorage threads the host's own
 * image starts (the Rust export bridge and runtimes a Rust host marks,
 * counted by `host_count`) grow by less than `directories`. A thread per
 * watch or per watched directory adds at least `directories` (the 440
 * watches share 20 directories); the host's runtimes may grow or retire a
 * blocking-pool thread on their own, so the host's count is bounded, not
 * exact. Both counts are ownership-based: threads the host's other code,
 * the loader or the operating system's pool start are in neither. */
static void assert_no_fan_out(size_t host_baseline, size_t (*host_count)(void),
                              size_t directories)
{
    size_t current;
    if (host_count == NULL) {
        return;
    }
    current = host_count();
    if (current >= host_baseline + directories) {
        fprintf(stderr,
                "watch topology: host ovstorage threads baseline=%zu "
                "current=%zu, growth reaches one per directory (%zu)\n",
                host_baseline, current, directories);
        abort();
    }
}

/* Measure complete rounds through the real scheduler and scan pool. Wall-clock
 * sleeps cannot delimit a cadence when a test thread is descheduled. */
static void assert_shared_cadence(size_t directories,
                                  size_t (*scan_round)(void))
{
    unsigned round;
    for (round = 0; round < 3; ++round) {
        size_t scans = scan_round();
        if (scans != directories) {
            fprintf(stderr, "watch topology: scans per cadence=%zu, expected=%zu\n",
                    scans, directories);
            abort();
        }
    }
}

int ovstorage_c_source_watch_topology_run(
    const OvStorage_LayerHandle *consumer, const char *root_dir,
    size_t subscribers, size_t directories, size_t (*thread_count)(void),
    size_t (*host_count)(void), size_t (*pump_count)(void),
    size_t (*scan_round)(void))
{
    Topology topology;
    Subscriber *results;
    OvStorage_WatchDirectoryOptions options = {0};
    char path[PATH_SIZE];
    char address[URL_SIZE];
    size_t i;
    size_t baseline;
    size_t host_baseline = 0;
    uint64_t deadline;
    assert(consumer != NULL && subscribers >= directories && directories > 0);
    assert(thread_count != NULL && pump_count != NULL && scan_round != NULL);
    memset(&topology, 0, sizeof(topology));
    assert(ovc_mutex_init(&topology.mutex) == 0);
    assert(ovc_cond_init(&topology.changed) == 0);
    results = calloc(subscribers, sizeof(*results));
    assert(results != NULL);
    topology.subscribers = results;
    topology.subscriber_count = subscribers;
    topology.directories = directories;
    for (i = 0; i < directories; ++i) {
        directory_path(path, root_dir, i);
#if defined(_WIN32)
        {
            wchar_t *wide = ovc_test_wide_path(path);
            assert(wide != NULL);
            assert(ovc_win32_create_directory(
                wide, NULL, ovc_win32_transient_deadline()));
            free(wide);
        }
#else
        assert(mkdir(path, 0700) == 0);
#endif
    }
    file_url(address, root_dir);
    ovstorage_stat(consumer, address, NULL, NULL, on_stat, &topology);
    deadline = ovc_monotonic_ns() + LIVENESS_NS;
    assert(ovc_mutex_lock(&topology.mutex) == 0);
    while (!topology.warmed) {
        assert(ovc_monotonic_ns() < deadline);
        tick(&topology);
    }
    assert(ovc_mutex_unlock(&topology.mutex) == 0);
    baseline = thread_count();
    if (host_count != NULL) {
        host_baseline = host_count();
    }
    assert(pump_count() == 0);
    options.poll_interval_ms = POLL_MS;
    options.recursive = false;
    for (i = 0; i < subscribers; ++i) {
        results[i].topology = &topology;
        results[i].cancel = ovstorage_cancel_token_create();
        assert(results[i].cancel != NULL);
        object_path(path, root_dir, i % directories);
        file_url(results[i].expected, path);
        directory_path(path, root_dir, i % directories);
        file_url(address, path);
        ovstorage_watch_directory(consumer, address, &options, results[i].cancel,
                                   on_watch, &results[i]);
    }
    wait_stage(&topology, STAGE_OPENED);
    assert_thread_bound(baseline, thread_count, pump_count);
    assert_no_fan_out(host_baseline, host_count, directories);
    for (i = 0; i < directories; ++i) {
        FILE *file;
        object_path(path, root_dir, i);
#if defined(_WIN32)
        {
            wchar_t *wide = ovc_test_wide_path(path);
            assert(wide != NULL);
            file = NULL;
            assert(_wfopen_s(&file, wide, L"wbN") == 0);
            free(wide);
        }
#else
        file = fopen(path, "wb");
#endif
        assert(file != NULL);
        assert(fputs("created", file) >= 0);
        assert(fclose(file) == 0);
    }
    wait_stage(&topology, STAGE_CREATED);
    assert_thread_bound(baseline, thread_count, pump_count);
    assert_no_fan_out(host_baseline, host_count, directories);
#if defined(__linux__) || defined(_WIN32)
    if (idle_check_requested()) {
        /* Every group, not the last one to settle: a group that fell back
         * to polling would rescan at the member interval and fail the idle
         * bound below. */
        for (i = 0; i < directories; ++i) {
            uint64_t settle = ovc_monotonic_ns() + 5 * SECOND_NS;
            int mode;
            directory_path(path, root_dir, i);
            while ((mode = ovc_file_watch_test_source_mode(path, false)) < 0) {
                assert(ovc_monotonic_ns() < settle);
                pause_ms(1);
            }
            assert(mode == 1);
        }
    }
    if (idle_check_requested()) {
        size_t scans_before, scans_after;
        scans_before = ovc_file_watch_scan_count();
        pause_ms(1100);
        scans_after = ovc_file_watch_scan_count();
        if (scans_after - scans_before > directories * 2) {
            fprintf(stderr,
                    "watch topology: idle scans=%zu for %zu groups in 1.1s\n",
                    scans_after - scans_before, directories);
            abort();
        }
    }
#endif
    assert_shared_cadence(directories, scan_round);
    /* Terminals are awaited by count under the liveness bound only. On a
     * loaded runner the cancel calls alone can outlast a fixed budget; a
     * terminal that never arrives still fails, with its watch named. */
    topology.cancel_started_ns = ovc_monotonic_ns();
    for (i = 0; i < subscribers; ++i) {
        results[i].cancel_ns = ovc_monotonic_ns();
        ovstorage_cancel_token_cancel(results[i].cancel);
    }
    topology.cancel_returned_ns = ovc_monotonic_ns();
    wait_stage(&topology, STAGE_TERMINAL);
    assert_thread_bound(baseline, thread_count, pump_count);
    assert_no_fan_out(host_baseline, host_count, directories);
    for (i = 0; i < subscribers; ++i) {
        ovstorage_cancel_token_destroy(results[i].cancel);
    }
    free(results);
    assert(ovc_cond_destroy(&topology.changed) == 0);
    assert(ovc_mutex_destroy(&topology.mutex) == 0);
    return 0;
}

static void cleanup_fixture(const char *root_dir, size_t directories)
{
    char path[PATH_SIZE];
    size_t i;
    for (i = 0; i < directories; ++i) {
        object_path(path, root_dir, i);
        assert(unlink(path) == 0);
        directory_path(path, root_dir, i);
        assert(rmdir(path) == 0);
    }
    assert(rmdir(root_dir) == 0);
}

static OvStorage_LayerHandle *file_stack(const char *root)
{
    OvStorage_Registry *registry = ovstorage_registry_create();
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = ovstorage_connection_request_create("file");
    OvStorage_StackBuildOptions options = {0};
    OvStorage_Error error = {0};
    OvStorage_LayerHandle *layer = NULL;
    char address[URL_SIZE];
    assert(registry != NULL && stack != NULL && request != NULL);
    file_url(address, root);
    assert(ovstorage_stack_add_layer(stack, registry, "files", "file", &error) == OvStorage_Status_Ok);
    assert(ovstorage_stack_set_root(stack, "files", &error) == OvStorage_Status_Ok);
    assert(ovstorage_connection_request_add_config(request, "root",
        ovstorage_config_value_create_string(address)));
    assert(ovstorage_stack_add_connection(stack, "files", &request, &error) == OvStorage_Status_Ok);
    assert(ovstorage_stack_build(stack, &options, &layer, &error) == OvStorage_Status_Ok);
    ovstorage_registry_destroy(registry);
    ovstorage_error_clear(&error);
    return layer;
}

int ovstorage_c_source_watch_topology_builtin(void)
{
    char root[OVC_TEMP_DIR_PATH_MAX];
    OvStorage_LayerHandle *layer;
    int result;
    assert(ovc_temp_dir_create("ovstorage-topology", root, sizeof(root)) == 0);
    layer = file_stack(root);
    result = ovstorage_c_source_watch_topology_run(layer, root, 440, 20,
        ovc_thread_live_count, NULL, ovc_stream_pump_live_count,
        ovc_file_watch_test_scan_round);
    ovstorage_layer_handle_destroy(layer);
    cleanup_fixture(root, 20);
    return result;
}

OvStoragePlugin_LayerHandle ovstorage_c_source_watch_topology_export(void)
{
    char *root = ovc_temp_root_dup();
    OvStorage_LayerHandle *layer;
    OvStoragePlugin_LayerHandle exported;
    OvStorage_Error error = {0};
    assert(root != NULL);
    layer = file_stack(root);
    free(root);
    assert(ovstorage_export_handle(layer, &exported, &error) == OvStorage_Status_Ok);
    ovstorage_layer_handle_destroy(layer);
    ovstorage_error_clear(&error);
    return exported;
}

/* `host_count` is the host image's count of the ovstorage threads it starts
 * (a Rust host passes ovstorage_plugin's marked-thread count), or NULL. */
int ovstorage_c_source_watch_topology_imported(OvStoragePlugin_LayerHandle exported,
                                               size_t (*host_count)(void))
{
    char root[OVC_TEMP_DIR_PATH_MAX];
    OvStorage_LayerHandle *layer = NULL;
    OvStorage_Error error = {0};
    int result;
    assert(ovc_temp_dir_create("ovstorage-topology-import", root, sizeof(root)) == 0);
    assert(ovstorage_import_handle(exported, &layer, &error) == OvStorage_Status_Ok);
    result = ovstorage_c_source_watch_topology_run(layer, root, 440, 20,
        ovc_thread_live_count, host_count, ovc_stream_pump_live_count,
        ovc_file_watch_test_scan_round);
    ovstorage_layer_handle_destroy(layer);
    ovstorage_error_clear(&error);
    cleanup_fixture(root, 20);
    return result;
}
