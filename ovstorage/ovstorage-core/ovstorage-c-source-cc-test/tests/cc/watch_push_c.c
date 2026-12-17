/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. */
/* SPDX-License-Identifier: Apache-2.0 */

/* Public delivery contracts over the built-in C file Stack. All asynchronous
 * observations have deadlines; callback gates make queue pressure deliberate. */
#include "../../../../ovstorage-c-source/src/internal.h"
#include "../../../../ovstorage-c-source/src/temp_dir.h"
#include "ovstorage_defaults.h"
#include "file_url.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#else
#include <unistd.h>
#endif

#if defined(NDEBUG)
#error "watch contracts require assertions"
#endif

void ovc_file_watch_test_block_scans(const char *native_path,
                                    ovc_completion_latch *release);
size_t ovc_file_watch_scan_count(void);
size_t ovc_stream_pump_live_count(void);
int ovstorage_c_source_watch_push_contracts(void);

#define WATCH_POLL_MS 100
#define WATCH_TIMEOUT_NS UINT64_C(30000000000)
#define WATCH_PATH_SIZE (OVC_TEMP_DIR_PATH_MAX + 64)
#define WATCH_URL_SIZE (3 * WATCH_PATH_SIZE + 16)
#define FLOOD_COUNT 4300

static void wait_tick(ovc_cond *changed, ovc_mutex *mutex, uint64_t deadline)
{
    int rc;
    assert(ovc_monotonic_ns() < deadline);
    rc = ovc_cond_timedwait_ns(changed, mutex, UINT64_C(1000000));
    assert(rc == 0 || rc == ETIMEDOUT);
}

/* One wait with no deadline of its own, for a callback parked until the test
 * releases it: the test's waits carry the deadlines, so a slow host is
 * reported by the wait that timed out, never by the callback it was waiting
 * on. */
static void wait_tick_unbounded(ovc_cond *changed, ovc_mutex *mutex)
{
    int rc = ovc_cond_timedwait_ns(changed, mutex, UINT64_C(1000000));
    assert(rc == 0 || rc == ETIMEDOUT);
}

static void sleep_ms(uint64_t ms)
{
    ovc_mutex mutex;
    ovc_cond changed;
    uint64_t deadline = ovc_monotonic_ns() + ms * UINT64_C(1000000);
    assert(ovc_mutex_init(&mutex) == 0);
    assert(ovc_cond_init(&changed) == 0);
    assert(ovc_mutex_lock(&mutex) == 0);
    while (ovc_monotonic_ns() < deadline) {
        int rc = ovc_cond_timedwait_ns(&changed, &mutex,
                                      UINT64_C(1000000));
        assert(rc == 0 || rc == ETIMEDOUT);
    }
    assert(ovc_mutex_unlock(&mutex) == 0);
    assert(ovc_cond_destroy(&changed) == 0);
    assert(ovc_mutex_destroy(&mutex) == 0);
}

static void join_path(char *out, size_t capacity,
                      const char *directory, const char *leaf)
{
    int n = snprintf(out, capacity, "%s/%s", directory, leaf);
    assert(n > 0 && (size_t)n < capacity);
}

static void make_url(char *out, size_t capacity, const char *path)
{
    char encoded[WATCH_URL_SIZE];
    int n;
    assert(test_file_url_path(path, encoded, sizeof(encoded)) == 0);
    n = snprintf(out, capacity, "file://%s", encoded);
    assert(n > 0 && (size_t)n < capacity);
}

static void make_directory(const char *path)
{
#if defined(_WIN32)
    wchar_t *wide = ovc_test_wide_path(path);
    assert(wide != NULL);
    assert(ovc_win32_create_directory(
        wide, NULL, ovc_win32_transient_deadline()));
    free(wide);
#else
    assert(mkdir(path, 0700) == 0);
#endif
}

static void write_file(const char *path)
{
    FILE *file;
#if defined(_WIN32)
    wchar_t *wide = ovc_test_wide_path(path);
    assert(wide != NULL);
    file = NULL;
    assert(_wfopen_s(&file, wide, L"wbN") == 0);
    free(wide);
#else
    file = fopen(path, "wb");
#endif
    assert(file != NULL);
    assert(fputs("watch payload", file) >= 0);
    assert(fclose(file) == 0);
}

typedef struct WatchResult {
    ovc_mutex mutex;
    ovc_cond changed;
    OvStorage_CancelToken *cancel;
    unsigned opened;
    unsigned objects;
    unsigned created;
    unsigned lapsed;
    unsigned terminals;
    unsigned tagged;
    unsigned resumed;
    unsigned io_completed;
    unsigned open_completions;
    OvStorage_Status status;
    bool in_callback;
    bool block_open;
    bool release;
    bool parked;
    bool park_first;
    bool unpark;
    bool self_cancel;
    bool expect_gap;
} WatchResult;

static void result_init(WatchResult *result)
{
    memset(result, 0, sizeof(*result));
    assert(ovc_mutex_init(&result->mutex) == 0);
    assert(ovc_cond_init(&result->changed) == 0);
    result->cancel = ovstorage_cancel_token_create();
    assert(result->cancel != NULL);
}

static void result_clear(WatchResult *result)
{
    assert(!result->in_callback);
    assert(result->terminals == 1);
    ovstorage_cancel_token_destroy(result->cancel);
    assert(ovc_cond_destroy(&result->changed) == 0);
    assert(ovc_mutex_destroy(&result->mutex) == 0);
}

static void wait_count(WatchResult *result, const unsigned *value,
                       unsigned minimum)
{
    uint64_t deadline = ovc_monotonic_ns() + WATCH_TIMEOUT_NS;
    assert(ovc_mutex_lock(&result->mutex) == 0);
    while (*value < minimum) {
        wait_tick(&result->changed, &result->mutex, deadline);
    }
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static void wait_terminal(WatchResult *result, OvStorage_Status status)
{
    wait_count(result, &result->terminals, 1);
    assert(ovc_mutex_lock(&result->mutex) == 0);
    assert(result->terminals == 1 && result->status == status);
    assert(!result->in_callback);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static void watch_callback(const OvStorage_BackendChangeEvent *event,
                            const OvStorage_Error *error, bool done,
                            void *context)
{
    WatchResult *result = context;
    bool cancel = false;
    uint64_t deadline = ovc_monotonic_ns() + WATCH_TIMEOUT_NS;
    assert(ovc_mutex_lock(&result->mutex) == 0);
    assert(!result->in_callback && result->terminals == 0);
    result->in_callback = true;
    if (done) {
        assert(event == NULL);
        result->status = error == NULL ? OvStorage_Status_Ok : error->code;
        ++result->terminals;
    } else {
        assert(event != NULL && error == NULL);
        if (event->kind == OvStorage_BackendChangeEventKind_Opened) {
            assert(result->opened == 0 && result->objects == 0);
            ++result->opened;
            assert(ovc_cond_broadcast(&result->changed) == 0);
            while (result->block_open && !result->release) {
                wait_tick(&result->changed, &result->mutex, deadline);
            }
        } else {
            assert(result->opened == 1);
            if (event->kind == OvStorage_BackendChangeEventKind_Lapsed) {
                ++result->lapsed;
            } else {
                assert(event->kind == OvStorage_BackendChangeEventKind_Object);
                assert(event->address != NULL);
                if (result->expect_gap) {
                    assert(result->lapsed > 0);
                }
                ++result->objects;
                if (event->change_kind == OvStorage_ChangeKind_Created) {
                    ++result->created;
                }
                if (strncmp(event->address, "tagged:", 7) == 0) {
                    ++result->tagged;
                }
                if (strstr(event->address, "/resumed") != NULL) {
                    ++result->resumed;
                }
                if (result->park_first && result->objects == 1) {
                    /* Park here until the test unparks this callback; the
                     * test does so only once it has watched a neighbour's
                     * delivery land, so no clock takes part. `unpark` is
                     * this gate's own flag: `release` opens the Opened gate
                     * above, and a test may hold both on one subscriber. */
                    result->parked = true;
                    assert(ovc_cond_broadcast(&result->changed) == 0);
                    while (!result->unpark) {
                        wait_tick_unbounded(&result->changed, &result->mutex);
                    }
                    result->parked = false;
                }
                cancel = result->self_cancel;
            }
        }
    }
    /* Keep in_callback true across cancellation to catch recursive delivery. */
    if (cancel) {
        assert(ovc_mutex_unlock(&result->mutex) == 0);
        ovstorage_cancel_token_cancel(result->cancel);
        assert(ovc_mutex_lock(&result->mutex) == 0);
    }
    result->in_callback = false;
    assert(ovc_cond_broadcast(&result->changed) == 0);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static void watch_start(OvStorage_LayerHandle *handle, const char *address,
                         WatchResult *result)
{
    OvStorage_WatchDirectoryOptions options = {0};
    options.poll_interval_ms = WATCH_POLL_MS;
    ovstorage_watch_directory(handle, address, &options, result->cancel,
                              watch_callback, result);
    wait_count(result, &result->opened, 1);
}

static void stop_watch(WatchResult *result)
{
    ovstorage_cancel_token_cancel(result->cancel);
    wait_terminal(result, OvStorage_Status_Cancelled);
}

/* A pull-only decorator: default push must bridge THIS watch_directory,
 * even when a consumer calls the exported handle's push slot directly. */
typedef struct DecoratedStream {
    OvStoragePlugin_BackendChangeStream *inner;
} DecoratedStream;

typedef struct DecoratedOpen {
    OvStoragePlugin_OnComplete complete;
    void *context;
} DecoratedOpen;

static OvStoragePlugin_LayerVTableV1 decorated_vtable;

static uint32_t decorated_next(
    void *context, OvStoragePlugin_BackendChangeEvent *event,
    OvStoragePlugin_Error *error)
{
    DecoratedStream *stream = context;
    uint32_t step = stream->inner->next_fn(
        stream->inner->state, event, error);
    if (step == OvStoragePlugin_StreamStep_Yielded &&
        event->tag == OvStoragePlugin_BackendChangeEventTag_Object) {
        OvStoragePlugin_Str old = event->object.address;
        size_t length = old.len + 7;
        char *tagged = ovc_abi_alloc(length);
        assert(tagged != NULL);
        memcpy(tagged, "tagged:", 7);
        memcpy(tagged + 7, old.ptr, old.len);
        ovstorage_plugin_str_free(&old);
        event->object.address.ptr = tagged;
        event->object.address.len = length;
    }
    return step;
}

static void decorated_drop(void *context)
{
    DecoratedStream *stream = context;
    ovstorage_plugin_backend_change_stream_free(stream->inner);
    free(stream);
}

static void decorated_complete(OvStoragePlugin_FfiStatus status, void *value,
                                OvStoragePlugin_Error *error, void *context)
{
    DecoratedOpen *open = context;
    OvStoragePlugin_OnComplete complete = open->complete;
    void *user = open->context;
    free(open);
    if (status == OvStoragePlugin_FFI_STATUS_OK) {
        DecoratedStream *state = malloc(sizeof(*state));
        OvStoragePlugin_BackendChangeStream *stream = ovc_abi_alloc(sizeof(*stream));
        assert(state != NULL && stream != NULL && value != NULL);
        state->inner = value;
        stream->state = state;
        stream->next_fn = decorated_next;
        stream->drop_fn = decorated_drop;
        value = stream;
    }
    complete(status, value, error, user);
}

static void decorated_watch(void *context,
                             const OvStoragePlugin_WatchDirectoryRequest *request,
                             const OvStoragePlugin_CancelTokenFFI *cancel,
                             OvStoragePlugin_OnComplete complete, void *user)
{
    OvStoragePlugin_LayerHandle *inner = context;
    DecoratedOpen *open = malloc(sizeof(*open));
    assert(open != NULL);
    open->complete = complete;
    open->context = user;
    inner->vtable->watch_directory(inner->state, request, cancel,
                                   decorated_complete, open);
}

static void factory_drop(void *context)
{
    (void)context;
}

static OvStoragePlugin_FfiStatus create_decorator(
    void *context, const OvStoragePlugin_CreateWrapperRequest *request,
    OvStoragePlugin_LayerHandle *out, OvStoragePlugin_Error **error)
{
    OvStoragePlugin_LayerHandle *inner = malloc(sizeof(*inner));
    OvStoragePlugin_ConnectionRequest owned = {0};
    OvStoragePlugin_Str instance = request->instance_id;
    (void)context;
    assert(inner != NULL);
    *inner = request->inner;
    owned.backend_kind = request->kind;
    owned.config = request->config;
    ovstorage_plugin_connection_request_free(&owned);
    ovstorage_plugin_str_free(&instance);
    out->state = inner;
    out->vtable = &decorated_vtable;
    *error = NULL;
    return OvStoragePlugin_FFI_STATUS_OK;
}

typedef struct FileFixture {
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char a[WATCH_PATH_SIZE];
    char b[WATCH_PATH_SIZE];
    char root_url[WATCH_URL_SIZE];
    char a_url[WATCH_URL_SIZE];
    char b_url[WATCH_URL_SIZE];
    OvStorage_LayerHandle *handle;
} FileFixture;

static void fixture_init(FileFixture *fixture, bool decorated)
{
    OvStorage_Registry *registry = ovstorage_registry_create();
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = ovstorage_connection_request_create("file");
    OvStorage_StackBuildOptions options = {0};
    OvStorage_Error error = {0};
    static OvStoragePlugin_PluginVTableV1 plugin;
    static OvStoragePlugin_LayerKindDescriptor descriptor;
    assert(registry != NULL && stack != NULL && request != NULL);
    memset(fixture, 0, sizeof(*fixture));
    assert(ovc_temp_dir_create("ovstorage-watch-push", fixture->directory,
                               sizeof(fixture->directory)) == 0);
    join_path(fixture->a, sizeof(fixture->a), fixture->directory, "a");
    join_path(fixture->b, sizeof(fixture->b), fixture->directory, "b");
    make_directory(fixture->a);
    make_directory(fixture->b);
    make_url(fixture->root_url, sizeof(fixture->root_url), fixture->directory);
    make_url(fixture->a_url, sizeof(fixture->a_url), fixture->a);
    make_url(fixture->b_url, sizeof(fixture->b_url), fixture->b);
    assert(ovstorage_stack_add_layer(stack, registry, "files", "file", &error) ==
           OvStorage_Status_Ok);
    if (decorated) {
        decorated_vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
        decorated_vtable.watch_directory = decorated_watch;
        assert(decorated_vtable.watch_directory_push ==
               ovstorage_plugin_watch_directory_push_bridge);
        plugin.struct_size = sizeof(plugin);
        plugin.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION;
        plugin.drop = factory_drop;
        plugin.create_wrapper = create_decorator;
        descriptor.struct_size = sizeof(descriptor);
        descriptor.kind.ptr = "watch-decorator";
        descriptor.kind.len = strlen(descriptor.kind.ptr);
        descriptor.display_name = descriptor.kind;
        descriptor.layer_type = OvStoragePlugin_LayerType_Wrapper;
        assert(ovc_registry_register_builtin_kind(
                   registry, &descriptor, NULL, &plugin, &error) == OvStorage_Status_Ok);
        assert(ovstorage_stack_add_layer(stack, registry, "decorator",
                                         "watch-decorator", &error) == OvStorage_Status_Ok);
        assert(ovstorage_stack_set_inner(stack, "decorator", "files", &error) ==
               OvStorage_Status_Ok);
    }
    assert(ovstorage_stack_set_root(stack, decorated ? "decorator" : "files",
                                    &error) == OvStorage_Status_Ok);
    assert(ovstorage_connection_request_add_config(request, "root",
        ovstorage_config_value_create_string(fixture->root_url)));
    assert(ovstorage_stack_add_connection(stack, "files", &request, &error) ==
           OvStorage_Status_Ok);
    assert(request == NULL);
    options.runtime_threads = 2;
    assert(ovstorage_stack_build(stack, &options, &fixture->handle, &error) ==
           OvStorage_Status_Ok);
    ovstorage_registry_destroy(registry);
    ovstorage_error_clear(&error);
}

static void fixture_destroy_handle(FileFixture *fixture)
{
    if (fixture->handle != NULL) {
        ovstorage_layer_handle_destroy(fixture->handle);
        fixture->handle = NULL;
    }
}

static void fixture_clear(FileFixture *fixture)
{
    fixture_destroy_handle(fixture);
    assert(rmdir(fixture->a) == 0);
    assert(rmdir(fixture->b) == 0);
    assert(rmdir(fixture->directory) == 0);
}

static void test_members(void)
{
    FileFixture fixture;
    WatchResult a, b;
    char path[WATCH_PATH_SIZE];
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start(fixture.handle, fixture.a_url, &a);
    watch_start(fixture.handle, fixture.a_url, &b);
    join_path(path, sizeof(path), fixture.a, "immediate");
    write_file(path);
    wait_count(&a, &a.objects, 1);
    wait_count(&b, &b.objects, 1);
    stop_watch(&a);
    assert(unlink(path) == 0);
    join_path(path, sizeof(path), fixture.a, "resumed");
    write_file(path);
    wait_count(&b, &b.resumed, 1);
    stop_watch(&b);
    fixture_destroy_handle(&fixture);
    assert(a.opened == 1 && b.opened == 1);
    assert(a.created == 1 && a.terminals == 1);
    result_clear(&a);
    result_clear(&b);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
}

static void test_missing(void)
{
    FileFixture fixture;
    WatchResult a, b, absent;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    result_init(&absent);
    watch_start(fixture.handle, fixture.a_url, &a);
    watch_start(fixture.handle, fixture.a_url, &b);
    assert(rmdir(fixture.a) == 0);
    wait_terminal(&a, OvStorage_Status_NotFound);
    wait_terminal(&b, OvStorage_Status_NotFound);
    ovstorage_watch_directory(fixture.handle, fixture.a_url, NULL, absent.cancel,
                              watch_callback, &absent);
    wait_terminal(&absent, OvStorage_Status_NotFound);
    fixture_destroy_handle(&fixture);
    assert(a.opened == 1 && b.opened == 1 && absent.opened == 0);
    result_clear(&a);
    result_clear(&b);
    result_clear(&absent);
    make_directory(fixture.a);
    fixture_clear(&fixture);
}

static void test_unreadable_sibling(void)
{
#if !defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char path[WATCH_PATH_SIZE];
    if (geteuid() == 0) {
        puts("watch unreadable sibling: skipped for root");
        return;
    }
    fixture_init(&fixture, false);
    result_init(&result);
    /* A nonrecursive root watcher sees the unreadable sibling's directory
     * entry without attempting to enumerate its contents. */
    watch_start(fixture.handle, fixture.root_url, &result);
    assert(chmod(fixture.b, 0000) == 0);
    join_path(path, sizeof(path), fixture.directory, "resumed");
    write_file(path);
    wait_count(&result, &result.resumed, 1);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    assert(result.opened == 1);
    result_clear(&result);
    assert(chmod(fixture.b, 0700) == 0);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
#else
    puts("watch unreadable sibling: skipped on Windows");
#endif
}

typedef struct DestroyHandle {
    FileFixture *fixture;
    WatchResult *returned;
} DestroyHandle;

static void destroy_handle_thread(void *context)
{
    DestroyHandle *destroy = context;
    WatchResult *returned = destroy->returned;
    fixture_destroy_handle(destroy->fixture);
    assert(ovc_mutex_lock(&returned->mutex) == 0);
    ++returned->io_completed;
    assert(ovc_cond_broadcast(&returned->changed) == 0);
    assert(ovc_mutex_unlock(&returned->mutex) == 0);
}

static void test_self_cancel_and_destroy(void)
{
    FileFixture fixture;
    WatchResult a, b, c;
    char path[WATCH_PATH_SIZE];
    ovc_thread destroyer;
    DestroyHandle destroy;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    result_init(&c);
    a.self_cancel = true;
    watch_start(fixture.handle, fixture.a_url, &a);
    join_path(path, sizeof(path), fixture.a, "cancel-in-callback");
    write_file(path);
    wait_terminal(&a, OvStorage_Status_Cancelled);
    watch_start(fixture.handle, fixture.a_url, &b);
    watch_start(fixture.handle, fixture.b_url, &c);
    destroy.fixture = &fixture;
    destroy.returned = &a;
    assert(ovc_thread_create(&destroyer, destroy_handle_thread, &destroy) == 0);
    wait_terminal(&b, OvStorage_Status_Cancelled);
    wait_terminal(&c, OvStorage_Status_Cancelled);
    wait_count(&a, &a.io_completed, 1);
    assert(ovc_thread_join(&destroyer) == 0);
    assert(a.objects == 1 && a.opened == 1);
    result_clear(&a);
    result_clear(&b);
    result_clear(&c);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
}

/* A slow callback in one subscriber must not delay another subscriber of the
 * same watch. `a` parks in its first callback until this test unparks it,
 * and that comes only after `b` has seen the next change while `a` is
 * parked. A `b` serialized behind `a`'s callback could see that change only
 * once `a` had returned, which it cannot do parked, so the wait for `b` runs
 * into its deadline instead. No clock bounds `b`'s latency: the only
 * deadlines are the 30 s every wait in this file carries, and the parked
 * callback itself waits without one. */
static void test_slow_callback(void)
{
    FileFixture fixture;
    WatchResult a, b;
    char first[WATCH_PATH_SIZE], second[WATCH_PATH_SIZE];
    uint64_t deadline;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    a.park_first = true;
    watch_start(fixture.handle, fixture.a_url, &a);
    watch_start(fixture.handle, fixture.a_url, &b);
    join_path(first, sizeof(first), fixture.a, "first");
    write_file(first);
    deadline = ovc_monotonic_ns() + WATCH_TIMEOUT_NS;
    assert(ovc_mutex_lock(&a.mutex) == 0);
    while (!a.parked) {
        wait_tick(&a.changed, &a.mutex, deadline);
    }
    assert(ovc_mutex_unlock(&a.mutex) == 0);
    wait_count(&b, &b.objects, 1);
    join_path(second, sizeof(second), fixture.a, "resumed");
    write_file(second);
    wait_count(&b, &b.resumed, 1);
    assert(ovc_mutex_lock(&a.mutex) == 0);
    assert(a.parked);
    a.unpark = true;
    assert(ovc_cond_broadcast(&a.changed) == 0);
    assert(ovc_mutex_unlock(&a.mutex) == 0);
    stop_watch(&b);
    stop_watch(&a);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&b);
    assert(unlink(first) == 0 && unlink(second) == 0);
    fixture_clear(&fixture);
}

static void test_flood(void)
{
    FileFixture fixture;
    WatchResult blocked, observer;
    char path[WATCH_PATH_SIZE], leaf[32];
    unsigned index;
    size_t scans;
    uint64_t deadline;
    fixture_init(&fixture, false);
    result_init(&blocked);
    result_init(&observer);
    blocked.block_open = true;
    blocked.expect_gap = true;
    watch_start(fixture.handle, fixture.a_url, &blocked);
    watch_start(fixture.handle, fixture.a_url, &observer);
    for (index = 0; index < FLOOD_COUNT; ++index) {
        (void)snprintf(leaf, sizeof(leaf), "flood-%04u", index);
        join_path(path, sizeof(path), fixture.a, leaf);
        write_file(path);
        /* The observer drains between batches; the blocked member accumulates
         * the entire flood. This keeps the observer from overflowing too. */
        if ((index + 1) % 256 == 0) {
            wait_count(&observer, &observer.created, index + 1);
        }
    }
    wait_count(&observer, &observer.created, FLOOD_COUNT);
    /* Only this group is live. The next scheduled scan proves the previous
     * scan has finished publishing to BOTH members, regardless of ordering. */
    scans = ovc_file_watch_scan_count();
    deadline = ovc_monotonic_ns() + WATCH_TIMEOUT_NS;
    while (ovc_file_watch_scan_count() == scans) {
        assert(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    assert(ovc_mutex_lock(&blocked.mutex) == 0);
    assert(blocked.objects == 0 && blocked.lapsed == 0);
    blocked.release = true;
    assert(ovc_cond_broadcast(&blocked.changed) == 0);
    assert(ovc_mutex_unlock(&blocked.mutex) == 0);
    wait_count(&blocked, &blocked.lapsed, 1);
    /* A fresh mutation after the gap must arrive, not just a queued suffix. */
    join_path(path, sizeof(path), fixture.a, "resumed");
    write_file(path);
    wait_count(&blocked, &blocked.resumed, 1);
    stop_watch(&blocked);
    stop_watch(&observer);
    fixture_destroy_handle(&fixture);
    assert(blocked.lapsed == 1 && observer.lapsed == 0);
    result_clear(&blocked);
    result_clear(&observer);
    assert(unlink(path) == 0);
    for (index = 0; index < FLOOD_COUNT; ++index) {
        (void)snprintf(leaf, sizeof(leaf), "flood-%04u", index);
        join_path(path, sizeof(path), fixture.a, leaf);
        assert(unlink(path) == 0);
    }
    fixture_clear(&fixture);
}

static void stat_complete(OvStorage_Status status, OvStorage_Info *info,
                           const OvStorage_Error *error, void *context)
{
    WatchResult *result = context;
    assert(status == OvStorage_Status_Ok && error == NULL && info != NULL);
    assert(info->has_size && info->size == strlen("watch payload"));
    ovstorage_info_destroy(info);
    assert(ovc_mutex_lock(&result->mutex) == 0);
    ++result->io_completed;
    assert(ovc_cond_broadcast(&result->changed) == 0);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static void read_complete(OvStorage_Status status, OvStorage_Bytes bytes,
                           OvStorage_Info *info, const OvStorage_Error *error,
                           void *context)
{
    assert(bytes.len == strlen("watch payload"));
    assert(memcmp(bytes.data, "watch payload", bytes.len) == 0);
    ovstorage_bytes_destroy(&bytes);
    stat_complete(status, info, error, context);
}

static void test_scan_isolation(void)
{
    FileFixture fixture;
    WatchResult a, b;
    ovc_completion_latch release;
    char native[WATCH_PATH_SIZE], a_path[WATCH_PATH_SIZE], b_path[WATCH_PATH_SIZE];
    char address[WATCH_URL_SIZE];
    size_t scans;
    uint64_t deadline;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    assert(ovc_completion_latch_init(&release) == 0);
    memcpy(native, fixture.a, strlen(fixture.a) + 1);
#if defined(_WIN32)
    {
        size_t index;
        for (index = 0; native[index] != '\0'; ++index) {
            if (native[index] == '/') {
                native[index] = '\\';
            }
        }
    }
#endif
    /* Install before the first scheduled scan; baseline capture is exempt. */
    ovc_file_watch_test_block_scans(native, &release);
    scans = ovc_file_watch_scan_count();
    watch_start(fixture.handle, fixture.a_url, &a);
    deadline = ovc_monotonic_ns() + WATCH_TIMEOUT_NS;
    while (ovc_file_watch_scan_count() == scans) {
        assert(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    watch_start(fixture.handle, fixture.b_url, &b);
    join_path(a_path, sizeof(a_path), fixture.a, "resumed");
    join_path(b_path, sizeof(b_path), fixture.b, "resumed");
    write_file(a_path);
    write_file(b_path);
    make_url(address, sizeof(address), b_path);
    ovstorage_stat(fixture.handle, address, NULL, NULL, stat_complete, &b);
    ovstorage_read_bytes(fixture.handle, address, NULL, NULL, read_complete, &b);
    wait_count(&b, &b.io_completed, 2);
    wait_count(&b, &b.resumed, 1);
    assert(ovc_mutex_lock(&a.mutex) == 0);
    assert(a.objects == 0 && a.terminals == 0);
    assert(ovc_mutex_unlock(&a.mutex) == 0);
    ovc_file_watch_test_block_scans(NULL, NULL);
    assert(ovc_completion_latch_complete(&release) == 0);
    wait_count(&a, &a.resumed, 1);
    stop_watch(&a);
    stop_watch(&b);
    fixture_destroy_handle(&fixture);
    assert(ovc_completion_latch_destroy(&release) == 0);
    result_clear(&a);
    result_clear(&b);
    assert(unlink(a_path) == 0 && unlink(b_path) == 0);
    fixture_clear(&fixture);
}

static void direct_complete(OvStoragePlugin_FfiStatus status, void *value,
                             OvStoragePlugin_Error *error, void *context)
{
    WatchResult *result = context;
    assert(status == OvStoragePlugin_FFI_STATUS_OK && value == NULL && error == NULL);
    assert(ovc_mutex_lock(&result->mutex) == 0);
    assert(result->open_completions == 0);
    ++result->open_completions;
    assert(ovc_cond_broadcast(&result->changed) == 0);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static void direct_event(void *context, OvStoragePlugin_BackendChangeEvent event)
{
    WatchResult *result = context;
    assert(ovc_mutex_lock(&result->mutex) == 0);
    assert(result->open_completions == 1 && result->terminals == 0);
    assert(!result->in_callback);
    result->in_callback = true;
    assert(event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(event.object.address.len > 7);
    assert(memcmp(event.object.address.ptr, "tagged:", 7) == 0);
    ++result->objects;
    ++result->tagged;
    ovstorage_plugin_backend_change_event_free(&event);
    result->in_callback = false;
    assert(ovc_cond_broadcast(&result->changed) == 0);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static void direct_terminal(void *context, uint32_t step,
                             OvStoragePlugin_Error *error)
{
    WatchResult *result = context;
    assert(ovc_mutex_lock(&result->mutex) == 0);
    assert(result->open_completions == 1 && result->terminals == 0);
    assert(!result->in_callback);
    assert(step == OvStoragePlugin_StreamStep_Ended && error == NULL);
    ++result->terminals;
    result->status = OvStorage_Status_Ok;
    assert(ovc_cond_broadcast(&result->changed) == 0);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static void test_decorated_wrapper(void)
{
    FileFixture fixture;
    WatchResult public_result, direct;
    OvStoragePlugin_LayerHandle exported = {0};
    OvStoragePlugin_WatchDirectoryRequest request = {0};
    OvStoragePlugin_ChangeSink sink = {0};
    OvStoragePlugin_CancelTokenFFI cancel;
    OvStorage_Error error = {0};
    char path[WATCH_PATH_SIZE];
    size_t pumps = ovc_stream_pump_live_count();
    fixture_init(&fixture, true);
    result_init(&public_result);
    result_init(&direct);
    watch_start(fixture.handle, fixture.a_url, &public_result);
    assert(ovstorage_export_handle(fixture.handle, &exported, &error) == OvStorage_Status_Ok);
    request.struct_size = sizeof(request);
    request.prefix.len = strlen(fixture.a_url);
    request.prefix.ptr = ovc_abi_copy_bytes(fixture.a_url, request.prefix.len);
    assert(request.prefix.ptr != NULL);
    request.options.struct_size = sizeof(request.options);
    request.options.poll_interval_ms = WATCH_POLL_MS;
    sink.struct_size = sizeof(sink);
    sink.context = &direct;
    sink.on_event = direct_event;
    sink.on_terminal = direct_terminal;
    cancel = ovc_cancel_token_mint(direct.cancel);
    exported.vtable->watch_directory_push(&exported, &request, &cancel,
                                           &sink, direct_complete, &direct);
    wait_count(&direct, &direct.open_completions, 1);
    join_path(path, sizeof(path), fixture.a, "decorated");
    write_file(path);
    wait_count(&public_result, &public_result.tagged, 1);
    wait_count(&direct, &direct.tagged, 1);
    assert(ovc_stream_pump_live_count() == pumps);
    stop_watch(&public_result);
    ovstorage_cancel_token_cancel(direct.cancel);
    wait_terminal(&direct, OvStorage_Status_Ok);
    cancel.drop(cancel.state);
    exported.vtable->drop(exported.state);
    fixture_destroy_handle(&fixture);
    assert(public_result.tagged == public_result.objects);
    assert(direct.tagged == direct.objects);
    assert(ovc_stream_pump_live_count() == pumps);
    result_clear(&public_result);
    result_clear(&direct);
    ovstorage_error_clear(&error);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
}

static void test_incompatible_handles(void)
{
    FileFixture fixture;
    unsigned scenario;
    fixture_init(&fixture, false);
    for (scenario = 0; scenario < 2; ++scenario) {
        OvStoragePlugin_LayerHandle exported = {0};
        OvStoragePlugin_LayerVTableV1 table;
        OvStorage_LayerHandle *imported = NULL;
        OvStorage_Error error = {0};
        assert(ovstorage_export_handle(fixture.handle, &exported, &error) ==
               OvStorage_Status_Ok);
        table = *exported.vtable;
        if (scenario == 0) {
            table.abi_version = 26;
        } else {
            table.watch_directory_push = NULL;
        }
        exported.vtable = &table;
        assert(ovstorage_import_handle(exported, &imported, &error) ==
               OvStorage_Status_IncompatibleType);
        assert(imported == NULL && error.code == OvStorage_Status_IncompatibleType);
        ovstorage_error_clear(&error);
    }
    fixture_clear(&fixture);
}

int ovstorage_c_source_watch_push_contracts(void)
{
    test_members();
    test_missing();
    test_unreadable_sibling();
    test_self_cancel_and_destroy();
    test_slow_callback();
    test_flood();
    test_scan_isolation();
    test_decorated_wrapper();
    test_incompatible_handles();
    return 0;
}
