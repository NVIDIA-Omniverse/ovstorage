/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. */
/* SPDX-License-Identifier: Apache-2.0 */

#if !defined(OVSTORAGE_CC_TEST_NATIVE_WATCH_COMMON_H)
#define OVSTORAGE_CC_TEST_NATIVE_WATCH_COMMON_H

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
#if !defined(_WIN32)
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/time.h>
#endif
#if defined(_WIN32)
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#endif

#if defined(NDEBUG)
#error "native watch contracts require assertions"
#endif

void ovc_file_watch_test_force_remote_filesystem(bool force);
void ovc_file_watch_test_fail_next_native_watch(void);
int ovc_file_watch_test_source_mode(const char *native_path, bool recursive);
void ovc_file_watch_test_inject_overflow(void);
size_t ovc_file_watch_scan_count(void);
size_t ovc_file_watch_test_scan_round(void);
void ovc_file_watch_test_block_scans(const char *native_path,
                                    ovc_completion_latch *release);
int ovc_file_watch_test_quiesce(const char *native_path, bool recursive,
                                uint64_t timeout_ns);
void ovc_file_watch_test_hold_next_activation(ovc_completion_latch *hold);
void ovc_file_watch_test_native_handles(size_t *open_handles,
                                        size_t *closed_on_completion);
void ovc_file_watch_test_hold_completions(bool hold);
size_t ovc_file_watch_test_native_teardown_drains(void);
size_t ovc_file_watch_test_withheld_denials(void);
void ovc_file_watch_test_slow_live_scans(uint64_t delay_ms);
void ovc_file_watch_test_live_scan_record(size_t *live_scans,
                                          uint64_t *min_gap_ns);
size_t ovc_file_watch_test_overflows_injected(void);
void ovc_file_watch_test_simulate_root_denial(const char *native_path,
                                              unsigned scans);
void ovc_file_watch_test_hold_descent(const char *native_path,
                                      ovc_completion_latch *reached,
                                      ovc_completion_latch *release);
void ovc_file_watch_test_hold_listing(const char *native_path,
                                      ovc_completion_latch *reached,
                                      ovc_completion_latch *release);
#if defined(_WIN32)
void ovc_file_test_win32_refuse_attributes(const char *name, unsigned long error);
#endif

#define SOURCE_POLLING 0
#define SOURCE_NATIVE 1

#define WATCH_POLL_MS 100
#define RENAME_RETRY_NS UINT64_C(2000000000)
#define WATCH_TIMEOUT_NS UINT64_C(30000000000)
#define WATCH_PATH_SIZE (OVC_TEMP_DIR_PATH_MAX + 64)
#define WATCH_URL_SIZE (3 * WATCH_PATH_SIZE + 16)

/* Failure reports. A check of something a contract observed (a count, a
 * terminal status, a source mode, a deadline) names the contract and line it
 * sits on and the expected and the actual value, then reports every watch
 * result the contract has live (its events, terminal count, status, code
 * name and message) and aborts. Every failure path reports them, so a watch
 * that ended unexpectedly is named whichever check notices first. Each
 * contract runs alone in a child process (tests/native_watch.rs), so the
 * abort fails that contract only and the parent prints this report under the
 * test's name. Plain assert() is kept for plumbing that cannot fail on a
 * working host (a mutex lock, a path that fits its buffer). */
typedef struct WatchResult WatchResult;

static inline void watch_report_live(const WatchResult *held);

/* Report every live watch result and abort. `held` is the result whose
 * mutex the calling thread holds, or NULL; it is read under that hold, and
 * every other result under a bounded try-lock (see watch_report_live). */
static inline void watch_fail_held(const WatchResult *held)
{
    watch_report_live(held);
    (void)fflush(stdout);
    (void)fflush(stderr);
    abort();
}

static inline void watch_fail(void)
{
    watch_fail_held(NULL);
}

static inline const char *watch_status_name(OvStorage_Status status)
{
    switch (status) {
    case OvStorage_Status_Ok: return "Ok";
    case OvStorage_Status_NotFound: return "NotFound";
    case OvStorage_Status_AlreadyExists: return "AlreadyExists";
    case OvStorage_Status_PermissionDenied: return "PermissionDenied";
    case OvStorage_Status_PreconditionFailed: return "PreconditionFailed";
    case OvStorage_Status_Conflict: return "Conflict";
    case OvStorage_Status_DirectoryNotEmpty: return "DirectoryNotEmpty";
    case OvStorage_Status_Unsupported: return "Unsupported";
    case OvStorage_Status_InvalidArgument: return "InvalidArgument";
    case OvStorage_Status_ObjectModified: return "ObjectModified";
    case OvStorage_Status_NoRoute: return "NoRoute";
    case OvStorage_Status_Transient: return "Transient";
    case OvStorage_Status_Cancelled: return "Cancelled";
    case OvStorage_Status_IncompatibleType: return "IncompatibleType";
    case OvStorage_Status_ResourceExhausted: return "ResourceExhausted";
    case OvStorage_Status_PartialCompletion: return "PartialCompletion";
    case OvStorage_Status_PluginRejected: return "PluginRejected";
    case OvStorage_Status_ReadCapExceeded: return "ReadCapExceeded";
    case OvStorage_Status_AlreadyInitialized: return "AlreadyInitialized";
    case OvStorage_Status_Internal: return "Internal";
    }
    return "unknown status";
}

static inline void watch_fail_line(const char *contract, int line)
{
    fprintf(stderr, "native_watch FAILED in %s at line %d: ", contract, line);
}

/* `condition`, which the contract requires, is false. */
#define watch_expect(condition)                                          \
    do {                                                                 \
        if (!(condition)) {                                              \
            watch_fail_line(__func__, __LINE__);                         \
            fprintf(stderr, "check failed: %s\n", #condition);           \
            watch_fail();                                                \
        }                                                                \
    } while (0)

/* `actual` must equal `expected`; both are reported. */
#define watch_expect_eq(actual, expected)                                \
    do {                                                                 \
        long long watch_actual_ = (long long)(actual);                   \
        long long watch_expected_ = (long long)(expected);               \
        if (watch_actual_ != watch_expected_) {                          \
            watch_fail_line(__func__, __LINE__);                         \
            fprintf(stderr, "%s is %lld, expected %s (%lld)\n", #actual, \
                    watch_actual_, #expected, watch_expected_);          \
            watch_fail();                                                \
        }                                                                \
    } while (0)

/* `actual` must be at least `minimum`; both are reported. */
#define watch_expect_ge(actual, minimum)                                 \
    do {                                                                 \
        unsigned long long watch_actual_ = (unsigned long long)(actual); \
        unsigned long long watch_minimum_ =                              \
            (unsigned long long)(minimum);                               \
        if (watch_actual_ < watch_minimum_) {                            \
            watch_fail_line(__func__, __LINE__);                         \
            fprintf(stderr, "%s is %llu, expected at least %s (%llu)\n", \
                    #actual, watch_actual_, #minimum, watch_minimum_);   \
            watch_fail();                                                \
        }                                                                \
    } while (0)

/* `actual` must be at most `maximum`; both are reported. */
#define watch_expect_le(actual, maximum)                                 \
    do {                                                                 \
        unsigned long long watch_actual_ = (unsigned long long)(actual); \
        unsigned long long watch_maximum_ =                              \
            (unsigned long long)(maximum);                               \
        if (watch_actual_ > watch_maximum_) {                            \
            watch_fail_line(__func__, __LINE__);                         \
            fprintf(stderr, "%s is %llu, expected at most %s (%llu)\n",  \
                    #actual, watch_actual_, #maximum, watch_maximum_);   \
            watch_fail();                                                \
        }                                                                \
    } while (0)

static inline void sleep_ms(uint64_t ms)
{
    ovc_mutex mutex;
    ovc_cond changed;
    uint64_t deadline = ovc_monotonic_ns() + ms * UINT64_C(1000000);
    assert(ovc_mutex_init(&mutex) == 0);
    assert(ovc_cond_init(&changed) == 0);
    assert(ovc_mutex_lock(&mutex) == 0);
    while (ovc_monotonic_ns() < deadline) {
        int rc = ovc_cond_timedwait_ns(&changed, &mutex, UINT64_C(1000000));
        assert(rc == 0 || rc == ETIMEDOUT);
    }
    assert(ovc_mutex_unlock(&mutex) == 0);
    assert(ovc_cond_destroy(&changed) == 0);
    assert(ovc_mutex_destroy(&mutex) == 0);
}

/* Wait until the group watching `path` is quiet: no scan in flight, none
 * pending or due, nothing unread from the kernel. The scans that open and
 * arming schedule are then over and nothing is queued behind them. */
static inline void await_group_quiet_at(const char *path, bool recursive,
                                        const char *contract, int line)
{
    int rc = ovc_file_watch_test_quiesce(path, recursive,
                                         UINT64_C(5000000000));
    if (rc != 0) {
        watch_fail_line(contract, line);
        fprintf(stderr, "the %s group watching %s %s\n",
                recursive ? "recursive" : "flat", path,
                rc > 0 ? "was not quiet within 5 s"
                       : "is not live: it never settled, or every member "
                         "has ended (see each watch's terminal below)");
        watch_fail();
    }
}
#define await_group_quiet(path, recursive) \
    await_group_quiet_at((path), (recursive), __func__, __LINE__)

static inline const char *watch_source_name(int mode)
{
    return mode == SOURCE_NATIVE    ? "native"
           : mode == SOURCE_POLLING ? "polling"
                                    : "none: no live group (never settled, "
                                      "or every member has ended)";
}

/* A group settles its source on its first scan, right after open. Wait for
 * the group watching `path` to settle, then require the expected source. */
static inline void await_source_mode_at(const char *path, bool recursive,
                                        int expected, const char *contract,
                                        int line)
{
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    int mode;
    while ((mode = ovc_file_watch_test_source_mode(path, recursive)) < 0 &&
           ovc_monotonic_ns() < deadline) {
        sleep_ms(1);
    }
    if (mode != expected) {
        watch_fail_line(contract, line);
        fprintf(stderr, "the %s group watching %s has source %s, expected %s\n",
                recursive ? "recursive" : "flat", path,
                watch_source_name(mode), watch_source_name(expected));
        watch_fail();
    }
}
#define await_source_mode(path, recursive, expected) \
    await_source_mode_at((path), (recursive), (expected), __func__, __LINE__)

static inline void join_path(char *out, size_t capacity,
                             const char *directory, const char *leaf)
{
    int n = snprintf(out, capacity, "%s/%s", directory, leaf);
    assert(n > 0 && (size_t)n < capacity);
}

static inline void make_url(char *out, size_t capacity, const char *path)
{
    char encoded[WATCH_URL_SIZE];
    int n;
    assert(test_file_url_path(path, encoded, sizeof(encoded)) == 0);
    n = snprintf(out, capacity, "file://%s", encoded);
    assert(n > 0 && (size_t)n < capacity);
}

static inline void make_directory(const char *path)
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

static inline void write_content(const char *path, const char *content)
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
    assert(fputs(content, file) >= 0);
    assert(fclose(file) == 0);
}

static inline void write_file(const char *path)
{
    write_content(path, "watch payload");
}

/* Rename `source` to `destination` (no replace). On Windows a transient hold
 * is retried for `budget_ns`; a budget of 0 makes one attempt. Returns 0 or
 * -1. */
static inline int rename_path_within(const char *source, const char *destination,
                                     uint64_t budget_ns)
{
#if defined(_WIN32)
    wchar_t *wide_source = ovc_test_wide_path(source);
    wchar_t *wide_destination = ovc_test_wide_path(destination);
    BOOL moved;
    assert(wide_source != NULL && wide_destination != NULL);
    moved = ovc_win32_move_file(wide_source, wide_destination, 0,
                                ovc_win32_transient_deadline_after(budget_ns));
    free(wide_source);
    free(wide_destination);
    return moved ? 0 : -1;
#else
    (void)budget_ns;
    return rename(source, destination);
#endif
}

static inline int rename_path(const char *source, const char *destination)
{
    return rename_path_within(source, destination, RENAME_RETRY_NS);
}

#if defined(_WIN32)
#if !defined(SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif
#endif
/* A directory symbolic link at `link` to `target`. */
static inline void make_directory_link(const char *link, const char *target)
{
#if defined(_WIN32)
    wchar_t *wide_link = ovc_test_wide_path(link);
    wchar_t *wide_target = ovc_test_wide_path(target);
    assert(wide_link != NULL && wide_target != NULL);
    assert(CreateSymbolicLinkW(wide_link, wide_target,
                               SYMBOLIC_LINK_FLAG_DIRECTORY |
                                   SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    free(wide_link);
    free(wide_target);
#else
    assert(symlink(target, link) == 0);
#endif
}

static inline void set_env(const char *name, const char *value)
{
#if defined(_WIN32)
    assert(_putenv_s(name, value) == 0);
#else
    assert(setenv(name, value, 1) == 0);
#endif
}

static inline void unset_env(const char *name)
{
#if defined(_WIN32)
    /* An empty value removes the variable from the CRT environment. */
    assert(_putenv_s(name, "") == 0);
#else
    assert(unsetenv(name) == 0);
#endif
}

struct WatchResult {
    ovc_mutex mutex;
    ovc_cond changed;
    OvStorage_CancelToken *cancel;
    /* The variable this result is and the contract that opened it, named in
     * every failure report about it. */
    const char *label;
    const char *contract;
    unsigned opened;
    unsigned objects;
    unsigned created;
    unsigned modified;
    unsigned deleted;
    /* Created events whose address contains `needle`, when one is set. */
    const char *needle;
    unsigned needle_created;
    /* The largest size any object event whose address contains `needle`
     * carried. */
    uint64_t needle_max_size;
    unsigned terminals;
    OvStorage_Status status;
    /* The terminal error's code name (NULL when it has none, or for Ok) and
     * message (empty for Ok), copied while its callback runs. */
    const char *code_name;
    char message[512];
    uint64_t callback_enter_ns;
    bool in_callback;
    bool measure_latency;
};

/* The results result_init has set up and result_clear has not torn down yet,
 * in this translation unit: the watches of the contract running. */
#define WATCH_RESULTS_MAX 8
static WatchResult *g_watch_results[WATCH_RESULTS_MAX];

/* A name as the contract spells it, without the `&` of `&result`. */
static inline const char *watch_name(const char *spelled)
{
    return spelled[0] == '&' ? spelled + 1 : spelled;
}

/* Everything `result` has seen, for a failure report. The caller holds
 * result->mutex. */
static inline void watch_report(const WatchResult *result)
{
    fprintf(stderr,
            "  watch %s (opened in %s): opened=%u objects=%u created=%u "
            "modified=%u deleted=%u needle_created=%u needle_max_size=%llu "
            "terminals=%u in_callback=%d\n",
            result->label, result->contract, result->opened, result->objects,
            result->created, result->modified, result->deleted,
            result->needle_created,
            (unsigned long long)result->needle_max_size, result->terminals,
            (int)result->in_callback);
    if (result->terminals != 0) {
        fprintf(stderr,
                "  watch %s terminal: %s (%d), code name %s, message \"%s\"\n",
                result->label, watch_status_name(result->status),
                (int)result->status,
                result->code_name == NULL ? "(none)" : result->code_name,
                result->message);
    }
}

/* Try to take `result`'s mutex, for up to `budget_ms`; true when held. */
static inline bool watch_try_lock_within(WatchResult *result, uint64_t budget_ms)
{
    uint64_t deadline = ovc_monotonic_ns() + budget_ms * UINT64_C(1000000);
    for (;;) {
#if defined(_WIN32)
        if (TryAcquireSRWLockExclusive(&result->mutex.native)) {
            return true;
        }
#else
        if (pthread_mutex_trylock(&result->mutex.native) == 0) {
            return true;
        }
#endif
        if (ovc_monotonic_ns() >= deadline) {
            return false;
        }
        sleep_ms(1);
    }
}

/* Report every live result, each read under its mutex: `held`, whose mutex
 * the calling thread holds, directly, and every other one under a try-lock
 * bounded at 100 ms. A result whose mutex stays taken (another thread failing
 * at the same moment while holding it) is named as busy and not read, so
 * the failing thread never blocks on another and always reaches abort(),
 * and no field is ever read while a callback writes it. */
static inline void watch_report_live(const WatchResult *held)
{
    size_t index;
    bool any = false;
    for (index = 0; index < WATCH_RESULTS_MAX; ++index) {
        WatchResult *result = g_watch_results[index];
        if (result == NULL) {
            continue;
        }
        any = true;
        if (result == held) {
            watch_report(result);
        } else if (watch_try_lock_within(result, 100)) {
            watch_report(result);
            assert(ovc_mutex_unlock(&result->mutex) == 0);
        } else {
            fprintf(stderr,
                    "  watch %s (opened in %s): busy for 100 ms (another "
                    "thread holds it), not read\n",
                    result->label, result->contract);
        }
    }
    if (!any) {
        fprintf(stderr, "  no watch result is live\n");
    }
}

/* As watch_expect, for a check made while holding `result`'s mutex. */
#define watch_expect_held(condition, result)                            \
    do {                                                                \
        if (!(condition)) {                                             \
            watch_fail_line(__func__, __LINE__);                        \
            fprintf(stderr, "check failed: %s\n", #condition);          \
            watch_fail_held(result);                                    \
        }                                                               \
    } while (0)

static inline void result_init_at(WatchResult *result, const char *label,
                                  const char *contract)
{
    memset(result, 0, sizeof(*result));
    result->label = watch_name(label);
    result->contract = contract;
    assert(ovc_mutex_init(&result->mutex) == 0);
    assert(ovc_cond_init(&result->changed) == 0);
    result->cancel = ovstorage_cancel_token_create();
    assert(result->cancel != NULL);
    {
        size_t index = 0;
        while (index < WATCH_RESULTS_MAX && g_watch_results[index] != NULL) {
            ++index;
        }
        assert(index < WATCH_RESULTS_MAX);
        g_watch_results[index] = result;
    }
}
#define result_init(result) result_init_at((result), #result, __func__)

/* A result is cleared once its watch has ended: exactly one terminal, and
 * no callback running. */
static inline void result_clear_at(WatchResult *result, const char *contract,
                                   int line)
{
    assert(ovc_mutex_lock(&result->mutex) == 0);
    if (result->in_callback || result->terminals != 1) {
        watch_fail_line(contract, line);
        fprintf(stderr,
                "watch %s is cleared with %u terminals and a callback %s; "
                "expected one terminal and no callback running\n",
                result->label, result->terminals,
                result->in_callback ? "running" : "not running");
        watch_fail_held(result);
    }
    assert(ovc_mutex_unlock(&result->mutex) == 0);
    {
        size_t index;
        for (index = 0; index < WATCH_RESULTS_MAX; ++index) {
            if (g_watch_results[index] == result) {
                g_watch_results[index] = NULL;
            }
        }
    }
    ovstorage_cancel_token_destroy(result->cancel);
    assert(ovc_cond_destroy(&result->changed) == 0);
    assert(ovc_mutex_destroy(&result->mutex) == 0);
}
#define result_clear(result) result_clear_at((result), __func__, __LINE__)

/* Wait for one more callback on `result`, or a tick; the caller holds its
 * mutex. */
static inline void watch_wait_tick(WatchResult *result)
{
    int rc = ovc_cond_timedwait_ns(&result->changed, &result->mutex,
                                   UINT64_C(1000000));
    assert(rc == 0 || rc == ETIMEDOUT);
}

/* Wait until `*field` (named `field_name`) of `result` reaches `expected`.
 * A watch that has ended delivers nothing more, so its terminal fails the
 * wait at once rather than at the deadline. */
static inline void wait_count_at(WatchResult *result, const unsigned *field,
                                 const char *field_name, unsigned expected,
                                 uint64_t timeout_ms, const char *contract,
                                 int line)
{
    uint64_t deadline = ovc_monotonic_ns() + timeout_ms * UINT64_C(1000000);
    assert(ovc_mutex_lock(&result->mutex) == 0);
    while (*field < expected) {
        bool ended = field != &result->terminals && result->terminals != 0;
        if (ended || ovc_monotonic_ns() >= deadline) {
            watch_fail_line(contract, line);
            fprintf(stderr, "%s is %u, expected at least %u: %s\n",
                    watch_name(field_name), *field, expected,
                    ended ? "the watch ended first"
                          : "the wait timed out");
            fprintf(stderr, "  waited up to %llu ms\n",
                    (unsigned long long)timeout_ms);
            watch_fail_held(result);
        }
        watch_wait_tick(result);
    }
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}
#define wait_count_timeout(result, field, expected, timeout_ms)       \
    wait_count_at((result), (field), #field, (expected), (timeout_ms), \
                  __func__, __LINE__)
#define wait_count(result, field, expected)                           \
    wait_count_at((result), (field), #field, (expected),              \
                  (uint64_t)(WATCH_TIMEOUT_NS / UINT64_C(1000000)),   \
                  __func__, __LINE__)

/* Wait for the watch's terminal and require exactly one, with `status`. */
static inline void wait_terminal_at(WatchResult *result,
                                    OvStorage_Status status,
                                    uint64_t timeout_ms, const char *contract,
                                    int line)
{
    uint64_t deadline = ovc_monotonic_ns() + timeout_ms * UINT64_C(1000000);
    assert(ovc_mutex_lock(&result->mutex) == 0);
    while (result->terminals == 0 && ovc_monotonic_ns() < deadline) {
        watch_wait_tick(result);
    }
    if (result->terminals != 1 || result->status != status ||
        result->in_callback) {
        watch_fail_line(contract, line);
        if (result->terminals == 0) {
            fprintf(stderr,
                    "watch %s did not end within %llu ms; expected its "
                    "terminal %s (%d)\n",
                    result->label, (unsigned long long)timeout_ms,
                    watch_status_name(status), (int)status);
        } else {
            fprintf(stderr,
                    "watch %s ended with %s (%d), expected %s (%d)\n",
                    result->label, watch_status_name(result->status),
                    (int)result->status, watch_status_name(status),
                    (int)status);
        }
        watch_fail_held(result);
    }
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}
#define wait_terminal_timeout(result, status, timeout_ms) \
    wait_terminal_at((result), (status), (timeout_ms), __func__, __LINE__)
#define wait_terminal(result, status)                                 \
    wait_terminal_at((result), (status),                              \
                     (uint64_t)(WATCH_TIMEOUT_NS / UINT64_C(1000000)), \
                     __func__, __LINE__)

/* A callback broke the watch protocol: report it, with the terminal it
 * carries if it is one, and the result, then fail. The callback holds
 * result->mutex. */
static inline void watch_callback_fail(const WatchResult *result,
                                       const char *violation, bool done,
                                       const OvStorage_Error *error)
{
    fprintf(stderr,
            "native_watch FAILED in the callback of watch %s (opened in %s): "
            "%s\n",
            result->label, result->contract, violation);
    if (done) {
        fprintf(stderr,
                "  this terminal: %s (%d), code name %s, message \"%s\"\n",
                error == NULL ? "Ok" : watch_status_name(error->code),
                error == NULL ? 0 : (int)error->code,
                error == NULL || error->code_name == NULL ? "(none)"
                                                          : error->code_name,
                error == NULL || error->message == NULL ? ""
                                                        : error->message);
    }
    watch_fail_held(result);
}

static inline void watch_callback(const OvStorage_BackendChangeEvent *event,
                                  const OvStorage_Error *error, bool done,
                                  void *context)
{
    WatchResult *result = context;
    uint64_t callback_entry_ns = 0;
    if (result->measure_latency) {
        callback_entry_ns = ovc_monotonic_ns();
    }
    assert(ovc_mutex_lock(&result->mutex) == 0);
    if (result->in_callback) {
        watch_callback_fail(result, "a callback while another one runs",
                            done, error);
    }
    if (result->terminals != 0) {
        watch_callback_fail(result,
                            done ? "a second terminal"
                                 : "an event after the terminal",
                            done, error);
    }
    result->in_callback = true;
    if (!done && result->measure_latency && event != NULL &&
        event->kind == OvStorage_BackendChangeEventKind_Object &&
        event->change_kind == OvStorage_ChangeKind_Created) {
        result->callback_enter_ns = callback_entry_ns;
    }
    if (done) {
        if (event != NULL) {
            watch_callback_fail(result, "a terminal that carries an event",
                                done, error);
        }
        result->status = error == NULL ? OvStorage_Status_Ok : error->code;
        result->code_name = error == NULL ? NULL : error->code_name;
        (void)snprintf(result->message, sizeof(result->message), "%s",
                       error == NULL || error->message == NULL
                           ? ""
                           : error->message);
        ++result->terminals;
    } else {
        if (event == NULL || error != NULL) {
            watch_callback_fail(result,
                                "an event callback without an event, or "
                                "with an error",
                                done, error);
        }
        if (event->kind == OvStorage_BackendChangeEventKind_Opened) {
            if (result->opened != 0 || result->objects != 0) {
                watch_callback_fail(result,
                                    "an Opened event after Opened or after "
                                    "an object event",
                                    done, error);
            }
            ++result->opened;
        } else {
            if (result->opened != 1) {
                watch_callback_fail(result, "an event before Opened", done,
                                    error);
            }
            if (event->kind == OvStorage_BackendChangeEventKind_Object) {
                if (event->address == NULL) {
                    watch_callback_fail(result,
                                        "an object event without an address",
                                        done, error);
                }
                ++result->objects;
                if (result->needle != NULL && event->has_size &&
                    strstr(event->address, result->needle) != NULL &&
                    event->size > result->needle_max_size) {
                    result->needle_max_size = event->size;
                }
                if (event->change_kind == OvStorage_ChangeKind_Created) {
                    ++result->created;
                    if (result->needle != NULL &&
                        strstr(event->address, result->needle) != NULL) {
                        ++result->needle_created;
                    }
                } else if (event->change_kind == OvStorage_ChangeKind_Modified) {
                    ++result->modified;
                } else if (event->change_kind == OvStorage_ChangeKind_Deleted) {
                    ++result->deleted;
                }
            }
        }
    }
    result->in_callback = false;
    assert(ovc_cond_broadcast(&result->changed) == 0);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static inline void watch_start_interval_at(OvStorage_LayerHandle *handle,
                                           const char *address,
                                           WatchResult *result,
                                           uint64_t poll_interval_ms,
                                           bool recursive,
                                           const char *contract, int line)
{
    OvStorage_WatchDirectoryOptions options = {0};
    options.poll_interval_ms = poll_interval_ms;
    options.recursive = recursive;
    ovstorage_watch_directory(handle, address, &options, result->cancel,
                              watch_callback, result);
    wait_count_at(result, &result->opened, "opened", 1,
                  (uint64_t)(WATCH_TIMEOUT_NS / UINT64_C(1000000)), contract,
                  line);
}
#define watch_start_interval(handle, address, result, poll_interval_ms,  \
                             recursive)                                  \
    watch_start_interval_at((handle), (address), (result),               \
                            (poll_interval_ms), (recursive), __func__,   \
                            __LINE__)

#define stop_watch(result)                                                 \
    do {                                                                   \
        WatchResult *watch_stopped_ = (result);                            \
        ovstorage_cancel_token_cancel(watch_stopped_->cancel);             \
        wait_terminal_at(watch_stopped_, OvStorage_Status_Cancelled,       \
                         (uint64_t)(WATCH_TIMEOUT_NS / UINT64_C(1000000)), \
                         __func__, __LINE__);                              \
    } while (0)

typedef struct FileFixture {
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char a[WATCH_PATH_SIZE];
    char b[WATCH_PATH_SIZE];
    char root_url[WATCH_URL_SIZE];
    char a_url[WATCH_URL_SIZE];
    char b_url[WATCH_URL_SIZE];
    /* With a respelled narrower root: `a` as that root spells it, and the
     * link that makes the spelling lead to `a` where the file system tells
     * letter cases apart (empty where it folds them). */
    char respelled_a_url[WATCH_URL_SIZE];
    char respelled_link[WATCH_PATH_SIZE];
    OvStorage_LayerHandle *handle;
} FileFixture;

/* `call` must return Ok; otherwise its status and `error` are reported. */
#define watch_expect_status_ok(call, error)                                \
    do {                                                                   \
        OvStorage_Status watch_status_ = (call);                           \
        if (watch_status_ != OvStorage_Status_Ok) {                        \
            watch_fail_line(__func__, __LINE__);                           \
            fprintf(stderr, "%s returned %s (%d): %s\n", #call,            \
                    watch_status_name(watch_status_), (int)watch_status_,  \
                    (error)->message == NULL ? "" : (error)->message);     \
            watch_fail();                                                  \
        }                                                                  \
    } while (0)

/* Another spelling of directory `a`: the fixture directory's name in
 * capitals. A file system that folds letter case leads it to `a` already;
 * elsewhere a link under that name does. */
static inline void fixture_respell(FileFixture *fixture)
{
    char respelled[OVC_TEMP_DIR_PATH_MAX];
    char respelled_a[WATCH_PATH_SIZE];
    size_t length = strlen(fixture->directory);
    size_t at = length;
    memcpy(respelled, fixture->directory, length + 1);
    while (at > 0 && !ovc_path_is_separator(respelled[at - 1])) {
        --at;
    }
    for (; at < length; ++at) {
        if (respelled[at] >= 'a' && respelled[at] <= 'z') {
            respelled[at] = (char)(respelled[at] - 'a' + 'A');
        }
    }
    assert(strcmp(respelled, fixture->directory) != 0);
#if defined(_WIN32)
    {
        /* A directory can be marked to tell letter cases apart: the other
         * spelling then names nothing until a link under it does. */
        wchar_t *wide = ovc_test_wide_path(respelled);
        assert(wide != NULL);
        if (GetFileAttributesW(wide) == INVALID_FILE_ATTRIBUTES) {
            make_directory_link(respelled, fixture->directory);
            memcpy(fixture->respelled_link, respelled, length + 1);
        }
        free(wide);
    }
#else
    if (symlink(fixture->directory, respelled) == 0) {
        memcpy(fixture->respelled_link, respelled, length + 1);
    } else {
        assert(errno == EEXIST);
    }
#endif
    join_path(respelled_a, sizeof(respelled_a), respelled, "a");
    make_url(fixture->respelled_a_url, sizeof(fixture->respelled_a_url),
             respelled_a);
}

/* With `narrower_root`, directory `a` is also a root of its own, one that
 * does not confine: addresses under it are served by that root and still
 * held to the jail of the root that encloses it. With `respelled` as well,
 * the narrower root is configured under another spelling of `a` and folds
 * letter case, and the enclosing root does not: an address written the
 * enclosing root's way is served under a spelling that root does not
 * enclose. With `confined_child` instead, the enclosing root does not
 * confine and `a` is a root that does: a jail below an unconfined root. */
static inline void fixture_init_roots(FileFixture *fixture, bool narrower_root,
                                      bool respelled, bool confined_child)
{
    OvStorage_Registry *registry = ovstorage_registry_create();
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = ovstorage_connection_request_create("file");
    OvStorage_StackBuildOptions options = {0};
    OvStorage_Error error = {0};
    assert(registry != NULL && stack != NULL && request != NULL);
    memset(fixture, 0, sizeof(*fixture));
    assert(ovc_temp_dir_create("ovstorage-native-watch", fixture->directory,
                               sizeof(fixture->directory)) == 0);
    join_path(fixture->a, sizeof(fixture->a), fixture->directory, "a");
    join_path(fixture->b, sizeof(fixture->b), fixture->directory, "b");
    make_directory(fixture->a);
    make_directory(fixture->b);
    make_url(fixture->root_url, sizeof(fixture->root_url), fixture->directory);
    make_url(fixture->a_url, sizeof(fixture->a_url), fixture->a);
    make_url(fixture->b_url, sizeof(fixture->b_url), fixture->b);
    watch_expect_status_ok(
        ovstorage_stack_add_layer(stack, registry, "files", "file", &error),
        &error);
    watch_expect_status_ok(ovstorage_stack_set_root(stack, "files", &error),
                           &error);
    assert(ovstorage_connection_request_add_config(request, "root",
        ovstorage_config_value_create_string(fixture->root_url)));
    /* The watch contracts include a link that leads out of the root being
     * refused, which is what the jail does; an unconfined root follows it. */
    if (!confined_child) {
        assert(ovstorage_connection_request_add_config(request,
            "confine_to_root", ovstorage_config_value_create_bool(true)));
    }
    if (respelled) {
        assert(ovstorage_connection_request_add_config(request,
            "case_insensitive", ovstorage_config_value_create_bool(false)));
    }
    watch_expect_status_ok(
        ovstorage_stack_add_connection(stack, "files", &request, &error),
        &error);
    assert(request == NULL);
    if (confined_child) {
        request = ovstorage_connection_request_create("file");
        assert(request != NULL);
        assert(ovstorage_connection_request_add_config(request, "root",
            ovstorage_config_value_create_string(fixture->a_url)));
        assert(ovstorage_connection_request_add_config(request,
            "confine_to_root", ovstorage_config_value_create_bool(true)));
        watch_expect_status_ok(
            ovstorage_stack_add_connection(stack, "files", &request, &error),
            &error);
        assert(request == NULL);
    }
    if (narrower_root) {
        request = ovstorage_connection_request_create("file");
        assert(request != NULL);
        if (respelled) {
            fixture_respell(fixture);
            assert(ovstorage_connection_request_add_config(request,
                "case_insensitive", ovstorage_config_value_create_bool(true)));
        }
        assert(ovstorage_connection_request_add_config(request, "root",
            ovstorage_config_value_create_string(
                respelled ? fixture->respelled_a_url : fixture->a_url)));
        watch_expect_status_ok(
            ovstorage_stack_add_connection(stack, "files", &request, &error),
            &error);
        assert(request == NULL);
    }
    options.runtime_threads = 2;
    watch_expect_status_ok(
        ovstorage_stack_build(stack, &options, &fixture->handle, &error),
        &error);
    ovstorage_registry_destroy(registry);
    ovstorage_error_clear(&error);
}

static inline void fixture_init(FileFixture *fixture, bool decorated)
{
    (void)decorated;
    fixture_init_roots(fixture, false, false, false);
}

static inline void fixture_destroy_handle(FileFixture *fixture)
{
    if (fixture->handle != NULL) {
        ovstorage_layer_handle_destroy(fixture->handle);
        fixture->handle = NULL;
    }
}

static inline void fixture_clear(FileFixture *fixture)
{
    fixture_destroy_handle(fixture);
    if (fixture->respelled_link[0] != '\0') {
#if defined(_WIN32)
        /* A directory link is removed as a directory is. */
        assert(rmdir(fixture->respelled_link) == 0);
#else
        assert(unlink(fixture->respelled_link) == 0);
#endif
    }
    (void)rmdir(fixture->a);
    (void)rmdir(fixture->b);
    assert(rmdir(fixture->directory) == 0);
}

static inline int compare_u64(const void *a, const void *b)
{
    uint64_t left = *(const uint64_t *)a;
    uint64_t right = *(const uint64_t *)b;
    if (left < right) return -1;
    if (left > right) return 1;
    return 0;
}

static inline uint64_t latency_percentile(const uint64_t *sorted, size_t count, unsigned percentile)
{
    size_t index;
    assert(count > 0 && percentile <= 100);
    index = (count * percentile + 99) / 100;
    if (index > 0) index -= 1;
    if (index >= count) index = count - 1;
    return sorted[index];
}

#endif /* OVSTORAGE_CC_TEST_NATIVE_WATCH_COMMON_H */
