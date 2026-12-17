/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. */
/* SPDX-License-Identifier: Apache-2.0 */

/* Contracts of the native change sources: Linux inotify and Windows
 * ReadDirectoryChangesW. Every test opens its watches at poll_interval_ms =
 * 60000 unless it is about polling, so a delivery within one second can only
 * come from the native source. */

/* The POSIX-semantics seam of the Win32 primitives: a test can make this
 * thread's removals take the classic path, which leaves a directory another
 * handle holds open delete-pending instead of unlinking it at once. */
#define OVC_WIN32_FILE_PRIMITIVES_TEST_SEAM 1
#include "native_watch_common.h"

int ovstorage_c_source_native_watch_reports_create_modify_delete(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char path[WATCH_PATH_SIZE];
    unsigned modified_before;
    fixture_init(&fixture, false);
    result_init(&result);
    watch_start_interval(fixture.handle, fixture.a_url, &result, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    join_path(path, sizeof(path), fixture.a, "item");
    write_file(path);
    wait_count_timeout(&result, &result.created, 1, 1000);
    /* A native scan can run between the create and the content write and
     * report that write as a Modified of its own. Let every scan the first
     * write caused finish, so the modify step below must add one more. */
    await_group_quiet(fixture.a, false);
    assert(ovc_mutex_lock(&result.mutex) == 0);
    modified_before = result.modified;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    write_content(path, "updated content");
    wait_count_timeout(&result, &result.modified, modified_before + 1, 1000);
    assert(unlink(path) == 0);
    wait_count_timeout(&result, &result.deleted, 1, 1000);
    watch_expect(result.created == 1 && result.modified >= 1 &&
                 result.deleted == 1);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* Each directory is created and its Created event awaited before the next
 * step, so when `a/b/f` is written the only thing that can report it within
 * one second is a watch installed on `a/b` after the scan that saw `a/b`. */
int ovstorage_c_source_native_watch_recursive_reports_create_in_new_subdirectory(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char dir_a[WATCH_PATH_SIZE];
    char dir_b[WATCH_PATH_SIZE];
    char file_f[WATCH_PATH_SIZE];
    fixture_init(&fixture, false);
    result_init(&result);
    result.needle = "/a/b/f";
    watch_start_interval(fixture.handle, fixture.a_url, &result, 60000, true);
    await_source_mode(fixture.a, true, SOURCE_NATIVE);
    join_path(dir_a, sizeof(dir_a), fixture.a, "a");
    make_directory(dir_a);
    wait_count_timeout(&result, &result.created, 1, 1000);
    join_path(dir_b, sizeof(dir_b), dir_a, "b");
    make_directory(dir_b);
    wait_count_timeout(&result, &result.created, 2, 1000);
    /* The scan that saw `a/b` installed its watch and scheduled a follow-up
     * scan; let that finish, so only a notification from `a/b`'s watch can
     * report `f` within 1 s. */
    await_group_quiet(fixture.a, true);
    join_path(file_f, sizeof(file_f), dir_b, "f");
    write_file(file_f);
    wait_count_timeout(&result, &result.needle_created, 1, 1000);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(unlink(file_f) == 0);
    assert(rmdir(dir_b) == 0);
    assert(rmdir(dir_a) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* An inotify watch follows the inode. A watched subdirectory moved out of
 * the tree and replaced at the same path must get its own watch, or changes
 * under the replacement wait for the backstop. The group's scans are held
 * across the move and the mkdir, so the repair is the scheduler's
 * IN_MOVE_SELF handling together with the scan's inode-identity merge; the
 * scheduler keeps reading events during the hold, so the identity check
 * alone (a scan that sees the replacement before IN_MOVE_SELF is read) is
 * not isolated here. On Windows the root's subtree read follows names, not
 * directories, so the replacement is covered without any repair; the test
 * pins that the same contract holds there. */
int ovstorage_c_source_native_watch_recreated_directory_is_watched(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char sub[WATCH_PATH_SIZE];
    char moved[WATCH_PATH_SIZE];
    char file[WATCH_PATH_SIZE];
    size_t scans;
    uint64_t deadline;
    ovc_completion_latch release;
    fixture_init(&fixture, false);
    result_init(&result);
    result.needle = "/sub/new-file";
    watch_start_interval(fixture.handle, fixture.a_url, &result, 60000, true);
    await_source_mode(fixture.a, true, SOURCE_NATIVE);
    join_path(sub, sizeof(sub), fixture.a, "sub");
    make_directory(sub);
    wait_count_timeout(&result, &result.created, 1, 1000);
    /* On Linux the scan that reported `sub` armed a watch on it, which
     * schedules a follow-up scan. Let that one finish before holding the
     * group's scans. A scan the hold catches before the count below is read
     * stays in flight, a change during a scan in flight only marks one
     * follow-up, and so no scan starts for the wait below to see. */
    await_group_quiet(fixture.a, true);
    join_path(moved, sizeof(moved), fixture.b, "sub-moved-out");
    /* Hold the group's scans across the move and the mkdir, so the scan
     * that follows sees `sub` present under a new inode. Then let that scan
     * and the follow-up a re-armed watch schedules run before writing, so
     * the write is seen by a watch on the new `sub` or not at all until the
     * 60 s backstop. */
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_block_scans(fixture.a, &release);
    scans = ovc_file_watch_scan_count();
    assert(rename_path(sub, moved) == 0);
    make_directory(sub);
    /* Scan startup is a liveness handshake; event delivery keeps its 1 s native bound. */
    deadline = ovc_monotonic_ns() + WATCH_TIMEOUT_NS;
    while (ovc_file_watch_scan_count() == scans) {
        watch_expect(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    assert(ovc_completion_latch_complete(&release) == 0);
    ovc_file_watch_test_block_scans(NULL, NULL);
    await_group_quiet(fixture.a, true);
    assert(ovc_completion_latch_destroy(&release) == 0);
    join_path(file, sizeof(file), sub, "new-file");
    write_file(file);
    wait_count_timeout(&result, &result.needle_created, 1, 1000);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(unlink(file) == 0);
    assert(rmdir(sub) == 0);
    assert(rmdir(moved) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* A push member becomes ready only after its opening completion returns.
 * A scan that completes before then skips it, and a native group would not
 * scan again before its backstop (60 s here). Activation must rescan: hold
 * the activation until the join scan is over, change the directory,
 * release the activation, and expect the change within 1 s. */
int ovstorage_c_source_native_watch_member_ready_after_join_scan_is_served(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    OvStorage_WatchDirectoryOptions options = {0};
    ovc_completion_latch hold;
    char path[WATCH_PATH_SIZE];
    fixture_init(&fixture, false);
    result_init(&result);
    assert(ovc_completion_latch_init(&hold) == 0);
    ovc_file_watch_test_hold_next_activation(&hold);
    options.poll_interval_ms = 60000;
    ovstorage_watch_directory(fixture.handle, fixture.a_url, &options,
                              result.cancel, watch_callback, &result);
    /* The member exists and is held before activation. Its group arms and
     * runs the join scan, which skips the member; wait for that to finish. */
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    join_path(path, sizeof(path), fixture.a, "before-ready");
    write_file(path);
    await_group_quiet(fixture.a, false);
    assert(ovc_completion_latch_complete(&hold) == 0);
    wait_count(&result, &result.opened, 1);
    wait_count_timeout(&result, &result.created, 1, 1000);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(ovc_completion_latch_destroy(&hold) == 0);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

int ovstorage_c_source_native_watch_deleted_directory_gives_each_member_not_found(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult a, b;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    watch_start_interval(fixture.handle, fixture.a_url, &b, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    assert(rmdir(fixture.a) == 0);
    wait_terminal_timeout(&a, OvStorage_Status_NotFound, 1000);
    wait_terminal_timeout(&b, OvStorage_Status_NotFound, 1000);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&b);
    make_directory(fixture.a);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

int ovstorage_c_source_native_watch_cancel_is_prompt(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult canceled, observer;
    char path[WATCH_PATH_SIZE];
    fixture_init(&fixture, false);
    result_init(&canceled);
    result_init(&observer);
    watch_start_interval(fixture.handle, fixture.a_url, &canceled, 60000, false);
    watch_start_interval(fixture.handle, fixture.a_url, &observer, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    {
        ovc_completion_latch release;
        size_t scans;
        uint64_t deadline;
        /* Promptness is structural, not timed: the cancel lands while the
         * group's scan is held in flight, and the next scan is 60 s away,
         * past the liveness bound. A terminal that waited for either would
         * never arrive within that bound. */
        assert(WATCH_TIMEOUT_NS < UINT64_C(60000) * UINT64_C(1000000));
        watch_expect_eq(
            ovc_file_watch_test_quiesce(fixture.a, false, WATCH_TIMEOUT_NS), 0);
        assert(ovc_completion_latch_init(&release) == 0);
        ovc_file_watch_test_block_scans(fixture.a, &release);
        scans = ovc_file_watch_scan_count();
        join_path(path, sizeof(path), fixture.a, "observer-survives");
        write_file(path);
        deadline = ovc_monotonic_ns() + WATCH_TIMEOUT_NS;
        while (ovc_file_watch_scan_count() == scans) {
            watch_expect(ovc_monotonic_ns() < deadline);
            sleep_ms(1);
        }
        ovstorage_cancel_token_cancel(canceled.cancel);
        wait_terminal(&canceled, OvStorage_Status_Cancelled);
        ovc_file_watch_test_block_scans(NULL, NULL);
        assert(ovc_completion_latch_complete(&release) == 0);
        /* The held scan delivers the write to the member that stayed. */
        wait_count(&observer, &observer.created, 1);
        watch_expect_eq(
            ovc_file_watch_test_quiesce(fixture.a, false, WATCH_TIMEOUT_NS), 0);
        assert(ovc_completion_latch_destroy(&release) == 0);
    }
    stop_watch(&observer);
    fixture_destroy_handle(&fixture);
    result_clear(&canceled);
    result_clear(&observer);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* The hook discards the next batch of real events the scheduler reads and
 * replaces it with an overflow. It is armed once both groups are quiet, so
 * the first batch is lost, and that batch always starts with the single
 * IN_CREATE that `b/one` produces (opened read-only with O_CREAT, so its
 * close raises IN_CLOSE_NOWRITE, which is not in the mask): `b` is served
 * within 1 s only by the overflow rescan of every group. The 50
 * files in `a` are the realistic load and must all arrive exactly once;
 * events of theirs after the discarded batch wake `a` anyway, so `a` alone
 * does not prove the rescan. With the overflow rescan removed, `b/one` is
 * reported only at the 60 s backstop. */
int ovstorage_c_source_native_watch_overflow_rescans_without_loss(void)
{
#if defined(__linux__)
    FileFixture fixture;
    WatchResult a, b;
    char path[WATCH_PATH_SIZE];
    char leaf[32];
    unsigned index;
    int fd;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    watch_start_interval(fixture.handle, fixture.b_url, &b, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_source_mode(fixture.b, false, SOURCE_NATIVE);
    /* Arming schedules one follow-up scan per group; let both finish so no
     * scan of `b` other than the overflow rescan can run after `b/one`. */
    await_group_quiet(fixture.a, false);
    await_group_quiet(fixture.b, false);
    ovc_file_watch_test_inject_overflow();
    join_path(path, sizeof(path), fixture.b, "one");
    fd = open(path, O_CREAT | O_EXCL | O_RDONLY | O_CLOEXEC, 0600);
    assert(fd >= 0);
    assert(close(fd) == 0);
    for (index = 0; index < 50; ++index) {
        (void)snprintf(leaf, sizeof(leaf), "overflow-%02u", index);
        join_path(path, sizeof(path), fixture.a, leaf);
        write_file(path);
    }
    wait_count_timeout(&b, &b.created, 1, 1000);
    wait_count_timeout(&a, &a.created, 50, 1000);
    sleep_ms(100);
    watch_expect(a.created == 50 && b.created == 1);
    stop_watch(&a);
    stop_watch(&b);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&b);
    for (index = 0; index < 50; ++index) {
        (void)snprintf(leaf, sizeof(leaf), "overflow-%02u", index);
        join_path(path, sizeof(path), fixture.a, leaf);
        assert(unlink(path) == 0);
    }
    join_path(path, sizeof(path), fixture.b, "one");
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    return 0;
#elif defined(_WIN32)
    /* Each group has its own read, so an overflow concerns one group. The
     * hook discards the records of the next read that completes with any,
     * which then completes with zero bytes, the form a buffer overflow
     * takes.
     *
     * First the overflowed group carries the load: the hook is armed and
     * 50 files are written into `b`, so the burst's first read overflows.
     * Each file must arrive exactly once, through the overflow's full
     * rescan and the reads re-armed after it, while 50 more files written
     * into `a` (never overflowed) arrive exactly once beside them.
     *
     * Then the overflow wake alone: with both groups quiet the hook is armed
     * again and one empty file is created in `b` and closed unwritten, a
     * single name change. Its record is discarded, so `b/lone` is reported
     * within 1 s only if the overflow itself wakes the group; the next
     * scan is otherwise 60 s away. */
    FileFixture fixture;
    WatchResult a, b;
    char path[WATCH_PATH_SIZE];
    char leaf[32];
    unsigned index;
    wchar_t *wide;
    HANDLE file;
    size_t overflows;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    b.needle = "/lone";
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    watch_start_interval(fixture.handle, fixture.b_url, &b, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_source_mode(fixture.b, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    await_group_quiet(fixture.b, false);
    overflows = ovc_file_watch_test_overflows_injected();
    ovc_file_watch_test_inject_overflow();
    /* `b`'s burst first, so the first read to complete with records, the
     * one the hook overflows, is `b`'s. */
    for (index = 0; index < 50; ++index) {
        (void)snprintf(leaf, sizeof(leaf), "overflow-%02u", index);
        join_path(path, sizeof(path), fixture.b, leaf);
        write_file(path);
    }
    wait_count_timeout(&b, &b.created, 50, 1000);
    watch_expect_eq(ovc_file_watch_test_overflows_injected(), overflows + 1);
    for (index = 0; index < 50; ++index) {
        (void)snprintf(leaf, sizeof(leaf), "overflow-%02u", index);
        join_path(path, sizeof(path), fixture.a, leaf);
        write_file(path);
    }
    wait_count_timeout(&a, &a.created, 50, 1000);
    await_group_quiet(fixture.a, false);
    await_group_quiet(fixture.b, false);
    watch_expect(a.created == 50 && b.created == 50);
    watch_expect_eq(ovc_file_watch_test_source_mode(fixture.b, false), SOURCE_NATIVE);
    ovc_file_watch_test_inject_overflow();
    join_path(path, sizeof(path), fixture.b, "lone");
    wide = ovc_test_wide_path(path);
    assert(wide != NULL);
    file = ovc_win32_create_file(wide, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL,
                                 ovc_win32_transient_deadline_after(
                                     OVC_TEST_HELD_NAME_WAIT_NS));
    free(wide);
    assert(file != INVALID_HANDLE_VALUE);
    assert(CloseHandle(file));
    wait_count_timeout(&b, &b.needle_created, 1, 1000);
    watch_expect_eq(ovc_file_watch_test_overflows_injected(), overflows + 2);
    /* The read re-armed after the overflow still reports. */
    watch_expect_eq(ovc_file_watch_test_source_mode(fixture.b, false), SOURCE_NATIVE);
    await_group_quiet(fixture.b, false);
    join_path(path, sizeof(path), fixture.b, "after");
    write_file(path);
    wait_count_timeout(&b, &b.created, 52, 1000);
    sleep_ms(100);
    watch_expect(a.created == 50 && b.created == 52);
    stop_watch(&a);
    stop_watch(&b);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&b);
    for (index = 0; index < 50; ++index) {
        (void)snprintf(leaf, sizeof(leaf), "overflow-%02u", index);
        join_path(path, sizeof(path), fixture.a, leaf);
        assert(unlink(path) == 0);
        join_path(path, sizeof(path), fixture.b, leaf);
        assert(unlink(path) == 0);
    }
    join_path(path, sizeof(path), fixture.b, "lone");
    assert(unlink(path) == 0);
    join_path(path, sizeof(path), fixture.b, "after");
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* How long a group that polls instead of using the native source may take to
 * report a file written after its watch opened. It polls at the member
 * interval (100 ms in these contracts); an armed group would rescan only at
 * the 1000 ms native backstop. The bound fails a group whose polling never
 * comes, or comes at the 30000 ms default interval. It does not tell the
 * member interval from the backstop. */
#define POLLING_FALLBACK_BUDGET_MS 5000

int ovstorage_c_source_native_watch_watch_limit_falls_back_to_polling(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char path[WATCH_PATH_SIZE];
    fixture_init(&fixture, false);
    result_init(&result);
    ovc_file_watch_test_fail_next_native_watch();
    watch_start_interval(fixture.handle, fixture.a_url, &result, 100, false);
    await_source_mode(fixture.a, false, SOURCE_POLLING);
    join_path(path, sizeof(path), fixture.a, "polling-watch-limit");
    write_file(path);
    wait_count_timeout(&result, &result.created, 1,
                       POLLING_FALLBACK_BUDGET_MS);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

int ovstorage_c_source_native_watch_remote_filesystem_uses_polling(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char path[WATCH_PATH_SIZE];
    ovc_file_watch_test_force_remote_filesystem(true);
    fixture_init(&fixture, false);
    result_init(&result);
    watch_start_interval(fixture.handle, fixture.a_url, &result, 100, false);
    await_source_mode(fixture.a, false, SOURCE_POLLING);
    join_path(path, sizeof(path), fixture.a, "polling-remote");
    write_file(path);
    wait_count_timeout(&result, &result.created, 1,
                       POLLING_FALLBACK_BUDGET_MS);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    ovc_file_watch_test_force_remote_filesystem(false);
    return 0;
#else
    return 0;
#endif
}

int ovstorage_c_source_native_watch_disabled_by_env_uses_polling(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char path[WATCH_PATH_SIZE];
    set_env("OVSTORAGE_C_WATCH_NATIVE", "0");
    fixture_init(&fixture, false);
    result_init(&result);
    watch_start_interval(fixture.handle, fixture.a_url, &result, 100, false);
    await_source_mode(fixture.a, false, SOURCE_POLLING);
    join_path(path, sizeof(path), fixture.a, "polling-disabled");
    write_file(path);
    wait_count_timeout(&result, &result.created, 1,
                       POLLING_FALLBACK_BUDGET_MS);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    unset_env("OVSTORAGE_C_WATCH_NATIVE");
    return 0;
#else
    return 0;
#endif
}

/* The polling deadline of a group belongs to its cadence, not its
 * membership: members joining and leaving faster than the interval must not
 * postpone the scan a long-lived member is waiting for. Native mode is off so
 * polling is the only thing that can deliver. */
int ovstorage_c_source_watch_membership_churn_keeps_polling_cadence(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult observer;
    char path[WATCH_PATH_SIZE];
    uint64_t churn_until;
    set_env("OVSTORAGE_C_WATCH_NATIVE", "0");
    fixture_init(&fixture, false);
    result_init(&observer);
    watch_start_interval(fixture.handle, fixture.a_url, &observer, 100, false);
    await_source_mode(fixture.a, false, SOURCE_POLLING);
    join_path(path, sizeof(path), fixture.a, "seen-despite-churn");
    write_file(path);
    churn_until = ovc_monotonic_ns() + UINT64_C(1200000000);
    while (ovc_monotonic_ns() < churn_until) {
        WatchResult transient;
        result_init(&transient);
        watch_start_interval(fixture.handle, fixture.a_url, &transient, 100, false);
        sleep_ms(20);
        stop_watch(&transient);
        result_clear(&transient);
        sleep_ms(20);
    }
    wait_count_timeout(&observer, &observer.created, 1, 10);
    stop_watch(&observer);
    fixture_destroy_handle(&fixture);
    result_clear(&observer);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    unset_env("OVSTORAGE_C_WATCH_NATIVE");
    return 0;
#else
    return 0;
#endif
}

#if defined(_WIN32)
typedef struct RefusedEntry {
    char address[WATCH_URL_SIZE];
    bool live;
    bool listed;
} RefusedEntry;

typedef struct RefusedEntryWatch {
    WatchResult result;
    RefusedEntry entries[3];
    ovc_completion_latch list_done;
} RefusedEntryWatch;

static RefusedEntry *refused_entry_at(RefusedEntryWatch *watch, const char *address)
{
    size_t i;
    for (i = 0; i < sizeof(watch->entries) / sizeof(watch->entries[0]); ++i) {
        if (strcmp(watch->entries[i].address, address) == 0) {
            return &watch->entries[i];
        }
    }
    return NULL;
}

static void on_refused_entry_watch(const OvStorage_BackendChangeEvent *event,
                                   const OvStorage_Error *error, bool done,
                                   void *context)
{
    RefusedEntryWatch *watch = context;
    if (event != NULL && event->kind == OvStorage_BackendChangeEventKind_Object) {
        RefusedEntry *entry;
        watch_expect(event->address != NULL);
        entry = refused_entry_at(watch, event->address);
        watch_expect(entry != NULL);
        if (event->change_kind == OvStorage_ChangeKind_Created) {
            watch_expect(!entry->live);
            entry->live = true;
        } else if (event->change_kind == OvStorage_ChangeKind_Deleted) {
            watch_expect(entry->live);
            entry->live = false;
        }
    }
    watch_callback(event, error, done, &watch->result);
}

static void on_refused_entry_list(const OvStorage_Info *entry,
                                  const OvStorage_Error *error, bool done,
                                  void *context)
{
    RefusedEntryWatch *watch = context;
    RefusedEntry *listed;
    watch_expect(error == NULL);
    if (done) {
        assert(ovc_completion_latch_complete(&watch->list_done) == 0);
        return;
    }
    watch_expect(entry != NULL && entry->address != NULL);
    listed = refused_entry_at(watch, entry->address);
    watch_expect(listed != NULL && !listed->listed);
    listed->listed = true;
}
#endif

int ovstorage_c_source_native_watch_windows_refused_entry_matches_listing(void)
{
#if defined(_WIN32)
    static const char content[] = "refused file content";
    static const char refused_name[] = "refused.bin";
    FileFixture fixture;
    RefusedEntryWatch watch = {0};
    WatchResult *result = &watch.result;
    char plain[WATCH_PATH_SIZE], refused[WATCH_PATH_SIZE], pending[WATCH_PATH_SIZE];
    ovc_completion_latch reached, release;
    HANDLE deleter;
    wchar_t *wide;
    FILE_DISPOSITION_INFO disposition = {TRUE};
    OvStorage_ListOptions options = {0};
    OvStorage_WatchDirectoryOptions watch_options = {0};
    unsigned objects_before_close;
    size_t i;

    set_env("OVSTORAGE_C_WATCH_NATIVE", "0");
    fixture_init(&fixture, false);
    join_path(plain, sizeof(plain), fixture.a, "plain");
    join_path(refused, sizeof(refused), fixture.a, refused_name);
    join_path(pending, sizeof(pending), fixture.a, "pending");
    make_url(watch.entries[0].address, sizeof(watch.entries[0].address), plain);
    make_url(watch.entries[1].address, sizeof(watch.entries[1].address), refused);
    make_url(watch.entries[2].address, sizeof(watch.entries[2].address), pending);
    result_init(result);
    result->needle = watch.entries[1].address;
    watch_options.poll_interval_ms = WATCH_POLL_MS;
    ovstorage_watch_directory(fixture.handle, fixture.a_url, &watch_options,
                              result->cancel, on_refused_entry_watch, &watch);
    wait_count(result, &result->opened, 1);
    await_source_mode(fixture.a, false, SOURCE_POLLING);

    /* The first scan to see the refused name must see its final record size. */
    assert(ovc_completion_latch_init(&reached) == 0);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_hold_listing(fixture.a, &reached, &release);
    assert(ovc_completion_latch_wait(&reached) == 0);
    ovc_file_test_win32_refuse_attributes(refused_name, ERROR_SHARING_VIOLATION);
    write_content(plain, "plain");
    write_content(refused, content);
    assert(ovc_completion_latch_complete(&release) == 0);
    wait_count_timeout(result, &result->created, 2, 5000);
    assert(ovc_mutex_lock(&result->mutex) == 0);
    watch_expect_held(result->objects == 2 && result->created == 2 &&
                      result->needle_created == 1, result);
    watch_expect_held(result->needle_max_size == sizeof(content) - 1, result);
    assert(ovc_mutex_unlock(&result->mutex) == 0);
    assert(ovc_completion_latch_destroy(&release) == 0);
    assert(ovc_completion_latch_destroy(&reached) == 0);

    write_content(pending, "pending");
    wait_count_timeout(result, &result->created, 3, 5000);
    wide = ovc_test_wide_path(pending);
    assert(wide != NULL);
    deleter = ovc_win32_open_for_delete(wide, 0, 0);
    free(wide);
    assert(deleter != INVALID_HANDLE_VALUE);
    assert(ovc_win32_set_information(deleter, FileDispositionInfo, &disposition,
                                     (DWORD)sizeof(disposition)));
    wait_count_timeout(result, &result->deleted, 1, 5000);

    assert(ovc_completion_latch_init(&watch.list_done) == 0);
    ovstorage_list(fixture.handle, fixture.a_url, &options, NULL, on_refused_entry_list, &watch);
    assert(ovc_completion_latch_wait(&watch.list_done) == 0);
    watch_expect(watch.entries[0].listed && watch.entries[1].listed && !watch.entries[2].listed);
    assert(ovc_completion_latch_destroy(&watch.list_done) == 0);

    assert(ovc_mutex_lock(&result->mutex) == 0);
    objects_before_close = result->objects;
    assert(ovc_mutex_unlock(&result->mutex) == 0);
    assert(CloseHandle(deleter));
    watch_expect_ge(ovc_file_watch_test_scan_round(), 1);
    await_group_quiet(fixture.a, false);
    assert(ovc_mutex_lock(&result->mutex) == 0);
    watch_expect_held(result->created == 3 && result->deleted == 1 &&
                      result->terminals == 0, result);
    watch_expect_held(result->objects == objects_before_close, result);
    assert(ovc_mutex_unlock(&result->mutex) == 0);

    stop_watch(result);
    for (i = 0; i < sizeof(watch.entries) / sizeof(watch.entries[0]); ++i) {
        watch_expect(watch.entries[i].live == watch.entries[i].listed);
    }
    ovc_file_test_win32_refuse_attributes(NULL, 0);
    assert(unlink(plain) == 0);
    assert(unlink(refused) == 0);
    result_clear(result);
    fixture_destroy_handle(&fixture);
    fixture_clear(&fixture);
    unset_env("OVSTORAGE_C_WATCH_NATIVE");
#endif
    return 0;
}

/* The watch's directory handle grants FILE_SHARE_DELETE, so it never stands
 * in the way of removing the watched directory: once its contents are gone,
 * RemoveDirectoryW succeeds while the watch is active. The removal completes
 * the group's read with ERROR_ACCESS_DENIED, the handle closes, and the
 * rescan reports each member's own NotFound within 1 s, at a 60 s interval. */
int ovstorage_c_source_native_watch_windows_watched_directory_stays_deletable(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult a, b;
    char path[WATCH_PATH_SIZE];
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    watch_start_interval(fixture.handle, fixture.a_url, &b, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    join_path(path, sizeof(path), fixture.a, "content");
    write_file(path);
    wait_count_timeout(&a, &a.created, 1, 1000);
    wait_count_timeout(&b, &b.created, 1, 1000);
    assert(unlink(path) == 0);
    wait_count_timeout(&a, &a.deleted, 1, 1000);
    wait_count_timeout(&b, &b.deleted, 1, 1000);
    await_group_quiet(fixture.a, false);
    assert(rmdir(fixture.a) == 0);
    wait_terminal_timeout(&a, OvStorage_Status_NotFound, 1000);
    wait_terminal_timeout(&b, OvStorage_Status_NotFound, 1000);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&b);
    make_directory(fixture.a);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* Renaming the watched directory away succeeds while it is watched, for the
 * same share mode. A rename reports nothing to the directory's own read, so
 * the group learns of it from its backstop rescan, which finds nothing at the
 * path and reports each member's NotFound. The backstop and the interval are
 * 200 ms here so that rescan comes within the 1 s bound. */
int ovstorage_c_source_native_watch_windows_renamed_directory_gives_not_found(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult a, b;
    char moved[WATCH_PATH_SIZE];
    set_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS", "200");
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 200, false);
    watch_start_interval(fixture.handle, fixture.a_url, &b, 200, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    join_path(moved, sizeof(moved), fixture.b, "a-moved");
    assert(rename_path(fixture.a, moved) == 0);
    wait_terminal_timeout(&a, OvStorage_Status_NotFound, 1000);
    wait_terminal_timeout(&b, OvStorage_Status_NotFound, 1000);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&b);
    assert(rmdir(moved) == 0);
    make_directory(fixture.a);
    fixture_clear(&fixture);
    unset_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS");
    return 0;
#else
    return 0;
#endif
}

/* Pin the end state of the race the deleted-directory contract can hit:
 * the classic disposition keeps the name delete-pending until the test
 * closes its deleter handle, even after the group's read ends and the group
 * disarms. The 200 ms backstop makes a scan run within the bound whether the
 * read completes at disposition time or at unlink. Each member ends with
 * NotFound within 1 s, never PermissionDenied. */
int ovstorage_c_source_native_watch_windows_deleted_root_held_by_deleter_gives_not_found(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult a, b;
    wchar_t *wide;
    HANDLE deleter;
    FILE_DISPOSITION_INFO disposition = { TRUE };
    DWORD attributes;
    bool delete_pending;
    size_t withheld;
    set_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS", "200");
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 200, false);
    watch_start_interval(fixture.handle, fixture.a_url, &b, 200, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    withheld = ovc_file_watch_test_withheld_denials();
    wide = ovc_test_wide_path(fixture.a);
    assert(wide != NULL);
    deleter = ovc_win32_open_for_delete(wide, FILE_READ_ATTRIBUTES,
                                      FILE_FLAG_BACKUP_SEMANTICS);
    assert(deleter != INVALID_HANDLE_VALUE);
    assert(ovc_win32_set_information(deleter, FileDispositionInfo,
                                    &disposition, (DWORD)sizeof(disposition)));
    attributes = GetFileAttributesW(wide);
    delete_pending = attributes != INVALID_FILE_ATTRIBUTES ||
                     GetLastError() == ERROR_ACCESS_DENIED;
    fprintf(stderr, "deleted_root_held_by_deleter: the classic delete left the "
                    "directory %s\n",
            delete_pending ? "delete-pending" : "already unlinked");
    wait_terminal_timeout(&a, OvStorage_Status_NotFound, 1000);
    wait_terminal_timeout(&b, OvStorage_Status_NotFound, 1000);
    watch_expect_le(ovc_file_watch_test_withheld_denials(), withheld + 1);
    fixture_destroy_handle(&fixture);
    assert(CloseHandle(deleter));
    free(wide);
    result_clear(&a);
    result_clear(&b);
    make_directory(fixture.a);
    fixture_clear(&fixture);
    unset_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS");
    return 0;
#else
    return 0;
#endif
}

/* Cancelling the last member of a native group cancels its outstanding read,
 * and the handle closes only when that read's completion packet arrives, so
 * the kernel never writes into a freed buffer or queues a packet for a freed
 * OVERLAPPED. The group is quiet and native before the cancel, so the read is
 * outstanding when it lands and the close must go through its packet.
 *
 * The handle's release is observed through the filesystem: NTFS refuses to
 * rename a directory while a handle is open anywhere inside it, so renaming
 * the parent of the watched directory fails while the watch exists and
 * succeeds once its handle is closed. */
int ovstorage_c_source_native_watch_windows_cancel_is_prompt_and_releases_handle(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char watched[WATCH_PATH_SIZE];
    char watched_url[WATCH_URL_SIZE];
    char moved[WATCH_PATH_SIZE];
    size_t open_handles;
    size_t closed_before;
    size_t closed_after;
    uint64_t deadline;
    fixture_init(&fixture, false);
    join_path(watched, sizeof(watched), fixture.a, "watched");
    make_directory(watched);
    make_url(watched_url, sizeof(watched_url), watched);
    join_path(moved, sizeof(moved), fixture.directory, "a-moved");
    result_init(&result);
    watch_start_interval(fixture.handle, watched_url, &result, 60000, false);
    await_source_mode(watched, false, SOURCE_NATIVE);
    await_group_quiet(watched, false);
    ovc_file_watch_test_native_handles(&open_handles, &closed_before);
    watch_expect_ge(open_handles, 1);
    assert(rename_path_within(fixture.a, moved, 0) != 0);
    ovstorage_cancel_token_cancel(result.cancel);
    wait_terminal_timeout(&result, OvStorage_Status_Cancelled, 1000);
    deadline = ovc_monotonic_ns() + UINT64_C(1000000000);
    for (;;) {
        ovc_file_watch_test_native_handles(&open_handles, &closed_after);
        if (closed_after > closed_before) {
            break;
        }
        watch_expect(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    assert(rename_path(fixture.a, moved) == 0);
    assert(rename_path(moved, fixture.a) == 0);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(rmdir(watched) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* A Layer destroyed right after its last watches are cancelled, with the
 * cancelled reads' packets still queued when its scheduler exits: the hub's
 * teardown waits for each packet before closing its handle and the port.
 * The completions hook keeps the scheduler off the port, so the teardown's
 * drain is the only path that can close the two handles. */
int ovstorage_c_source_native_watch_windows_teardown_waits_for_cancelled_reads(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult a, b;
    size_t open_before;
    size_t open_now;
    size_t closed_before;
    size_t closed_now;
    size_t drained_before;
    uint64_t deadline;
    ovc_file_watch_test_native_handles(&open_before, &closed_before);
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    watch_start_interval(fixture.handle, fixture.b_url, &b, 60000, true);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_source_mode(fixture.b, true, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    await_group_quiet(fixture.b, true);
    /* The schedulers stay off their ports from here on, so the two
     * cancelled reads' packets are still queued when this hub's scheduler
     * exits and only the teardown's drain can close the handles. */
    drained_before = ovc_file_watch_test_native_teardown_drains();
    ovc_file_watch_test_hold_completions(true);
    ovstorage_cancel_token_cancel(a.cancel);
    ovstorage_cancel_token_cancel(b.cancel);
    fixture_destroy_handle(&fixture);
    wait_terminal_timeout(&a, OvStorage_Status_Cancelled, 1000);
    wait_terminal_timeout(&b, OvStorage_Status_Cancelled, 1000);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    for (;;) {
        ovc_file_watch_test_native_handles(&open_now, &closed_now);
        if (ovc_file_watch_test_native_teardown_drains() >= drained_before + 2) {
            break;
        }
        watch_expect(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    ovc_file_watch_test_hold_completions(false);
    ovc_file_watch_test_native_handles(&open_now, &closed_now);
    watch_expect_le(open_now, open_before);
    watch_expect_ge(closed_now, closed_before + 2);
    result_clear(&a);
    result_clear(&b);
    /* Both directories are free: nothing holds them open. */
    assert(rmdir(fixture.a) == 0);
    assert(rmdir(fixture.b) == 0);
    make_directory(fixture.a);
    make_directory(fixture.b);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* The watched directory deleted while a scan of it is running, with its
 * read's completion not yet dequeued. A classic RemoveDirectoryW (the
 * primitives' POSIX-semantics path turned off for this thread) leaves the
 * directory delete-pending while the watch's handle is open, and the scan
 * then meets ERROR_ACCESS_DENIED on the root. That must not reach the
 * members as PermissionDenied: the scanner withholds it (the test counter
 * shows it did), lets go of the handle, and once the cancelled read
 * completes and the handle closes, the rescan reports each member's
 * NotFound. The scan is held across the delete and the schedulers are kept
 * off their ports until the scan has withheld its result, so the scan
 * meets the handle open. */
int ovstorage_c_source_native_watch_windows_deleted_during_scan_gives_not_found(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult a, b;
    char path[WATCH_PATH_SIZE];
    ovc_completion_latch release;
    size_t scans;
    size_t withheld;
    bool delete_pending;
    uint64_t deadline;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    watch_start_interval(fixture.handle, fixture.a_url, &b, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_block_scans(fixture.a, &release);
    scans = ovc_file_watch_scan_count();
    join_path(path, sizeof(path), fixture.a, "last");
    write_file(path);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    while (ovc_file_watch_scan_count() == scans) {
        watch_expect(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    ovc_file_watch_test_hold_completions(true);
    assert(unlink(path) == 0);
    ovc_win32_posix_semantics_disabled_for_testing = 1;
    ovc_win32_posix_fallbacks_for_testing = 0;
    assert(rmdir(fixture.a) == 0);
    watch_expect_ge(ovc_win32_posix_fallbacks_for_testing, 1);
    ovc_win32_posix_semantics_disabled_for_testing = 0;
    withheld = ovc_file_watch_test_withheld_denials();
    {
        /* NTFS on newer Windows unlinks the name at once even on a classic
         * delete when every open handle shares delete; older releases
         * leave it delete-pending until the watch's handle closes. Which
         * one this host does decides what the held scan meets. */
        wchar_t *wide = ovc_test_wide_path(fixture.a);
        DWORD attributes;
        assert(wide != NULL);
        attributes = GetFileAttributesW(wide);
        delete_pending = attributes != INVALID_FILE_ATTRIBUTES ||
                         GetLastError() == ERROR_ACCESS_DENIED;
        free(wide);
    }
    fprintf(stderr, "deleted_during_scan: the classic delete left the "
                    "directory %s\n",
            delete_pending ? "delete-pending" : "already unlinked");
    ovc_file_watch_test_block_scans(NULL, NULL);
    assert(ovc_completion_latch_complete(&release) == 0);
    if (delete_pending) {
        deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
        while (ovc_file_watch_test_withheld_denials() == withheld) {
            watch_expect(ovc_monotonic_ns() < deadline);
            sleep_ms(1);
        }
    } else {
        fprintf(stderr, "deleted_during_scan: this host unlinks at once; the "
                        "delete-pending chain is not reachable here and "
                        "native_watch_windows_withheld_denial_is_retried_once "
                        "covers the scanner's side of it\n");
    }
    ovc_file_watch_test_hold_completions(false);
    wait_terminal_timeout(&a, OvStorage_Status_NotFound, 1000);
    wait_terminal_timeout(&b, OvStorage_Status_NotFound, 1000);
    if (!delete_pending) {
        /* The scan met an absent root, which is not a denial. */
        watch_expect_eq(ovc_file_watch_test_withheld_denials(), withheld);
    }
    assert(ovc_completion_latch_destroy(&release) == 0);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&b);
    make_directory(fixture.a);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* The watched directory renamed away and another created at its path. A
 * rename reports nothing to the moved directory's own read, so only the
 * identity check every native scan makes (the opened directory against the
 * one at the path) notices the replacement, re-arms the group on the new
 * directory and so reports a file written there within 1 s at a 60 s
 * interval. A scan is held across the rename and the mkdir so one runs
 * against the replacement. */
int ovstorage_c_source_native_watch_windows_replaced_root_is_rewatched(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char trigger[WATCH_PATH_SIZE];
    char moved[WATCH_PATH_SIZE];
    char moved_trigger[WATCH_PATH_SIZE];
    char file[WATCH_PATH_SIZE];
    ovc_completion_latch release;
    size_t scans;
    uint64_t deadline;
    fixture_init(&fixture, false);
    result_init(&result);
    result.needle = "/in-new-root";
    watch_start_interval(fixture.handle, fixture.a_url, &result, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_block_scans(fixture.a, &release);
    scans = ovc_file_watch_scan_count();
    join_path(trigger, sizeof(trigger), fixture.a, "trigger");
    write_file(trigger);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    while (ovc_file_watch_scan_count() == scans) {
        watch_expect(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    join_path(moved, sizeof(moved), fixture.b, "a-old");
    assert(rename_path(fixture.a, moved) == 0);
    make_directory(fixture.a);
    ovc_file_watch_test_block_scans(NULL, NULL);
    assert(ovc_completion_latch_complete(&release) == 0);
    await_group_quiet(fixture.a, false);
    assert(ovc_completion_latch_destroy(&release) == 0);
    join_path(file, sizeof(file), fixture.a, "in-new-root");
    write_file(file);
    wait_count_timeout(&result, &result.needle_created, 1, 1000);
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(unlink(file) == 0);
    join_path(moved_trigger, sizeof(moved_trigger), moved, "trigger");
    assert(unlink(moved_trigger) == 0);
    assert(rmdir(moved) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

#if defined(__linux__) || defined(_WIN32)
/* A directory outside the fixture's configured root, holding `secret`. */
static void make_outside(char *outside, size_t outside_size, char *secret,
                         size_t secret_size)
{
    assert(ovc_temp_dir_create("ovstorage-native-watch-outside", outside,
                               outside_size) == 0);
    join_path(secret, secret_size, outside, "secret");
    write_file(secret);
}

static void clear_outside(const char *outside, const char *secret)
{
    assert(unlink(secret) == 0);
    assert(rmdir(outside) == 0);
}
#endif

/* A link under a recursively watched root that leads outside the configured
 * root is never followed: the watch refuses it with PermissionDenied, as
 * every file operation does, and nothing outside is reported. */
int ovstorage_c_source_native_watch_windows_link_out_of_root_is_refused(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    OvStorage_WatchDirectoryOptions options = {0};
    char outside[OVC_TEMP_DIR_PATH_MAX];
    char secret[WATCH_PATH_SIZE];
    char staged[WATCH_PATH_SIZE];
    char link[WATCH_PATH_SIZE];
    char sibling[WATCH_PATH_SIZE];
    fixture_init(&fixture, false);
    make_outside(outside, sizeof(outside), secret, sizeof(secret));
    join_path(staged, sizeof(staged), fixture.b, "escape");
    join_path(link, sizeof(link), fixture.a, "escape");
    join_path(sibling, sizeof(sibling), fixture.a, "sibling");

    /* A refused attribute query leaves only the link's directory record.
     * The watch omits that unresolvable entry and reports its sibling.
     *
     * The link is made in the unwatched sibling directory and renamed in.
     * CreateSymbolicLinkW creates a plain directory and then sets its
     * reparse point, so a link made in place can be listed between the two
     * as a plain directory. The scan does not query a plain directory's
     * attributes: it descends into it, by then a link out of the root, and
     * ends the watch with PermissionDenied, as the swapped-subdirectory
     * contract below requires. A rename moves the finished link in at once. */
    ovc_file_test_win32_refuse_attributes("escape", ERROR_ACCESS_DENIED);
    make_directory_link(staged, outside);
    result_init(&result);
    result.needle = "/sibling";
    watch_start_interval(fixture.handle, fixture.a_url, &result, WATCH_POLL_MS, true);
    assert(rename_path(staged, link) == 0);
    write_file(sibling);
    wait_count_timeout(&result, &result.needle_created, 1, 5000);
    await_group_quiet(fixture.a, true);
    stop_watch(&result);
    watch_expect_eq(result.created, 1);
    result_clear(&result);
    ovc_file_test_win32_refuse_attributes(NULL, 0);

    result_init(&result);
    result.needle = "secret";
    options.poll_interval_ms = 60000;
    options.recursive = true;
    ovstorage_watch_directory(fixture.handle, fixture.a_url, &options,
                              result.cancel, watch_callback, &result);
    wait_terminal_timeout(&result, OvStorage_Status_PermissionDenied, 5000);
    watch_expect(result.needle_created == 0);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(unlink(sibling) == 0);
    assert(rmdir(link) == 0);
    clear_outside(outside, secret);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* A plain subdirectory listed by the scan, then renamed away and replaced by
 * a link to a directory outside the root before the scan descends into it
 * (the scan is held at that point by the descent hook). The scan reads the
 * directory through the handle it opens, and that handle's final path is
 * outside the root, so the scan refuses it with PermissionDenied rather
 * than reporting what is outside. */
#if defined(_WIN32)
static int swapped_subdirectory_is_not_followed(bool narrower_root,
                                                bool respelled,
                                                bool confined_child)
{
    FileFixture fixture;
    WatchResult result;
    char outside[OVC_TEMP_DIR_PATH_MAX];
    char secret[WATCH_PATH_SIZE];
    char inner[WATCH_PATH_SIZE];
    char sub[WATCH_PATH_SIZE];
    char moved[WATCH_PATH_SIZE];
    char trigger[WATCH_PATH_SIZE];
    ovc_completion_latch reached;
    ovc_completion_latch release;
    const char *watched;
    fixture_init_roots(&fixture, narrower_root, respelled, confined_child);
    /* With a jail below an unconfined root, the watch is on that root. */
    watched = confined_child ? fixture.directory : fixture.a;
    if (confined_child) {
        /* The link then leads beside the jail and stays inside the watched
         * root, where only the jail refuses it. Made before the watch
         * starts, so the directory itself is no news. */
        join_path(inner, sizeof(inner), fixture.b, "inner");
        make_directory(inner);
        join_path(secret, sizeof(secret), inner, "secret");
        write_file(secret);
    } else {
        make_outside(outside, sizeof(outside), secret, sizeof(secret));
    }
    join_path(sub, sizeof(sub), fixture.a, "d");
    make_directory(sub);
    result_init(&result);
    /* What the link would publish: the file under the swapped directory. */
    result.needle = confined_child ? "/d/secret" : "secret";
    watch_start_interval(fixture.handle,
                         confined_child ? fixture.root_url : fixture.a_url,
                         &result, 60000, true);
    await_source_mode(watched, true, SOURCE_NATIVE);
    await_group_quiet(watched, true);
    assert(ovc_completion_latch_init(&reached) == 0);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_hold_descent(sub, &reached, &release);
    join_path(trigger, sizeof(trigger), fixture.a, "trigger");
    write_file(trigger);
    assert(ovc_completion_latch_wait(&reached) == 0);
    join_path(moved, sizeof(moved), fixture.b, "d-moved");
    assert(rename_path(sub, moved) == 0);
    make_directory_link(sub, confined_child ? inner : outside);
    assert(ovc_completion_latch_complete(&release) == 0);
    wait_terminal_timeout(&result, OvStorage_Status_PermissionDenied, 5000);
    watch_expect(result.needle_created == 0);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(ovc_completion_latch_destroy(&reached) == 0);
    assert(ovc_completion_latch_destroy(&release) == 0);
    assert(rmdir(sub) == 0);
    assert(rmdir(moved) == 0);
    assert(unlink(trigger) == 0);
    if (confined_child) {
        assert(unlink(secret) == 0);
        assert(rmdir(inner) == 0);
    } else {
        clear_outside(outside, secret);
    }
    fixture_clear(&fixture);
    return 0;
}
#endif

int ovstorage_c_source_native_watch_windows_swapped_subdirectory_is_not_followed(void)
{
#if defined(_WIN32)
    return swapped_subdirectory_is_not_followed(false, false, false);
#else
    return 0;
#endif
}

/* The same swap under a narrower root that does not confine, inside the
 * root that does: the watched directory is served by the narrower root, and
 * the enclosing root's jail still holds for what the scan opens. */
int ovstorage_c_source_native_watch_windows_swapped_subdirectory_under_a_narrower_root_is_not_followed(void)
{
#if defined(_WIN32)
    return swapped_subdirectory_is_not_followed(true, false, false);
#else
    return 0;
#endif
}

/* The same swap again, with the narrower root configured under another
 * letter case of the directory and the enclosing root telling cases apart.
 * The watch's address meets the jail as it is written; the scan's path is
 * spelled the narrower root's way, which the enclosing root does not
 * enclose, and the jail still holds for what the scan opens. */
int ovstorage_c_source_native_watch_windows_swapped_subdirectory_under_a_respelled_narrower_root_is_not_followed(void)
{
#if defined(_WIN32)
    return swapped_subdirectory_is_not_followed(true, true, false);
#else
    return 0;
#endif
}

/* The same swap inside a `confine_to_root` root, seen by a recursive watch
 * on the unconfined root above it. The scan starts under no jail and enters
 * one on its way down; the directories it opens from there are held to it. */
int ovstorage_c_source_native_watch_windows_swapped_subdirectory_in_a_jail_below_the_watched_root_is_not_followed(void)
{
#if defined(_WIN32)
    return swapped_subdirectory_is_not_followed(false, false, true);
#else
    return 0;
#endif
}

#if defined(__linux__) || defined(_WIN32)
/* The root that serves an address, and the connection it belongs to. Built
 * where the contract below that asks for it runs. */
typedef struct RootAnswer {
    ovc_completion_latch done;
    char root[WATCH_URL_SIZE + 2];
    char connection_id[128];
} RootAnswer;

static void on_root_answer(OvStorage_Status status, OvStorage_RootInfo *root,
                           const OvStorage_Error *error, void *user_data)
{
    RootAnswer *answer = (RootAnswer *)user_data;
    (void)error;
    watch_expect(status == OvStorage_Status_Ok && root != NULL);
    watch_expect(root->has_connection_id && root->connection_id != NULL);
    watch_expect(strlen(root->root) < sizeof(answer->root));
    watch_expect(strlen(root->connection_id) < sizeof(answer->connection_id));
    memcpy(answer->root, root->root, strlen(root->root) + 1);
    memcpy(answer->connection_id, root->connection_id,
           strlen(root->connection_id) + 1);
    ovstorage_root_info_destroy(root);
    assert(ovc_completion_latch_complete(&answer->done) == 0);
}

static void root_answer_for(OvStorage_LayerHandle *handle, const char *address,
                            RootAnswer *answer)
{
    memset(answer, 0, sizeof(*answer));
    assert(ovc_completion_latch_init(&answer->done) == 0);
    ovstorage_root_info_for(handle, address, NULL, on_root_answer, answer);
    assert(ovc_completion_latch_wait(&answer->done) == 0);
    assert(ovc_completion_latch_destroy(&answer->done) == 0);
}
#endif

/* Two watches on one directory, which a narrower root that does not confine
 * serves under another spelling than the confining root's. The watch opened
 * through the confining root's spelling is held to the jail: a link that
 * leads out of it ends that watch with PermissionDenied and is not
 * reported. The watch opened through the narrower root's own spelling meets
 * no jail, as every file operation on that spelling does, so it reports
 * the link and goes on: the two do not share a scan. */
int ovstorage_c_source_watch_jail_holds_under_a_respelled_narrower_root(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult jailed;
    WatchResult unjailed;
    char outside[OVC_TEMP_DIR_PATH_MAX];
    char secret[WATCH_PATH_SIZE];
    char staged[WATCH_PATH_SIZE];
    char link[WATCH_PATH_SIZE];
    fixture_init_roots(&fixture, true, true, false);
    make_outside(outside, sizeof(outside), secret, sizeof(secret));
    join_path(staged, sizeof(staged), fixture.b, "escape");
    join_path(link, sizeof(link), fixture.a, "escape");
    {
        /* Both spellings are served by the narrower root, under its own
         * spelling: the two watches resolve to one path and differ only in
         * the jail they met on the way. */
        RootAnswer written;
        RootAnswer respelled;
        size_t length = strlen(fixture.respelled_a_url);
        root_answer_for(fixture.handle, fixture.a_url, &written);
        root_answer_for(fixture.handle, fixture.respelled_a_url, &respelled);
        watch_expect(strcmp(written.connection_id,
                            respelled.connection_id) == 0);
        watch_expect(strcmp(written.root, respelled.root) == 0);
        watch_expect(strncmp(written.root, fixture.respelled_a_url,
                             length) == 0);
        watch_expect(strcmp(written.root + length, "/") == 0 ||
                     written.root[length] == '\0');
    }
    result_init(&jailed);
    result_init(&unjailed);
    jailed.needle = "/escape";
    unjailed.needle = "/escape";
    watch_start_interval(fixture.handle, fixture.a_url, &jailed,
                         WATCH_POLL_MS, true);
    watch_start_interval(fixture.handle, fixture.respelled_a_url, &unjailed,
                         WATCH_POLL_MS, true);
    /* Made beside the watched directory and renamed in, so that no scan
     * lists a half-made link (see the link contract above). */
    make_directory_link(staged, outside);
    assert(rename_path(staged, link) == 0);
    wait_terminal_timeout(&jailed, OvStorage_Status_PermissionDenied, 5000);
    watch_expect(jailed.needle_created == 0);
    wait_count_timeout(&unjailed, &unjailed.needle_created, 1, 5000);
    stop_watch(&unjailed);
    fixture_destroy_handle(&fixture);
    result_clear(&jailed);
    result_clear(&unjailed);
#if defined(_WIN32)
    assert(rmdir(link) == 0);
#else
    assert(unlink(link) == 0);
#endif
    clear_outside(outside, secret);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* The watched root itself renamed away and replaced by a link to a
 * directory outside the configured root. The next scan (the backstop, at
 * 200 ms here) is held before it opens the directory, across the rename
 * and link creation. Its handle's containment check then refuses the link
 * with PermissionDenied; nothing outside is reported. */
int ovstorage_c_source_native_watch_windows_root_link_out_of_root_is_refused(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char outside[OVC_TEMP_DIR_PATH_MAX];
    char secret[WATCH_PATH_SIZE];
    char moved[WATCH_PATH_SIZE];
    ovc_completion_latch reached;
    ovc_completion_latch release;
    wchar_t *wide_root;
    wchar_t *wide_outside;
    int renamed;
    BOOL linked = FALSE;
    DWORD link_error = ERROR_SUCCESS;
    unsigned terminals_during_gap = 0;
    set_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS", "200");
    fixture_init(&fixture, false);
    make_outside(outside, sizeof(outside), secret, sizeof(secret));
    result_init(&result);
    result.needle = "secret";
    watch_start_interval(fixture.handle, fixture.a_url, &result, 200, true);
    await_source_mode(fixture.a, true, SOURCE_NATIVE);
    await_group_quiet(fixture.a, true);
    join_path(moved, sizeof(moved), fixture.b, "a-moved");
    wide_root = ovc_test_wide_path(fixture.a);
    wide_outside = ovc_test_wide_path(outside);
    assert(wide_root != NULL && wide_outside != NULL);
    assert(ovc_completion_latch_init(&reached) == 0);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_hold_descent(fixture.a, &reached, &release);
    assert(ovc_completion_latch_wait(&reached) == 0);
    renamed = rename_path(fixture.a, moved);
    if (renamed == 0) {
        /* Keep the absent-root gap open longer than the 200 ms backstop. */
        sleep_ms(300);
        assert(ovc_mutex_lock(&result.mutex) == 0);
        terminals_during_gap = result.terminals;
        assert(ovc_mutex_unlock(&result.mutex) == 0);
        linked = CreateSymbolicLinkW(
            wide_root, wide_outside,
            SYMBOLIC_LINK_FLAG_DIRECTORY |
                SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
        if (!linked) {
            link_error = GetLastError();
        }
    }
    free(wide_root);
    free(wide_outside);
    ovc_file_watch_test_hold_descent(NULL, NULL, NULL);
    assert(ovc_completion_latch_complete(&release) == 0);
    watch_expect_eq(renamed, 0);
    watch_expect_eq(terminals_during_gap, 0);
    watch_expect_eq(link_error, ERROR_SUCCESS);
    watch_expect(linked);
    wait_terminal_timeout(&result, OvStorage_Status_PermissionDenied, 5000);
    watch_expect(result.needle_created == 0);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(ovc_completion_latch_destroy(&reached) == 0);
    assert(ovc_completion_latch_destroy(&release) == 0);
    assert(rmdir(fixture.a) == 0);
    assert(rename_path(moved, fixture.a) == 0);
    clear_outside(outside, secret);
    fixture_clear(&fixture);
    unset_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS");
    return 0;
#else
    return 0;
#endif
}

/* The withheld denial, driven by the simulation hook so it runs on any host:
 * a native group whose scan meets a delete-pending root withholds that one
 * PermissionDenied, lets go of its handle and rescans; here the directory is
 * in fact fine, so the rescan succeeds, re-arms the group and reports the
 * file the scan was for. Two denials in a row are not both withheld: the
 * second reaches every member, so a root that keeps refusing cannot hold a
 * group in a loop of re-arming and rescanning. */
int ovstorage_c_source_native_watch_windows_withheld_denial_is_retried_once(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult a, b;
    char path[WATCH_PATH_SIZE];
    size_t withheld;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&b);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    watch_start_interval(fixture.handle, fixture.a_url, &b, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    withheld = ovc_file_watch_test_withheld_denials();
    ovc_file_watch_test_simulate_root_denial(fixture.a, 1);
    join_path(path, sizeof(path), fixture.a, "after-one-denial");
    write_file(path);
    wait_count_timeout(&a, &a.created, 1, 1000);
    wait_count_timeout(&b, &b.created, 1, 1000);
    watch_expect_eq(ovc_file_watch_test_withheld_denials(), withheld + 1);
    await_group_quiet(fixture.a, false);
    watch_expect_eq(ovc_file_watch_test_source_mode(fixture.a, false), SOURCE_NATIVE);
    watch_expect(a.terminals == 0 && b.terminals == 0);
    ovc_file_watch_test_simulate_root_denial(fixture.a, 2);
    assert(unlink(path) == 0);
    wait_terminal_timeout(&a, OvStorage_Status_PermissionDenied, 1000);
    wait_terminal_timeout(&b, OvStorage_Status_PermissionDenied, 1000);
    watch_expect_eq(ovc_file_watch_test_withheld_denials(), withheld + 2);
    ovc_file_watch_test_simulate_root_denial(NULL, 0);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&b);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* The watched root renamed away and replaced by a link out of the root
 * after the scan opened and checked it, before it lists it (held there by
 * the listing hook). `secret`, present in both directories with different
 * sizes, is rewritten inside while the scan is held, so its record differs
 * from the previous scan's and the held scan opens it, relative to the
 * handle it lists through. It is reported with the inside size, never the
 * outside one a lookup by name would reach; the next scan finds the link and
 * refuses the root with PermissionDenied. */
int ovstorage_c_source_native_watch_windows_root_swapped_after_check_leaks_nothing(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    char outside[OVC_TEMP_DIR_PATH_MAX];
    char outside_secret[WATCH_PATH_SIZE];
    char secret[WATCH_PATH_SIZE];
    char trigger[WATCH_PATH_SIZE];
    char moved[WATCH_PATH_SIZE];
    char moved_secret[WATCH_PATH_SIZE];
    char moved_trigger[WATCH_PATH_SIZE];
    ovc_completion_latch reached;
    ovc_completion_latch release;
    fixture_init(&fixture, false);
    assert(ovc_temp_dir_create("ovstorage-native-watch-outside", outside,
                               sizeof(outside)) == 0);
    join_path(outside_secret, sizeof(outside_secret), outside, "secret");
    write_content(outside_secret,
                  "outside the root: sixty-four bytes of content, padded!!");
    join_path(secret, sizeof(secret), fixture.a, "secret");
    write_content(secret, "in");
    result_init(&result);
    result.needle = "secret";
    watch_start_interval(fixture.handle, fixture.a_url, &result, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    assert(ovc_completion_latch_init(&reached) == 0);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_hold_listing(fixture.a, &reached, &release);
    join_path(trigger, sizeof(trigger), fixture.a, "trigger");
    write_file(trigger);
    assert(ovc_completion_latch_wait(&reached) == 0);
    write_content(secret, "in!");
    join_path(moved, sizeof(moved), fixture.b, "a-moved");
    assert(rename_path(fixture.a, moved) == 0);
    make_directory_link(fixture.a, outside);
    assert(ovc_completion_latch_complete(&release) == 0);
    wait_terminal_timeout(&result, OvStorage_Status_PermissionDenied, 5000);
    watch_expect(result.needle_max_size == 3);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    assert(ovc_completion_latch_destroy(&reached) == 0);
    assert(ovc_completion_latch_destroy(&release) == 0);
    assert(rmdir(fixture.a) == 0);
    join_path(moved_secret, sizeof(moved_secret), moved, "secret");
    join_path(moved_trigger, sizeof(moved_trigger), moved, "trigger");
    assert(unlink(moved_secret) == 0);
    assert(unlink(moved_trigger) == 0);
    assert(rename_path(moved, fixture.a) == 0);
    assert(unlink(outside_secret) == 0);
    assert(rmdir(outside) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* A withheld denial whose handle is still closing waits for that close: a
 * wake-up queued during the failing scan (a member joining), the backstop
 * and every other wake leave the group alone until the cancelled read's
 * completion closes the handle, and only then does the rescan run. The
 * completions are held, so the close cannot come early; the rescan finds
 * the directory fine and delivers the change the failing scan was for. */
int ovstorage_c_source_native_watch_windows_withheld_denial_waits_for_close(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult a, joiner;
    char path[WATCH_PATH_SIZE];
    ovc_completion_latch release;
    size_t scans;
    size_t withheld;
    uint64_t deadline;
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&joiner);
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    withheld = ovc_file_watch_test_withheld_denials();
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_block_scans(fixture.a, &release);
    ovc_file_watch_test_simulate_root_denial(fixture.a, 1);
    scans = ovc_file_watch_scan_count();
    join_path(path, sizeof(path), fixture.a, "during-denial");
    write_file(path);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    while (ovc_file_watch_scan_count() == scans) {
        watch_expect(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    /* The count with only the held scan started. A rescan that starts at
     * any point after the release, even before the withheld counter is
     * seen to rise, is counted against it. */
    scans = ovc_file_watch_scan_count();
    /* A join during the held scan queues a wake-up for after it. */
    watch_start_interval(fixture.handle, fixture.a_url, &joiner, 60000, false);
    ovc_file_watch_test_hold_completions(true);
    ovc_file_watch_test_block_scans(NULL, NULL);
    assert(ovc_completion_latch_complete(&release) == 0);
    deadline = ovc_monotonic_ns() + UINT64_C(5000000000);
    while (ovc_file_watch_test_withheld_denials() == withheld) {
        watch_expect(ovc_monotonic_ns() < deadline);
        sleep_ms(1);
    }
    sleep_ms(300);
    watch_expect_eq(ovc_file_watch_scan_count(), scans);
    assert(ovc_mutex_lock(&a.mutex) == 0);
    watch_expect_held(a.created == 0 && a.terminals == 0, &a);
    assert(ovc_mutex_unlock(&a.mutex) == 0);
    assert(ovc_mutex_lock(&joiner.mutex) == 0);
    watch_expect_held(joiner.created == 0 && joiner.terminals == 0, &joiner);
    assert(ovc_mutex_unlock(&joiner.mutex) == 0);
    ovc_file_watch_test_hold_completions(false);
    wait_count_timeout(&a, &a.created, 1, 1000);
    watch_expect(a.terminals == 0);
    stop_watch(&a);
    stop_watch(&joiner);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&joiner);
    assert(ovc_completion_latch_destroy(&release) == 0);
    assert(unlink(path) == 0);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}

/* Contracts of a file whose directory record lags it. NTFS refreshes the
 * size and write time a directory entry carries when a writer closes the
 * file, and only in the entry of the hard link it was opened through, so a
 * file still held open and appended to, or written through a link in
 * another directory, keeps an old record. Both are reported Modified with
 * the new size within the group interval: by a polling group (100 ms) and
 * by a native group whose interval is a 200 ms backstop, the port staying
 * quiet or not. Linux describes every entry by stat(2), so the contracts
 * hold there by construction and run there as well. */
#if defined(__linux__) || defined(_WIN32)
#define LAGGING_RECORD_BUDGET_MS 1100

static void lagging_record_watch(FileFixture *fixture, WatchResult *result,
                                 bool native, const char *needle,
                                 const char *before_link)
{
    if (native) {
        set_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS", "200");
    } else {
        set_env("OVSTORAGE_C_WATCH_NATIVE", "0");
    }
    fixture_init(fixture, false);
    result_init(result);
    result->needle = needle;
    if (before_link != NULL) {
        char primary[WATCH_PATH_SIZE];
        char linked[WATCH_PATH_SIZE];
        join_path(primary, sizeof(primary), fixture->b, before_link);
        join_path(linked, sizeof(linked), fixture->a, needle);
        write_content(primary, "x");
#if defined(_WIN32)
        {
            wchar_t *wide_primary = ovc_test_wide_path(primary);
            wchar_t *wide_linked = ovc_test_wide_path(linked);
            assert(wide_primary != NULL && wide_linked != NULL);
            assert(CreateHardLinkW(wide_linked, wide_primary, NULL));
            free(wide_primary);
            free(wide_linked);
        }
#else
        assert(link(primary, linked) == 0);
#endif
    }
    watch_start_interval(fixture->handle, fixture->a_url, result,
                         native ? 200 : 100, false);
    await_source_mode(fixture->a, false,
                      native ? SOURCE_NATIVE : SOURCE_POLLING);
}

static void lagging_record_finish(FileFixture *fixture, WatchResult *result,
                                  bool native)
{
    stop_watch(result);
    fixture_destroy_handle(fixture);
    result_clear(result);
    fixture_clear(fixture);
    unset_env(native ? "OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS"
                     : "OVSTORAGE_C_WATCH_NATIVE");
}

/* Wait for a Modified whose size reached `size` for the needle's object. */
static void wait_needle_modified(WatchResult *result, unsigned modified_before,
                                 uint64_t size)
{
    uint64_t deadline = ovc_monotonic_ns() +
                        LAGGING_RECORD_BUDGET_MS * UINT64_C(1000000);
    assert(ovc_mutex_lock(&result->mutex) == 0);
    while (result->modified <= modified_before ||
           result->needle_max_size < size) {
        watch_expect_held(result->terminals == 0 &&
                              ovc_monotonic_ns() < deadline,
                          result);
        watch_wait_tick(result);
    }
    assert(ovc_mutex_unlock(&result->mutex) == 0);
}

static int open_writer_growth_contract(bool native)
{
    FileFixture fixture;
    WatchResult result;
    char path[WATCH_PATH_SIZE];
    char chunk[4096];
    unsigned modified_before;
#if defined(_WIN32)
    HANDLE file;
    wchar_t *wide;
    DWORD written = 0;
#else
    int fd;
#endif
    memset(chunk, 'g', sizeof(chunk));
    lagging_record_watch(&fixture, &result, native, "open-writer", NULL);
    join_path(path, sizeof(path), fixture.a, "open-writer");
#if defined(_WIN32)
    wide = ovc_test_wide_path(path);
    assert(wide != NULL);
    file = ovc_win32_create_file(
        wide, GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
        ovc_win32_transient_deadline_after(OVC_TEST_HELD_NAME_WAIT_NS));
    free(wide);
    assert(file != INVALID_HANDLE_VALUE);
    assert(WriteFile(file, "x", 1, &written, NULL) && written == 1);
#else
    fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    assert(fd >= 0);
    assert(write(fd, "x", 1) == 1);
#endif
    wait_count_timeout(&result, &result.needle_created, 1,
                       LAGGING_RECORD_BUDGET_MS);
    assert(ovc_mutex_lock(&result.mutex) == 0);
    modified_before = result.modified;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    /* Appended and neither flushed nor closed: the writer still holds it. */
#if defined(_WIN32)
    assert(WriteFile(file, chunk, (DWORD)sizeof(chunk), &written, NULL) &&
           written == sizeof(chunk));
#else
    assert(write(fd, chunk, sizeof(chunk)) == (ssize_t)sizeof(chunk));
#endif
    wait_needle_modified(&result, modified_before, 1 + sizeof(chunk));
#if defined(_WIN32)
    assert(CloseHandle(file));
#else
    assert(close(fd) == 0);
#endif
    assert(unlink(path) == 0);
    lagging_record_finish(&fixture, &result, native);
    return 0;
}

static int hard_link_write_contract(bool native)
{
    FileFixture fixture;
    WatchResult result;
    char primary[WATCH_PATH_SIZE];
    char linked[WATCH_PATH_SIZE];
    char content[4097];
    unsigned modified_before;
    memset(content, 'h', sizeof(content) - 1);
    content[sizeof(content) - 1] = '\0';
    lagging_record_watch(&fixture, &result, native, "linked",
                         "primary-outside");
    join_path(primary, sizeof(primary), fixture.b, "primary-outside");
    join_path(linked, sizeof(linked), fixture.a, "linked");
    assert(ovc_mutex_lock(&result.mutex) == 0);
    modified_before = result.modified;
    assert(ovc_mutex_unlock(&result.mutex) == 0);
    /* Written and closed through the link outside the watched directory. */
    write_content(primary, content);
    wait_needle_modified(&result, modified_before, sizeof(content) - 1);
    assert(unlink(linked) == 0);
    assert(unlink(primary) == 0);
    lagging_record_finish(&fixture, &result, native);
    return 0;
}
#endif

int ovstorage_c_source_watch_open_writer_growth_is_reported_polling(void)
{
#if defined(__linux__) || defined(_WIN32)
    return open_writer_growth_contract(false);
#else
    return 0;
#endif
}

int ovstorage_c_source_watch_open_writer_growth_is_reported_native(void)
{
#if defined(__linux__) || defined(_WIN32)
    return open_writer_growth_contract(true);
#else
    return 0;
#endif
}

int ovstorage_c_source_watch_hard_link_write_is_reported_polling(void)
{
#if defined(__linux__) || defined(_WIN32)
    return hard_link_write_contract(false);
#else
    return 0;
#endif
}

int ovstorage_c_source_watch_hard_link_write_is_reported_native(void)
{
#if defined(__linux__) || defined(_WIN32)
    return hard_link_write_contract(true);
#else
    return 0;
#endif
}

/* A live scan (one that opens every file) that outlasts the group interval
 * is still followed by a full idle interval: the next live scan is due one
 * interval after the last one ended, not after it started. The seam makes
 * each live scan of the native group sleep 400 ms at a 200 ms interval. */
int ovstorage_c_source_native_watch_windows_long_live_scan_leaves_an_idle_interval(void)
{
#if defined(_WIN32)
    FileFixture fixture;
    WatchResult result;
    size_t live_scans = 0;
    uint64_t min_gap_ns = 0;
    set_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS", "200");
    fixture_init(&fixture, false);
    result_init(&result);
    watch_start_interval(fixture.handle, fixture.a_url, &result, 200, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    ovc_file_watch_test_slow_live_scans(400);
    sleep_ms(2500);
    ovc_file_watch_test_live_scan_record(&live_scans, &min_gap_ns);
    ovc_file_watch_test_slow_live_scans(0);
    watch_expect_ge(live_scans, 2);
    watch_expect_ge(min_gap_ns, UINT64_C(200000000));
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    fixture_clear(&fixture);
    unset_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS");
    return 0;
#else
    return 0;
#endif
}

/* A member joining a native group while a file's record lags it (a writer
 * holds the file open after appending) gets nothing for that file: its
 * baseline describes the file as it is, and the group scan its join causes
 * does too, rather than keeping the older description the record cannot
 * tell apart. */
int ovstorage_c_source_native_watch_joiner_sees_no_change_from_a_lagging_record(void)
{
#if defined(__linux__) || defined(_WIN32)
    FileFixture fixture;
    WatchResult a, joiner;
    char path[WATCH_PATH_SIZE];
    char chunk[4096];
#if defined(_WIN32)
    HANDLE file;
    wchar_t *wide;
    DWORD written = 0;
#else
    int fd;
#endif
    memset(chunk, 'j', sizeof(chunk));
    fixture_init(&fixture, false);
    result_init(&a);
    result_init(&joiner);
    a.needle = "lagging";
    watch_start_interval(fixture.handle, fixture.a_url, &a, 60000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    join_path(path, sizeof(path), fixture.a, "lagging");
#if defined(_WIN32)
    wide = ovc_test_wide_path(path);
    assert(wide != NULL);
    file = ovc_win32_create_file(
        wide, GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
        ovc_win32_transient_deadline_after(OVC_TEST_HELD_NAME_WAIT_NS));
    free(wide);
    assert(file != INVALID_HANDLE_VALUE);
    assert(WriteFile(file, "x", 1, &written, NULL) && written == 1);
#else
    fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    assert(fd >= 0);
    assert(write(fd, "x", 1) == 1);
#endif
    wait_count_timeout(&a, &a.needle_created, 1, 1000);
    await_group_quiet(fixture.a, false);
    /* Appended and still held: the record keeps the old size. */
#if defined(_WIN32)
    assert(WriteFile(file, chunk, (DWORD)sizeof(chunk), &written, NULL) &&
           written == sizeof(chunk));
#else
    assert(write(fd, chunk, sizeof(chunk)) == (ssize_t)sizeof(chunk));
#endif
    await_group_quiet(fixture.a, false);
    watch_start_interval(fixture.handle, fixture.a_url, &joiner, 60000, false);
    await_group_quiet(fixture.a, false);
    sleep_ms(300);
    await_group_quiet(fixture.a, false);
    assert(ovc_mutex_lock(&joiner.mutex) == 0);
    watch_expect_held(joiner.objects == 0, &joiner);
    assert(ovc_mutex_unlock(&joiner.mutex) == 0);
    stop_watch(&joiner);
    stop_watch(&a);
#if defined(_WIN32)
    assert(CloseHandle(file));
#else
    assert(close(fd) == 0);
#endif
    assert(unlink(path) == 0);
    fixture_destroy_handle(&fixture);
    result_clear(&a);
    result_clear(&joiner);
    fixture_clear(&fixture);
    return 0;
#else
    return 0;
#endif
}
