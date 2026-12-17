/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. */
/* SPDX-License-Identifier: Apache-2.0 */

#include "native_watch_common.h"

int ovstorage_c_source_native_watch_latency(void)
{
#if defined(__linux__)
    FileFixture fixture;
    WatchResult result;
    uint64_t samples[200];
    char path[WATCH_PATH_SIZE];
    bool use_shm = access("/dev/shm", W_OK | X_OK) == 0;
    const char *old_tmpdir = getenv("TMPDIR");
    char *saved_tmpdir = old_tmpdir == NULL ? NULL : strdup(old_tmpdir);
    unsigned i;
    uint64_t p50, p95, p99;
    assert(old_tmpdir == NULL || saved_tmpdir != NULL);
    assert(setenv("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS", "1000", 1) == 0);
    if (use_shm) {
        assert(setenv("TMPDIR", "/dev/shm", 1) == 0);
    }
    fixture_init(&fixture, false);
    result_init(&result);
    result.measure_latency = true;
    watch_start_interval(fixture.handle, fixture.a_url, &result, 1000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    printf("native watch latency filesystem: %s\n", use_shm ? "/dev/shm (tmpfs)" : "test temp directory");
    for (i = 0; i < 200; ++i) {
        int fd;
        uint64_t closed_at;
        char name[48];
        (void)snprintf(name, sizeof(name), "native-latency-%03u", i);
        join_path(path, sizeof(path), fixture.a, name);
        assert(ovc_mutex_lock(&result.mutex) == 0);
        result.callback_enter_ns = 0;
        assert(ovc_mutex_unlock(&result.mutex) == 0);
        fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
        assert(fd >= 0);
        assert(write(fd, "x", 1) == 1);
        assert(close(fd) == 0);
        closed_at = ovc_monotonic_ns();
        wait_count_timeout(&result, &result.created, i + 1, 1000);
        assert(ovc_mutex_lock(&result.mutex) == 0);
        /* IN_CREATE / IN_MODIFY may wake the subscriber before close returns.
         * Such a callback is prompt delivery, not a negative latency. */
        samples[i] = result.callback_enter_ns >= closed_at
            ? result.callback_enter_ns - closed_at : 0;
        assert(ovc_mutex_unlock(&result.mutex) == 0);
    }
    for (i = 0; i < 200; ++i) {
        char name[48];
        (void)snprintf(name, sizeof(name), "native-latency-%03u", i);
        join_path(path, sizeof(path), fixture.a, name);
        assert(unlink(path) == 0);
    }
    wait_count_timeout(&result, &result.deleted, 200, 1000);
    qsort(samples, 200, sizeof(samples[0]), compare_u64);
    p50 = latency_percentile(samples, 200, 50);
    p95 = latency_percentile(samples, 200, 95);
    p99 = latency_percentile(samples, 200, 99);
    printf("native watch latency: p50=%llu us p95=%llu us p99=%llu us\n",
           (unsigned long long)(p50 / 1000),
           (unsigned long long)(p95 / 1000),
           (unsigned long long)(p99 / 1000));
    watch_expect_le(p50, UINT64_C(10000000));
    watch_expect_le(p95, UINT64_C(50000000));
    result.measure_latency = false;
    stop_watch(&result);
    fixture_destroy_handle(&fixture);
    result_clear(&result);
    fixture_clear(&fixture);
    if (use_shm) {
        if (saved_tmpdir == NULL) {
            assert(unsetenv("TMPDIR") == 0);
        } else {
            assert(setenv("TMPDIR", saved_tmpdir, 1) == 0);
        }
    }
    free(saved_tmpdir);
    assert(unsetenv("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS") == 0);
    return 0;
#elif defined(_WIN32)
    /* 200 files created and closed in a watched directory of the test temp
     * directory (NTFS on the CI runner), each timed from CloseHandle
     * returning to the subscriber callback being entered, both read from
     * the performance counter (ovc_monotonic_ns). */
    FileFixture fixture;
    WatchResult result;
    uint64_t samples[200];
    char path[WATCH_PATH_SIZE];
    unsigned i;
    uint64_t p50, p95, p99;
    set_env("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS", "1000");
    fixture_init(&fixture, false);
    result_init(&result);
    result.measure_latency = true;
    watch_start_interval(fixture.handle, fixture.a_url, &result, 1000, false);
    await_source_mode(fixture.a, false, SOURCE_NATIVE);
    await_group_quiet(fixture.a, false);
    printf("native watch latency filesystem: test temp directory\n");
    for (i = 0; i < 200; ++i) {
        HANDLE file;
        wchar_t *wide;
        DWORD written = 0;
        uint64_t closed_at;
        char name[48];
        (void)snprintf(name, sizeof(name), "native-latency-%03u", i);
        join_path(path, sizeof(path), fixture.a, name);
        assert(ovc_mutex_lock(&result.mutex) == 0);
        result.callback_enter_ns = 0;
        assert(ovc_mutex_unlock(&result.mutex) == 0);
        wide = ovc_test_wide_path(path);
        assert(wide != NULL);
        file = ovc_win32_create_file(wide, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                                     FILE_ATTRIBUTE_NORMAL,
                                     ovc_win32_transient_deadline_after(
                                         OVC_TEST_HELD_NAME_WAIT_NS));
        free(wide);
        assert(file != INVALID_HANDLE_VALUE);
        assert(WriteFile(file, "x", 1, &written, NULL) && written == 1);
        assert(CloseHandle(file));
        closed_at = ovc_monotonic_ns();
        wait_count_timeout(&result, &result.created, i + 1, 1000);
        assert(ovc_mutex_lock(&result.mutex) == 0);
        /* The create itself wakes the group, so the callback may run before
         * CloseHandle returns. Such a callback is prompt delivery, not a
         * negative latency. */
        samples[i] = result.callback_enter_ns >= closed_at
            ? result.callback_enter_ns - closed_at : 0;
        assert(ovc_mutex_unlock(&result.mutex) == 0);
    }
    for (i = 0; i < 200; ++i) {
        char name[48];
        (void)snprintf(name, sizeof(name), "native-latency-%03u", i);
        join_path(path, sizeof(path), fixture.a, name);
        assert(unlink(path) == 0);
    }
    wait_count_timeout(&result, &result.deleted, 200, 1000);
    qsort(samples, 200, sizeof(samples[0]), compare_u64);
    p50 = latency_percentile(samples, 200, 50);
    p95 = latency_percentile(samples, 200, 95);
    p99 = latency_percentile(samples, 200, 99);
    printf("native watch latency: p50=%llu us p95=%llu us p99=%llu us\n",
           (unsigned long long)(p50 / 1000),
           (unsigned long long)(p95 / 1000),
           (unsigned long long)(p99 / 1000));
    (void)fflush(stdout);
    watch_expect_le(p50, UINT64_C(10000000));
    watch_expect_le(p95, UINT64_C(50000000));
    result.measure_latency = false;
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
