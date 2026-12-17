/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. */
/* SPDX-License-Identifier: Apache-2.0 */

#if defined(__linux__)
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <unistd.h>
#include <stdbool.h>

int ovstorage_c_source_native_watch_probe(const char *directory,
                                          const char *created_path)
{
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    struct pollfd ready;
    char events[4096];
    int wd;
    int file;
    assert(fd >= 0);
    wd = inotify_add_watch(fd, directory,
        IN_CREATE | IN_DELETE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM |
        IN_MOVED_TO | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR);
    assert(wd >= 0);
    file = open(created_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    assert(file >= 0);
    assert(write(file, "native", 6) == 6);
    assert(close(file) == 0);
    ready.fd = fd;
    ready.events = POLLIN;
    ready.revents = 0;
    assert(poll(&ready, 1, 1000) == 1);
    assert((ready.revents & POLLIN) != 0);
    {
        ssize_t length = read(fd, events, sizeof(events));
        size_t offset = 0;
        bool saw_create = false;
        assert(length > 0);
        while (offset + sizeof(struct inotify_event) <= (size_t)length) {
            const struct inotify_event *event =
                (const struct inotify_event *)(events + offset);
            assert(event->len <= (size_t)length - offset - sizeof(*event));
            if (event->wd == wd && (event->mask & IN_CREATE) != 0) {
                saw_create = true;
            }
            offset += sizeof(*event) + event->len;
        }
        assert(offset == (size_t)length && saw_create);
    }
    assert(close(fd) == 0);
    assert(unlink(created_path) == 0);
    return 0;
}
#elif defined(_WIN32)
#include "windows_posix_compat.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

/* One overlapped ReadDirectoryChangesW on `directory`, completed by creating
 * `created_path`: the runner's filesystem reports directory changes. */
int ovstorage_c_source_native_watch_probe(const char *directory,
                                          const char *created_path)
{
    wchar_t *wide_directory = ovc_test_wide_path(directory);
    wchar_t *wide_created = ovc_test_wide_path(created_path);
    DWORD buffer[1024];
    OVERLAPPED overlapped;
    HANDLE watched;
    HANDLE file;
    DWORD bytes = 0;
    assert(wide_directory != NULL && wide_created != NULL);
    watched = CreateFileW(wide_directory, FILE_LIST_DIRECTORY,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          NULL, OPEN_EXISTING,
                          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                          NULL);
    assert(watched != INVALID_HANDLE_VALUE);
    memset(&overlapped, 0, sizeof(overlapped));
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    assert(overlapped.hEvent != NULL);
    assert(ReadDirectoryChangesW(watched, buffer, (DWORD)sizeof(buffer), FALSE,
                                 FILE_NOTIFY_CHANGE_FILE_NAME, NULL,
                                 &overlapped, NULL));
    file = ovc_win32_create_file(wide_created, GENERIC_WRITE, 0, NULL,
                                 CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                                 ovc_win32_transient_deadline_after(
                                     OVC_TEST_HELD_NAME_WAIT_NS));
    assert(file != INVALID_HANDLE_VALUE);
    assert(CloseHandle(file));
    assert(WaitForSingleObject(overlapped.hEvent, 1000) == WAIT_OBJECT_0);
    assert(GetOverlappedResult(watched, &overlapped, &bytes, FALSE));
    assert(bytes >= sizeof(FILE_NOTIFY_INFORMATION));
    assert(((const FILE_NOTIFY_INFORMATION *)buffer)->Action ==
           FILE_ACTION_ADDED);
    assert(CloseHandle(overlapped.hEvent));
    assert(CloseHandle(watched));
    assert(ovc_test_remove_file(created_path) == 0);
    free(wide_directory);
    free(wide_created);
    return 0;
}
#else
int ovstorage_c_source_native_watch_probe(const char *directory,
                                          const char *created_path)
{
    (void)directory;
    (void)created_path;
    return 0;
}
#endif
