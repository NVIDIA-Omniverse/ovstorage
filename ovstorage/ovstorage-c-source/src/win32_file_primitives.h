/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The Win32 by-name file primitives of the pure-C implementation, its
 * embedded *_TEST_MAIN suites, the shipped examples, and the cc-test drivers:
 * delete, remove-directory and move with POSIX semantics, create-directory
 * and create-file, each with the one transient-hold retry against a deadline
 * its caller passes, and the one Win32-error-to-errno mapping.
 *
 * This header is deliberately standalone -- no `internal.h`, nothing beyond
 * <windows.h> and the C library (<errno.h>, <stddef.h>, <stdint.h>,
 * <stdio.h>) -- so code that links only the public
 * ABI (the examples, the two-copy drivers) includes it by relative path and
 * gets the same behaviour as the library. It compiles as C and as C++, and is
 * empty outside Windows.
 *
 * Every by-name call that deletes, renames, or creates a name, every
 * SetFileInformationByHandle, and every CreateFileW open that writes,
 * deletes, creates or truncates, goes through these wrappers rather than the
 * Win32 function; `make lint-win32-file-primitives`
 * fails on a direct call anywhere else. Opens for reading, attributes or the
 * security descriptor stay direct (see the end of the comment below).
 */

#ifndef OVSTORAGE_C_SOURCE_WIN32_FILE_PRIMITIVES_H
#define OVSTORAGE_C_SOURCE_WIN32_FILE_PRIMITIVES_H

#if defined(_WIN32)

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <windows.h>

/* Win32 holds on a name, and what each primitive does about them.
 *
 * A freshly written file, or one about to be replaced or removed, is
 * routinely held open for a moment by an antivirus scanner (Defender
 * real-time protection) or the search indexer. Two different things then go
 * wrong with the classic by-name calls.
 *
 * 1. A holder that granted FILE_SHARE_DELETE (what a well-behaved scanner
 *    does) lets DeleteFileW succeed, but the name only becomes
 *    delete-pending: it stays in the directory until the holder closes, so
 *    RemoveDirectoryW on the parent reports ERROR_DIR_NOT_EMPTY, and
 *    CREATE_NEW, CreateDirectoryW or a rename onto the name report
 *    ERROR_ACCESS_DENIED. MoveFileExW onto a destination held this way fails
 *    with ERROR_ACCESS_DENIED.
 * 2. A holder that did not grant FILE_SHARE_DELETE refuses every open that
 *    asks for DELETE access, so any delete or rename of the name fails with
 *    ERROR_SHARING_VIOLATION (or ERROR_ACCESS_DENIED) for as long as it holds.
 *
 * The first is removed at the source: ovc_win32_delete_file,
 * ovc_win32_remove_directory and ovc_win32_move_file open the name with
 * DELETE access and full sharing and act through SetFileInformationByHandle
 * with FileDispositionInfoEx / FileRenameInfoEx and POSIX semantics. The
 * name is removed or replaced at once, whoever else still has the file open,
 * exactly as unlink(2) and rename(2) behave, so a scanner's hold of this kind
 * no longer matters to anyone. A file system or Windows release without
 * those information classes answers ERROR_INVALID_PARAMETER,
 * ERROR_NOT_SUPPORTED or ERROR_INVALID_FUNCTION; the primitive then falls
 * back to DeleteFileW, RemoveDirectoryW or MoveFileExW for the rest of the
 * call. The fallback is decided by that answer, never by a version check.
 *
 * The second cannot be removed by any API: the holder has said the name must
 * not go away while it is open. What remains is waiting for it to close. So
 * each wrapper makes its call again while it fails with
 * ERROR_SHARING_VIOLATION, ERROR_ACCESS_DENIED or ERROR_LOCK_VIOLATION,
 * sleeping 1 ms doubling to 50 ms between attempts, until the deadline its
 * caller passes; only the error left at the deadline is mapped to errno. The
 * deadline belongs to the caller's operation, not to this header: nothing
 * here decides how long a hold may last. A deadline of 0, or one already
 * passed, makes the call a single attempt.
 *
 * ERROR_ACCESS_DENIED is also the permanent answer for a read-only file, a
 * directory where a file is expected, a name that already exists under
 * CreateDirectoryW, and a DACL that denies the access. The first three are
 * visible in the target's attributes, so on ERROR_ACCESS_DENIED a wrapper
 * reads them, and a denial they explain is reported at once. A denying DACL
 * looks like a hold from outside and waits for the deadline before reporting
 * the same error.
 *
 * The retry sleeps, so a caller holding a lock that other requests wait on
 * must not let it run inside the lock: it passes a deadline of 0, asks
 * ovc_win32_failure_is_transient whether the failure met a hold, and tries
 * again after releasing the lock, without sleeping on a thread other work
 * needs (the file backend reschedules the operation on the runtime; see
 * ovc_file_resume_after_hold in file_backend.c).
 *
 * Opens for attribute or security-descriptor access (FILE_READ_ATTRIBUTES,
 * READ_CONTROL, WRITE_DAC) are not subject to sharing modes and call
 * CreateFileW directly, as do read-only opens of an existing file: a scanner's
 * handle grants FILE_SHARE_READ, and a test holds a file with one of those on
 * purpose. */
#define OVC_WIN32_TRANSIENT_FIRST_BACKOFF_NS UINT64_C(1000000)
#define OVC_WIN32_TRANSIENT_MAX_BACKOFF_NS UINT64_C(50000000)

/* Monotonic nanoseconds from the performance counter, or 0 when it is
 * unavailable. */
static inline uint64_t ovc_win32_transient_now_ns(void)
{
    LARGE_INTEGER counter;
    LARGE_INTEGER frequency;
    uint64_t seconds;
    uint64_t remainder;

    if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0 ||
        !QueryPerformanceCounter(&counter) || counter.QuadPart < 0) {
        return 0;
    }
    seconds = (uint64_t)(counter.QuadPart / frequency.QuadPart);
    remainder = (uint64_t)(counter.QuadPart % frequency.QuadPart);
    if (seconds > (UINT64_MAX - UINT64_C(1000000000)) / UINT64_C(1000000000)) {
        return 0;
    }
    /* remainder < frequency, and a performance counter ticks far below
     * 18 GHz, so remainder * 1e9 fits. */
    return seconds * UINT64_C(1000000000) +
           remainder * UINT64_C(1000000000) / (uint64_t)frequency.QuadPart;
}

/* The deadline `budget_ns` from now, or 0 when the clock is unavailable,
 * which disables retrying rather than guessing. */
static inline uint64_t ovc_win32_transient_deadline_after(uint64_t budget_ns)
{
    uint64_t now;

    now = ovc_win32_transient_now_ns();
    if (now == 0) {
        return 0;
    }
    return budget_ns > UINT64_MAX - now ? UINT64_MAX : now + budget_ns;
}

/* Where a primitive failed, so a PermissionDenied names its cause.
 *
 * Every primitive below resets the calling thread's record when it starts
 * and fills it when it returns failure: the call that failed (`stage`), the
 * raw Win32 error it left, the unsupported answer that sent the call to the
 * classic fallback (0 when it did not fall back), how many attempts it made,
 * and whether it stopped because its deadline passed while the error still
 * looked like a hold. ovc_win32_failure_format renders it as
 * "<stage>: Win32 error <code>" plus those qualifiers. The record is per
 * thread and per translation unit (this header has no shared state), so the
 * code that called the primitive reads it, through ovc_win32_last_failure,
 * before its thread calls another one. */
#define OVC_WIN32_STAGE_NONE 0u
#define OVC_WIN32_STAGE_OPEN_FOR_DELETE 1u
#define OVC_WIN32_STAGE_QUERY_TARGET 2u
#define OVC_WIN32_STAGE_TARGET_KIND 3u
#define OVC_WIN32_STAGE_DISPOSITION_EX 4u
#define OVC_WIN32_STAGE_RENAME_EX 5u
#define OVC_WIN32_STAGE_DELETE_FILE 6u
#define OVC_WIN32_STAGE_REMOVE_DIRECTORY 7u
#define OVC_WIN32_STAGE_MOVE_FILE 8u
#define OVC_WIN32_STAGE_CREATE_DIRECTORY 9u
#define OVC_WIN32_STAGE_CREATE_FILE 10u

typedef struct ovc_win32_failure {
    unsigned stage;
    DWORD error_code;
    DWORD fallback_code;
    unsigned attempts;
    int deadline_expired;
} ovc_win32_failure;

#if defined(_MSC_VER)
#define OVC_WIN32_PRIMITIVES_THREAD_LOCAL __declspec(thread)
#else
#define OVC_WIN32_PRIMITIVES_THREAD_LOCAL __thread
#endif

static OVC_WIN32_PRIMITIVES_THREAD_LOCAL ovc_win32_failure
    ovc_win32_last_failure_record;

/* The address of that record, for code that hands it on (the library's
 * ovc_win32_transient_note_failure). */
#define OVC_WIN32_LAST_FAILURE (&ovc_win32_last_failure_record)

/* The calling thread's record of the last primitive that failed in this
 * translation unit (all zero after a primitive succeeded). */
static inline ovc_win32_failure ovc_win32_last_failure(void)
{
    return ovc_win32_last_failure_record;
}

static inline const char *ovc_win32_stage_name(unsigned stage)
{
    switch (stage) {
    case OVC_WIN32_STAGE_OPEN_FOR_DELETE:
        return "open for delete";
    case OVC_WIN32_STAGE_QUERY_TARGET:
        return "GetFileInformationByHandle";
    case OVC_WIN32_STAGE_TARGET_KIND:
        return "target kind check";
    case OVC_WIN32_STAGE_DISPOSITION_EX:
        return "FileDispositionInfoEx";
    case OVC_WIN32_STAGE_RENAME_EX:
        return "FileRenameInfoEx";
    case OVC_WIN32_STAGE_DELETE_FILE:
        return "DeleteFileW";
    case OVC_WIN32_STAGE_REMOVE_DIRECTORY:
        return "RemoveDirectoryW";
    case OVC_WIN32_STAGE_MOVE_FILE:
        return "MoveFileExW";
    case OVC_WIN32_STAGE_CREATE_DIRECTORY:
        return "CreateDirectoryW";
    case OVC_WIN32_STAGE_CREATE_FILE:
        return "CreateFileW";
    default:
        return "unknown stage";
    }
}

/* Render `failure` into `buffer` as "<stage>: Win32 error <code>", then
 * "; fallback from Win32 error <n>" when an unsupported answer sent the call
 * to the classic path, and "; deadline passed after <n> attempts" when the
 * deadline ended a hold wait. Always NUL-terminates a nonzero `size`;
 * returns `buffer`. */
static inline char *ovc_win32_failure_format(const ovc_win32_failure *failure,
                                             char *buffer,
                                             size_t size)
{
    int written;
    size_t used;

    if (size == 0) {
        return buffer;
    }
    written = snprintf(buffer, size, "%s: Win32 error %lu",
                       ovc_win32_stage_name(failure->stage),
                       (unsigned long)failure->error_code);
    used = written < 0 ? 0 : (size_t)written;
    if (failure->fallback_code != ERROR_SUCCESS && used < size) {
        written = snprintf(buffer + used, size - used,
                           "; fallback from Win32 error %lu",
                           (unsigned long)failure->fallback_code);
        used += written < 0 ? 0 : (size_t)written;
    }
    if (failure->deadline_expired && used < size) {
        (void)snprintf(buffer + used, size - used,
                       "; deadline passed after %u attempts",
                       failure->attempts);
    }
    buffer[size - 1] = '\0';
    return buffer;
}

static inline void ovc_win32_failure_begin(void)
{
    ovc_win32_last_failure_record.stage = OVC_WIN32_STAGE_NONE;
    ovc_win32_last_failure_record.error_code = ERROR_SUCCESS;
    ovc_win32_last_failure_record.fallback_code = ERROR_SUCCESS;
    ovc_win32_last_failure_record.attempts = 0;
    ovc_win32_last_failure_record.deadline_expired = 0;
}

/* Record that `stage` failed with `error_code` on this attempt, and leave
 * `error_code` as the last error. */
static inline void ovc_win32_failure_note(unsigned stage, DWORD error_code)
{
    ovc_win32_last_failure_record.stage = stage;
    ovc_win32_last_failure_record.error_code = error_code;
    ++ovc_win32_last_failure_record.attempts;
    SetLastError(error_code);
}

static inline int ovc_win32_error_is_transient(DWORD error_code)
{
    return error_code == ERROR_SHARING_VIOLATION ||
           error_code == ERROR_ACCESS_DENIED ||
           error_code == ERROR_LOCK_VIOLATION;
}

/* Retry state for one primitive: the deadline it answers to and the next
 * backoff step. */
typedef struct ovc_win32_retry {
    uint64_t deadline;
    uint64_t backoff_ns;
} ovc_win32_retry;

static inline void ovc_win32_retry_init(ovc_win32_retry *retry,
                                        uint64_t deadline)
{
    retry->deadline = deadline;
    retry->backoff_ns = OVC_WIN32_TRANSIENT_FIRST_BACKOFF_NS;
}

/* The pacing decision without the sleep: when `error_code` is transient and
 * the deadline has not passed, store in `*out_due_ns` the monotonic time of
 * the next attempt (the next backoff step from now, cut short at the
 * deadline so one more attempt runs there), advance the backoff, and return
 * 1; otherwise return 0. A caller that must not sleep where it stands
 * schedules the next attempt for `*out_due_ns` instead. */
static inline int ovc_win32_retry_next_due(ovc_win32_retry *retry,
                                           DWORD error_code,
                                           uint64_t *out_due_ns)
{
    uint64_t now;
    uint64_t remaining;
    uint64_t wait_ns;

    if (!ovc_win32_error_is_transient(error_code)) {
        return 0;
    }
    now = ovc_win32_transient_now_ns();
    if (now == 0 || now >= retry->deadline) {
        return 0;
    }
    remaining = retry->deadline - now;
    wait_ns = retry->backoff_ns < remaining ? retry->backoff_ns : remaining;
    *out_due_ns = now + wait_ns;
    retry->backoff_ns *= 2u;
    if (retry->backoff_ns > OVC_WIN32_TRANSIENT_MAX_BACKOFF_NS) {
        retry->backoff_ns = OVC_WIN32_TRANSIENT_MAX_BACKOFF_NS;
    }
    return 1;
}

/* Decide whether a failed Win32 call is made again: sleep until the next
 * attempt (ovc_win32_retry_next_due) and return 1, or return 0 so the caller
 * reports `error_code` as it stands. */
static inline int ovc_win32_retry_transient(ovc_win32_retry *retry,
                                            DWORD error_code)
{
    uint64_t due;
    uint64_t now;

    if (!ovc_win32_retry_next_due(retry, error_code, &due)) {
        return 0;
    }
    now = ovc_win32_transient_now_ns();
    if (now != 0 && due > now) {
        Sleep((DWORD)((due - now + UINT64_C(999999)) / UINT64_C(1000000)));
    }
    return 1;
}

/* Target-kind bits for ovc_win32_denial_is_explained. */
#define OVC_WIN32_DENIED_IF_READONLY 0x1u
#define OVC_WIN32_DENIED_IF_DIRECTORY 0x2u
#define OVC_WIN32_DENIED_IF_EXISTS 0x4u

/* The denials each primitive's target explains: DeleteFileW refuses a
 * read-only file and a directory, RemoveDirectoryW a read-only directory,
 * MoveFileExW a read-only or directory destination, and CreateDirectoryW any
 * existing name. CreateFileW's depend on the access it asks for; see
 * ovc_win32_create_file_denials. */
#define OVC_WIN32_DELETE_FILE_DENIALS \
    (OVC_WIN32_DENIED_IF_READONLY | OVC_WIN32_DENIED_IF_DIRECTORY)
#define OVC_WIN32_REMOVE_DIRECTORY_DENIALS OVC_WIN32_DENIED_IF_READONLY
#define OVC_WIN32_MOVE_FILE_DENIALS \
    (OVC_WIN32_DENIED_IF_READONLY | OVC_WIN32_DENIED_IF_DIRECTORY)
#define OVC_WIN32_CREATE_DIRECTORY_DENIALS OVC_WIN32_DENIED_IF_EXISTS

/* Whether an ERROR_ACCESS_DENIED from a call on `path` is explained by the
 * target's own attributes, and so does not clear on its own: `kinds` names
 * which of a read-only target, a directory target, or any existing target the
 * call refuses. A target whose attributes cannot be read (a name whose
 * deletion is pending answers ERROR_ACCESS_DENIED here too) explains nothing. */
static inline int ovc_win32_denial_is_explained(const wchar_t *path,
                                                unsigned kinds)
{
    DWORD attributes;
    int explained;

    attributes = GetFileAttributesW(path);
    explained = 0;
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        explained =
            (kinds & OVC_WIN32_DENIED_IF_EXISTS) != 0 ||
            ((kinds & OVC_WIN32_DENIED_IF_READONLY) != 0 &&
             (attributes & FILE_ATTRIBUTE_READONLY) != 0) ||
            ((kinds & OVC_WIN32_DENIED_IF_DIRECTORY) != 0 &&
             (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
    }
    return explained;
}

/* Whether a call on `path` that failed with `error_code` met a transient
 * hold: a transient code, and not a denial the target explains (see
 * ovc_win32_denial_is_explained). Callers that make the attempt with a spent
 * deadline use this to decide whether to try again later themselves. */
static inline int ovc_win32_failure_is_transient(DWORD error_code,
                                                 const wchar_t *path,
                                                 unsigned denied_kinds)
{
    int transient;

    transient = ovc_win32_error_is_transient(error_code) &&
                (error_code != ERROR_ACCESS_DENIED ||
                 !ovc_win32_denial_is_explained(path, denied_kinds));
    SetLastError(error_code);
    return transient;
}

/* One retry decision for a failed call on `path`: a denial the target
 * explains (see ovc_win32_denial_is_explained) ends the retry, anything else
 * goes to ovc_win32_retry_transient. Leaves `error_code` as the last error
 * either way. */
static inline int ovc_win32_retry_failed_call(ovc_win32_retry *retry,
                                              DWORD error_code,
                                              const wchar_t *path,
                                              unsigned denied_kinds)
{
    int again;

    if (error_code == ERROR_ACCESS_DENIED &&
        ovc_win32_denial_is_explained(path, denied_kinds)) {
        again = 0;
    } else {
        again = ovc_win32_retry_transient(retry, error_code);
        if (!again && retry->deadline != 0 &&
            ovc_win32_error_is_transient(error_code)) {
            ovc_win32_last_failure_record.deadline_expired = 1;
        }
    }
    SetLastError(error_code);
    return again;
}

/* FILE_INFO_BY_HANDLE_CLASS values and flags of the POSIX-semantics
 * information classes (Windows 10 1709 and later for the disposition, 1809
 * for the rename), spelled out so the header builds against any SDK. */
#define OVC_WIN32_FILE_DISPOSITION_INFO_EX ((FILE_INFO_BY_HANDLE_CLASS)21)
#define OVC_WIN32_FILE_RENAME_INFO_EX ((FILE_INFO_BY_HANDLE_CLASS)22)
#define OVC_WIN32_DISPOSITION_DELETE 0x00000001u
#define OVC_WIN32_DISPOSITION_POSIX_SEMANTICS 0x00000002u
#define OVC_WIN32_RENAME_REPLACE_IF_EXISTS 0x00000001u
#define OVC_WIN32_RENAME_POSIX_SEMANTICS 0x00000002u

/* FILE_DISPOSITION_INFO_EX and the Flags form of FILE_RENAME_INFO. The
 * rename record is variable-length: FileName holds FileNameLength bytes and
 * a terminating NUL. */
typedef struct ovc_win32_disposition_info_ex {
    DWORD flags;
} ovc_win32_disposition_info_ex;

typedef struct ovc_win32_rename_info_ex {
    DWORD flags;
    HANDLE root_directory;
    DWORD file_name_length;
    WCHAR file_name[1];
} ovc_win32_rename_info_ex;

/* The outcome of one POSIX-semantics attempt. */
#define OVC_WIN32_POSIX_DONE 0
#define OVC_WIN32_POSIX_FAILED 1
#define OVC_WIN32_POSIX_UNSUPPORTED 2

/* Test seam: a translation unit that defines
 * OVC_WIN32_FILE_PRIMITIVES_TEST_SEAM before including this header can set
 * ovc_win32_posix_semantics_disabled_for_testing on a thread to make every
 * POSIX attempt that thread makes in that unit report the information classes
 * as unsupported, so its tests reach the DeleteFileW / RemoveDirectoryW /
 * MoveFileExW fallback on a Windows that supports them;
 * ovc_win32_posix_fallbacks_for_testing counts the calls on that thread that
 * fell back, for whatever reason; and a nonzero
 * ovc_win32_posix_injected_error_for_testing makes the
 * SetFileInformationByHandle call itself fail with that Win32 error, so the
 * classification of its answer (ovc_win32_posix_semantics_unsupported) runs
 * as it would on a file system that answers that way. All three are per
 * thread, so tests running in parallel do not see each other's setting, and
 * all three exist only in that unit. */
#if defined(OVC_WIN32_FILE_PRIMITIVES_TEST_SEAM)
#if defined(_MSC_VER)
#define OVC_WIN32_TEST_SEAM_THREAD_LOCAL __declspec(thread)
#else
#define OVC_WIN32_TEST_SEAM_THREAD_LOCAL __thread
#endif
static OVC_WIN32_TEST_SEAM_THREAD_LOCAL int
    ovc_win32_posix_semantics_disabled_for_testing;
static OVC_WIN32_TEST_SEAM_THREAD_LOCAL unsigned
    ovc_win32_posix_fallbacks_for_testing;
static OVC_WIN32_TEST_SEAM_THREAD_LOCAL DWORD
    ovc_win32_posix_injected_error_for_testing;
static inline int ovc_win32_posix_semantics_disabled(void)
{
    return ovc_win32_posix_semantics_disabled_for_testing != 0;
}

static inline BOOL ovc_win32_set_information(HANDLE handle,
                                             FILE_INFO_BY_HANDLE_CLASS kind,
                                             void *information,
                                             DWORD size)
{
    if (ovc_win32_posix_injected_error_for_testing != ERROR_SUCCESS) {
        SetLastError(ovc_win32_posix_injected_error_for_testing);
        return FALSE;
    }
    return SetFileInformationByHandle(handle, kind, information, size);
}

static inline void ovc_win32_note_posix_fallback(void)
{
    ++ovc_win32_posix_fallbacks_for_testing;
}
#else
static inline int ovc_win32_posix_semantics_disabled(void)
{
    return 0;
}

static inline BOOL ovc_win32_set_information(HANDLE handle,
                                             FILE_INFO_BY_HANDLE_CLASS kind,
                                             void *information,
                                             DWORD size)
{
    return SetFileInformationByHandle(handle, kind, information, size);
}

static inline void ovc_win32_note_posix_fallback(void)
{
}
#endif

/* Whether SetFileInformationByHandle's `error_code` says the information
 * class itself is unsupported here (an older Windows, or a file system such
 * as FAT or a redirector that does not implement it), rather than that the
 * operation failed. */
static inline int ovc_win32_posix_semantics_unsupported(DWORD error_code)
{
    return error_code == ERROR_INVALID_PARAMETER ||
           error_code == ERROR_NOT_SUPPORTED ||
           error_code == ERROR_INVALID_FUNCTION;
}

/* Open `path` itself, never a reparse point's target, with DELETE access and
 * full sharing, for a POSIX-semantics delete or rename. `flags` adds
 * FILE_FLAG_BACKUP_SEMANTICS (directories) or FILE_FLAG_WRITE_THROUGH. */
static inline HANDLE ovc_win32_open_for_delete(const wchar_t *path,
                                               DWORD access,
                                               DWORD flags)
{
    return CreateFileW(path,
                       DELETE | access,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL,
                       OPEN_EXISTING,
                       FILE_FLAG_OPEN_REPARSE_POINT | flags,
                       NULL);
}

/* Close `handle` keeping `error_code` as the last error, and return
 * `outcome`. */
static inline int ovc_win32_posix_close(HANDLE handle,
                                        DWORD error_code,
                                        int outcome)
{
    (void)CloseHandle(handle);
    SetLastError(error_code);
    return outcome;
}

/* One POSIX-semantics delete of `path`: the name, or the link itself for a
 * reparse point, is gone when this returns OVC_WIN32_POSIX_DONE, even while
 * other handles that share delete keep the file open. `directory` selects
 * RemoveDirectoryW's target kind (a directory, else ERROR_DIRECTORY) or
 * DeleteFileW's (anything but a directory, else ERROR_ACCESS_DENIED). */
static inline int ovc_win32_posix_delete_once(const wchar_t *path,
                                              int directory)
{
    HANDLE handle;
    BY_HANDLE_FILE_INFORMATION information;
    ovc_win32_disposition_info_ex disposition;
    int is_directory;

    if (ovc_win32_posix_semantics_disabled()) {
        return OVC_WIN32_POSIX_UNSUPPORTED;
    }
    handle = ovc_win32_open_for_delete(
        path,
        FILE_READ_ATTRIBUTES,
        directory ? FILE_FLAG_BACKUP_SEMANTICS : 0);
    if (handle == INVALID_HANDLE_VALUE) {
        ovc_win32_failure_note(OVC_WIN32_STAGE_OPEN_FOR_DELETE,
                               GetLastError());
        return OVC_WIN32_POSIX_FAILED;
    }
    if (!GetFileInformationByHandle(handle, &information)) {
        ovc_win32_failure_note(OVC_WIN32_STAGE_QUERY_TARGET, GetLastError());
        return ovc_win32_posix_close(
            handle, GetLastError(), OVC_WIN32_POSIX_FAILED);
    }
    is_directory =
        (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (directory && !is_directory) {
        ovc_win32_failure_note(OVC_WIN32_STAGE_TARGET_KIND, ERROR_DIRECTORY);
        return ovc_win32_posix_close(
            handle, ERROR_DIRECTORY, OVC_WIN32_POSIX_FAILED);
    }
    if (!directory && is_directory) {
        ovc_win32_failure_note(OVC_WIN32_STAGE_TARGET_KIND,
                               ERROR_ACCESS_DENIED);
        return ovc_win32_posix_close(
            handle, ERROR_ACCESS_DENIED, OVC_WIN32_POSIX_FAILED);
    }
    disposition.flags =
        OVC_WIN32_DISPOSITION_DELETE | OVC_WIN32_DISPOSITION_POSIX_SEMANTICS;
    if (ovc_win32_set_information(handle,
                                  OVC_WIN32_FILE_DISPOSITION_INFO_EX,
                                  &disposition,
                                  (DWORD)sizeof(disposition))) {
        return ovc_win32_posix_close(
            handle, ERROR_SUCCESS, OVC_WIN32_POSIX_DONE);
    }
    {
        DWORD error_code;

        error_code = GetLastError();
        ovc_win32_failure_note(OVC_WIN32_STAGE_DISPOSITION_EX, error_code);
        return ovc_win32_posix_close(
            handle,
            error_code,
            ovc_win32_posix_semantics_unsupported(error_code)
                ? OVC_WIN32_POSIX_UNSUPPORTED
                : OVC_WIN32_POSIX_FAILED);
    }
}

/* One POSIX-semantics rename of `source` to `destination`: with
 * MOVEFILE_REPLACE_EXISTING an existing destination is replaced at once,
 * even while other handles that share delete keep it open. Flags other than
 * MOVEFILE_REPLACE_EXISTING and MOVEFILE_WRITE_THROUGH (a copy across
 * volumes, a delayed move) are MoveFileExW's alone and report
 * OVC_WIN32_POSIX_UNSUPPORTED; MOVEFILE_WRITE_THROUGH opens the source with
 * FILE_FLAG_WRITE_THROUGH so the rename is committed before this returns. */
static inline int ovc_win32_posix_rename_once(const wchar_t *source,
                                              const wchar_t *destination,
                                              DWORD flags)
{
    HANDLE handle;
    HANDLE heap;
    ovc_win32_rename_info_ex *record;
    size_t name_bytes;
    size_t record_bytes;
    size_t index;
    WCHAR *name;
    DWORD error_code;
    BOOL renamed;

    if (ovc_win32_posix_semantics_disabled() ||
        (flags & ~(DWORD)(MOVEFILE_REPLACE_EXISTING |
                          MOVEFILE_WRITE_THROUGH)) != 0) {
        return OVC_WIN32_POSIX_UNSUPPORTED;
    }
    name_bytes = 0;
    while (destination[name_bytes / sizeof(WCHAR)] != L'\0') {
        name_bytes += sizeof(WCHAR);
    }
    if (name_bytes > (size_t)MAXDWORD - sizeof(*record)) {
        ovc_win32_failure_note(OVC_WIN32_STAGE_RENAME_EX,
                               ERROR_FILENAME_EXCED_RANGE);
        return OVC_WIN32_POSIX_FAILED;
    }
    record_bytes = sizeof(*record) + name_bytes;
    heap = GetProcessHeap();
    record = heap == NULL
                 ? NULL
                 : (ovc_win32_rename_info_ex *)HeapAlloc(
                       heap, HEAP_ZERO_MEMORY, record_bytes);
    if (record == NULL) {
        ovc_win32_failure_note(OVC_WIN32_STAGE_RENAME_EX,
                               ERROR_NOT_ENOUGH_MEMORY);
        return OVC_WIN32_POSIX_FAILED;
    }
    record->flags = OVC_WIN32_RENAME_POSIX_SEMANTICS;
    if ((flags & MOVEFILE_REPLACE_EXISTING) != 0) {
        record->flags |= OVC_WIN32_RENAME_REPLACE_IF_EXISTS;
    }
    record->root_directory = NULL;
    record->file_name_length = (DWORD)name_bytes;
    name = record->file_name;
    for (index = 0; index <= name_bytes / sizeof(WCHAR); ++index) {
        name[index] = destination[index];
    }

    handle = ovc_win32_open_for_delete(
        source,
        SYNCHRONIZE,
        FILE_FLAG_BACKUP_SEMANTICS |
            ((flags & MOVEFILE_WRITE_THROUGH) != 0 ? FILE_FLAG_WRITE_THROUGH
                                                   : 0));
    if (handle == INVALID_HANDLE_VALUE) {
        error_code = GetLastError();
        (void)HeapFree(heap, 0, record);
        ovc_win32_failure_note(OVC_WIN32_STAGE_OPEN_FOR_DELETE, error_code);
        return OVC_WIN32_POSIX_FAILED;
    }
    renamed = ovc_win32_set_information(handle,
                                        OVC_WIN32_FILE_RENAME_INFO_EX,
                                        record,
                                        (DWORD)record_bytes);
    error_code = renamed ? ERROR_SUCCESS : GetLastError();
    (void)HeapFree(heap, 0, record);
    if (renamed) {
        return ovc_win32_posix_close(
            handle, ERROR_SUCCESS, OVC_WIN32_POSIX_DONE);
    }
    ovc_win32_failure_note(OVC_WIN32_STAGE_RENAME_EX, error_code);
    return ovc_win32_posix_close(
        handle,
        error_code,
        ovc_win32_posix_semantics_unsupported(error_code)
            ? OVC_WIN32_POSIX_UNSUPPORTED
            : OVC_WIN32_POSIX_FAILED);
}

/* The POSIX-semantics attempt reported the information class unsupported:
 * keep its answer as the reason the rest of the call is classic. */
static inline void ovc_win32_failure_fall_back(void)
{
    ovc_win32_last_failure_record.fallback_code =
        ovc_win32_last_failure_record.error_code;
    ovc_win32_note_posix_fallback();
}

/* A primitive succeeded: its record is clear. */
static inline BOOL ovc_win32_failure_cleared(void)
{
    ovc_win32_failure_begin();
    return TRUE;
}

/* Delete the file `path` with POSIX semantics, or with DeleteFileW where
 * those are unsupported, retrying a hold as described above until
 * `deadline`. A read-only target and a directory target are refused at
 * once. */
static inline BOOL ovc_win32_delete_file(const wchar_t *path,
                                         uint64_t deadline)
{
    ovc_win32_retry retry;
    int classic;

    ovc_win32_retry_init(&retry, deadline);
    ovc_win32_failure_begin();
    classic = 0;
    for (;;) {
        if (!classic) {
            int outcome;

            outcome = ovc_win32_posix_delete_once(path, 0);
            if (outcome == OVC_WIN32_POSIX_DONE) {
                return ovc_win32_failure_cleared();
            }
            if (outcome == OVC_WIN32_POSIX_UNSUPPORTED) {
                ovc_win32_failure_fall_back();
                classic = 1;
                continue;
            }
        } else if (DeleteFileW(path)) {
            return ovc_win32_failure_cleared();
        } else {
            ovc_win32_failure_note(OVC_WIN32_STAGE_DELETE_FILE,
                                   GetLastError());
        }
        if (!ovc_win32_retry_failed_call(&retry,
                                         GetLastError(),
                                         path,
                                         OVC_WIN32_DELETE_FILE_DENIALS)) {
            return FALSE;
        }
    }
}

/* Remove the empty directory `path` (or the directory link itself) with
 * POSIX semantics, or with RemoveDirectoryW where those are unsupported,
 * retrying a hold as described above until `deadline`. A read-only directory
 * is refused at once. */
static inline BOOL ovc_win32_remove_directory(const wchar_t *path,
                                              uint64_t deadline)
{
    ovc_win32_retry retry;
    int classic;

    ovc_win32_retry_init(&retry, deadline);
    ovc_win32_failure_begin();
    classic = 0;
    for (;;) {
        if (!classic) {
            int outcome;

            outcome = ovc_win32_posix_delete_once(path, 1);
            if (outcome == OVC_WIN32_POSIX_DONE) {
                return ovc_win32_failure_cleared();
            }
            if (outcome == OVC_WIN32_POSIX_UNSUPPORTED) {
                ovc_win32_failure_fall_back();
                classic = 1;
                continue;
            }
        } else if (RemoveDirectoryW(path)) {
            return ovc_win32_failure_cleared();
        } else {
            ovc_win32_failure_note(OVC_WIN32_STAGE_REMOVE_DIRECTORY,
                                   GetLastError());
        }
        if (!ovc_win32_retry_failed_call(&retry,
                                         GetLastError(),
                                         path,
                                         OVC_WIN32_REMOVE_DIRECTORY_DENIALS)) {
            return FALSE;
        }
    }
}

/* Rename `source` to `destination` with POSIX semantics, or with
 * MoveFileExW where those are unsupported or `flags` asks for more than a
 * rename, retrying a hold as described above until `deadline`. A read-only
 * destination and a directory destination are refused at once. */
static inline BOOL ovc_win32_move_file(const wchar_t *source,
                                       const wchar_t *destination,
                                       DWORD flags,
                                       uint64_t deadline)
{
    ovc_win32_retry retry;
    int classic;

    ovc_win32_retry_init(&retry, deadline);
    ovc_win32_failure_begin();
    classic = 0;
    for (;;) {
        if (!classic) {
            int outcome;

            outcome = ovc_win32_posix_rename_once(source, destination, flags);
            if (outcome == OVC_WIN32_POSIX_DONE) {
                return ovc_win32_failure_cleared();
            }
            if (outcome == OVC_WIN32_POSIX_UNSUPPORTED) {
                ovc_win32_failure_fall_back();
                classic = 1;
                continue;
            }
        } else if (MoveFileExW(source, destination, flags)) {
            return ovc_win32_failure_cleared();
        } else {
            ovc_win32_failure_note(OVC_WIN32_STAGE_MOVE_FILE, GetLastError());
        }
        if (!ovc_win32_retry_failed_call(&retry,
                                         GetLastError(),
                                         destination,
                                         OVC_WIN32_MOVE_FILE_DENIALS)) {
            return FALSE;
        }
    }
}

/* CreateDirectoryW, retried as described above until `deadline`. A name that
 * already exists is refused at once. */
static inline BOOL ovc_win32_create_directory(
    const wchar_t *path,
    SECURITY_ATTRIBUTES *security_attributes,
    uint64_t deadline)
{
    ovc_win32_retry retry;

    ovc_win32_retry_init(&retry, deadline);
    ovc_win32_failure_begin();
    for (;;) {
        if (CreateDirectoryW(path, security_attributes)) {
            return ovc_win32_failure_cleared();
        }
        ovc_win32_failure_note(OVC_WIN32_STAGE_CREATE_DIRECTORY,
                               GetLastError());
        if (!ovc_win32_retry_failed_call(&retry,
                                         GetLastError(),
                                         path,
                                         OVC_WIN32_CREATE_DIRECTORY_DENIALS)) {
            return FALSE;
        }
    }
}

/* The denials a CreateFileW target explains: a directory unless
 * FILE_FLAG_BACKUP_SEMANTICS asks for one, and a read-only file when `access`
 * writes. */
static inline unsigned ovc_win32_create_file_denials(DWORD access,
                                                     DWORD flags_and_attributes)
{
    unsigned denied_kinds;

    denied_kinds = 0;
    if ((flags_and_attributes & FILE_FLAG_BACKUP_SEMANTICS) == 0) {
        denied_kinds |= OVC_WIN32_DENIED_IF_DIRECTORY;
    }
    if ((access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA |
                   FILE_APPEND_DATA)) != 0) {
        denied_kinds |= OVC_WIN32_DENIED_IF_READONLY;
    }
    return denied_kinds;
}

/* CreateFileW, retried as described above until `deadline`. On success the
 * last error is what CreateFileW left (ERROR_ALREADY_EXISTS for an
 * OPEN_ALWAYS or CREATE_ALWAYS that found the file). A directory target is
 * refused at once unless FILE_FLAG_BACKUP_SEMANTICS asks for one, and a
 * read-only target at once when `access` writes. */
static inline HANDLE ovc_win32_create_file(
    const wchar_t *path,
    DWORD access,
    DWORD share_mode,
    SECURITY_ATTRIBUTES *security_attributes,
    DWORD disposition,
    DWORD flags_and_attributes,
    uint64_t deadline)
{
    ovc_win32_retry retry;
    HANDLE handle;
    unsigned denied_kinds;

    denied_kinds = ovc_win32_create_file_denials(access, flags_and_attributes);
    ovc_win32_retry_init(&retry, deadline);
    ovc_win32_failure_begin();
    for (;;) {
        SetLastError(ERROR_SUCCESS);
        handle = CreateFileW(path,
                             access,
                             share_mode,
                             security_attributes,
                             disposition,
                             flags_and_attributes,
                             NULL);
        if (handle != INVALID_HANDLE_VALUE) {
            DWORD opened_status;

            /* Keep CreateFileW's ERROR_ALREADY_EXISTS for the caller. */
            opened_status = GetLastError();
            ovc_win32_failure_begin();
            SetLastError(opened_status);
            return handle;
        }
        ovc_win32_failure_note(OVC_WIN32_STAGE_CREATE_FILE, GetLastError());
        if (!ovc_win32_retry_failed_call(&retry,
                                         GetLastError(),
                                         path,
                                         denied_kinds)) {
            return INVALID_HANDLE_VALUE;
        }
    }
}

/* The errno for a Win32 error code: the one mapping for the C source and
 * everything that includes this header, so a given Win32 code yields the same
 * errno whichever module reports it. Coverage spans the process-level codes
 * (EBADF, ENOMEM, ECANCELED, EOVERFLOW) and the filesystem ones (EEXIST,
 * EXDEV, ENOTEMPTY, ENAMETOOLONG); an unrecognised code is EIO.
 *
 * Add a case here rather than translating locally at a call site: a local
 * table covers only the codes its author happened to need, and the same
 * failure then reports a specific errno on one path and EIO on another. */
static inline int ovc_win32_errno_for(DWORD error_code)
{
    switch (error_code) {
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
    case ERROR_USER_MAPPED_FILE:
        return EACCES;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
        return ENOENT;
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:
        return EEXIST;
    case ERROR_NOT_SAME_DEVICE:
        return EXDEV;
#ifdef ERROR_DIR_NOT_EMPTY
    case ERROR_DIR_NOT_EMPTY:
        return ENOTEMPTY;
#endif
    case ERROR_INVALID_HANDLE:
        return EBADF;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return ENOMEM;
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:
        return ENOSPC;
    case ERROR_OPERATION_ABORTED:
#ifdef ECANCELED
        return ECANCELED;
#else
        return EINTR;
#endif
    case ERROR_FILENAME_EXCED_RANGE:
    /* On a long-path-enabled host a >255-char component passes Win32
     * normalization but NTFS rejects it as STATUS_OBJECT_NAME_INVALID ->
     * ERROR_INVALID_NAME.  Like an over-long path, such a name cannot
     * exist, so it shares ENAMETOOLONG; the file backend's canonical-scope
     * walk treats that as "keep walking up" alongside ENOENT. */
    case ERROR_INVALID_NAME:
        return ENAMETOOLONG;
    case ERROR_ARITHMETIC_OVERFLOW:
#ifdef EOVERFLOW
        return EOVERFLOW;
#else
        return ERANGE;
#endif
    default:
        return EIO;
    }
}

#endif /* _WIN32 */

#endif /* OVSTORAGE_C_SOURCE_WIN32_FILE_PRIMITIVES_H */
