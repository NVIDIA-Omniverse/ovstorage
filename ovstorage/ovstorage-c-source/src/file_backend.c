/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Built-in pure-C file Layer.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* O_PATH and syscall */
#endif

#include "internal.h"

#include "ovstorage_defaults.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#include <process.h>
#if defined(OVC_FILE_BACKEND_TEST_MAIN) &&                              \
    !defined(SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#endif
#endif

#define OVC_FILE_KIND "file"
#define OVC_FILE_DISPLAY_NAME "Local files"
#define OVC_FILE_DESCRIPTION "Read and write local file:// URLs"
#define OVC_FILE_DEFAULT_CONNECTION_NAME "File"
#define OVC_FILE_TEMP_ATTEMPTS 16U
/* Access modes for ovc_file_native_open_probe, tried in this order. */
#define OVC_FILE_PROBE_READ_WRITE 0
#define OVC_FILE_PROBE_READ 1
#define OVC_FILE_PROBE_WRITE 2
#define OVC_FILE_IO_CHUNK_SIZE (1024U * 1024U)
#define OVC_FILE_MIN_WATCH_POLL_MS UINT64_C(10)
#define OVC_FILE_WATCH_WAIT_CHUNK_NS UINT64_C(86400000000000)
#define OVC_FILE_WATCH_PENDING_ENTRIES 4096U

#if defined(_WIN32)
static const char *ovc_file_strerror(int error)
{
    static __declspec(thread) char message[256];

    if (strerror_s(message, sizeof(message), error) != 0) {
        (void)snprintf(message, sizeof(message), "system error %d", error);
    }
    return message;
}
#else
#define ovc_file_strerror(error) strerror(error)
#endif

/* OVC_FILE_PERMISSION_* and the read-only rule (ovc_file_readonly_denies_writes,
 * ovc_file_effective_permissions_for). */
#include "file_readonly_rule.h"

#if defined(_WIN32)
#define OVC_FILE_CASE_INSENSITIVE_DEFAULT true
#else
#define OVC_FILE_CASE_INSENSITIVE_DEFAULT false
#endif

/* The default of the `held_name_wait_ms` connection config, as the backend's
 * config schema declares it (ovc_file_descriptor_fill) and
 * docs/public/plugin-storage/plugin-file.md documents it: how long a delete,
 * rename or publish waits for another process to stop holding the name
 * without sharing delete. */
#define OVC_FILE_HELD_NAME_WAIT_MS_DEFAULT INT64_C(30000)

/* Whether `file:///` is a synthetic directory rather than a native path,
 * matching the Rust host.  On Windows it is: its entries are the logical drive
 * roots, and it is served by a Layer with no connections and by a connection
 * whose root is `file:///` (any spelling of it).  Every `file:///X:/...`
 * address then resolves without a containing root.  The synthetic root is a
 * directory listing rather than one route per drive, so the published
 * address topology does not depend on which drives the machine happens to
 * have.  On POSIX `file:///` is the native `/`, and a Layer with no
 * connections routes nothing. */
#if defined(_WIN32)
#define OVC_FILE_SYNTHETIC_SCHEME_ROOT true
#else
#define OVC_FILE_SYNTHETIC_SCHEME_ROOT false
#endif

/* The address of the synthetic root, as the Rust host spells it. */
#define OVC_FILE_SCHEME_ROOT "file:///"

typedef struct ovc_file_connection {
    char *id;
    char *root_url;
    char *root_path;
    char *canonical_root;
    char *display_name;
    /* The root is the synthetic `file:///`: root_path and canonical_root are
     * empty, and the connection owns every path no other connection
     * claims. */
    bool scheme_root;
    bool case_insensitive;
    /* The connection's `confine_to_root` config: the realpath jail. When set,
     * an address this root encloses must resolve, through any symlink, under
     * canonical_root; otherwise in-root symlinks are followed wherever they
     * lead, as the Rust backend does. */
    bool confine_to_root;
    bool persisted;
    /* The connection's `held_name_wait_ms` config. */
    int64_t held_name_wait_ms;
    int64_t last_probed_unix_ms;
} ovc_file_connection;

typedef struct ovc_file_watch_group ovc_file_watch_group;
typedef struct ovc_file_watch_member ovc_file_watch_member;

/* A native change source (Linux inotify, Windows ReadDirectoryChangesW) only
 * wakes the scan hub: a kernel notification schedules the ordinary snapshot
 * scan and diff of the group it concerns, and the scan produces every event. Native and polling groups
 * therefore deliver byte-identical events; the source decides only how soon
 * a scan runs and how often an idle group rescans.
 *
 * A group starts UNARMED and its first scan attempts the source. NATIVE keeps
 * a backstop rescan at max(member interval, native backstop). POLLING is final
 * for the group's life: a declined (remote filesystem, disabled by the
 * environment) or failed (watch limit, memory) source is not retried. A
 * NATIVE group whose root directory is replaced returns to UNARMED and is
 * re-armed by the next scan. */
typedef enum ovc_file_watch_source {
    OVC_FILE_WATCH_SOURCE_UNARMED = 0,
    OVC_FILE_WATCH_SOURCE_NATIVE,
    OVC_FILE_WATCH_SOURCE_POLLING
} ovc_file_watch_source;

#if defined(__linux__)
/* One directory a group watches natively. An inotify watch follows the inode,
 * so the identity the scan saw is kept to notice a directory replaced at the
 * same path. */
typedef struct ovc_file_native_dir {
    char *path;
    int descriptor;
    uint64_t device;
    uint64_t inode;
} ovc_file_native_dir;

/* One inotify watch descriptor and the groups holding it. The kernel returns
 * the same descriptor to every watch of one inode on one inotify instance, so
 * a descriptor is shared by groups that watch the same directory (recursive
 * and not) and by two directory entries of one group that reach one inode. A
 * group is listed once per directory entry it holds, so `count` is a
 * reference count and the kernel watch is removed when it reaches zero. */
typedef struct ovc_file_native_watch {
    int descriptor;
    ovc_file_watch_group **groups;
    size_t count;
    size_t capacity;
} ovc_file_native_watch;
#elif defined(_WIN32)
/* The completion key of the scheduler's wake-up packets. A directory read's
 * packet carries its OVERLAPPED instead, and a wake-up packet carries none. */
#define OVC_FILE_NATIVE_WIN32_WAKE_KEY ((ULONG_PTR)1)

/* One group's directory handle, associated with the hub's completion port,
 * and its overlapped ReadDirectoryChangesW. While `pending` is set the
 * OVERLAPPED and the buffer belong to the kernel: the handle is closed and the
 * memory freed only once that read's completion packet has been dequeued.
 * `group` is NULL once the group let go of the watch; such a watch waits on
 * the hub's closing list for its cancelled read to complete. */
typedef struct ovc_file_native_win32_watch {
    OVERLAPPED overlapped;
    struct ovc_file_native_win32_watch *closing_next;
    ovc_file_watch_group *group;
    HANDLE directory;
    void *buffer;
    /* The watched path, as the group spells it: a closing watch still holds
     * the directory open, and the group at that path waits for it. */
    char *path;
    /* The directory's identity (volume serial number and file index), to
     * notice another directory standing at the watched path. */
    DWORD volume_serial;
    DWORD index_high;
    DWORD index_low;
    bool pending;
} ovc_file_native_win32_watch;
#endif

typedef struct ovc_file_watch_hub {
    ovc_mutex mutex;
    ovc_cond changed;
    ovc_file_watch_group *groups;
    ovc_file_watch_group *due_head;
    ovc_file_watch_group *due_tail;
    ovc_file_watch_member *retired;
    ovc_thread scheduler;
    bool scheduler_started;
    ovc_thread *scanners;
    size_t scanner_count;
    size_t live_threads;
    bool starting;
    bool shutdown;
    bool destroy_on_exit;
#if defined(__linux__)
    /* The inotify instance, or -1 while native notifications are off for
     * this hub (disabled by the environment, or inotify_init1 failed). */
    int native_fd;
    /* The eventfd the scheduler sleeps on beside native_fd. Every wake-up
     * meant for the scheduler goes through ovc_file_watch_hub_wake. */
    int wake_fd;
    uint64_t native_backstop_ms;
    /* Sorted by descriptor. */
    ovc_file_native_watch *native_watches;
    size_t native_watch_count;
    size_t native_watch_capacity;
    /* Watches are added without the hub lock and the kernel returns one
     * descriptor per inode, so while an add is in progress a descriptor
     * whose last hold is released is only queued for removal; it leaves the
     * kernel when the add has been applied and nothing holds it. When the
     * queue cannot grow the removal happens at once and the epoch moves, so
     * every add in progress knows its descriptor may be dead and its group
     * falls back to polling instead of holding it. */
    size_t native_adds_in_flight;
    uint64_t native_add_epoch;
    int *native_pending_removals;
    size_t native_pending_count;
    size_t native_pending_capacity;
#elif defined(_WIN32)
    /* The I/O completion port the scheduler sleeps on, or NULL while native
     * notifications are off for this hub (disabled by the environment, or
     * the port could not be created). Every directory handle of the hub is
     * associated with it, and every wake-up meant for the scheduler is a
     * packet posted to it by ovc_file_watch_hub_wake. */
    HANDLE native_port;
    /* Set while a wake-up packet is queued, so wake-ups coalesce into one. */
    volatile LONG native_wake_posted;
    uint64_t native_backstop_ms;
    /* Watches whose cancelled read has not completed yet. */
    ovc_file_native_win32_watch *native_closing;
#endif
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
    size_t test_fail_thread;
#endif
} ovc_file_watch_hub;

typedef struct ovc_file_layer {
    ovc_ref_count references;
    OvStoragePlugin_LayerVTableV1 vtable;
    ovc_mutex mutex;
    char *name;
    ovc_file_connection *connections;
    size_t connection_count;
    size_t connection_capacity;
    /* OVC_FILE_SYNTHETIC_SCHEME_ROOT at creation.  The self-test sets it on
     * POSIX so the synthetic-root paths run on every platform. */
    bool synthetic_scheme_root;
    ovc_file_watch_hub watch_hub;
} ovc_file_layer;

typedef struct ovc_file_stat {
    uint64_t size;
    int64_t mtime_unix_ms;
    int64_t mtime_unix_nanos;
    bool is_directory;
    bool is_regular;
    /* Mirrors Rust std's Permissions::readonly(): no write permission bit at
     * all on POSIX, FILE_ATTRIBUTE_READONLY on Win32.  check_access and
     * effective_permissions derive their reference-model answers from this. */
    bool readonly;
} ovc_file_stat;

typedef enum ovc_file_task_kind {
    OVC_FILE_TASK_STAT = 0,
    OVC_FILE_TASK_READ = 1,
    OVC_FILE_TASK_WRITE = 2,
    OVC_FILE_TASK_LIST = 3,
    OVC_FILE_TASK_ADD_CONNECTION = 4,
    OVC_FILE_TASK_REMOVE_CONNECTION = 5,
    OVC_FILE_TASK_UPDATE_CREDENTIALS = 6,
    OVC_FILE_TASK_DELETE = 7,
    OVC_FILE_TASK_COPY = 8,
    OVC_FILE_TASK_RENAME = 9,
    OVC_FILE_TASK_UPDATE_METADATA = 10,
    OVC_FILE_TASK_CHECK_ACCESS = 11,
    OVC_FILE_TASK_MATERIALIZE = 12,
    OVC_FILE_TASK_LIST_VERSIONS = 13,
    OVC_FILE_TASK_GET_LATEST_VERSION = 14,
    OVC_FILE_TASK_CREATE_DIRECTORY = 15,
    OVC_FILE_TASK_DELETE_DIRECTORY = 16,
    OVC_FILE_TASK_ROOT_INFO_FOR = 17,
    OVC_FILE_TASK_LIST_ADDRESS_ROOTS = 18,
    OVC_FILE_TASK_LIST_CONNECTIONS = 19
} ovc_file_task_kind;

typedef struct ovc_file_task {
    ovc_file_task_kind kind;
    ovc_file_layer *layer;
    OvStoragePlugin_OnComplete on_complete;
    void *user_data;
    OvStoragePlugin_CancelTokenFFI cancel;
    bool has_cancel;
    /* A locked step that met a transient Win32 hold runs again later instead
     * of sleeping on its worker (ovc_file_resume_after_hold): the deadline
     * and pacing for the operation's holds, and when the next attempt is
     * due. */
    ovc_transient_wait hold_wait;
    bool hold_wait_started;
    bool resume_pending;
    uint64_t resume_at_ns;
    /* A staged write or copy carried to the next attempt of its publish
     * step: the temp sibling, its open handle (which carries the staging
     * lock) and the stat the publish checks against. The task owns them
     * between attempts; NULL at every other time. */
    char *staged_temporary;
    ovc_file staged_file;
    ovc_file_stat staged_stat;
    char *address;
    union {
        struct {
            uint32_t fields;
        } stat;
        struct {
            char *if_match;
            bool has_range;
            uint64_t range_start;
            bool has_range_end;
            uint64_t range_end;
        } read;
        struct {
            uint8_t *bytes;
            size_t len;
            OvStoragePlugin_IfDestExistsTag if_dest;
            char *match_etag;
            /* The request carried a non-empty user_metadata map, which this
             * backend refuses once the address has resolved. */
            bool refuse_user_metadata;
        } write;
        struct {
            bool recursive;
            uint32_t fields;
        } list;
        struct {
            char *if_match;
        } delete_;
        struct {
            char *source;
            char *destination;
            char *if_source;
            OvStoragePlugin_IfDestExistsTag if_dest;
            char *match_etag;
            char *message;
        } transfer;
        struct {
            char *if_match;
            OvStoragePlugin_KeyValueList set;
            OvStoragePlugin_List_Str remove;
            char *message;
        } update_metadata;
        struct {
            OvStoragePlugin_AccessOps operations;
        } check_access;
        struct {
            char *target;
            char *backend_kind;
            char *root;
            char *display_name;
            bool case_insensitive;
            bool confine_to_root;
            bool persisted;
            int64_t held_name_wait_ms;
        } add_connection;
        struct {
            char *target;
            char *id;
        } connection_key;
    } payload;
} ovc_file_task;

typedef struct ovc_file_item_vector {
    OvStoragePlugin_ObjectInfo *items;
    size_t len;
    size_t capacity;
} ovc_file_item_vector;

typedef struct ovc_file_watch_entry {
    char *address;
    ovc_file_stat info;
#if defined(_WIN32)
    /* The directory record the entry was listed with. A record's size and
     * write time are copies NTFS refreshes lazily (when a writer closes the
     * file, and only in the entry of the link it opened), so they never
     * describe a file; a record unchanged since the previous scan only lets
     * a scan woken by the port keep that scan's description (see
     * ovc_file_watch_scan_directory). */
    bool has_record;
    DWORD record_attributes;
    uint64_t record_size;
    uint64_t record_write_time;
#endif
} ovc_file_watch_entry;

typedef struct ovc_file_watch_snapshot {
    ovc_file_watch_entry *items;
    size_t len;
    size_t capacity;
} ovc_file_watch_snapshot;

/* The directories a recursive scan descended into, with the identity the scan
 * saw. A native recursive group reconciles its per-directory watches from
 * this list, so the scan's own walk is the only walk of the tree. */
typedef struct ovc_file_watch_dir {
    char *path;
    uint64_t device;
    uint64_t inode;
} ovc_file_watch_dir;

typedef struct ovc_file_watch_dirs {
    ovc_file_watch_dir *items;
    size_t len;
    size_t capacity;
    /* Set when the list could not grow: the scan itself is unaffected and
     * the list is incomplete, so its consumer falls back to polling. */
    bool exhausted;
    /* The identity of the root the scan stat'ed (POSIX). */
    uint64_t root_device;
    uint64_t root_inode;
} ovc_file_watch_dirs;

typedef struct ovc_file_watch_change {
    char *address;
    OvStoragePlugin_ChangeKind kind;
    int64_t at_unix_ms;
    bool has_current;
    ovc_file_stat current;
} ovc_file_watch_change;

typedef struct ovc_file_watch_changes {
    ovc_file_watch_change *items;
    size_t len;
    size_t capacity;
    size_t next;
} ovc_file_watch_changes;

typedef struct ovc_file_watch_snapshot_ref {
    ovc_ref_count references;
    ovc_file_watch_snapshot snapshot;
} ovc_file_watch_snapshot_ref;

struct ovc_file_watch_group {
    ovc_file_watch_group *next;
    ovc_file_watch_group *due_next;
    char *path;
    /* The directory as the members' addresses wrote it. `path` is spelled
     * by the root that serves it, and a `confine_to_root` root below the
     * directory may enclose only the spelling the address used: a scan
     * looks for the jails of what it descends into under both. Members that
     * wrote the directory differently do not share a group. */
    char *written_path;
    /* The innermost jail the members' addresses resolved under, or NULL.
     * `path` is spelled by the root that serves it, so a jail an address
     * met as written may not enclose it; the scans hold to this one too.
     * Members held to different jails do not share a group. */
    char *jail;
    bool recursive;
    uint64_t interval_ms;
    uint64_t next_due_ns;
    uint64_t scan_serial;
    bool scan_in_flight;
    ovc_file_watch_source source;
    /* A wake-up that arrived during a scan: exactly one follow-up scan runs
     * when the in-flight scan completes. */
    bool wake_pending;
#if defined(__linux__)
    /* The directories this group watches, root first, then sorted by path. */
    ovc_file_native_dir *native_dirs;
    size_t native_dir_count;
    size_t native_dir_capacity;
#elif defined(_WIN32)
    /* The watch on the group's directory while the group is NATIVE. A
     * recursive group's read covers the whole subtree. */
    ovc_file_native_win32_watch *native_watch;
    /* Counts the watches the group has let go of, so a scan can tell that
     * one was closed while it ran. */
    uint64_t native_generation;
    /* A scan's PermissionDenied on a departed root implicated a handle of
     * ours and was withheld for one rescan; a second such denial stands.
     * Cleared by the next scan that succeeds. */
    bool native_retried;
    /* That rescan waits for a released handle of the group to close: the
     * scheduler does not start it before the handle's cancelled read
     * completes and clears this. */
    bool native_awaiting_close;
    /* When the last scan that described every file by the file itself (a
     * live scan) started and ended, and when a member last joined. A scan
     * the port wakes less than one group interval after the last live scan
     * ended keeps the description of a file whose record has not changed,
     * provided that live scan started after the last join: a joiner's
     * baseline is live, and an older description would differ from it. The
     * next live scan is due one interval after the last one ended, so a live
     * scan, however long, is followed by at least one idle interval. */
    uint64_t live_started_ns;
    uint64_t live_ended_ns;
    uint64_t joined_ns;
#endif
    ovc_file_watch_member *members;
    ovc_file_watch_snapshot_ref *latest;
};

typedef enum ovc_file_watch_state {
    OVC_FILE_WATCH_ACTIVE,
    OVC_FILE_WATCH_CANCELLED,
    OVC_FILE_WATCH_DELIVERING,
    OVC_FILE_WATCH_TERMINATED
} ovc_file_watch_state;

struct ovc_file_watch_member {
    ovc_ref_count references;
    ovc_file_layer *layer;
    ovc_file_watch_group *group;
    ovc_file_watch_member *next;
    ovc_file_watch_member *retired_next;
    char *path;
    /* The native path `address` wrote, before the root that serves it
     * spelled it as `path` (see ovc_file_watch_group). */
    char *written_path;
    /* The innermost jail `address` resolved under, or NULL (see
     * ovc_file_watch_group). */
    char *jail;
    char *address;
    bool recursive;
    uint64_t poll_interval_ms;
    uint64_t scan_serial;
    ovc_file_watch_snapshot_ref *last;
    ovc_file_watch_changes pending;
    bool lapsed_pending;
    int64_t lapsed_since_unix_ms;
    ovc_cond changed;
    OvStoragePlugin_Error *error;
    OvStoragePlugin_ChangeSink sink;
    bool push;
    bool ready;
    bool canceled;
    bool exhausted;
    ovc_file_watch_state state;
    OvStoragePlugin_CancelTokenFFI cancel;
    bool has_cancel;
    uint64_t cancel_subscription;
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
    ovc_completion_latch *test_wait_entered;
    ovc_completion_latch *test_error_delivery_release;
#endif
};

/* ------------------------------------------------------------------------- */
/* Allocation and ABI-value ownership helpers.
 *
 * Two allocator families coexist here, split by ownership role:
 *
 *   - Values that cross the plugin ABI use ovc_abi_alloc/ovc_abi_free.
 *     Everything this Layer RETURNS to the dispatcher (errors, results and
 *     the strings/lists nested in them, stream shells and stream items) is
 *     minted with the ABI allocator because the dispatcher reclaims it with
 *     ovc_abi_free.  Every request payload this Layer ADOPTS from a moved
 *     request (addresses, bodies, metadata pairs, config strings) was minted
 *     by the dispatcher with ovc_abi_alloc and is released here with
 *     ovc_abi_free — that is what the OvStoragePlugin_* clear helpers below
 *     do.
 *
 *   - Host-internal allocations (native paths, task structs, watcher
 *     bookkeeping, temp names) never cross the ABI and stay on plain
 *     malloc/free via ovc_file_allocate/ovc_file_callocate.
 *
 * ovc_file_abi_allocate/ovc_file_abi_callocate keep the same abort-on-OOM
 * policy as their host-internal twins; they cover small fixed-size mints
 * (including the error struct itself, which has no failure channel: a NULL
 * error means success).  Large fallible buffers call ovc_abi_alloc directly
 * and surface ResourceExhausted. */

static void *ovc_file_allocate(size_t byte_count)
{
    void *allocation;

    allocation = malloc(byte_count == 0 ? 1 : byte_count);
    if (allocation == NULL) {
        abort();
    }
    return allocation;
}

static void *ovc_file_callocate(size_t count, size_t item_size)
{
    void *allocation;

    if (count != 0 && item_size > SIZE_MAX / count) {
        abort();
    }
    allocation = calloc(count == 0 ? 1 : count, item_size);
    if (allocation == NULL) {
        abort();
    }
    return allocation;
}

static void *ovc_file_abi_allocate(size_t byte_count)
{
    void *allocation;

    allocation = ovc_abi_alloc(byte_count);
    if (allocation == NULL) {
        abort();
    }
    return allocation;
}

static void *ovc_file_abi_callocate(size_t count, size_t item_size)
{
    void *allocation;
    size_t total;

    if (count != 0 && item_size > SIZE_MAX / count) {
        abort();
    }
    total = count * item_size;
    allocation = ovc_file_abi_allocate(total);
    memset(allocation, 0, total == 0 ? 1 : total);
    return allocation;
}

static char *ovc_file_string_duplicate(const char *value)
{
    size_t length;
    char *copy;

    if (value == NULL) {
        return NULL;
    }
    length = strlen(value);
    if (length == SIZE_MAX) {
        abort();
    }
    copy = (char *)ovc_file_allocate(length + 1);
    memcpy(copy, value, length + 1);
    return copy;
}

static bool ovc_file_slice_is_c_string(const OvStoragePlugin_Str *value)
{
    if (value == NULL || value->ptr == NULL) {
        return false;
    }
    return memchr(value->ptr, '\0', value->len) == NULL;
}

static char *ovc_file_string_from_slice(const OvStoragePlugin_Str *value)
{
    char *copy;

    if (!ovc_file_slice_is_c_string(value) || value->len == SIZE_MAX) {
        return NULL;
    }
    copy = (char *)ovc_file_allocate(value->len + 1);
    if (value->len != 0) {
        memcpy(copy, value->ptr, value->len);
    }
    copy[value->len] = '\0';
    return copy;
}

static OvStoragePlugin_Str ovc_file_owned_string(const char *value)
{
    OvStoragePlugin_Str out;

    out.len = value == NULL ? 0 : strlen(value);
    out.ptr = (char *)ovc_file_abi_allocate(out.len == 0 ? 1 : out.len);
    if (out.len != 0) {
        memcpy(out.ptr, value, out.len);
    } else {
        out.ptr[0] = '\0';
    }
    return out;
}

/* Checked slice copy for request-proportional copies: host-supplied input
 * must surface ResourceExhausted instead of aborting the process when
 * memory runs out. */
static bool ovc_file_try_owned_slice(const char *value,
                                     size_t length,
                                     OvStoragePlugin_Str *out)
{
    out->ptr = (char *)ovc_abi_alloc(length == 0 ? 1 : length);
    out->len = 0;
    if (out->ptr == NULL) {
        return false;
    }
    out->len = length;
    if (length != 0) {
        memcpy(out->ptr, value, length);
    } else {
        out->ptr[0] = '\0';
    }
    return true;
}

static void ovc_file_str_clear(OvStoragePlugin_Str *value)
{
    if (value == NULL) {
        return;
    }
    ovc_abi_free(value->ptr);
    value->ptr = NULL;
    value->len = 0;
}

static void ovc_file_bytes_clear(OvStoragePlugin_Bytes *value,
                                 bool secure)
{
    if (value == NULL) {
        return;
    }
    if (secure && value->ptr != NULL && value->len != 0) {
        ovc_secure_zero(value->ptr, value->len);
    }
    ovc_abi_free(value->ptr);
    value->ptr = NULL;
    value->len = 0;
}

static OvStoragePlugin_Error *ovc_file_error(
    OvStoragePlugin_ErrorCode code,
    const char *format,
    ...)
{
    char buffer[1024];
    int formatted;
    size_t length;
    va_list arguments;
    OvStoragePlugin_Error *error;

    va_start(arguments, format);
    formatted = vsnprintf(buffer, sizeof(buffer), format, arguments);
    va_end(arguments);
    if (formatted < 0) {
        buffer[0] = '\0';
    }
    buffer[sizeof(buffer) - 1] = '\0';
    length = strlen(buffer);

    error = (OvStoragePlugin_Error *)ovc_file_abi_callocate(1,
                                                            sizeof(*error));
    error->code = code;
    error->message_ptr =
        (char *)ovc_file_abi_allocate(length == 0 ? 1 : length);
    if (length != 0) {
        memcpy(error->message_ptr, buffer, length);
    } else {
        error->message_ptr[0] = '\0';
    }
    error->message_len = length;
    error->context = NULL;
    return error;
}

static void ovc_file_error_set_identity(OvStoragePlugin_Error *error,
                                        const char *etag,
                                        size_t etag_length)
{
    error->context = (OvStoragePlugin_ErrorContextV1 *)
        ovc_file_abi_callocate(1, sizeof(*error->context));
    error->context->kind = OvStoragePlugin_ErrorContextKindV1_Identity;
    if (etag != NULL) {
        error->context->identity.new_etag.present = true;
        error->context->identity.new_etag.value.ptr =
            (char *)ovc_file_abi_allocate(etag_length == 0 ? 1 : etag_length);
        error->context->identity.new_etag.value.len = etag_length;
        if (etag_length != 0) {
            memcpy(error->context->identity.new_etag.value.ptr,
                   etag,
                   etag_length);
        } else {
            error->context->identity.new_etag.value.ptr[0] = '\0';
        }
    }
}

static void ovc_file_complete_error(
    OvStoragePlugin_OnComplete on_complete,
    void *user_data,
    OvStoragePlugin_Error *error)
{
    on_complete(OvStoragePlugin_FFI_STATUS_ERR,
                NULL,
                error,
                user_data);
}

static void ovc_file_complete_code(
    OvStoragePlugin_OnComplete on_complete,
    void *user_data,
    OvStoragePlugin_ErrorCode code,
    const char *message)
{
    ovc_file_complete_error(on_complete,
                            user_data,
                            ovc_file_error(code, "%s", message));
}

static OvStoragePlugin_ErrorCode ovc_file_errno_code(int native_error)
{
    switch (native_error) {
    case ENOENT:
    case ENOTDIR:
        return OvStoragePlugin_ErrorCode_NotFound;
    case EEXIST:
        return OvStoragePlugin_ErrorCode_AlreadyExists;
#ifdef EISDIR
    /* The Rust backend maps IsADirectory to NotFound (the Nucleus
     * InvalidPath precedent); keep the pure-C table identical. */
    case EISDIR:
        return OvStoragePlugin_ErrorCode_NotFound;
#endif
    case EACCES:
    case EPERM:
#ifdef EROFS
    case EROFS:
#endif
        return OvStoragePlugin_ErrorCode_PermissionDenied;
#ifdef ENOTEMPTY
    case ENOTEMPTY:
        return OvStoragePlugin_ErrorCode_DirectoryNotEmpty;
#endif
#ifdef ENOSPC
    case ENOSPC:
#endif
#ifdef EDQUOT
    case EDQUOT:
#endif
        return OvStoragePlugin_ErrorCode_ResourceExhausted;
#ifdef ENAMETOOLONG
    case ENAMETOOLONG:
#endif
#ifdef ELOOP
    case ELOOP:
#endif
    case EINVAL:
        return OvStoragePlugin_ErrorCode_InvalidArgument;
#ifdef ECANCELED
    case ECANCELED:
        return OvStoragePlugin_ErrorCode_Cancelled;
#endif
    default:
        return OvStoragePlugin_ErrorCode_Transient;
    }
}

/* Whether a failed stat's errno means "there is nothing (examinable) here"
 * rather than a real failure -- shared by the directory-listing skip-vs-fail
 * decision and the dangling-symlink no-follow fallback below. A directory
 * listing entry answering one of these should be skipped rather than
 * failing the whole listing: the entry itself is gone (ENOENT, a dangling
 * target or a delete-race with the directory read), was never examinable as
 * a path (ENOTDIR, a race with the parent being replaced), or cycles back on
 * itself (ELOOP). A followed stat answering one of these is the case the
 * no-follow fallback exists for: the link is there but its target is not.
 * Other errors do not establish absence. POSIX enumeration separately
 * checks whether a failed follow-stat was for a known link. */
static bool ovc_file_stat_error_means_absent(int native_error)
{
    switch (native_error) {
    case ENOENT:
    case ENOTDIR:
#ifdef ELOOP
    case ELOOP:
#endif
        return true;
    default:
        return false;
    }
}

#if defined(_WIN32)
/* The debug line a delivered error that names a Win32 primitive's stage is
 * logged with: this target, and the message after this prefix. */
#define OVC_FILE_WIN32_LOG_TARGET "ovstorage.file.win32"
#define OVC_FILE_WIN32_LOG_PREFIX "file operation failed: "

/* The error ovc_file_native_error last built on this thread from a Win32
 * primitive's failure record, until the task attempt that built it ends
 * (ovc_file_task_attempt logs it at debug when it is the task's result) or
 * the error is destroyed. Identity only; never dereferenced through here. */
static OVC_WIN32_PRIMITIVES_THREAD_LOCAL const OvStoragePlugin_Error
    *g_ovc_file_win32_error;
#endif

static void ovc_file_error_append(OvStoragePlugin_Error *error,
                                  const char *suffix);

/* The error for a native call that failed with `native_error`. On Windows,
 * when that errno came from a Win32 file primitive, the message ends with
 * the primitive's stage and raw Win32 error
 * (ovc_win32_failure_format), so a PermissionDenied says which call refused
 * and how, not only "Permission denied". */
static OvStoragePlugin_Error *ovc_file_native_error(
    int native_error,
    const char *operation,
    const char *path)
{
#if defined(_WIN32)
    ovc_win32_failure failure;

    if (ovc_win32_errno_failure(native_error, &failure)) {
        OvStoragePlugin_Error *error;
        char detail[256];
        char suffix[260];

        /* Appended past ovc_file_error's fixed buffer, so a path long enough
         * to fill it cannot cut the stage and code off. */
        error = ovc_file_error(ovc_file_errno_code(native_error),
                               "%s `%s`: %s",
                               operation,
                               path == NULL ? "" : path,
                               ovc_file_strerror(native_error));
        (void)snprintf(suffix, sizeof(suffix), " (%s)",
                       ovc_win32_failure_format(&failure, detail,
                                                sizeof(detail)));
        ovc_file_error_append(error, suffix);
        g_ovc_file_win32_error = error;
        return error;
    }
#endif
    return ovc_file_error(ovc_file_errno_code(native_error),
                          "%s `%s`: %s",
                          operation,
                          path == NULL ? "" : path,
                          ovc_file_strerror(native_error));
}

/* Release an error this file minted but decided not to surface. Field
 * teardown is ovc_pval_error_clear's, so this surface stays correct for
 * fields the built-in backend does not populate today. */
static void ovc_file_error_destroy(OvStoragePlugin_Error *error)
{
    if (error == NULL) {
        return;
    }
#if defined(_WIN32)
    if (g_ovc_file_win32_error == error) {
        g_ovc_file_win32_error = NULL;
    }
#endif
    ovc_pval_error_clear(error);
    ovc_abi_free(error);
}

/* Append `suffix` to `error`'s message, keeping its code and context. */
static void ovc_file_error_append(OvStoragePlugin_Error *error,
                                  const char *suffix)
{
    size_t suffix_length;
    char *message;

    suffix_length = strlen(suffix);
    if (error == NULL || suffix_length == 0 ||
        error->message_len > SIZE_MAX - suffix_length) {
        return;
    }
    message = (char *)ovc_file_abi_allocate(error->message_len +
                                            suffix_length);
    if (error->message_len != 0) {
        memcpy(message, error->message_ptr, error->message_len);
    }
    memcpy(message + error->message_len, suffix, suffix_length);
    ovc_abi_free(error->message_ptr);
    error->message_ptr = message;
    error->message_len += suffix_length;
}

static void ovc_file_key_value_list_clear(
    OvStoragePlugin_KeyValueList *list)
{
    size_t index;

    if (list == NULL) {
        return;
    }
    for (index = 0; index < list->len; ++index) {
        ovc_file_str_clear(&list->ptr[index].key);
        ovc_file_str_clear(&list->ptr[index].value);
    }
    ovc_abi_free(list->ptr);
    list->ptr = NULL;
    list->len = 0;
}

static void ovc_file_string_list_clear(OvStoragePlugin_List_Str *list)
{
    size_t index;

    if (list == NULL) {
        return;
    }
    for (index = 0; index < list->len; ++index) {
        ovc_file_str_clear(&list->ptr[index]);
    }
    ovc_abi_free(list->ptr);
    list->ptr = NULL;
    list->len = 0;
}

/* Request-proportional clone: the source sizes are host-controlled, so
 * allocation failure sets *out_of_memory (for a ResourceExhausted fail)
 * instead of aborting; a malformed source returns false without it. */
static bool ovc_file_key_value_list_clone(
    const OvStoragePlugin_KeyValueList *source,
    OvStoragePlugin_KeyValueList *out,
    bool *out_of_memory)
{
    size_t index;
    size_t count;

    memset(out, 0, sizeof(*out));
    if (source == NULL || (source->len != 0 && source->ptr == NULL)) {
        return false;
    }
    count = source->len == 0 ? 1 : source->len;
    if (count > SIZE_MAX / sizeof(*out->ptr)) {
        *out_of_memory = true;
        return false;
    }
    out->ptr = (OvStoragePlugin_KeyValuePair *)ovc_abi_alloc(
        count * sizeof(*out->ptr));
    if (out->ptr == NULL) {
        *out_of_memory = true;
        return false;
    }
    memset(out->ptr, 0, count * sizeof(*out->ptr));
    for (index = 0; index < source->len; ++index) {
        if (source->ptr[index].key.ptr == NULL ||
            source->ptr[index].value.ptr == NULL) {
            ovc_file_key_value_list_clear(out);
            return false;
        }
        if (!ovc_file_try_owned_slice(source->ptr[index].key.ptr,
                                      source->ptr[index].key.len,
                                      &out->ptr[index].key)) {
            ovc_file_key_value_list_clear(out);
            *out_of_memory = true;
            return false;
        }
        if (!ovc_file_try_owned_slice(source->ptr[index].value.ptr,
                                      source->ptr[index].value.len,
                                      &out->ptr[index].value)) {
            ovc_abi_free(out->ptr[index].key.ptr);
            out->ptr[index].key.ptr = NULL;
            ovc_file_key_value_list_clear(out);
            *out_of_memory = true;
            return false;
        }
        ++out->len;
    }
    return true;
}

/* Same host-controlled-size contract as ovc_file_key_value_list_clone. */
static bool ovc_file_string_list_clone(
    const OvStoragePlugin_List_Str *source,
    OvStoragePlugin_List_Str *out,
    bool *out_of_memory)
{
    size_t index;
    size_t count;

    memset(out, 0, sizeof(*out));
    if (source == NULL || (source->len != 0 && source->ptr == NULL)) {
        return false;
    }
    count = source->len == 0 ? 1 : source->len;
    if (count > SIZE_MAX / sizeof(*out->ptr)) {
        *out_of_memory = true;
        return false;
    }
    out->ptr = (OvStoragePlugin_Str *)ovc_abi_alloc(
        count * sizeof(*out->ptr));
    if (out->ptr == NULL) {
        *out_of_memory = true;
        return false;
    }
    memset(out->ptr, 0, count * sizeof(*out->ptr));
    for (index = 0; index < source->len; ++index) {
        if (source->ptr[index].ptr == NULL) {
            ovc_file_string_list_clear(out);
            return false;
        }
        if (!ovc_file_try_owned_slice(source->ptr[index].ptr,
                                      source->ptr[index].len,
                                      &out->ptr[index])) {
            ovc_file_string_list_clear(out);
            *out_of_memory = true;
            return false;
        }
        ++out->len;
    }
    return true;
}

static void ovc_file_config_value_clear(OvStoragePlugin_ConfigValue *value)
{
    if (value == NULL) {
        return;
    }
    if (value->tag == OvStoragePlugin_ConfigValueTag_String) {
        ovc_file_str_clear(&value->string_value);
    } else if (value->tag == OvStoragePlugin_ConfigValueTag_Toml) {
        ovc_file_str_clear(&value->toml_value);
    }
}

static void ovc_file_config_list_clear(
    OvStoragePlugin_List_ConnectionConfigEntry *list)
{
    size_t index;

    if (list == NULL) {
        return;
    }
    for (index = 0; index < list->len; ++index) {
        ovc_file_str_clear(&list->ptr[index].key);
        ovc_file_config_value_clear(&list->ptr[index].value);
    }
    ovc_abi_free(list->ptr);
    list->ptr = NULL;
    list->len = 0;
}




static void ovc_file_create_request_clear(
    OvStoragePlugin_CreateBackendRequest *request)
{
    if (request == NULL) {
        return;
    }
    ovc_file_str_clear(&request->kind);
    ovc_file_str_clear(&request->instance_id);
    ovc_file_config_list_clear(&request->config);
}


static void ovc_file_connection_key_clear(
    OvStoragePlugin_ConnectionKey *key)
{
    if (key == NULL) {
        return;
    }
    ovc_file_str_clear(&key->target);
    ovc_file_str_clear(&key->id);
}


static void ovc_file_object_info_clear(OvStoragePlugin_ObjectInfo *info)
{
    size_t index;

    if (info == NULL) {
        return;
    }
    ovc_file_str_clear(&info->address);
    if (info->etag.present) {
        ovc_file_str_clear(&info->etag.value);
    }
    if (info->version.present) {
        ovc_file_str_clear(&info->version.value);
    }
    for (index = 0; index < info->checksums.len; ++index) {
        ovc_file_str_clear(&info->checksums.ptr[index].algorithm.token);
        ovc_file_bytes_clear(&info->checksums.ptr[index].bytes, false);
    }
    ovc_abi_free(info->checksums.ptr);
    if (info->system_metadata.present) {
        ovc_file_key_value_list_clear(&info->system_metadata.value);
    }
    if (info->user_metadata.present) {
        ovc_file_key_value_list_clear(&info->user_metadata.value);
    }
    if (info->modified_by.present) {
        ovc_file_str_clear(&info->modified_by.value);
    }
    if (info->versioned_address.present) {
        ovc_file_str_clear(&info->versioned_address.value);
    }
    memset(info, 0, sizeof(*info));
}

#if defined(OVC_FILE_BACKEND_TEST_MAIN)
static void ovc_file_connection_ffi_clear(
    OvStoragePlugin_Connection *connection)
{
    size_t index;

    if (connection == NULL) {
        return;
    }
    ovc_file_str_clear(&connection->id.id);
    ovc_file_str_clear(&connection->backend_kind);
    ovc_file_str_clear(&connection->display_name);
    if (connection->source.tag ==
        OvStoragePlugin_ConnectionSourceTag_BrokerDelivered) {
        ovc_file_str_clear(
            &connection->source.broker_delivered.broker_principal);
    }
    for (index = 0; index < connection->current_addresses.len; ++index) {
        ovc_file_str_clear(&connection->current_addresses.ptr[index]);
    }
    ovc_abi_free(connection->current_addresses.ptr);
    if (connection->auth_state.tag ==
        OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth) {
        if (connection->auth_state.awaiting_auth.reason.tag ==
            OvStoragePlugin_AuthReasonTag_Unknown) {
            ovc_file_str_clear(
                &connection->auth_state.awaiting_auth.reason.unknown_details);
        }
    } else if (connection->auth_state.tag ==
               OvStoragePlugin_ConnectionAuthStateTag_AuthFailed) {
        ovc_file_str_clear(
            &connection->auth_state.auth_failed.error_message);
    }
    ovc_file_key_value_list_clear(&connection->user_metadata);
    if (connection->owning_target.present) {
        ovc_file_str_clear(&connection->owning_target.value);
    }
    if (connection->access_mode.present) {
        ovc_file_str_clear(&connection->access_mode.value);
    }
    if (connection->realm.present) {
        ovc_file_str_clear(&connection->realm.value);
    }
    memset(connection, 0, sizeof(*connection));
}
#endif

/* ------------------------------------------------------------------------- */
/* Descriptor, capabilities, connection, and root-info encoders. */

static OvStoragePlugin_Capabilities ovc_file_capabilities(void)
{
    OvStoragePlugin_Capabilities capabilities;

    memset(&capabilities, 0, sizeof(capabilities));
    capabilities.supports_if_match_write = true;
    capabilities.supports_no_overwrite_write = true;
    /* This backend stores no user metadata: a write carrying a non-empty map
     * is refused with Unsupported and update_metadata is Unsupported, so no
     * native patch exists to advertise. */
    capabilities.supports_native_metadata_patch = false;
    capabilities.writes_are_atomic = true;
    capabilities.supports_copy = true;
    capabilities.supports_rename = true;
    capabilities.supports_server_side_copy = true;
    capabilities.supports_server_side_rename = true;
    /* rename(2) is atomic on one filesystem.  EXDEV deliberately falls back
     * to copy+delete below, so the Layer cannot promise atomicity globally. */
    capabilities.supports_atomic_rename = false;
    capabilities.has_real_directories = true;
    capabilities.supports_write = true;
    capabilities.supports_delete = true;
    capabilities.supports_if_match_delete = true;
    capabilities.supports_list = true;
    capabilities.supports_recursive_list = true;
    capabilities.populates_subdirectory_metadata = true;
    capabilities.supports_create_directory = true;
    capabilities.supports_delete_directory = true;
    capabilities.supports_version_listing = true;
    capabilities.version_list_order.present = true;
    capabilities.version_list_order.value =
        OvStoragePlugin_VersionListOrder_Newest;
    capabilities.populates_effective_permissions_on_stat = true;
    capabilities.supports_access_check = true;
    capabilities.supports_watch_directory = true;
    capabilities.watch_directory_kinds.created = true;
    capabilities.watch_directory_kinds.modified = true;
    capabilities.watch_directory_kinds.deleted = true;
    /* No user metadata is stored, so nothing can change out from under a
     * watcher except the object bytes themselves. */
    capabilities.watch_directory_kinds.metadata_changed = false;
    return capabilities;
}

static void ovc_file_descriptor_fill(
    OvStoragePlugin_LayerKindDescriptor *out)
{
    OvStoragePlugin_ConfigField *root;
    OvStoragePlugin_ConfigField *case_insensitive;
    OvStoragePlugin_ConfigField *held_name_wait;
    OvStoragePlugin_ConfigField *confine_to_root;

    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->layer_type = OvStoragePlugin_LayerType_Backend;
    out->accepts_connections = true;
    out->auth_capable = false;
    /* This backend stores no user metadata: a write carrying a non-empty
       map is refused and stat reports an empty map, so a host composes no
       attribution layer over this branch. */
    out->supports_user_metadata = false;
    out->kind = ovc_file_owned_string(OVC_FILE_KIND);
    out->display_name = ovc_file_owned_string(OVC_FILE_DISPLAY_NAME);
    out->description.present = true;
    out->description.value = ovc_file_owned_string(OVC_FILE_DESCRIPTION);

    out->config_schema.ptr = (OvStoragePlugin_ConfigField *)
        ovc_file_abi_callocate(4, sizeof(*out->config_schema.ptr));
    out->config_schema.len = 4;
    root = &out->config_schema.ptr[0];
    root->key = ovc_file_owned_string("root");
    root->display_name = ovc_file_owned_string("Root");
    root->kind.tag = OvStoragePlugin_ConfigFieldKindTag_Url;
    root->required = true;
    root->help.present = true;
    root->help.value = ovc_file_owned_string(
        "file:// root or absolute filesystem path exposed by this connection");
    root->example.present = true;
    root->example.value = ovc_file_owned_string("file:///tmp/ovstorage/");

    case_insensitive = &out->config_schema.ptr[1];
    case_insensitive->key = ovc_file_owned_string("case_insensitive");
    case_insensitive->display_name = ovc_file_owned_string("Case insensitive");
    case_insensitive->kind.tag = OvStoragePlugin_ConfigFieldKindTag_Bool;
    case_insensitive->default_.present = true;
    case_insensitive->default_.value.tag = OvStoragePlugin_ConfigValueTag_Bool;
    case_insensitive->default_.value.bool_value = OVC_FILE_CASE_INSENSITIVE_DEFAULT;
    case_insensitive->help.present = true;
    case_insensitive->help.value = ovc_file_owned_string(
        "Match root paths with ASCII case folding; defaults to true on Windows");

    held_name_wait = &out->config_schema.ptr[2];
    held_name_wait->key = ovc_file_owned_string("held_name_wait_ms");
    held_name_wait->display_name =
        ovc_file_owned_string("Held name wait (ms)");
    held_name_wait->kind.tag = OvStoragePlugin_ConfigFieldKindTag_Integer;
    held_name_wait->default_.present = true;
    held_name_wait->default_.value.tag = OvStoragePlugin_ConfigValueTag_Int;
    held_name_wait->default_.value.int_value =
        OVC_FILE_HELD_NAME_WAIT_MS_DEFAULT;
    held_name_wait->help.present = true;
    held_name_wait->help.value = ovc_file_owned_string(
        "Windows: how long a delete, rename or write publish waits for "
        "another process to stop holding the name without sharing delete "
        "before reporting PermissionDenied; 0 makes one attempt. The "
        "caller's cancel token ends the wait sooner");

    confine_to_root = &out->config_schema.ptr[3];
    confine_to_root->key = ovc_file_owned_string("confine_to_root");
    confine_to_root->display_name = ovc_file_owned_string("Confine to root");
    confine_to_root->kind.tag = OvStoragePlugin_ConfigFieldKindTag_Bool;
    confine_to_root->default_.present = true;
    confine_to_root->default_.value.tag = OvStoragePlugin_ConfigValueTag_Bool;
    confine_to_root->default_.value.bool_value = false;
    confine_to_root->help.present = true;
    confine_to_root->help.value = ovc_file_owned_string(
        "Deny an address whose path resolves, through a symlink, outside "
        "the root; off by default, so in-root symlinks are followed");

    out->credential_schema.ptr = (OvStoragePlugin_CredentialField *)
        ovc_file_abi_allocate(sizeof(*out->credential_schema.ptr));
    out->credential_schema.len = 0;
    out->credential_methods.ptr = (OvStoragePlugin_CredentialMethod *)
        ovc_file_abi_allocate(sizeof(*out->credential_methods.ptr));
    out->credential_methods.len = 0;
}

#if defined(OVC_FILE_BACKEND_TEST_MAIN)
static void ovc_file_descriptor_clear(
    OvStoragePlugin_LayerKindDescriptor *descriptor)
{
    size_t index;

    if (descriptor == NULL) {
        return;
    }
    ovc_file_str_clear(&descriptor->kind);
    ovc_file_str_clear(&descriptor->display_name);
    if (descriptor->description.present) {
        ovc_file_str_clear(&descriptor->description.value);
    }
    for (index = 0; index < descriptor->config_schema.len; ++index) {
        OvStoragePlugin_ConfigField *field;

        field = &descriptor->config_schema.ptr[index];
        ovc_file_str_clear(&field->key);
        ovc_file_str_clear(&field->display_name);
        if (field->kind.tag == OvStoragePlugin_ConfigFieldKindTag_Enum) {
            size_t choice;

            for (choice = 0;
                 choice < field->kind.enum_source.static_choices.len;
                 ++choice) {
                ovc_file_str_clear(
                    &field->kind.enum_source.static_choices.ptr[choice]);
            }
            ovc_abi_free(field->kind.enum_source.static_choices.ptr);
        }
        if (field->default_.present) {
            ovc_file_config_value_clear(&field->default_.value);
        }
        if (field->help.present) {
            ovc_file_str_clear(&field->help.value);
        }
        if (field->example.present) {
            ovc_file_str_clear(&field->example.value);
        }
        if (field->group.present) {
            ovc_file_str_clear(&field->group.value);
        }
    }
    ovc_abi_free(descriptor->config_schema.ptr);
    for (index = 0; index < descriptor->credential_schema.len; ++index) {
        OvStoragePlugin_CredentialField *field;

        field = &descriptor->credential_schema.ptr[index];
        ovc_file_str_clear(&field->key);
        ovc_file_str_clear(&field->display_name);
        if (field->default_.present) {
            ovc_file_str_clear(&field->default_.value);
        }
        if (field->help.present) {
            ovc_file_str_clear(&field->help.value);
        }
    }
    ovc_abi_free(descriptor->credential_schema.ptr);
    for (index = 0; index < descriptor->credential_methods.len; ++index) {
        OvStoragePlugin_CredentialMethod *method;
        size_t field_index;

        method = &descriptor->credential_methods.ptr[index];
        ovc_file_str_clear(&method->key);
        ovc_file_str_clear(&method->display_name);
        for (field_index = 0; field_index < method->fields.len;
             ++field_index) {
            ovc_file_str_clear(&method->fields.ptr[field_index]);
        }
        ovc_abi_free(method->fields.ptr);
        if (method->help.present) {
            ovc_file_str_clear(&method->help.value);
        }
    }
    ovc_abi_free(descriptor->credential_methods.ptr);
    if (descriptor->icon.present) {
        ovc_file_bytes_clear(&descriptor->icon.value, false);
    }
    memset(descriptor, 0, sizeof(*descriptor));
}
#endif

static void ovc_file_connection_destroy(ovc_file_connection *connection)
{
    if (connection == NULL) {
        return;
    }
    free(connection->id);
    free(connection->root_url);
    free(connection->root_path);
    free(connection->canonical_root);
    free(connection->display_name);
    memset(connection, 0, sizeof(*connection));
}

static bool ovc_file_connection_clone_native(
    const ovc_file_connection *source,
    ovc_file_connection *out)
{
    memset(out, 0, sizeof(*out));
    out->id = ovc_file_string_duplicate(source->id);
    out->root_url = ovc_file_string_duplicate(source->root_url);
    out->root_path = ovc_file_string_duplicate(source->root_path);
    out->canonical_root = ovc_file_string_duplicate(source->canonical_root);
    out->display_name = ovc_file_string_duplicate(source->display_name);
    out->scheme_root = source->scheme_root;
    out->case_insensitive = source->case_insensitive;
    out->confine_to_root = source->confine_to_root;
    out->persisted = source->persisted;
    out->held_name_wait_ms = source->held_name_wait_ms;
    out->last_probed_unix_ms = source->last_probed_unix_ms;
    return true;
}

static void ovc_file_connection_to_ffi(
    const ovc_file_connection *source,
    const char *owning_name,
    OvStoragePlugin_Connection *out)
{
    memset(out, 0, sizeof(*out));
    out->id.id = ovc_file_owned_string(source->id);
    out->backend_kind = ovc_file_owned_string(OVC_FILE_KIND);
    out->display_name = ovc_file_owned_string(source->display_name);
    out->source.tag = OvStoragePlugin_ConnectionSourceTag_Runtime;
    out->source.runtime.persisted = source->persisted;
    out->capabilities = ovc_file_capabilities();
    out->current_addresses.ptr = (OvStoragePlugin_Str *)
        ovc_file_abi_callocate(1, sizeof(*out->current_addresses.ptr));
    out->current_addresses.len = 1;
    out->current_addresses.ptr[0] = ovc_file_owned_string(source->root_url);
    out->auth_state.tag = OvStoragePlugin_ConnectionAuthStateTag_Anonymous;
    out->last_probed_unix_ms.present = true;
    out->last_probed_unix_ms.value = source->last_probed_unix_ms;
    out->user_metadata.ptr = (OvStoragePlugin_KeyValuePair *)
        ovc_file_abi_allocate(sizeof(*out->user_metadata.ptr));
    out->user_metadata.len = 0;
    /* The layer INSTANCE name a connection op routes by — the same name
     * `ovc_file_layer_owned_targets` reports and the root encoder above
     * stamps — so a caller holding this row can build the `ConnectionKey`
     * that reaches it without deriving the owner from an address. */
    out->owning_target.present = true;
    out->owning_target.value = ovc_file_owned_string(owning_name);
}

static void ovc_file_root_info_fill(
    const ovc_file_connection *connection,
    const char *owning_name,
    OvStoragePlugin_RootInfo *out)
{
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->root = ovc_file_owned_string(connection->root_url);
    out->case_insensitive = connection->case_insensitive;
    /* A whole-object read hands back a LocalDelegate on the stored file
     * itself (see ovc_file_read), so this root's content is already local:
     * a cache above this backend would only copy local bytes.  Same claim
     * the Rust file backend makes in `FileLayer::root_info`. */
    out->flags = OvStoragePlugin_RootInfo_READS_IN_PLACE;
    out->layer_kind = ovc_file_owned_string(OVC_FILE_KIND);
    out->connection_id.present = true;
    out->connection_id.value.id = ovc_file_owned_string(connection->id);
    /* A connection-owned root reports the layer INSTANCE name connection ops
     * route by (`self.name()` in the Rust backend; the same `layer->name`
     * `ovc_file_layer_owned_targets` reports) — NOT the descriptor kind. */
    out->owning_target.present = true;
    out->owning_target.value = ovc_file_owned_string(owning_name);
    out->capabilities = ovc_file_capabilities();
    out->range_read_strategy = OvStoragePlugin_RangeReadStrategy_Native;
    out->source.tag = OvStoragePlugin_RouteSourceTag_ConnectionContributed;
    out->source.connection_id.present = true;
    out->source.connection_id.value.id =
        ovc_file_owned_string(connection->id);
    out->visible = true;
    out->visibility = OvStoragePlugin_AddressVisibility_Visible;
    out->user_metadata.ptr = (OvStoragePlugin_KeyValuePair *)
        ovc_file_abi_allocate(sizeof(*out->user_metadata.ptr));
    out->user_metadata.len = 0;
}

/* The root an unscoped Layer publishes: the synthetic `file:///` directory.
 * No connection owns it, so it carries no connection id or owning target and
 * reports the programmatic static source, as the Rust host's does.  It
 * advertises the backend's capabilities, recursive listing included: the
 * drive descendants it owns support that; only a recursive listing of the
 * synthetic container itself is refused (see ovc_file_list_result). */
static void ovc_file_scheme_root_info_fill(OvStoragePlugin_RootInfo *out)
{
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->root = ovc_file_owned_string(OVC_FILE_SCHEME_ROOT);
    out->case_insensitive = OVC_FILE_CASE_INSENSITIVE_DEFAULT;
    /* The synthetic scheme root is served by the same read path as a scoped
     * root, so it makes the same in-place claim. */
    out->flags = OvStoragePlugin_RootInfo_READS_IN_PLACE;
    out->layer_kind = ovc_file_owned_string(OVC_FILE_KIND);
    out->capabilities = ovc_file_capabilities();
    out->range_read_strategy = OvStoragePlugin_RangeReadStrategy_Native;
    out->source.tag = OvStoragePlugin_RouteSourceTag_Static;
    out->source.layer = OvStoragePlugin_ConfigLayer_Programmatic;
    out->visible = true;
    out->visibility = OvStoragePlugin_AddressVisibility_Visible;
    out->user_metadata.ptr = (OvStoragePlugin_KeyValuePair *)
        ovc_file_abi_allocate(sizeof(*out->user_metadata.ptr));
    out->user_metadata.len = 0;
}

/* Every hold of a layer's mutex goes through these helpers.
 *
 * Address resolution takes the mutex for every request, reads included, so
 * nothing may wait inside it. The Win32 file primitives can wait out a
 * transient hold (win32_file_primitives.h); under the mutex they make a
 * single attempt instead, through a scope with a deadline of 0.
 * ovc_file_layer_unlock() reports whether one of them failed on such a hold,
 * and a locked step that changes the namespace then hands the operation to
 * ovc_file_resume_after_hold, which runs it again later from its
 * precondition checks, which may have changed in between. On POSIX nothing
 * is ever held and every step runs once. */
static void ovc_file_layer_lock(ovc_file_layer *layer)
{
    (void)ovc_mutex_lock(&layer->mutex);
    ovc_transient_retry_begin(0);
}

static bool ovc_file_layer_lock_for_lookup(ovc_file_layer *layer, bool *needs_io)
{
    if (needs_io == NULL) {
        ovc_file_layer_lock(layer);
        return true;
    }
    if (ovc_mutex_trylock(&layer->mutex) != 0) {
        *needs_io = true;
        return false;
    }
    ovc_transient_retry_begin(0);
    return true;
}

static bool ovc_file_layer_unlock(ovc_file_layer *layer)
{
    bool held;

    held = ovc_transient_retry_end() != 0;
    (void)ovc_mutex_unlock(&layer->mutex);
    return held;
}

static char *ovc_file_resolve_path(ovc_file_layer *layer,
                                   const char *address,
                                   ovc_file_connection *out_connection,
                                   OvStoragePlugin_Error **out_error);

/* The `held_name_wait_ms` of the connection that serves the name `task`
 * changes (the destination of a copy or rename), or the schema default when
 * no connection serves it. */
static int64_t ovc_file_task_held_name_wait_ms(ovc_file_task *task)
{
    ovc_file_connection connection;
    OvStoragePlugin_Error *error;
    const char *address;
    char *path;
    int64_t wait_ms;

    address = task->kind == OVC_FILE_TASK_COPY ||
                      task->kind == OVC_FILE_TASK_RENAME
                  ? task->payload.transfer.destination
                  : task->address;
    memset(&connection, 0, sizeof(connection));
    error = NULL;
    wait_ms = OVC_FILE_HELD_NAME_WAIT_MS_DEFAULT;
    path = ovc_file_resolve_path(task->layer, address, &connection, &error);
    if (path != NULL && connection.id != NULL) {
        wait_ms = connection.held_name_wait_ms;
    }
    free(path);
    if (error != NULL) {
        ovc_file_error_destroy(error);
    }
    ovc_file_connection_destroy(&connection);
    return wait_ms;
}

/* After a locked step of `task` that failed with `*error` and was `held`:
 * discard `*error`, mark the task to run again at the next backoff step, and
 * return true; the step then unwinds without completing, keeping only what
 * the next attempt resumes from in the task, and ovc_file_task_run queues
 * that attempt with ovc_runtime_submit_after. Otherwise leave `*error` as
 * the step's result and return false.
 *
 * The wait holds neither the layer mutex nor a runtime worker: the runtime
 * is process-global and small (two workers in the cc-test process), and a
 * worker sleeping through a hold is one every other request in the process
 * queues behind.
 *
 * The wait lasts until the hold is released, the caller's cancel token
 * fires (the next attempt reports Cancelled), or the connection's
 * configured `held_name_wait_ms` has passed since the operation's first held
 * attempt, when the hold's own error (PermissionDenied) is reported. The
 * plugin ABI carries no per-request timeout, so the deadline is the
 * connection's configuration, defaulting to what the config schema declares
 * (OVC_FILE_HELD_NAME_WAIT_MS_DEFAULT). Holders that share delete (a
 * scanner) no longer block a delete or rename at all (POSIX semantics,
 * win32_file_primitives.h), so this waits only for a holder that has said
 * the name must not go away while it is open, or for a denying DACL, which
 * looks the same from outside. */
static bool ovc_file_resume_after_hold(ovc_file_task *task,
                                       bool held,
                                       OvStoragePlugin_Error **error)
{
    uint64_t due;

    if (!held || *error == NULL) {
        return false;
    }
    if (!task->hold_wait_started) {
        uint64_t wait_ms;
        uint64_t now;

        /* Saturating: a wait too long to represent (INT64_MAX ms, a natural
         * spelling of "until release or cancel") never expires. */
        wait_ms = (uint64_t)ovc_file_task_held_name_wait_ms(task);
        now = ovc_monotonic_ns();
        ovc_transient_wait_init(
            &task->hold_wait,
            wait_ms > (UINT64_MAX - now) / UINT64_C(1000000)
                ? UINT64_MAX
                : now + wait_ms * UINT64_C(1000000));
        task->hold_wait_started = true;
    }
    if (!ovc_transient_wait_next(&task->hold_wait, &due)) {
        char suffix[128];

        (void)snprintf(suffix,
                       sizeof(suffix),
                       "; the name stayed held for the whole "
                       "held_name_wait_ms (%lld ms)",
                       (long long)ovc_file_task_held_name_wait_ms(task));
        ovc_file_error_append(*error, suffix);
        return false;
    }
    ovc_file_error_destroy(*error);
    *error = NULL;
    task->resume_pending = true;
    task->resume_at_ns = due;
    return true;
}

/* True when the Layer serves the synthetic `file:///` directory: the scheme
 * root is synthetic here, and the Layer has no connection or has one whose
 * root is `file:///`.  When a connection owns the root and `out_connection`
 * is given, it receives a copy of the first such connection; otherwise it is
 * left untouched. */
static bool ovc_file_layer_serves_scheme_root(
    ovc_file_layer *layer,
    ovc_file_connection *out_connection,
    bool *needs_io)
{
    bool serves;
    size_t index;

    if (!ovc_file_layer_lock_for_lookup(layer, needs_io)) {
        return false;
    }
    serves = layer->synthetic_scheme_root && layer->connection_count == 0;
    for (index = 0; layer->synthetic_scheme_root &&
                    index < layer->connection_count;
         ++index) {
        if (layer->connections[index].scheme_root) {
            serves = true;
            if (out_connection != NULL) {
                (void)ovc_file_connection_clone_native(
                    &layer->connections[index], out_connection);
            }
            break;
        }
    }
    (void)ovc_file_layer_unlock(layer);
    return serves;
}

#if defined(OVC_FILE_BACKEND_TEST_MAIN)
static void ovc_file_root_info_clear(OvStoragePlugin_RootInfo *root)
{
    if (root == NULL) {
        return;
    }
    ovc_file_str_clear(&root->root);
    if (root->display_name.present) {
        ovc_file_str_clear(&root->display_name.value);
    }
    ovc_file_str_clear(&root->layer_kind);
    if (root->connection_id.present) {
        ovc_file_str_clear(&root->connection_id.value.id);
    }
    if (root->source.connection_id.present) {
        ovc_file_str_clear(&root->source.connection_id.value.id);
    }
    if (root->source.broker_principal.present) {
        ovc_file_str_clear(&root->source.broker_principal.value);
    }
    if (root->source.alias_to.present) {
        ovc_file_str_clear(&root->source.alias_to.value);
    }
    if (root->source.alias_source.present &&
        root->source.alias_source.value.broker_principal.present) {
        ovc_file_str_clear(
            &root->source.alias_source.value.broker_principal.value);
    }
    if (root->alias_state.present &&
        root->alias_state.value.reason.present) {
        ovc_file_str_clear(&root->alias_state.value.reason.value);
    }
    if (root->icon.present) {
        ovc_file_bytes_clear(&root->icon.value, false);
    }
    ovc_file_key_value_list_clear(&root->user_metadata);
    if (root->owning_target.present) {
        ovc_file_str_clear(&root->owning_target.value);
    }
    memset(root, 0, sizeof(*root));
}
#endif

/* ------------------------------------------------------------------------- */
/* Native file operations.  Positioned data I/O uses the shared shims. */

#if defined(_WIN32)

static void ovc_file_win32_prepare_ntdll(void);
static bool ovc_file_win32_last_status_delete_pending(void);
static bool ovc_file_test_win32_attributes_refused(const wchar_t *path_or_name,
                                                   DWORD *out_error);

static wchar_t *ovc_file_utf8_to_wide(const char *value)
{
    wchar_t *wide;

    if (value == NULL) {
        ovc_errno_set(EINVAL);
        return NULL;
    }
    /* All native backend paths, including search patterns, use extended-length paths. */
    wide = ovc_utf8_path_to_wide(value);
    if (wide == NULL) {
        ovc_win32_set_errno(GetLastError());
    }
    return wide;
}

static int64_t ovc_file_win32_filetime_nanos(FILETIME value)
{
    ULARGE_INTEGER ticks;
    const uint64_t unix_epoch_ticks = UINT64_C(116444736000000000);
    uint64_t unix_ticks;

    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    if (ticks.QuadPart < unix_epoch_ticks) {
        return 0;
    }
    unix_ticks = ticks.QuadPart - unix_epoch_ticks;
    if (unix_ticks > (uint64_t)INT64_MAX / UINT64_C(100)) {
        return INT64_MAX;
    }
    return (int64_t)(unix_ticks * UINT64_C(100));
}

static void ovc_file_win32_info_to_stat(
    DWORD attributes,
    DWORD size_high,
    DWORD size_low,
    FILETIME mtime,
    ovc_file_stat *out)
{
    ULARGE_INTEGER size;

    memset(out, 0, sizeof(*out));
    size.HighPart = size_high;
    size.LowPart = size_low;
    out->size = size.QuadPart;
    out->is_directory =
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out->is_regular = !out->is_directory &&
                      (attributes & FILE_ATTRIBUTE_DEVICE) == 0;
    out->readonly = (attributes & FILE_ATTRIBUTE_READONLY) != 0;
    out->mtime_unix_nanos = ovc_file_win32_filetime_nanos(mtime);
    out->mtime_unix_ms = out->mtime_unix_nanos / INT64_C(1000000);
}

static void ovc_file_win32_find_record_stat(const WIN32_FIND_DATAW *record,
                                            ovc_file_stat *out)
{
    ovc_file_win32_info_to_stat(record->dwFileAttributes,
                                record->nFileSizeHigh,
                                record->nFileSizeLow,
                                record->ftLastWriteTime,
                                out);
}

static bool ovc_file_win32_stat_refused(DWORD error)
{
    return error == ERROR_SHARING_VIOLATION || error == ERROR_ACCESS_DENIED ||
           error == ERROR_LOCK_VIOLATION;
}

static const wchar_t *ovc_file_win32_final_component(const wchar_t *wide)
{
    const wchar_t *name = wide;

    for (; *wide != L'\0'; ++wide) {
        if (*wide == L'\\' || *wide == L'/') {
            name = wide + 1;
        }
    }
    return name;
}

static int ovc_file_win32_find_exact_record(const wchar_t *wide,
                                            WIN32_FIND_DATAW *out)
{
    const wchar_t *name = ovc_file_win32_final_component(wide);
    WIN32_FIND_DATAW record;
    HANDLE search;

    if (*name == L'\0' || wcspbrk(name, L"*?<>\"") != NULL) {
        ovc_errno_set(EINVAL);
        return -1;
    }
    search = FindFirstFileW(wide, &record);
    if (search == INVALID_HANDLE_VALUE) {
        ovc_win32_set_errno(GetLastError());
        return -1;
    }
    (void)FindClose(search);
    if (CompareStringOrdinal(record.cFileName, -1, name, -1, TRUE) != CSTR_EQUAL &&
        CompareStringOrdinal(record.cAlternateFileName, -1, name, -1, TRUE) != CSTR_EQUAL) {
        ovc_errno_set(EINVAL);
        return -1;
    }
    *out = record;
    return 0;
}

static int ovc_file_win32_stat_from_record(const wchar_t *wide,
                                           ovc_file_stat *out)
{
    WIN32_FIND_DATAW record;

    if (ovc_file_win32_find_exact_record(wide, &record) != 0) {
        return -1;
    }
    ovc_file_win32_find_record_stat(&record, out);
    return 0;
}

/* A directory entry describes a delete-pending name as absent. For a
 * watched root the scheduler needs the denial so it can release its handle
 * and rescan. Mutation preconditions also require a successful live query. */
static int ovc_file_native_stat_path_raw(const char *path,
                                         ovc_file_stat *out,
                                         DWORD *out_win32_error,
                                         bool pending_is_absent)
{
    wchar_t *wide;
    WIN32_FILE_ATTRIBUTE_DATA data;
    DWORD error;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    if (!ovc_file_test_win32_attributes_refused(wide, &error)) {
        if (pending_is_absent) {
            /* Resolving RtlGetLastNtStatus after the query can disturb its status. */
            ovc_file_win32_prepare_ntdll();
        }
        if (GetFileAttributesExW(wide, GetFileExInfoStandard, &data)) {
            free(wide);
            ovc_file_win32_info_to_stat(data.dwFileAttributes,
                                        data.nFileSizeHigh,
                                        data.nFileSizeLow,
                                        data.ftLastWriteTime,
                                        out);
            return 0;
        }
        error = GetLastError();
        if (pending_is_absent &&
            ((error == ERROR_ACCESS_DENIED &&
              ovc_file_win32_last_status_delete_pending()) ||
             error == ERROR_DELETE_PENDING)) {
            error = ERROR_FILE_NOT_FOUND;
        }
    }
    free(wide);
    if (out_win32_error != NULL) {
        *out_win32_error = error;
    }
    ovc_win32_set_errno(error == ERROR_DELETE_PENDING ? ERROR_ACCESS_DENIED : error);
    return -1;
}

static int ovc_file_native_stat_path_ex(const char *path,
                                        ovc_file_stat *out,
                                        DWORD *out_win32_error)
{
    DWORD error = ERROR_SUCCESS;

    if (ovc_file_native_stat_path_raw(path, out, &error, true) == 0) {
        return 0;
    }
    if (ovc_file_win32_stat_refused(error)) {
        wchar_t *wide = ovc_file_utf8_to_wide(path);
        if (wide != NULL) {
            int result = ovc_file_win32_stat_from_record(wide, out);
            free(wide);
            if (result == 0) {
                return 0;
            }
        }
        ovc_win32_set_errno(error);
    }
    if (error != ERROR_SUCCESS && out_win32_error != NULL) {
        *out_win32_error = error;
    }
    return -1;
}

static int ovc_file_native_stat_path(const char *path, ovc_file_stat *out)
{
    return ovc_file_native_stat_path_raw(path, out, NULL, false);
}

static int ovc_file_native_path_is_link(const char *path, bool *out_is_link)
{
    wchar_t *wide;
    DWORD attributes;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    attributes = GetFileAttributesW(wide);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD native_error;

        native_error = GetLastError();
        free(wide);
        ovc_win32_set_errno(native_error);
        return -1;
    }
    free(wide);
    *out_is_link = (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    return 0;
}

/* Windows counterpart of the POSIX `ovc_file_native_stat_path_or_link`
 * below: fall back to the reparse point's own attributes, read with an
 * exact no-follow open (`FILE_FLAG_OPEN_REPARSE_POINT`), when the normal
 * path lookup above fails for a reason that means the target is missing,
 * so a dangling link is reported rather than answered as absent.
 *
 * As in Go, Rust std and CPython, a refused attribute query can use the
 * directory record. Only ovc_file_win32_find_exact_record may enumerate
 * the caller's path for stat. It rejects wildcard components and checks
 * the returned long and short names. If neither matches, stat preserves
 * the refusal. A mutation precondition requires live metadata and queries
 * the attributes directly. The no-follow CreateFileW lookup here is also exact.
 *
 * The fallback runs for `ovc_file_stat_error_means_absent` first failures,
 * and also for a raw `ERROR_INVALID_NAME` from the initial lookup: `*` or
 * `?` in `path` makes `GetFileAttributesExW` reject it outright (it never
 * treats those as wildcards), and the errno translation for that Win32 code
 * is shared with the unrelated over-long-name case (see
 * `ovc_win32_set_errno`), so it is checked here as the untranslated Win32
 * code rather than by widening the shared errno classifier. A path whose
 * first lookup failed for any other reason (an access error, a filesystem
 * error, ...) must keep reporting that failure, not a successful stat of
 * the link itself -- masking `PermissionDenied` or `Transient` as a clean
 * answer would be worse than the dangling-link gap this fallback exists to
 * close.
 *
 * `CreateFileW` rejects the same syntactically invalid names that
 * `GetFileAttributesExW` does, so an `ERROR_INVALID_NAME` first failure
 * always fails the fallback open too; that failure is reported as
 * `ENOENT` (the name is not just missing an exact-match target, it cannot
 * exist at all), rather than surfacing the unrelated errno the shared
 * translation happens to produce for `ERROR_INVALID_NAME`. */
static int ovc_file_native_stat_path_or_link(const char *path,
                                             ovc_file_stat *out,
                                             bool allow_record)
{
    wchar_t *wide;
    HANDLE handle;
    BY_HANDLE_FILE_INFORMATION info;
    int first_errno;
    DWORD first_win32_error;
    int status;
    bool invalid_name;

    first_win32_error = 0;
    status = allow_record
        ? ovc_file_native_stat_path_ex(path, out, &first_win32_error)
        : ovc_file_native_stat_path_raw(path, out, &first_win32_error, false);
    if (status == 0) {
        return 0;
    }
    first_errno = errno;
    invalid_name = (first_win32_error == ERROR_INVALID_NAME);
    if (!invalid_name && !ovc_file_stat_error_means_absent(first_errno)) {
        errno = first_errno;
        return -1;
    }
    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        errno = first_errno;
        return -1;
    }
    handle = CreateFileW(wide,
                         FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE |
                             FILE_SHARE_DELETE,
                         NULL,
                         OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT |
                             FILE_FLAG_BACKUP_SEMANTICS,
                         NULL);
    free(wide);
    if (handle == INVALID_HANDLE_VALUE) {
        errno = invalid_name ? ENOENT : first_errno;
        return -1;
    }
    if (!GetFileInformationByHandle(handle, &info)) {
        CloseHandle(handle);
        errno = invalid_name ? ENOENT : first_errno;
        return -1;
    }
    CloseHandle(handle);
    ovc_file_win32_info_to_stat(info.dwFileAttributes,
                                info.nFileSizeHigh,
                                info.nFileSizeLow,
                                info.ftLastWriteTime,
                                out);
    return 0;
}

/* Stat the object `path` resolves to, as an open of `path` reaches it.
 * `GetFileAttributesExW` answers for a symbolic link itself, so the plain
 * lookup above reports the link where a caller needs its target.  A handle
 * opened for attributes alone, without `FILE_FLAG_OPEN_REPARSE_POINT`,
 * follows the link and reads no data, so a file whose data cannot be read
 * still answers.  A link to nothing is absent. */
static int ovc_file_native_stat_path_follow(const char *path,
                                            ovc_file_stat *out)
{
    wchar_t *wide;
    HANDLE handle;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD native_error;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    handle = CreateFileW(wide,
                         FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE |
                             FILE_SHARE_DELETE,
                         NULL,
                         OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS,
                         NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        native_error = GetLastError();
        free(wide);
        ovc_win32_set_errno(native_error);
        return -1;
    }
    free(wide);
    if (!GetFileInformationByHandle(handle, &info)) {
        native_error = GetLastError();
        CloseHandle(handle);
        ovc_win32_set_errno(native_error);
        return -1;
    }
    CloseHandle(handle);
    ovc_file_win32_info_to_stat(info.dwFileAttributes,
                                info.nFileSizeHigh,
                                info.nFileSizeLow,
                                info.ftLastWriteTime,
                                out);
    return 0;
}

static int ovc_file_native_fstat(ovc_file file, ovc_file_stat *out)
{
    BY_HANDLE_FILE_INFORMATION data;

    if (!GetFileInformationByHandle(file, &data)) {
        ovc_win32_set_errno(GetLastError());
        return -1;
    }
    ovc_file_win32_info_to_stat(data.dwFileAttributes,
                                data.nFileSizeHigh,
                                data.nFileSizeLow,
                                data.ftLastWriteTime,
                                out);
    return 0;
}

static ovc_file ovc_file_native_open_read(const char *path)
{
    wchar_t *wide;
    HANDLE handle;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return OVC_INVALID_FILE;
    }
    handle = CreateFileW(wide,
                         GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE |
                             FILE_SHARE_DELETE,
                         NULL,
                         OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                         NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        DWORD error;

        error = GetLastError();
        free(wide);
        ovc_win32_set_errno(error);
        return OVC_INVALID_FILE;
    }
    free(wide);
    return handle;
}

static ovc_file ovc_file_native_create_new(const char *path)
{
    wchar_t *wide;
    HANDLE handle;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return OVC_INVALID_FILE;
    }
    /* FILE_SHARE_DELETE lets the rename publish the staging file while
     * the writer's handle, and the lock it carries, is still open. */
    handle = ovc_win32_create_file(wide,
                                   GENERIC_WRITE | GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE |
                                       FILE_SHARE_DELETE,
                                   NULL,
                                   CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL |
                                       FILE_FLAG_OVERLAPPED,
                                   ovc_win32_transient_deadline());
    if (handle == INVALID_HANDLE_VALUE) {
        DWORD error;

        error = GetLastError();
        ovc_win32_transient_note_failure(
            error,
            wide,
            ovc_win32_create_file_denials(GENERIC_WRITE | GENERIC_READ,
                                          FILE_ATTRIBUTE_NORMAL |
                                              FILE_FLAG_OVERLAPPED),
            OVC_WIN32_LAST_FAILURE);
        free(wide);
        ovc_win32_set_errno(error);
        return OVC_INVALID_FILE;
    }
    free(wide);
    return handle;
}

static int ovc_file_native_close(ovc_file file)
{
    if (CloseHandle(file)) {
        return 0;
    }
    ovc_win32_set_errno(GetLastError());
    return -1;
}

/* Exclusive staging lock without waiting: 0 when this handle holds it, -1
 * with errno EWOULDBLOCK when another handle does, -1 with the mapped errno
 * otherwise.  Win32 locks are mandatory, so the lock covers one byte far
 * past any possible end of file (0xFFFFFFFFFFFFFFFE), a range no read or
 * write of the object's bytes can overlap: a reader that finds the published
 * object before the writer's handle closes reads it normally.  The Rust host
 * locks the same byte.  Contention on an overlapped handle is reported as
 * ERROR_IO_PENDING; both spellings are intercepted before ovc_win32_set_errno,
 * which would read them as EACCES.  LOCKFILE_FAIL_IMMEDIATELY never queues a
 * request, so a stack OVERLAPPED needs no event or GetOverlappedResult. */
static int ovc_file_native_lock_exclusive_nonblocking(ovc_file file)
{
    OVERLAPPED overlapped;
    DWORD error;

    memset(&overlapped, 0, sizeof(overlapped));
    overlapped.Offset = 0xFFFFFFFEu;
    overlapped.OffsetHigh = 0xFFFFFFFFu;
    if (LockFileEx(file,
                   LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                   0,
                   1,
                   0,
                   &overlapped)) {
        return 0;
    }
    error = GetLastError();
    if (error == ERROR_LOCK_VIOLATION || error == ERROR_IO_PENDING) {
        ovc_errno_set(EWOULDBLOCK);
        return -1;
    }
    ovc_win32_set_errno(error);
    return -1;
}

/* Open a staging-temp probe handle without following a reparse point.  A
 * link or a directory wearing the name is refused with ELOOP rather than
 * opened, so the probe never locks or removes through it.  `access` is
 * accepted for symmetry with the POSIX arm; GENERIC_READ suffices for
 * LockFileEx and opens a read-only-attribute file. */
static ovc_file ovc_file_native_open_probe(const char *path, int access)
{
    wchar_t *wide;
    HANDLE handle;
    BY_HANDLE_FILE_INFORMATION info;

    (void)access;
    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return OVC_INVALID_FILE;
    }
    handle = CreateFileW(wide,
                         GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE |
                             FILE_SHARE_DELETE,
                         NULL,
                         OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT |
                             FILE_FLAG_BACKUP_SEMANTICS,
                         NULL);
    free(wide);
    if (handle == INVALID_HANDLE_VALUE) {
        ovc_win32_set_errno(GetLastError());
        return OVC_INVALID_FILE;
    }
    if (!GetFileInformationByHandle(handle, &info)) {
        DWORD error;

        error = GetLastError();
        CloseHandle(handle);
        ovc_win32_set_errno(error);
        return OVC_INVALID_FILE;
    }
    if ((info.dwFileAttributes &
         (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        CloseHandle(handle);
#ifdef ELOOP
        ovc_errno_set(ELOOP);
#else
        ovc_errno_set(EINVAL);
#endif
        return OVC_INVALID_FILE;
    }
    return handle;
}

/* Classify a staging-temp candidate without following a reparse point:
 * whether it exists and whether it is a plain file.  A missing path reports
 * out_exists = false, not an error. */
static int ovc_file_native_probe_kind(const char *path,
                                      bool *out_exists,
                                      bool *out_is_regular)
{
    wchar_t *wide;
    DWORD attributes;

    *out_exists = false;
    *out_is_regular = false;
    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    attributes = GetFileAttributesW(wide);
    free(wide);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error;

        error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            return 0;
        }
        ovc_win32_set_errno(error);
        return -1;
    }
    *out_exists = true;
    *out_is_regular =
        (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
                       FILE_ATTRIBUTE_DEVICE)) == 0;
    return 0;
}

/* A copy staged from a read-only source carries FILE_ATTRIBUTE_READONLY,
 * which DeleteFileW refuses; clear it by path, as the unlink is. */
static int ovc_file_native_clear_readonly(const char *path)
{
    wchar_t *wide;
    DWORD attributes;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    attributes = GetFileAttributesW(wide);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error;

        error = GetLastError();
        free(wide);
        ovc_win32_set_errno(error);
        return -1;
    }
    if ((attributes & FILE_ATTRIBUTE_READONLY) != 0 &&
        !SetFileAttributesW(wide, attributes & ~(DWORD)FILE_ATTRIBUTE_READONLY)) {
        DWORD error;

        error = GetLastError();
        free(wide);
        ovc_win32_set_errno(error);
        return -1;
    }
    free(wide);
    return 0;
}

static int ovc_file_native_sync(ovc_file file)
{
    if (FlushFileBuffers(file)) {
        return 0;
    }
    ovc_win32_set_errno(GetLastError());
    return -1;
}

static int ovc_file_native_unlink(const char *path)
{
    wchar_t *wide;
    BOOL removed;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    removed = ovc_win32_delete_file(wide, ovc_win32_transient_deadline());
    if (!removed) {
        DWORD error;

        error = GetLastError();
        ovc_win32_transient_note_failure(
            error,
            wide,
            OVC_WIN32_DELETE_FILE_DENIALS,
            OVC_WIN32_LAST_FAILURE);
        free(wide);
        ovc_win32_set_errno(error);
        return -1;
    }
    free(wide);
    return 0;
}

static int ovc_file_native_rename_replace(const char *source,
                                          const char *destination)
{
    wchar_t *source_wide;
    wchar_t *destination_wide;
    BOOL moved;

    source_wide = ovc_file_utf8_to_wide(source);
    destination_wide = ovc_file_utf8_to_wide(destination);
    if (source_wide == NULL || destination_wide == NULL) {
        free(source_wide);
        free(destination_wide);
        return -1;
    }
    moved = ovc_win32_move_file(source_wide,
                                destination_wide,
                                MOVEFILE_REPLACE_EXISTING |
                                    MOVEFILE_WRITE_THROUGH,
                                ovc_win32_transient_deadline());
    if (!moved) {
        DWORD error;

        error = GetLastError();
        ovc_win32_transient_note_failure(
            error,
            destination_wide,
            OVC_WIN32_MOVE_FILE_DENIALS,
            OVC_WIN32_LAST_FAILURE);
        free(source_wide);
        free(destination_wide);
        ovc_win32_set_errno(error);
        return -1;
    }
    free(source_wide);
    free(destination_wide);
    return 0;
}

static int ovc_file_native_mkdir(const char *path)
{
    wchar_t *wide;
    BOOL created;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    created = ovc_win32_create_directory(
        wide, NULL, ovc_win32_transient_deadline());
    if (!created) {
        DWORD error;

        error = GetLastError();
        ovc_win32_transient_note_failure(
            error,
            wide,
            OVC_WIN32_CREATE_DIRECTORY_DENIALS,
            OVC_WIN32_LAST_FAILURE);
        free(wide);
        ovc_win32_set_errno(error);
        return -1;
    }
    free(wide);
    return 0;
}

static int ovc_file_native_rmdir(const char *path)
{
    wchar_t *wide;
    BOOL removed;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    removed = ovc_win32_remove_directory(wide,
                                         ovc_win32_transient_deadline());
    if (!removed) {
        DWORD error;

        error = GetLastError();
        ovc_win32_transient_note_failure(
            error,
            wide,
            OVC_WIN32_REMOVE_DIRECTORY_DENIALS,
            OVC_WIN32_LAST_FAILURE);
        free(wide);
        ovc_win32_set_errno(error);
        return -1;
    }
    free(wide);
    return 0;
}

static int ovc_file_native_copy_permissions(const char *source,
                                            const char *destination)
{
    wchar_t *source_wide;
    wchar_t *destination_wide;
    DWORD attributes;
    DWORD preserved;

    source_wide = ovc_file_utf8_to_wide(source);
    destination_wide = ovc_file_utf8_to_wide(destination);
    if (source_wide == NULL || destination_wide == NULL) {
        free(source_wide);
        free(destination_wide);
        return -1;
    }
    attributes = GetFileAttributesW(source_wide);
    free(source_wide);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD native_error;

        native_error = GetLastError();
        free(destination_wide);
        ovc_win32_set_errno(native_error);
        return -1;
    }
    preserved = attributes &
                (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                 FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE |
                 FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    if (preserved == 0) {
        preserved = FILE_ATTRIBUTE_NORMAL;
    }
    if (!SetFileAttributesW(destination_wide, preserved)) {
        DWORD native_error;

        native_error = GetLastError();
        free(destination_wide);
        ovc_win32_set_errno(native_error);
        return -1;
    }
    free(destination_wide);
    return 0;
}

static int ovc_file_native_preserve_destination_permissions(
    const char *destination,
    const char *temporary)
{
    wchar_t *destination_wide;
    wchar_t *temporary_wide;
    DWORD attributes;
    DWORD preserved;

    destination_wide = ovc_file_utf8_to_wide(destination);
    temporary_wide = ovc_file_utf8_to_wide(temporary);
    if (destination_wide == NULL || temporary_wide == NULL) {
        free(destination_wide);
        free(temporary_wide);
        return -1;
    }
    attributes = GetFileAttributesW(destination_wide);
    free(destination_wide);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD native_error;

        native_error = GetLastError();
        free(temporary_wide);
        if (native_error == ERROR_FILE_NOT_FOUND ||
            native_error == ERROR_PATH_NOT_FOUND) {
            return 0;
        }
        ovc_win32_set_errno(native_error);
        return -1;
    }
    preserved = attributes &
                (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                 FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE |
                 FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    if (preserved == 0) {
        preserved = FILE_ATTRIBUTE_NORMAL;
    }
    if (!SetFileAttributesW(temporary_wide, preserved)) {
        DWORD native_error;

        native_error = GetLastError();
        free(temporary_wide);
        ovc_win32_set_errno(native_error);
        return -1;
    }
    free(temporary_wide);
    return 0;
}

static char *ovc_file_native_handle_realpath(HANDLE handle);

static char *ovc_file_native_realpath(const char *path)
{
    wchar_t *wide;
    HANDLE handle;
    char *utf8;
    DWORD error;

    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return NULL;
    }
    if (ovc_file_test_win32_attributes_refused(wide, &error)) {
        free(wide);
        ovc_win32_set_errno(error);
        return NULL;
    }
    handle = CreateFileW(wide,
                         FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE |
                             FILE_SHARE_DELETE,
                         NULL,
                         OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS,
                         NULL);
    free(wide);
    if (handle == INVALID_HANDLE_VALUE) {
        ovc_win32_set_errno(GetLastError());
        return NULL;
    }
    utf8 = ovc_file_native_handle_realpath(handle);
    CloseHandle(handle);
    return utf8;
}

/* The final path of an open handle, in the spelling
 * ovc_file_native_realpath returns, or NULL with errno set. */
static char *ovc_file_native_handle_realpath(HANDLE handle)
{
    wchar_t *resolved;
    const wchar_t *without_device_prefix;
    DWORD needed;
    int utf8_count;
    char *utf8;

    needed = GetFinalPathNameByHandleW(handle,
                                       NULL,
                                       0,
                                       FILE_NAME_NORMALIZED |
                                           VOLUME_NAME_DOS);
    if (needed == 0) {
        DWORD error;

        error = GetLastError();
        ovc_win32_set_errno(error);
        return NULL;
    }
    if ((size_t)needed + 1 > SIZE_MAX / sizeof(*resolved)) {
        ovc_errno_set(ENOMEM);
        return NULL;
    }
    resolved = (wchar_t *)malloc(((size_t)needed + 1) * sizeof(*resolved));
    if (resolved == NULL) {
        return NULL;
    }
    if (GetFinalPathNameByHandleW(handle,
                                  resolved,
                                  needed + 1,
                                  FILE_NAME_NORMALIZED |
                                      VOLUME_NAME_DOS) == 0) {
        DWORD error;

        error = GetLastError();
        free(resolved);
        ovc_win32_set_errno(error);
        return NULL;
    }
    without_device_prefix = resolved;
    if (wcsncmp(resolved, L"\\\\?\\", 4) == 0) {
        without_device_prefix += 4;
    }
    utf8_count = WideCharToMultiByte(CP_UTF8,
                                     WC_ERR_INVALID_CHARS,
                                     without_device_prefix,
                                     -1,
                                     NULL,
                                     0,
                                     NULL,
                                     NULL);
    if (utf8_count <= 0) {
        DWORD error;

        error = GetLastError();
        free(resolved);
        ovc_win32_set_errno(error);
        return NULL;
    }
    utf8 = (char *)malloc((size_t)utf8_count);
    if (utf8 == NULL) {
        free(resolved);
        return NULL;
    }
    if (WideCharToMultiByte(CP_UTF8,
                            WC_ERR_INVALID_CHARS,
                            without_device_prefix,
                            -1,
                            utf8,
                            utf8_count,
                            NULL,
                            NULL) <= 0) {
        DWORD error;

        error = GetLastError();
        free(resolved);
        free(utf8);
        ovc_win32_set_errno(error);
        return NULL;
    }
    free(resolved);
    return utf8;
}

static unsigned long ovc_file_process_id(void)
{
    return (unsigned long)_getpid();
}

#else

static int ovc_file_stat_from_posix(const struct stat *native,
                                    ovc_file_stat *out)
{
    int64_t seconds;
    long nanoseconds;

    if (native->st_size < 0) {
        ovc_errno_set(EIO);
        return -1;
    }
#if defined(__APPLE__)
    seconds = (int64_t)native->st_mtimespec.tv_sec;
    nanoseconds = native->st_mtimespec.tv_nsec;
#else
    seconds = (int64_t)native->st_mtim.tv_sec;
    nanoseconds = native->st_mtim.tv_nsec;
#endif
    if (nanoseconds < 0 || nanoseconds >= 1000000000L ||
        seconds > (INT64_MAX - nanoseconds) / INT64_C(1000000000) ||
        seconds < (INT64_MIN + nanoseconds) / INT64_C(1000000000)) {
        ovc_errno_set(EOVERFLOW);
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->size = (uint64_t)native->st_size;
    out->mtime_unix_nanos =
        seconds * INT64_C(1000000000) + (int64_t)nanoseconds;
    out->mtime_unix_ms = out->mtime_unix_nanos / INT64_C(1000000);
    out->is_directory = S_ISDIR(native->st_mode) != 0;
    out->is_regular = S_ISREG(native->st_mode) != 0;
    out->readonly =
        (native->st_mode & (mode_t)(S_IWUSR | S_IWGRP | S_IWOTH)) == 0;
    return 0;
}

static int ovc_file_native_stat_path(const char *path, ovc_file_stat *out)
{
    struct stat native;

    if (fstatat(AT_FDCWD, path, &native, 0) != 0) {
        return -1;
    }
    return ovc_file_stat_from_posix(&native, out);
}

/* Stat the object `path` resolves to, as an open of `path` reaches it.
 * `fstatat` without `AT_SYMLINK_NOFOLLOW` follows a link, so the plain
 * lookup is that answer. */
static int ovc_file_native_stat_path_follow(const char *path,
                                            ovc_file_stat *out)
{
    return ovc_file_native_stat_path(path, out);
}

/* `ovc_file_native_stat_path` follows a symlink, which is right for every
 * caller that needs the real object a path resolves to (read, write, copy,
 * list, ...) -- but wrong for the one that reports what is *at* an address:
 * a dangling link (a real, present object whose target does not exist) has
 * no "real object" for the follow to land on, and reporting that as
 * NotFound makes the link itself invisible. 2.x's own `native::stat` fell
 * back to `lstat` for exactly this case, reporting the link. The top-level
 * `stat` operation opts into this (see the `report_dangling_link` parameter
 * on `ovc_file_stat_result`, its sole caller), and so does
 * `ovc_file_check_destination_precondition`: a dangling link occupies its
 * directory entry as far as `no_overwrite`/`if_match_etag` are concerned,
 * so treating it as absent would let a Fail precondition clobber it and let
 * a MatchEtag precondition compare against a target that was never there.
 * Every other stat-shaped call in this file (read/copy-source/rename-source/
 * list/watch/get_latest_version/list_versions/...) keeps the plain
 * follow-only behavior above, since a dangling link is exactly as absent
 * for those as a link that was never there -- and, for the version-shaped
 * calls, pinning a caller's etag to the link's own size/mtime would
 * describe a version a follow-only read can never reproduce.
 *
 * The fallback only ever runs for `ovc_file_stat_error_means_absent` first
 * failures, for the same reason as the Windows counterpart above: an
 * accessible symlink whose target lookup failed for an unrelated reason
 * (EACCES on a target-path component, EIO, ...) must keep reporting that
 * failure, not the link's own successful metadata. */
static int ovc_file_native_stat_path_or_link(const char *path,
                                             ovc_file_stat *out,
                                             bool allow_record)
{
    struct stat native;
    int first_errno;

    (void)allow_record;
    if (ovc_file_native_stat_path(path, out) == 0) {
        return 0;
    }
    first_errno = errno;
    if (!ovc_file_stat_error_means_absent(first_errno)) {
        errno = first_errno;
        return -1;
    }
    if (fstatat(AT_FDCWD, path, &native, AT_SYMLINK_NOFOLLOW) != 0) {
        errno = first_errno;
        return -1;
    }
    return ovc_file_stat_from_posix(&native, out);
}

static int ovc_file_native_path_is_link(const char *path, bool *out_is_link)
{
    struct stat native;

    if (fstatat(AT_FDCWD, path, &native, AT_SYMLINK_NOFOLLOW) != 0) {
        return -1;
    }
    *out_is_link = S_ISLNK(native.st_mode) != 0;
    return 0;
}

/*
 * Classify `path` without following a final symlink: reports existence,
 * whether it is a symlink, and whether it is a real directory.  A missing
 * path (ENOENT/ENOTDIR) is reported as out_exists = false, not an error.
 * delete_directory uses this to refuse a link at the addressed path without
 * following it.
 */
static int ovc_file_native_lstat_kind(const char *path,
                                      bool *out_exists,
                                      bool *out_is_link,
                                      bool *out_is_dir)
{
    struct stat native;

    *out_exists = false;
    *out_is_link = false;
    *out_is_dir = false;
    if (fstatat(AT_FDCWD, path, &native, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0;
        }
        return -1;
    }
    *out_exists = true;
    *out_is_link = S_ISLNK(native.st_mode) != 0;
    *out_is_dir = S_ISDIR(native.st_mode) != 0;
    return 0;
}

static int ovc_file_native_fstat(ovc_file file, ovc_file_stat *out)
{
    struct stat native;

    if (fstat(file, &native) != 0) {
        return -1;
    }
    return ovc_file_stat_from_posix(&native, out);
}

static ovc_file ovc_file_native_open_read(const char *path)
{
    int flags;

    flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
    return open(path, flags);
}

static ovc_file ovc_file_native_create_new(const char *path)
{
    int flags;

    flags = O_RDWR | O_CREAT | O_EXCL;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    return open(path, flags, (mode_t)0666);
}

static int ovc_file_native_close(ovc_file file)
{
    /* POSIX leaves the descriptor state unspecified after close(2) returns
     * EINTR; retrying can close an unrelated descriptor that reused the
     * number. */
    return close(file);
}

/* Exclusive advisory lock without waiting: 0 when this descriptor holds it,
 * -1 with errno EWOULDBLOCK when another does.  flock, not fcntl: a flock is
 * owned by the open file description, so a probe from another thread of this
 * process is excluded like one from another process, and closing the probe
 * releases only the probe's own lock. */
static int ovc_file_native_lock_exclusive_nonblocking(ovc_file file)
{
    int result;

    do {
        result = flock(file, LOCK_EX | LOCK_NB);
    } while (result != 0 && errno == EINTR);
    return result;
}

/* Open a staging-temp probe descriptor without following a final link
 * (ELOOP for a symlink) and without blocking (a fifo with no writer would
 * otherwise hold the open).  `access` is one of the OVC_FILE_PROBE_* modes:
 * read-write is asked first because an NFS flock emulation refuses an
 * exclusive lock on a descriptor not open for writing, and a copied mode
 * that denies one side falls back to the other; flock works on any. */
static ovc_file ovc_file_native_open_probe(const char *path, int access)
{
    int flags;

    flags = O_NOFOLLOW;
    switch (access) {
    case OVC_FILE_PROBE_READ:
        flags |= O_RDONLY;
        break;
    case OVC_FILE_PROBE_WRITE:
        flags |= O_WRONLY;
        break;
    default:
        flags |= O_RDWR;
        break;
    }
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
    return open(path, flags);
}

/* Classify a staging-temp candidate without following a final link: whether
 * it exists and whether it is a regular file.  A missing path reports
 * out_exists = false, not an error. */
static int ovc_file_native_probe_kind(const char *path,
                                      bool *out_exists,
                                      bool *out_is_regular)
{
    struct stat native;

    *out_exists = false;
    *out_is_regular = false;
    if (fstatat(AT_FDCWD, path, &native, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0;
        }
        return -1;
    }
    *out_exists = true;
    *out_is_regular = S_ISREG(native.st_mode) != 0;
    return 0;
}

/* unlink needs only directory permissions here; nothing to clear. */
static int ovc_file_native_clear_readonly(const char *path)
{
    (void)path;
    return 0;
}

static int ovc_file_native_sync(ovc_file file)
{
    int result;

    do {
        result = fsync(file);
    } while (result != 0 && errno == EINTR);
    return result;
}

static int ovc_file_native_unlink(const char *path)
{
    return unlinkat(AT_FDCWD, path, 0);
}

static int ovc_file_native_rename_replace(const char *source,
                                          const char *destination)
{
    return renameat(AT_FDCWD, source, AT_FDCWD, destination);
}

static int ovc_file_native_mkdir(const char *path)
{
    return mkdirat(AT_FDCWD, path, (mode_t)0777);
}

static int ovc_file_native_rmdir(const char *path)
{
    return unlinkat(AT_FDCWD, path, AT_REMOVEDIR);
}

static int ovc_file_native_copy_permissions(const char *source,
                                            const char *destination)
{
    struct stat source_info;

    if (fstatat(AT_FDCWD, source, &source_info, 0) != 0) {
        return -1;
    }
    return fchmodat(AT_FDCWD,
                    destination,
                    source_info.st_mode & (mode_t)07777,
                    0);
}

static int ovc_file_native_preserve_destination_permissions(
    const char *destination,
    const char *temporary)
{
    struct stat destination_info;

    if (fstatat(AT_FDCWD, destination, &destination_info, 0) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0;
        }
        return -1;
    }
    return fchmodat(AT_FDCWD,
                    temporary,
                    destination_info.st_mode & (mode_t)07777,
                    0);
}

static char *ovc_file_native_realpath(const char *path)
{
    return realpath(path, NULL);
}

static unsigned long ovc_file_process_id(void)
{
    return (unsigned long)getpid();
}

#endif

static int ovc_file_native_sync_parent(const char *path)
{
#if defined(_WIN32)
    (void)path;
    /* The rename with MOVEFILE_WRITE_THROUGH is the Win32 commit barrier. */
    return 0;
#else
    char *parent;
    char *separator;
    int descriptor;
    int result;

    parent = ovc_file_string_duplicate(path);
    separator = strrchr(parent, '/');
    if (separator == NULL) {
        free(parent);
        ovc_errno_set(EINVAL);
        return -1;
    }
    if (separator == parent) {
        separator[1] = '\0';
    } else {
        *separator = '\0';
    }
    descriptor = open(parent, O_RDONLY
#ifdef O_CLOEXEC
                                      | O_CLOEXEC
#endif
#ifdef O_DIRECTORY
                                      | O_DIRECTORY
#endif
    );
    free(parent);
    if (descriptor < 0) {
        return -1;
    }
    result = ovc_file_native_sync(descriptor);
    {
        int saved_error;

        saved_error = errno;
        (void)ovc_file_native_close(descriptor);
        errno = saved_error;
    }
    return result;
#endif
}

/* ------------------------------------------------------------------------- */
/* file: URL parsing, native normalization, and configured-root containment. */

static int ovc_file_ascii_equal_nocase(const char *left,
                                       const char *right,
                                       size_t length)
{
    size_t index;

    for (index = 0; index < length; ++index) {
        unsigned char a;
        unsigned char b;

        a = (unsigned char)left[index];
        b = (unsigned char)right[index];
        if (a >= 'A' && a <= 'Z') {
            a = (unsigned char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (unsigned char)(b - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

static int ovc_file_hex_value(char value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

/* The number of dots in a dot segment as the WHATWG URL parser reads it: 1
 * for `.`, 2 for `..`, either dot possibly spelled `%2e` (any case), and 0
 * for any other segment. */
static size_t ovc_file_dot_segment_dots(const char *segment, size_t length)
{
    size_t at;
    size_t dots;

    at = 0;
    dots = 0;
    while (at < length) {
        if (segment[at] == '.') {
            at += 1;
        } else if (length - at >= 3 && segment[at] == '%' &&
                   segment[at + 1] == '2' &&
                   (segment[at + 2] == 'e' || segment[at + 2] == 'E')) {
            at += 3;
        } else {
            return 0;
        }
        dots += 1;
    }
    return dots <= 2 ? dots : 0;
}

/* True when a segment spells a Windows drive letter (`C:` or `C|`). The URL
 * parser never removes one with a later `..`. */
static bool ovc_file_is_drive_segment(const char *segment, size_t length)
{
    return length == 2 &&
           ((segment[0] >= 'A' && segment[0] <= 'Z') ||
            (segment[0] >= 'a' && segment[0] <= 'z')) &&
           (segment[1] == ':' || segment[1] == '|');
}

/* A path separator in a special-scheme URL: `/`, and `\` as the WHATWG
 * parser reads it on every platform. */
static bool ovc_file_is_url_separator(char character)
{
    return character == '/' || character == '\\';
}

/* True when `url` names the file scheme root: an address the Rust host's
 * WHATWG parser reads as host-less with the path `/`.  This scanner applies
 * the parts of that parser a file address can exercise here: an absent,
 * empty or `localhost` authority; `/` and `\` as separators; `.` and `..`
 * segments, either dot possibly spelled `%2e`; `..` removing the segment
 * before it, never climbing above `/` and never removing a drive-letter
 * segment; and empty segments, dropped while the path is empty and kept as
 * segments after that.  So `file:`, `file://`, `file:///`, `file:///..`,
 * `file:///a/b/../..`, `file:\` and `file://localhost` all name it, and
 * `file:///a/../b` and `file:///a//..` do not.  A query or a fragment does
 * not either: every file address carrying one is refused by
 * ovc_file_url_to_path, and the synthetic root follows that rule.  The parser's input preprocessing
 * (stripping control characters and spaces, removing tabs and newlines,
 * percent-decoding the host) is not applied. */
static bool ovc_file_is_scheme_root(const char *url)
{
    size_t length;
    size_t at;
    size_t depth;

    if (url == NULL) {
        return false;
    }
    length = strlen(url);
    if (length < 5 || !ovc_file_ascii_equal_nocase(url, "file:", 5) ||
        strpbrk(url, "?#") != NULL) {
        return false;
    }
    at = 5;
    if (length - at >= 2 && ovc_file_is_url_separator(url[at]) &&
        ovc_file_is_url_separator(url[at + 1])) {
        size_t authority_at;
        size_t authority_length;

        authority_at = at + 2;
        at = authority_at;
        while (at < length && !ovc_file_is_url_separator(url[at])) {
            ++at;
        }
        authority_length = at - authority_at;
        if (authority_length != 0 &&
            !(authority_length == 9 &&
              ovc_file_ascii_equal_nocase(url + authority_at,
                                          "localhost",
                                          9))) {
            return false;
        }
    }
    /* The number of segments still on the path.  An empty segment counts
     * once the path holds one, so a later `..` removes it; while the path is
     * empty the parser drops it, which is what absorbs the separators that
     * start the path. */
    depth = 0;
    for (;;) {
        size_t segment_at;
        size_t segment_length;
        size_t dots;

        segment_at = at;
        while (at < length && !ovc_file_is_url_separator(url[at])) {
            ++at;
        }
        segment_length = at - segment_at;
        if (segment_length == 0) {
            if (depth != 0) {
                ++depth;
            }
        } else if (ovc_file_is_drive_segment(url + segment_at,
                                             segment_length)) {
            return false;
        } else {
            dots = ovc_file_dot_segment_dots(url + segment_at,
                                             segment_length);
            if (dots == 0) {
                ++depth;
            } else if (dots == 2 && depth != 0) {
                --depth;
            }
        }
        if (at >= length) {
            break;
        }
        ++at;
    }
    return depth == 0;
}

static char *ovc_file_normalize_native_path(const char *input)
{
    size_t length;
    size_t read_at;
    size_t write_at;
    size_t prefix_length;
    char *out;

    if (input == NULL || !ovc_path_is_absolute(input)) {
        ovc_errno_set(EINVAL);
        return NULL;
    }
    length = strlen(input);
    out = (char *)malloc(length + 2);
    if (out == NULL) {
        return NULL;
    }
    read_at = 0;
    write_at = 0;
    prefix_length = 0;

#if defined(_WIN32)
    if (length >= 3 && input[1] == ':' &&
        ovc_path_is_separator(input[2])) {
        out[write_at++] = input[0];
        out[write_at++] = ':';
        out[write_at++] = OVC_PATH_SEPARATOR;
        read_at = 3;
        prefix_length = write_at;
    } else {
        free(out);
        ovc_errno_set(EINVAL);
        return NULL;
    }
#else
    out[write_at++] = '/';
    read_at = 1;
    prefix_length = write_at;
#endif

    while (read_at < length) {
        size_t segment_start;
        size_t segment_length;

        while (read_at < length && ovc_path_is_separator(input[read_at])) {
            ++read_at;
        }
        segment_start = read_at;
        while (read_at < length && !ovc_path_is_separator(input[read_at])) {
            ++read_at;
        }
        segment_length = read_at - segment_start;
        if (segment_length == 0) {
            continue;
        }
        if (segment_length == 1 && input[segment_start] == '.') {
            continue;
        }
        if (segment_length == 2 && input[segment_start] == '.' &&
            input[segment_start + 1] == '.') {
            free(out);
            ovc_errno_set(EINVAL);
            return NULL;
        }
        if (write_at > prefix_length &&
            !ovc_path_is_separator(out[write_at - 1])) {
            out[write_at++] = OVC_PATH_SEPARATOR;
        }
        memcpy(out + write_at, input + segment_start, segment_length);
        write_at += segment_length;
    }
    if (write_at > prefix_length &&
        ovc_path_is_separator(out[write_at - 1])) {
        --write_at;
    }
    out[write_at] = '\0';
    return out;
}

static char *ovc_file_url_to_path(const char *url,
                                  OvStoragePlugin_Error **out_error)
{
    size_t length;
    size_t path_at;
    size_t index;
    char *decoded;
    size_t decoded_length;
    char *normalized;

    *out_error = NULL;
    if (url == NULL) {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                    "file URL is null");
        return NULL;
    }
    length = strlen(url);
    if (length < 5 || !ovc_file_ascii_equal_nocase(url, "file:", 5)) {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                    "address is not a file: URL");
        return NULL;
    }
    /* Every spelling of the scheme root (`file:`, `file:/`, `file:///`, ...)
     * is one address, as it is to the Rust host's parser: the native `/` on
     * POSIX, and on Windows no native path at all.  The code and message are
     * the Rust host's for that refusal. */
    if (ovc_file_is_scheme_root(url)) {
#if defined(_WIN32)
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                    "URL is not a valid file path");
        return NULL;
#else
        return ovc_file_string_duplicate("/");
#endif
    }
    path_at = 5;
    if (length - path_at >= 2 && url[path_at] == '/' &&
        url[path_at + 1] == '/') {
        size_t authority_at;
        size_t authority_length;

        authority_at = path_at + 2;
        path_at = authority_at;
        while (path_at < length && url[path_at] != '/') {
            ++path_at;
        }
        authority_length = path_at - authority_at;
        if (authority_length != 0 &&
            !(authority_length == 9 &&
              ovc_file_ascii_equal_nocase(url + authority_at,
                                          "localhost",
                                          9))) {
            *out_error = ovc_file_error(
                OvStoragePlugin_ErrorCode_InvalidArgument,
                "file:// URL authority must be empty or localhost");
            return NULL;
        }
    }
    if (path_at >= length || url[path_at] != '/') {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                    "file URL path must be absolute");
        return NULL;
    }
    decoded = (char *)ovc_file_allocate(length - path_at + 1);
    decoded_length = 0;
    for (index = path_at; index < length; ++index) {
        unsigned char byte;

        if (url[index] == '?' || url[index] == '#') {
            free(decoded);
            *out_error = ovc_file_error(
                OvStoragePlugin_ErrorCode_InvalidArgument,
                "file URLs with query strings or fragments are unsupported");
            return NULL;
        }
        if (url[index] == '%') {
            int high;
            int low;

            if (length - index < 3 ||
                (high = ovc_file_hex_value(url[index + 1])) < 0 ||
                (low = ovc_file_hex_value(url[index + 2])) < 0) {
                free(decoded);
                *out_error = ovc_file_error(
                    OvStoragePlugin_ErrorCode_InvalidArgument,
                    "file URL contains an invalid percent escape");
                return NULL;
            }
            byte = (unsigned char)((high << 4) | low);
            index += 2;
        } else {
            byte = (unsigned char)url[index];
        }
        if (byte == 0) {
            free(decoded);
            *out_error = ovc_file_error(
                OvStoragePlugin_ErrorCode_InvalidArgument,
                "file URL contains an encoded NUL byte");
            return NULL;
        }
#if defined(_WIN32)
        if (byte == '/') {
            byte = '\\';
        }
#endif
        decoded[decoded_length++] = (char)byte;
    }
    decoded[decoded_length] = '\0';
#if defined(_WIN32)
    if (decoded_length >= 3 && decoded[0] == '\\' && decoded[2] == ':') {
        memmove(decoded, decoded + 1, decoded_length);
    }
    /* A Windows file URL names a native path only through a drive
     * designator: `file:///` and `file:///dir/` name none.  The code and
     * message are the Rust host's for the same refusal. */
    if (!(((decoded[0] >= 'A' && decoded[0] <= 'Z') ||
           (decoded[0] >= 'a' && decoded[0] <= 'z')) &&
          decoded[1] == ':')) {
        free(decoded);
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                    "URL is not a valid file path");
        return NULL;
    }
#endif
    normalized = ovc_file_normalize_native_path(decoded);
    if (normalized == NULL) {
        int saved_error;

        saved_error = errno;
        free(decoded);
        *out_error = ovc_file_native_error(saved_error,
                                           "normalize file URL",
                                           url);
        return NULL;
    }
    free(decoded);
    return normalized;
}

static bool ovc_file_url_safe_byte(unsigned char byte)
{
    return (byte >= 'a' && byte <= 'z') ||
           (byte >= 'A' && byte <= 'Z') ||
           (byte >= '0' && byte <= '9') || byte == '-' || byte == '_' ||
           byte == '.' || byte == '~' || byte == '/' || byte == ':';
}

static char *ovc_file_path_to_url(const char *path, bool directory)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t length;
    size_t index;
    size_t encoded_length;
    size_t cursor;
    char *url;

    length = strlen(path);
    encoded_length = 7;
#if defined(_WIN32)
    encoded_length += 1;
#endif
    for (index = 0; index < length; ++index) {
        unsigned char byte;

        byte = (unsigned char)path[index];
#if defined(_WIN32)
        if (byte == '\\') {
            byte = '/';
        }
#endif
        encoded_length += ovc_file_url_safe_byte(byte) ? 1 : 3;
    }
    if (directory && (length == 0 ||
                      !ovc_path_is_separator(path[length - 1]))) {
        ++encoded_length;
    }
    if (encoded_length == SIZE_MAX) {
        abort();
    }
    url = (char *)ovc_file_allocate(encoded_length + 1);
    memcpy(url, "file://", 7);
    cursor = 7;
#if defined(_WIN32)
    url[cursor++] = '/';
#endif
    for (index = 0; index < length; ++index) {
        unsigned char byte;

        byte = (unsigned char)path[index];
#if defined(_WIN32)
        if (byte == '\\') {
            byte = '/';
        }
#endif
        if (ovc_file_url_safe_byte(byte)) {
            url[cursor++] = (char)byte;
        } else {
            url[cursor++] = '%';
            url[cursor++] = hex[byte >> 4];
            url[cursor++] = hex[byte & 0x0f];
        }
    }
    if (directory && (cursor == 0 || url[cursor - 1] != '/')) {
        url[cursor++] = '/';
    }
    url[cursor] = '\0';
    return url;
}

static char *ovc_file_root_url_from_config(
    const char *raw,
    char **out_path,
    OvStoragePlugin_Error **out_error)
{
    char *path;
    char *url;

    *out_path = NULL;
    *out_error = NULL;
    if (raw == NULL || raw[0] == '\0') {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                    "file connection needs a non-empty root");
        return NULL;
    }
    if (strlen(raw) >= 5 && ovc_file_ascii_equal_nocase(raw, "file:", 5)) {
        path = ovc_file_url_to_path(raw, out_error);
        if (path == NULL) {
            return NULL;
        }
        url = ovc_file_path_to_url(path, true);
    } else {
        path = ovc_file_normalize_native_path(raw);
        if (path == NULL) {
            int saved_error;

            saved_error = errno;
            *out_error = ovc_file_native_error(saved_error,
                                               "normalize file root",
                                               raw);
            return NULL;
        }
        url = ovc_file_path_to_url(path, true);
    }
    *out_path = path;
    return url;
}

/* The trailing separator is not part of the root's identity.  A caller
 * addressing the connection root itself writes it without one, so comparing
 * against the spelled root refused the very node the connection publishes --
 * the routing failure this address model exists to remove.  Compare the root
 * without its trailing separator, then require a component boundary so a
 * sibling whose name merely starts with the root's is still outside it. */
static size_t ovc_file_root_node_length(const char *root)
{
    size_t root_length;

    root_length = strlen(root);
    if (root_length != 0 && ovc_path_is_separator(root[root_length - 1])) {
        root_length -= 1;
    }
    return root_length;
}

static bool ovc_file_path_has_prefix(const char *path, const char *root,
                                     bool case_insensitive)
{
    size_t root_length;

    root_length = ovc_file_root_node_length(root);
    if (strlen(path) < root_length) {
        return false;
    }
    if (case_insensitive
            ? !ovc_file_ascii_equal_nocase(path, root, root_length)
            : strncmp(path, root, root_length) != 0) {
        return false;
    }
    /* The filesystem root contains everything; there is no boundary byte. */
    if (root_length == 0) {
        return true;
    }
    return path[root_length] == '\0' ||
           ovc_path_is_separator(path[root_length]);
}

static bool ovc_file_canonical_path_has_prefix(const char *path,
                                               const char *root)
{
    size_t root_length;

    /* Keep this comparison exact even on Win32.  Per-directory
     * case-sensitive namespaces can contain distinct Root/root siblings;
     * accepting a case-folded canonical prefix would widen the root jail.
     * On a conventional case-insensitive volume this may conservatively deny
     * an alternate-cased spelling, while never granting an out-of-root path. */
    root_length = ovc_file_root_node_length(root);
    if (strncmp(path, root, root_length) != 0) {
        return false;
    }
    if (root_length == 0) {
        return true;
    }
    return path[root_length] == '\0' ||
           ovc_path_is_separator(path[root_length]);
}

static bool ovc_file_all_decimal(const char *value,
                                 size_t begin,
                                 size_t end)
{
    size_t index;

    if (begin == end) {
        return false;
    }
    for (index = begin; index < end; ++index) {
        if (value[index] < '0' || value[index] > '9') {
            return false;
        }
    }
    return true;
}

/* The staging-name shape: a leading '.', a ".tmp" suffix, exactly three
 * trailing all-decimal dot-groups, and a non-empty segment before them.
 * exact_suffix selects a case-sensitive suffix compare. */
static bool ovc_file_staging_temp_name_matches(const char *name,
                                               size_t length,
                                               bool exact_suffix)
{
    size_t end;
    unsigned int numeric_segments;

    if (length < 10 || name[0] != '.') {
        return false;
    }
    if (exact_suffix) {
        if (memcmp(name + length - 4, ".tmp", 4) != 0) {
            return false;
        }
    } else if (!ovc_file_ascii_equal_nocase(name + length - 4, ".tmp", 4)) {
        return false;
    }
    end = length - 4;
    for (numeric_segments = 0; numeric_segments < 3;
         ++numeric_segments) {
        size_t begin;

        begin = end;
        while (begin > 0 && name[begin - 1] != '.') {
            --begin;
        }
        if (begin == 0 ||
            !ovc_file_all_decimal(name, begin, end)) {
            return false;
        }
        end = begin - 1;
    }
    return end > 1;
}

/* Enumeration and address matcher: hides and refuses to address.  Win32
 * folds the suffix case because its filesystems do; hiding a name the
 * generator never wrote costs nothing. */
static bool ovc_file_is_atomic_temp_name_n(const char *name, size_t length)
{
#if defined(_WIN32)
    return ovc_file_staging_temp_name_matches(name, length, false);
#else
    return ovc_file_staging_temp_name_matches(name, length, true);
#endif
}

/* The one shape a directory removal may unlink: exact-case ".tmp" on every
 * platform, since neither host's generator writes anything else.  This is the
 * rule the Rust host's removal applies, so the two hosts agree on every name
 * over one on-disk format, and a name either host serves as an object
 * survives the other's removal. */
static bool ovc_file_is_clearable_staging_temp_name(const char *name)
{
    size_t length;

    length = strlen(name);
    /* Both generators write a UTF-8 object name as the leading segment, and
     * the Rust host's matchers see a non-UTF-8 name as no temp at all and
     * serve it as an object; the suffix and digit groups are ASCII, so
     * validating the whole name validates exactly the leading segment. */
    return ovc_file_staging_temp_name_matches(name, length, true) &&
           ovc_utf8_is_valid(name, length);
}

static bool ovc_file_path_is_internal(const char *path)
{
    size_t length;
    size_t at;

    length = strlen(path);
    at = 0;
    while (at < length) {
        size_t begin;
        size_t component_length;

        while (at < length && ovc_path_is_separator(path[at])) {
            ++at;
        }
        begin = at;
        while (at < length && !ovc_path_is_separator(path[at])) {
            ++at;
        }
        component_length = at - begin;
        if (ovc_file_is_atomic_temp_name_n(path + begin,
                                           component_length)) {
            return true;
        }
    }
    return false;
}

static char *ovc_file_parent_path(const char *path)
{
    char *copy;
    size_t length;

    copy = ovc_file_string_duplicate(path);
    length = strlen(copy);
    while (length > 0 && !ovc_path_is_separator(copy[length - 1])) {
        --length;
    }
    while (length > 1 && ovc_path_is_separator(copy[length - 1])) {
        --length;
    }
#if defined(_WIN32)
    if (length == 2 && copy[1] == ':') {
        copy[length++] = OVC_PATH_SEPARATOR;
    }
#endif
    copy[length] = '\0';
    return copy;
}

/* Walks `path` up toward `canonical_root`, resolving each candidate with
 * `ovc_file_native_realpath` until one exists, then checks the resolved
 * ancestor stays within the configured root.  `ENAMETOOLONG` joins
 * `ENOENT`/`ENOTDIR` as a "keep walking up" signal: on Windows,
 * `ovc_file_native_realpath`'s `CreateFileW` call rejects a candidate
 * containing `*` or `?` with `ERROR_INVALID_NAME`, which `ovc_win32_set_errno`
 * maps to `ENAMETOOLONG` (shared with the over-long-name case); a
 * syntactically invalid candidate cannot exist at any point in the tree, so
 * it is absent in the same sense `ENOENT` is, and the walk must continue
 * toward an existing in-root ancestor rather than failing the whole address
 * resolution outright. On Windows, an enumerable non-reparse entry that
 * refuses an attribute open is checked through its parent. */
static int ovc_file_validate_canonical_scope(
    const char *path,
    const char *canonical_root,
    OvStoragePlugin_Error **out_error)
{
    char *candidate;
    char *canonical;

    candidate = ovc_file_string_duplicate(path);
    canonical = NULL;
    for (;;) {
        int resolve_error;

        canonical = ovc_file_native_realpath(candidate);
        if (canonical != NULL) {
            break;
        }
        resolve_error = errno;
#if defined(_WIN32)
        if (resolve_error == EACCES) {
            wchar_t *wide = ovc_file_utf8_to_wide(candidate);
            if (wide != NULL) {
                WIN32_FIND_DATAW record;
                int found = ovc_file_win32_find_exact_record(wide, &record);

                /* A paging file or delete-pending entry can refuse every
                 * open. Its parent's canonical path decides containment if
                 * the exact record identifies a non-reparse entry. */
                if (found == 0 && (record.dwFileAttributes &
                                   FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                    resolve_error = ENOENT;
                } else if (found != 0 && (errno == ENOENT || errno == ENOTDIR)) {
                    int record_error = errno;
                    bool is_link;

                    /* The last delete handle may have closed. Confirm absence
                     * by name: enumeration alone can hide a reparse point. */
                    if (ovc_file_native_path_is_link(candidate, &is_link) != 0 &&
                        (errno == ENOENT || errno == ENOTDIR)) {
                        resolve_error = record_error;
                    }
                }
                free(wide);
            }
        }
#endif
        if (resolve_error != ENOENT && resolve_error != ENOTDIR
#ifdef ENAMETOOLONG
            && resolve_error != ENAMETOOLONG
#endif
            ) {
            free(candidate);
            *out_error = ovc_file_native_error(resolve_error,
                                               "resolve file path",
                                               path);
            return -1;
        }
        {
            char *parent;

            parent = ovc_file_parent_path(candidate);
            if (strcmp(parent, candidate) == 0 || parent[0] == '\0') {
                free(parent);
                free(candidate);
                *out_error = ovc_file_error(
                    OvStoragePlugin_ErrorCode_PermissionDenied,
                    "file address has no existing in-root ancestor");
                return -1;
            }
            free(candidate);
            candidate = parent;
        }
    }
    free(candidate);
    if (!ovc_file_canonical_path_has_prefix(canonical,
                                            canonical_root)) {
        free(canonical);
        *out_error = ovc_file_error(
            OvStoragePlugin_ErrorCode_PermissionDenied,
            "file address resolves outside the configured root");
        return -1;
    }
    free(canonical);
    return 0;
}

/* A normalized path under the canonical root stays under it if no path
 * component is a symlink. Check both facts without consulting mount metadata:
 * the kernel rejects a cache-only walk if a component needs revalidation
 * (for example on a network filesystem), an automount, or a cache fill.
 * Never repeat the lookup with realpath on this thread. */
static bool ovc_file_cached_canonical_scope(const char *path,
                                            const char *canonical_root)
{
#if defined(__linux__) && defined(SYS_openat2)
    /* Linux openat2 UAPI; keep building with libc/kernel headers that have
     * the syscall number but do not ship <linux/openat2.h>. */
    const uint64_t how[] = {
        O_PATH | O_CLOEXEC, /* flags */
        0,                 /* mode */
        0x20 | 0x04        /* RESOLVE_CACHED | RESOLVE_NO_SYMLINKS */
    };
    long fd;

    if (!ovc_file_canonical_path_has_prefix(path, canonical_root)) {
        return false;
    }
    fd = syscall(SYS_openat2, AT_FDCWD, path, how, sizeof(how));
    if (fd >= 0) {
        (void)close((int)fd);
        return true;
    }
#else
    (void)path;
    (void)canonical_root;
#endif
    return false;
}

/* The canonical roots of the `confine_to_root` connections whose root
 * encloses an address: the jails its resolved path must stay inside. */
typedef struct ovc_file_jails {
    char **canonical_roots;
    size_t len;
} ovc_file_jails;

static void ovc_file_jails_destroy(ovc_file_jails *jails)
{
    size_t index;

    for (index = 0; index < jails->len; ++index) {
        free(jails->canonical_roots[index]);
    }
    free(jails->canonical_roots);
    memset(jails, 0, sizeof(*jails));
}

/* Collect the jails that enclose `path` (the address as written) or
 * `resolved_path` (the same address under the selected root's own spelling).
 * Every enclosing jail applies, a wider root's included when a narrower root
 * serves the address, as in the Rust backend. The caller holds the Layer
 * lock. */
static void ovc_file_jails_collect(const ovc_file_layer *layer,
                                   const char *path,
                                   const char *resolved_path,
                                   ovc_file_jails *jails)
{
    size_t index;

    memset(jails, 0, sizeof(*jails));
    for (index = 0; index < layer->connection_count; ++index) {
        const ovc_file_connection *connection = &layer->connections[index];

        if (!connection->confine_to_root || connection->scheme_root) {
            continue;
        }
        if (!ovc_file_path_has_prefix(path, connection->root_path,
                                      connection->case_insensitive) &&
            !ovc_file_path_has_prefix(resolved_path, connection->root_path,
                                      connection->case_insensitive)) {
            continue;
        }
        if (jails->canonical_roots == NULL) {
            jails->canonical_roots = (char **)ovc_file_callocate(
                layer->connection_count, sizeof(*jails->canonical_roots));
        }
        jails->canonical_roots[jails->len++] =
            ovc_file_string_duplicate(connection->canonical_root);
    }
}

/* Of two jails, the one that lies inside the other and so stands for both;
 * either may be NULL, for no jail. False when neither encloses the other:
 * no path is inside both. Which one is inside is read from the canonical
 * roots themselves, since two unrelated roots can be of any two lengths. */
static bool ovc_file_narrower_jail(const char *left, const char *right,
                                   const char **out_narrower)
{
    *out_narrower = NULL;
    if (left == NULL || right == NULL) {
        *out_narrower = left != NULL ? left : right;
        return true;
    }
    if (ovc_file_canonical_path_has_prefix(left, right)) {
        *out_narrower = left;
        return true;
    }
    if (ovc_file_canonical_path_has_prefix(right, left)) {
        *out_narrower = right;
        return true;
    }
    return false;
}

/* The canonical root of the innermost of `jails`, the one that stands for
 * all of them, or NULL when there is none. The jails are collected by how a
 * path is spelled, and two roots that fold case can enclose one spelling
 * while they are different directories: false when two of the jails enclose
 * neither one another, since no path is inside both. Jails that each
 * compare with the innermost so far are all ancestors of it, so the one
 * comparison per jail covers every pair. The caller frees the result. */
static bool ovc_file_jails_innermost(const ovc_file_jails *jails,
                                     char **out_innermost)
{
    const char *innermost = NULL;
    size_t index;

    *out_innermost = NULL;
    for (index = 0; index < jails->len; ++index) {
        const char *canonical_root = jails->canonical_roots[index];
        const char *narrower;

        if (canonical_root == NULL || canonical_root[0] == '\0') {
            continue;
        }
        if (!ovc_file_narrower_jail(innermost, canonical_root, &narrower)) {
            return false;
        }
        innermost = narrower;
    }
    if (innermost != NULL) {
        *out_innermost = ovc_file_string_duplicate(innermost);
    }
    return true;
}

/* The innermost jail that encloses the native `path` or `resolved_path`
 * (the two spellings ovc_file_jails_collect takes), as
 * ovc_file_jails_innermost answers it. */
static bool ovc_file_innermost_jail(ovc_file_layer *layer, const char *path,
                                    const char *resolved_path,
                                    char **out_innermost)
{
    ovc_file_jails jails;
    bool related;

    ovc_file_layer_lock(layer);
    ovc_file_jails_collect(layer, path, resolved_path, &jails);
    (void)ovc_file_layer_unlock(layer);
    related = ovc_file_jails_innermost(&jails, out_innermost);
    ovc_file_jails_destroy(&jails);
    return related;
}

#if defined(OVC_FILE_BACKEND_TEST_MAIN)
/* One-shot: the next join of an entry onto the spelling a watch wrote
 * fails, as it does when memory runs out. */
static bool g_ovc_file_watch_test_fail_written_join;
#endif

/* The entry `name` of a watched directory as the watch's address wrote the
 * directory (`written`). Where `path` spells the directory that way the
 * entry's own path, `child_path`, stands for both spellings and is the
 * answer. Otherwise the answer is joined into `*out_joined`, which the
 * caller frees. NULL, with errno, when that join failed: the written
 * spelling of the entry is then unknown, and a scan that went on under
 * `child_path` alone would miss a jail that only the written spelling
 * meets. */
static const char *ovc_file_watch_written_child(const char *written,
                                                const char *path,
                                                const char *name,
                                                const char *child_path,
                                                char **out_joined)
{
    *out_joined = NULL;
    if (strcmp(written, path) == 0) {
        return child_path;
    }
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
    if (g_ovc_file_watch_test_fail_written_join) {
        g_ovc_file_watch_test_fail_written_join = false;
        ovc_errno_set(ENOMEM);
        return NULL;
    }
#endif
    *out_joined = ovc_path_join(written, name);
    return *out_joined;
}

/* Strip a directory's trailing separators, for the path a watch group is
 * keyed by. */
static void ovc_file_watch_trim_separators(char *path)
{
    size_t length = strlen(path);

    while (length > 1 && ovc_path_is_separator(path[length - 1])) {
#if defined(_WIN32)
        if (length == 3 && path[1] == ':') {
            break;
        }
#endif
        path[--length] = '\0';
    }
}

/* A non-NULL needs_io asks for a cache-only answer without a lock wait.
 * An inconclusive probe leaves canonical validation and its error reporting
 * to the worker running the async slot. A path no `confine_to_root` root
 * encloses needs no validation, so its probe is always conclusive.
 *
 * A non-NULL out_jail receives the innermost jail the returned path was held
 * to, or NULL when none encloses it: the jail of the connections this call
 * read, which a second reading of them could no longer name. The caller
 * frees it. */
static char *ovc_file_resolve_path_impl(
    ovc_file_layer *layer,
    const char *address,
    ovc_file_connection *out_connection,
    OvStoragePlugin_Error **out_error,
    bool *needs_io,
    char **out_jail)
{
    char *path;
    size_t index;
    size_t best;
    size_t best_length;
    size_t scheme_root;
    ovc_file_jails jails;
    bool uncontained;

    if (out_jail != NULL) {
        *out_jail = NULL;
    }
    path = ovc_file_url_to_path(address, out_error);
    if (path == NULL) {
        return NULL;
    }
    if (ovc_file_path_is_internal(path)) {
        free(path);
        *out_error = ovc_file_error(
            OvStoragePlugin_ErrorCode_PermissionDenied,
            "file URL addresses backend-internal storage");
        return NULL;
    }
    best = SIZE_MAX;
    best_length = 0;
    scheme_root = SIZE_MAX;
    memset(&jails, 0, sizeof(jails));
    if (!ovc_file_layer_lock_for_lookup(layer, needs_io)) {
        free(path);
        return NULL;
    }
    uncontained = layer->synthetic_scheme_root &&
                  layer->connection_count == 0;
    for (index = 0; index < layer->connection_count; ++index) {
        size_t root_length;

        if (layer->connections[index].scheme_root) {
            if (scheme_root == SIZE_MAX) {
                scheme_root = index;
            }
            continue;
        }
        root_length = strlen(layer->connections[index].root_path);
        /* The longest root serves the path. Of two roots of one length (two
         * spellings a case fold makes equal), a `confine_to_root` root is
         * preferred, as in the Rust backend: the path is then spelled that
         * root's way before its jail checks it. */
        if ((root_length > best_length ||
             (best != SIZE_MAX && root_length == best_length &&
              layer->connections[index].confine_to_root &&
              !layer->connections[best].confine_to_root)) &&
            ovc_file_path_has_prefix(path,
                                     layer->connections[index].root_path,
                                     layer->connections[index].case_insensitive)) {
            best = index;
            best_length = root_length;
        }
    }
    if (best != SIZE_MAX) {
        char *resolved_path;
        const char *root_path;

        /* Keep matched components anchored to the configured directory, even
         * when a case-sensitive parent also contains a recased sibling. */
        root_path = layer->connections[best].root_path;
        /* The suffix may start with a separator; ovc_path_join treats it as
         * relative to root_path rather than replacing that prefix. */
        resolved_path = ovc_path_join(root_path,
                                      path + ovc_file_root_node_length(root_path));
        if (resolved_path != NULL) {
            ovc_file_jails_collect(layer, path, resolved_path, &jails);
        }
        free(path);
        path = resolved_path;
        if (out_connection != NULL) {
            size_t first;

            (void)ovc_file_connection_clone_native(
                &layer->connections[best], out_connection);
            /* Two connections can publish one root URL. Whichever of them
             * serves the path, the root is the first one's, as in the Rust
             * backend, which names a root's connection by its URL. */
            for (first = 0; first < best; ++first) {
                const ovc_file_connection *earlier = &layer->connections[first];

                if (!earlier->scheme_root && earlier->root_url != NULL &&
                    layer->connections[best].root_url != NULL &&
                    strcmp(earlier->root_url,
                           layer->connections[best].root_url) == 0) {
                    free(out_connection->id);
                    out_connection->id = ovc_file_string_duplicate(earlier->id);
                    break;
                }
            }
        }
    } else if (scheme_root != SIZE_MAX) {
        /* A `file:///` connection names no native directory: it owns every
         * path no narrower connection claims, with no root to contain it. */
        uncontained = true;
        if (out_connection != NULL) {
            (void)ovc_file_connection_clone_native(
                &layer->connections[scheme_root], out_connection);
        }
    }
    (void)ovc_file_layer_unlock(layer);
    /* With no connection, or through a `file:///` connection, the Layer
     * serves the whole filesystem: there is no root to contain the path, so
     * the normalized path is the answer.  `out_connection` names the
     * `file:///` connection when one matched and stays empty otherwise. */
    if (uncontained) {
        return path;
    }
    if (best == SIZE_MAX) {
        free(path);
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_NoRoute,
                                    "no configured file root matches address");
        return NULL;
    }
    if (path == NULL) {
        if (out_connection != NULL) {
            ovc_file_connection_destroy(out_connection);
        }
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                                    "could not resolve file path");
        return NULL;
    }
    for (index = 0; index < jails.len && path != NULL; ++index) {
        const char *canonical_root = jails.canonical_roots[index];

        if (needs_io != NULL) {
            if (ovc_file_cached_canonical_scope(path, canonical_root)) {
                continue;
            }
            *needs_io = true;
        } else if (ovc_file_validate_canonical_scope(path, canonical_root,
                                                     out_error) == 0) {
            continue;
        }
        free(path);
        path = NULL;
        if (out_connection != NULL) {
            ovc_file_connection_destroy(out_connection);
        }
    }
    /* Every jail was just held to the path, so each encloses where it
     * leads and they nest; a set that does not is refused as a path outside
     * one of them is. */
    if (path != NULL && out_jail != NULL &&
        !ovc_file_jails_innermost(&jails, out_jail)) {
        free(path);
        path = NULL;
        if (out_connection != NULL) {
            ovc_file_connection_destroy(out_connection);
        }
        *out_error = ovc_file_error(
            OvStoragePlugin_ErrorCode_PermissionDenied,
            "file address resolves outside the configured root");
    }
    ovc_file_jails_destroy(&jails);
    return path;
}

static char *ovc_file_resolve_path(
    ovc_file_layer *layer,
    const char *address,
    ovc_file_connection *out_connection,
    OvStoragePlugin_Error **out_error)
{
    return ovc_file_resolve_path_impl(layer, address, out_connection,
                                      out_error, NULL, NULL);
}

static char *ovc_file_resolve_path_and_root_flag(
    ovc_file_layer *layer,
    const char *address,
    bool *out_is_connection_root,
    OvStoragePlugin_Error **out_error)
{
    ovc_file_connection connection;
    char *path;

    memset(&connection, 0, sizeof(connection));
    path = ovc_file_resolve_path(layer,
                                 address,
                                 &connection,
                                 out_error);
    if (path == NULL) {
        return NULL;
    }
    /* An unscoped resolution matched no connection, so no root is involved. */
    *out_is_connection_root =
        connection.root_path != NULL &&
        ovc_file_root_node_length(path) ==
            ovc_file_root_node_length(connection.root_path);
    ovc_file_connection_destroy(&connection);
    return path;
}

static int ovc_file_make_parent_directories(
    const char *path,
    OvStoragePlugin_Error **out_error)
{
    char *parent;
    size_t length;
    size_t index;

    parent = ovc_file_parent_path(path);
    length = strlen(parent);
#if defined(_WIN32)
    index = length >= 3 && parent[1] == ':' ? 3 : 0;
#else
    index = 1;
#endif
    for (; index <= length; ++index) {
        char saved;
        ovc_file_stat info;

#if defined(_WIN32)
        memset(&info, 0, sizeof(info));
#endif
        if (index != length && !ovc_path_is_separator(parent[index])) {
            continue;
        }
        saved = parent[index];
        parent[index] = '\0';
        if (parent[0] != '\0' && ovc_file_native_mkdir(parent) != 0 &&
            errno != EEXIST) {
            int native_error;

            native_error = errno;
            parent[index] = saved;
            free(parent);
            *out_error = ovc_file_native_error(native_error,
                                               "create directory",
                                               path);
            return -1;
        }
        if (parent[0] != '\0' &&
            ovc_file_native_stat_path(parent, &info) != 0) {
            int native_error;

            native_error = errno;
            parent[index] = saved;
            free(parent);
            *out_error = ovc_file_native_error(native_error,
                                               "stat directory",
                                               path);
            return -1;
        }
        if (parent[0] != '\0' && !info.is_directory) {
            parent[index] = saved;
            free(parent);
            *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Conflict,
                                        "write parent is not a directory");
            return -1;
        }
        parent[index] = saved;
    }
    free(parent);
    return 0;
}

static int ovc_file_make_directories(const char *path,
                                     OvStoragePlugin_Error **out_error)
{
    size_t length;
    size_t index;
    char *copy;

    copy = ovc_file_string_duplicate(path);
    length = strlen(copy);
#if defined(_WIN32)
    index = length >= 3 && copy[1] == ':' ? 3 : 0;
#else
    index = 1;
#endif
    for (; index <= length; ++index) {
        char saved;
        ovc_file_stat info;

#if defined(_WIN32)
        memset(&info, 0, sizeof(info));
#endif
        if (index != length && !ovc_path_is_separator(copy[index])) {
            continue;
        }
        saved = copy[index];
        copy[index] = '\0';
        if (copy[0] != '\0' && ovc_file_native_mkdir(copy) != 0 &&
            errno != EEXIST) {
            int native_error;

            native_error = errno;
            copy[index] = saved;
            free(copy);
            *out_error = ovc_file_native_error(native_error,
                                               "create directory",
                                               path);
            return -1;
        }
        if (copy[0] != '\0' &&
            ovc_file_native_stat_path(copy, &info) != 0) {
            int native_error;

            native_error = errno;
            copy[index] = saved;
            free(copy);
            *out_error = ovc_file_native_error(native_error,
                                               "stat directory",
                                               path);
            return -1;
        }
        if (copy[0] != '\0' && !info.is_directory) {
            copy[index] = saved;
            free(copy);
            *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Conflict,
                                        "directory path contains a file");
            return -1;
        }
        copy[index] = saved;
    }
    free(copy);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Object metadata and atomic byte I/O. */

static char *ovc_file_etag(const ovc_file_stat *info)
{
    char buffer[128];
    int length;
    char *etag;

    length = snprintf(buffer,
                      sizeof(buffer),
                      "size:%llu,mtime:%lld",
                      (unsigned long long)info->size,
                      (long long)info->mtime_unix_nanos);
    if (length < 0 || (size_t)length >= sizeof(buffer)) {
        abort();
    }
    etag = (char *)ovc_file_allocate((size_t)length + 1);
    memcpy(etag, buffer, (size_t)length + 1);
    return etag;
}

#if defined(_WIN32)
#define OVC_FILE_HOST_IS_WINDOWS true
#else
#define OVC_FILE_HOST_IS_WINDOWS false
#endif

static bool ovc_file_stat_denies_writes(const ovc_file_stat *native)
{
    return ovc_file_readonly_denies_writes(native->is_directory,
                                           native->readonly,
                                           OVC_FILE_HOST_IS_WINDOWS);
}

/* Effective permissions from the entry's read-only bit (file_readonly_rule.h),
 * as the Rust reference does (mod.rs effective_permissions_from_metadata). */
static uint32_t ovc_file_effective_permissions(const ovc_file_stat *native)
{
    return ovc_file_effective_permissions_for(native->is_directory,
                                              native->readonly,
                                              OVC_FILE_HOST_IS_WINDOWS);
}

static OvStoragePlugin_Error *ovc_file_object_info_fill(
    OvStoragePlugin_ObjectInfo *out,
    const char *address,
    uint32_t fields,
    const ovc_file_stat *native)
{
    char *etag;

    memset(out, 0, sizeof(*out));
    out->address = ovc_file_owned_string(address);
    out->kind = native->is_directory
                    ? OvStoragePlugin_ObjectKindV1_Directory
                    : OvStoragePlugin_ObjectKindV1_File;
    etag = ovc_file_etag(native);
    out->etag.present = true;
    out->etag.value = ovc_file_owned_string(etag);
    out->etag_strength = OvStoragePlugin_EtagStrengthV1_Weak;
    free(etag);
    if (!native->is_directory) {
        out->size.present = true;
        out->size.value = native->size;
    }
    out->mtime_unix_ms.present = true;
    out->mtime_unix_ms.value = native->mtime_unix_ms;
    out->checksums.ptr = (OvStoragePlugin_ChecksumEntry *)
        ovc_file_abi_allocate(sizeof(*out->checksums.ptr));
    out->checksums.len = 0;
    out->effective_permissions.present = true;
    out->effective_permissions.value.bits =
        ovc_file_effective_permissions(native);
    if (fields & OvStoragePlugin_InfoFields_USER_METADATA_BITS) {
        /* This backend stores no user metadata, so the map is present and
         * empty: nothing on disk is consulted. */
        out->user_metadata.present = true;
        out->user_metadata.value.ptr = (OvStoragePlugin_KeyValuePair *)
            ovc_file_abi_allocate(sizeof(*out->user_metadata.value.ptr));
        out->user_metadata.value.len = 0;
    }
    return NULL;
}

/* A directory that exists only in the address space an unscoped Layer
 * publishes: the `file:///` root and the drive roots it lists.  It has no
 * native metadata, so every field but the address and kind is absent, as in
 * the Rust host. */
static void ovc_file_synthetic_directory_info(OvStoragePlugin_ObjectInfo *out,
                                              const char *address)
{
    memset(out, 0, sizeof(*out));
    out->address = ovc_file_owned_string(address);
    out->kind = OvStoragePlugin_ObjectKindV1_Directory;
    out->etag_strength = OvStoragePlugin_EtagStrengthV1_Unspecified;
    out->checksums.ptr = (OvStoragePlugin_ChecksumEntry *)
        ovc_file_abi_allocate(sizeof(*out->checksums.ptr));
    out->checksums.len = 0;
}

static void ovc_file_backend_item_info_take(
    OvStoragePlugin_BackendItemInfo *out,
    OvStoragePlugin_ObjectInfo *source)
{
    memset(out, 0, sizeof(*out));
    out->kind = source->kind;
    out->etag = source->etag;
    out->etag_strength = source->etag_strength;
    out->version = source->version;
    out->size = source->size;
    out->mtime_unix_ms = source->mtime_unix_ms;
    out->checksums = source->checksums;
    out->effective_permissions = source->effective_permissions;
    out->system_metadata = source->system_metadata;
    out->user_metadata = source->user_metadata;
    out->modified_by = source->modified_by;
    out->versioned_address = source->versioned_address;
    ovc_file_str_clear(&source->address);
    memset(source, 0, sizeof(*source));
}

static bool ovc_file_stat_identity_equal(const ovc_file_stat *left,
                                         const ovc_file_stat *right)
{
    return left->size == right->size &&
           left->mtime_unix_nanos == right->mtime_unix_nanos &&
           left->is_directory == right->is_directory &&
           left->is_regular == right->is_regular;
}

static bool ovc_file_cancelled(const ovc_file_task *task)
{
    return task != NULL && task->has_cancel && task->cancel.state != NULL &&
           task->cancel.is_canceled != NULL &&
           task->cancel.is_canceled(task->cancel.state);
}

static char *ovc_file_temp_sibling(const char *path, unsigned int attempt)
{
    char *parent;
    char name[160];
    uint64_t stamp;
    int length;
    char *result;

    parent = ovc_file_parent_path(path);
    stamp = ovc_monotonic_ns();
    /* A valid destination may consume the filesystem's entire NAME_MAX.  Keep
     * the staging basename fixed-size instead of appending to the destination
     * basename; timestamp + pid + retry index still make it process-unique. */
    length = snprintf(name,
                      sizeof(name),
                      ".ovstorage-stage.%llu.%lu.%u.tmp",
                      (unsigned long long)stamp,
                      ovc_file_process_id(),
                      attempt);
    if (length < 0 || (size_t)length >= sizeof(name)) {
        free(parent);
        ovc_errno_set(ENAMETOOLONG);
        return NULL;
    }
    result = ovc_path_join(parent, name);
    free(parent);
    return result;
}

/* True when the lock attempt failed because another handle holds the lock. */
static bool ovc_file_lock_is_held(int error)
{
    return error == EWOULDBLOCK || error == EAGAIN;
}

/* True when the errno says the lock cannot answer on this filesystem rather
 * than that this attempt failed: no advisory locks at all, as some FUSE and
 * network mounts report, or EBADF from an NFS flock emulation that wants a
 * descriptor open for writing.  The writer's descriptor is always open for
 * writing, so for it this means staging unlocked; for a probe it means the
 * entry cannot be classified and the removal refuses. */
static bool ovc_file_lock_unsupported(int error)
{
    if (error == ENOLCK || error == EBADF) {
        return true;
    }
#ifdef EOPNOTSUPP
    if (error == EOPNOTSUPP) {
        return true;
    }
#endif
#ifdef ENOTSUP
    if (error == ENOTSUP) {
        return true;
    }
#endif
#ifdef ENOSYS
    if (error == ENOSYS) {
        return true;
    }
#endif
    return false;
}

/* Create the staging temp and take the exclusive advisory lock that marks the
 * write live to a delete_directory probing the name.  A removal that took the
 * lock first is clearing the name as an orphan, so a held lock, or a name
 * already gone once the lock is held, means this attempt lost the name and the
 * loop takes a fresh one.  A filesystem without advisory locks stages
 * unlocked; the removal side refuses what it cannot classify. */
static char *ovc_file_create_temp(
    const char *path,
    ovc_file *out_file,
    OvStoragePlugin_Error **out_error)
{
    unsigned int attempt;
    int last_error;

    last_error = EEXIST;
    for (attempt = 0; attempt < OVC_FILE_TEMP_ATTEMPTS; ++attempt) {
        char *candidate;
        ovc_file file;
        ovc_file_stat present;

        candidate = ovc_file_temp_sibling(path, attempt);
        if (candidate == NULL) {
            last_error = errno;
            break;
        }
        file = ovc_file_native_create_new(candidate);
        if (file == OVC_INVALID_FILE) {
            last_error = errno;
            free(candidate);
            if (last_error != EEXIST) {
                break;
            }
            continue;
        }
        if (ovc_file_native_lock_exclusive_nonblocking(file) != 0) {
            last_error = errno;
            if (ovc_file_lock_is_held(last_error)) {
                (void)ovc_file_native_close(file);
                free(candidate);
                last_error = EEXIST;
                continue;
            }
            if (!ovc_file_lock_unsupported(last_error)) {
                (void)ovc_file_native_close(file);
                (void)ovc_file_native_unlink(candidate);
                free(candidate);
                break;
            }
        } else if (ovc_file_native_stat_path(candidate, &present) != 0) {
            last_error = errno;
            (void)ovc_file_native_close(file);
            free(candidate);
            if (last_error == ENOENT) {
                last_error = EEXIST;
                continue;
            }
            break;
        }
        *out_file = file;
        return candidate;
    }
    *out_error = ovc_file_native_error(last_error,
                                       "create atomic-write temp file",
                                       path);
    return NULL;
}

static int ovc_file_write_all(
    ovc_file file,
    const uint8_t *bytes,
    size_t length,
    const ovc_file_task *task,
    OvStoragePlugin_Error **out_error)
{
    size_t written;

    written = 0;
    while (written < length) {
        ovc_ssize_t result;
        size_t chunk_length;

        if (ovc_file_cancelled(task)) {
            *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                                        "file write was cancelled");
            return -1;
        }
        chunk_length = length - written;
        if (chunk_length > OVC_FILE_IO_CHUNK_SIZE) {
            chunk_length = OVC_FILE_IO_CHUNK_SIZE;
        }
        result = ovc_pwrite(file,
                            bytes + written,
                            chunk_length,
                            (uint64_t)written);
        if (result < 0) {
            int native_error;

            native_error = errno;
            *out_error = ovc_file_native_error(native_error,
                                               "write temp file",
                                               "");
            return -1;
        }
        if (result == 0) {
            *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Transient,
                                        "file write made no progress");
            return -1;
        }
        written += (size_t)result;
    }
    return 0;
}

static int ovc_file_check_destination_precondition(
    const char *path,
    OvStoragePlugin_IfDestExistsTag if_dest,
    const char *expected_etag,
    OvStoragePlugin_Error **out_error)
{
    ovc_file_stat info;

    if (if_dest == OvStoragePlugin_IfDestExistsTag_Overwrite) {
        return 0;
    }
    /* A dangling symlink at the destination is a real, present directory
     * entry: `no_overwrite` must refuse to replace it, and `if_match_etag`
     * must compare against its own link metadata, not the target it fails
     * to resolve to. `ovc_file_native_stat_path_or_link` reports that entry
     * instead of answering NotFound for it, unlike the plain follow-only
     * stat every other caller in this file uses. */
    if (ovc_file_native_stat_path_or_link(path, &info, false) != 0) {
        int native_error;

        native_error = errno;
        if (native_error == ENOENT || native_error == ENOTDIR) {
            if (if_dest == OvStoragePlugin_IfDestExistsTag_Fail) {
                return 0;
            }
            *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_NotFound,
                                        "conditional-write destination does not exist");
            return -1;
        }
        *out_error = ovc_file_native_error(native_error,
                                           "stat write destination",
                                           path);
        return -1;
    }
    if (if_dest == OvStoragePlugin_IfDestExistsTag_Fail) {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_AlreadyExists,
                                    "write destination already exists");
        return -1;
    }
    if (if_dest == OvStoragePlugin_IfDestExistsTag_MatchEtag) {
        char *actual;
        bool matches;

        actual = ovc_file_etag(&info);
        matches = expected_etag != NULL &&
                  strcmp(actual, expected_etag) == 0;
        if (!matches) {
            *out_error = ovc_file_error(
                OvStoragePlugin_ErrorCode_PreconditionFailed,
                "write destination etag does not match");
            ovc_file_error_set_identity(*out_error, actual, strlen(actual));
            free(actual);
            return -1;
        }
        free(actual);
        return 0;
    }
    *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                "write has an unknown if_dest tag");
    return -1;
}

/* `report_dangling_link` selects between the two stat-shaped operations
 * that share this function: the top-level `stat` operation passes true,
 * wanting the "answer for the dangling link itself" behavior of
 * `ovc_file_native_stat_path_or_link`; `get_latest_version` and
 * `list_versions` pass false, keeping the plain follow-only behavior, since
 * a dangling link's own metadata is not a version of an object and would
 * pin a caller's etag to a size/mtime that a later follow-only read can
 * never match. */
static OvStoragePlugin_Error *ovc_file_stat_result(
    ovc_file_layer *layer,
    const char *address,
    uint32_t fields,
    bool report_dangling_link,
    OvStoragePlugin_ObjectInfo **out)
{
    char *path;
    ovc_file_stat native;
    OvStoragePlugin_Error *error;
    OvStoragePlugin_ObjectInfo *result;
    bool is_connection_root;
    int stat_result;

    error = NULL;
    path = ovc_file_resolve_path_and_root_flag(layer,
                                               address,
                                               &is_connection_root,
                                               &error);
    if (path == NULL) {
        return error;
    }
    stat_result = report_dangling_link
        ? ovc_file_native_stat_path_or_link(path, &native, true)
        : ovc_file_native_stat_path(path, &native);
    if (stat_result != 0) {
        int native_error;

        native_error = errno;
        error = ovc_file_native_error(native_error, "stat file", path);
        free(path);
        return error;
    }
    result = (OvStoragePlugin_ObjectInfo *)
        ovc_file_abi_callocate(1, sizeof(*result));
    error = ovc_file_object_info_fill(result,
                                      address,
                                      fields,
                                      &native);
    if (error != NULL) {
        ovc_abi_free(result);
        free(path);
        return error;
    }
    free(path);
    *out = result;
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_read_result(
    ovc_file_task *task,
    OvStoragePlugin_ReadResult **out)
{
    char *path;
    ovc_file_stat before;
    ovc_file_stat after;
    ovc_file file;
    uint64_t start;
    uint64_t end;
    uint64_t read_length_u64;
    size_t read_length;
    size_t read_at;
    uint8_t *bytes;
    OvStoragePlugin_ReadResult *result;
    OvStoragePlugin_Error *error;

    error = NULL;
    path = ovc_file_resolve_path(task->layer,
                                 task->address,
                                 NULL,
                                 &error);
    if (path == NULL) {
        return error;
    }
    if (ovc_file_native_stat_path(path, &before) != 0) {
        int native_error;

        native_error = errno;
        error = ovc_file_native_error(native_error, "stat file for read", path);
        free(path);
        return error;
    }
    if (before.is_directory) {
        /* A directory is a type mismatch, not a missing object: answer the
         * same InvalidArgument + guidance the Rust reference gives
         * (mod.rs reject_directory_target), ahead of the if_match and range
         * branches so every arm agrees. */
        free(path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                              "read target is a directory; use list()");
    }
    if (!before.is_regular) {
        free(path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_Unsupported,
                              "cannot read a filesystem special file");
    }
    if (!task->payload.read.has_range) {
        char *canonical;

        /* A whole-object read returns a LocalDelegate (canonical path +
         * object info) instead of materializing the bytes, matching the
         * Rust reference (mod.rs read): the broker's raw-read path streams the
         * returned delegate itself.
         * The buffered Bytes path below serves only ranged reads.  The
         * delegate is built exactly as ovc_file_materialize_result builds
         * one, including the special-file guard above. */
        if (task->payload.read.if_match != NULL) {
            char *actual;
            bool matches;

            actual = ovc_file_etag(&before);
            matches = strcmp(actual, task->payload.read.if_match) == 0;
            if (!matches) {
                error = ovc_file_error(
                    OvStoragePlugin_ErrorCode_PreconditionFailed,
                    "read etag does not match");
                ovc_file_error_set_identity(error, actual, strlen(actual));
                free(actual);
                free(path);
                return error;
            }
            free(actual);
        }
        canonical = ovc_file_native_realpath(path);
        if (canonical == NULL) {
            error = ovc_file_native_error(errno,
                                          "resolve file for read",
                                          path);
            free(path);
            return error;
        }
        result = (OvStoragePlugin_ReadResult *)
            ovc_file_abi_callocate(1, sizeof(*result));
        result->tag = OvStoragePlugin_ReadResultTag_LocalDelegate;
        result->local_delegate.path = ovc_file_owned_string(canonical);
        free(canonical);
        error = ovc_file_object_info_fill(&result->local_delegate.info,
                                          task->address,
                                          OvStoragePlugin_InfoFields_ALL_BITS,
                                          &before);
        if (error != NULL) {
            ovc_file_str_clear(&result->local_delegate.path);
            ovc_abi_free(result);
            free(path);
            return error;
        }
        free(path);
        *out = result;
        return NULL;
    }
    file = ovc_file_native_open_read(path);
    if (file == OVC_INVALID_FILE) {
        int native_error;

        native_error = errno;
        error = ovc_file_native_error(native_error, "open file for read", path);
        free(path);
        return error;
    }
    if (ovc_file_native_fstat(file, &before) != 0) {
        int native_error;

        native_error = errno;
        (void)ovc_file_native_close(file);
        error = ovc_file_native_error(native_error, "fstat file for read", path);
        free(path);
        return error;
    }
    if (!before.is_regular) {
        (void)ovc_file_native_close(file);
        free(path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_Unsupported,
                              "cannot read a filesystem special file");
    }
    if (task->payload.read.if_match != NULL) {
        char *actual;
        bool matches;

        actual = ovc_file_etag(&before);
        matches = strcmp(actual, task->payload.read.if_match) == 0;
        if (!matches) {
            error = ovc_file_error(OvStoragePlugin_ErrorCode_PreconditionFailed,
                                   "read etag does not match");
            ovc_file_error_set_identity(error, actual, strlen(actual));
            free(actual);
            (void)ovc_file_native_close(file);
            free(path);
            return error;
        }
        free(actual);
    }
    start = 0;
    end = before.size == 0 ? 0 : before.size - 1;
    if (task->payload.read.has_range) {
        start = task->payload.read.range_start;
        if (task->payload.read.has_range_end &&
            task->payload.read.range_end < start) {
            (void)ovc_file_native_close(file);
            free(path);
            return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                  "byte range end precedes start");
        }
        if (before.size == 0 || start >= before.size) {
            (void)ovc_file_native_close(file);
            free(path);
            return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                  "byte range is outside the object");
        }
        if (task->payload.read.has_range_end &&
            task->payload.read.range_end < end) {
            end = task->payload.read.range_end;
        }
    }
    read_length_u64 = before.size == 0 ? 0 : end - start + 1;
    if (read_length_u64 > SIZE_MAX) {
        (void)ovc_file_native_close(file);
        free(path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "file is too large to return as bytes");
    }
    read_length = (size_t)read_length_u64;
    /* This buffer is returned across the ABI, so it must come from the ABI
     * allocator; the mint stays fallible because a large range is the
     * likeliest allocation to fail. */
    bytes = (uint8_t *)ovc_abi_alloc(read_length == 0 ? 1 : read_length);
    if (bytes == NULL) {
        (void)ovc_file_native_close(file);
        free(path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "not enough memory to return file bytes");
    }
    if (read_length == 0) {
        bytes[0] = 0;
    }
    read_at = 0;
    while (read_at < read_length) {
        ovc_ssize_t count;
        size_t chunk_length;

        if (ovc_file_cancelled(task)) {
            ovc_abi_free(bytes);
            (void)ovc_file_native_close(file);
            free(path);
            return ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                                  "file read was cancelled");
        }
        chunk_length = read_length - read_at;
        if (chunk_length > OVC_FILE_IO_CHUNK_SIZE) {
            chunk_length = OVC_FILE_IO_CHUNK_SIZE;
        }
        count = ovc_pread(file,
                          bytes + read_at,
                          chunk_length,
                          start + (uint64_t)read_at);
        if (count < 0) {
            int native_error;

            native_error = errno;
            ovc_abi_free(bytes);
            (void)ovc_file_native_close(file);
            error = ovc_file_native_error(native_error, "read file", path);
            free(path);
            return error;
        }
        if (count == 0) {
            ovc_abi_free(bytes);
            (void)ovc_file_native_close(file);
            free(path);
            return ovc_file_error(OvStoragePlugin_ErrorCode_ObjectModified,
                                  "file became shorter during read");
        }
        read_at += (size_t)count;
    }
    if (ovc_file_native_fstat(file, &after) != 0) {
        int native_error;

        native_error = errno;
        ovc_abi_free(bytes);
        (void)ovc_file_native_close(file);
        error = ovc_file_native_error(native_error,
                                      "fstat file after read",
                                      path);
        free(path);
        return error;
    }
    (void)ovc_file_native_close(file);
    if (!ovc_file_stat_identity_equal(&before, &after)) {
        ovc_abi_free(bytes);
        free(path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_ObjectModified,
                              "file changed during read");
    }
    result = (OvStoragePlugin_ReadResult *)
        ovc_file_abi_callocate(1, sizeof(*result));
    result->tag = OvStoragePlugin_ReadResultTag_Bytes;
    result->bytes.bytes.ptr = bytes;
    result->bytes.bytes.len = read_length;
    error = ovc_file_object_info_fill(&result->bytes.info,
                                      task->address,
                                      OvStoragePlugin_InfoFields_ALL_BITS,
                                      &before);
    if (error != NULL) {
        ovc_file_bytes_clear(&result->bytes.bytes, false);
        ovc_abi_free(result);
        free(path);
        return error;
    }
    free(path);
    *out = result;
    return NULL;
}

/* Create `path`'s parent directories and its staging temp sibling, outside
 * the layer mutex. Returns true with `*out_temporary` and `*out_file` set;
 * otherwise false with `*error` set, or, when a step met a transient hold
 * and the operation's hold deadline lasts, false with `*error` NULL and the
 * task marked to run again (ovc_file_resume_after_hold). The steps run in a
 * scope with a deadline of 0, so they make single attempts and report a hold
 * instead of sleeping on the worker. */
static bool ovc_file_stage_temp(ovc_file_task *task,
                                const char *path,
                                ovc_file *out_file,
                                char **out_temporary,
                                OvStoragePlugin_Error **error)
{
    bool held;

    *out_temporary = NULL;
    ovc_transient_retry_begin(0);
    if (ovc_file_make_parent_directories(path, error) == 0) {
        *out_temporary = ovc_file_create_temp(path, out_file, error);
    }
    held = ovc_transient_retry_end() != 0;
    if (*out_temporary != NULL) {
        return true;
    }
    (void)ovc_file_resume_after_hold(task, held, error);
    return false;
}

static OvStoragePlugin_Error *ovc_file_write_result(
    ovc_file_task *task,
    OvStoragePlugin_WriteResult **out)
{
    char *path;
    char *temporary;
    ovc_file file;
    ovc_file_stat native;
    OvStoragePlugin_WriteResult *result;
    OvStoragePlugin_Error *error;
    bool renamed;

    error = NULL;
    path = ovc_file_resolve_path(task->layer,
                                 task->address,
                                 NULL,
                                 &error);
    if (path == NULL) {
        return error;
    }
    /* The refusal follows address resolution and precedes every filesystem
     * step: no parent directory is created and no temp sibling is staged. */
    if (task->payload.write.refuse_user_metadata) {
        free(path);
        return ovc_file_error(
            OvStoragePlugin_ErrorCode_Unsupported,
            "file write: backend stores no user metadata; drop user_metadata "
            "or target a backend that supports it");
    }
    renamed = false;
    if (task->staged_temporary != NULL) {
        /* An earlier attempt staged the bytes and met a hold at publish. */
        temporary = task->staged_temporary;
        file = task->staged_file;
        native = task->staged_stat;
        task->staged_temporary = NULL;
        task->staged_file = OVC_INVALID_FILE;
        goto publish;
    }
    if (!ovc_file_stage_temp(task, path, &file, &temporary, &error)) {
        free(path);
        return error;
    }
    if (ovc_file_write_all(file,
                           task->payload.write.bytes,
                           task->payload.write.len,
                           task,
                           &error) != 0 ||
        ovc_file_native_sync(file) != 0) {
        if (error == NULL) {
            int native_error;

            native_error = errno;
            error = ovc_file_native_error(native_error,
                                          "sync temp file",
                                          temporary);
        }
        (void)ovc_file_native_close(file);
        (void)ovc_file_native_unlink(temporary);
        free(temporary);
        free(path);
        return error;
    }
    if (ovc_file_native_fstat(file, &native) != 0) {
        int native_error;

        native_error = errno;
        (void)ovc_file_native_close(file);
        (void)ovc_file_native_unlink(temporary);
        error = ovc_file_native_error(native_error,
                                      "fstat staged file",
                                      temporary);
        free(temporary);
        free(path);
        return error;
    }
    /* The handle stays open, and so keeps its staging lock, until the rename
     * publishes the bytes; a delete_directory probing the temp meanwhile reads
     * that lock as a live write.  The fsync above already settled durability,
     * so the eventual close result carries nothing and is discarded. */
    if (ovc_file_cancelled(task)) {
        (void)ovc_file_native_unlink(temporary);
        (void)ovc_file_native_close(file);
        free(temporary);
        free(path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                              "file write was cancelled");
    }
publish:
    ovc_file_layer_lock(task->layer);
    if (ovc_file_check_destination_precondition(
            path,
            task->payload.write.if_dest,
            task->payload.write.match_etag,
            &error) == 0) {
        if (ovc_file_native_preserve_destination_permissions(path,
                                                             temporary) != 0) {
            int native_error;

            native_error = errno;
            error = ovc_file_native_error(
                native_error,
                "preserve destination permissions",
                path);
        } else if (ovc_file_native_rename_replace(temporary, path) == 0) {
            renamed = true;
            /* The handle, and the lock it carries, close once the rename has
             * published; the lock's range never overlaps content, so a reader
             * that already found the object is unaffected. */
            (void)ovc_file_native_close(file);
            file = OVC_INVALID_FILE;
            if (ovc_file_native_sync_parent(path) != 0) {
                int native_error;

                native_error = errno;
                error = ovc_file_error(
                    OvStoragePlugin_ErrorCode_CommitAmbiguous,
                    "file was published but its directory sync failed for `%s`: %s",
                    path,
                    ovc_file_strerror(native_error));
            } else if (ovc_file_native_stat_path(path, &native) != 0) {
                /* Re-stat the published destination (as the staged copy
                 * does for out_info): the temp fstat above predates
                 * preserve-destination-permissions, so it would report an
                 * overwritten read-only file as writable.  The reference's
                 * write_atomic likewise ends with a stat of the destination
                 * path. */
                error = ovc_file_native_error(errno,
                                              "stat published file",
                                              path);
            }
        } else {
            int native_error;

            native_error = errno;
            error = ovc_file_native_error(native_error,
                                          "publish file",
                                          path);
        }
    }
    if (ovc_file_resume_after_hold(task,
                                   ovc_file_layer_unlock(task->layer) &&
                                       !renamed,
                                   &error)) {
        task->staged_temporary = temporary;
        task->staged_file = file;
        task->staged_stat = native;
        free(path);
        return NULL;
    }
    if (!renamed) {
        (void)ovc_file_native_unlink(temporary);
        (void)ovc_file_native_close(file);
        free(temporary);
        free(path);
        return error;
    }
    free(temporary);
    if (error != NULL) {
        free(path);
        return error;
    }
    result = (OvStoragePlugin_WriteResult *)
        ovc_file_abi_callocate(1, sizeof(*result));
    error = ovc_file_object_info_fill(&result->info,
                                      task->address,
                                      OvStoragePlugin_InfoFields_ALL_BITS,
                                      &native);
    if (error != NULL) {
        ovc_abi_free(result);
        free(path);
        return error;
    }
    free(path);
    *out = result;
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Namespace mutations and local-delegate/version helpers. */

static int ovc_file_item_vector_push(ovc_file_item_vector *vector,
                                     OvStoragePlugin_ObjectInfo *item);
static void ovc_file_item_vector_clear(ovc_file_item_vector *vector);
static OvStoragePlugin_Error *ovc_file_list_stream_create(
    const ovc_file_task *task,
    ovc_file_item_vector *items,
    OvStoragePlugin_ListEntryStream **out);

static int ovc_file_check_source_precondition(
    const ovc_file_stat *info,
    const char *expected_etag,
    OvStoragePlugin_ErrorCode mismatch_code,
    OvStoragePlugin_Error **out_error)
{
    char *actual;
    bool matches;

    if (expected_etag == NULL) {
        return 0;
    }
    actual = ovc_file_etag(info);
    matches = strcmp(actual, expected_etag) == 0;
    if (!matches) {
        *out_error = ovc_file_error(
            mismatch_code,
            "etag precondition does not match");
        ovc_file_error_set_identity(*out_error, actual, strlen(actual));
        free(actual);
        return -1;
    }
    free(actual);
    return 0;
}

/* Stage a byte-for-byte copy of `source` next to `destination` and publish
 * it with an atomic rename.  The bulk chunk loop runs UNLOCKED so a large
 * copy cannot stall every other operation on the layer; only the short
 * precondition-recheck -> publish-rename window takes
 * task->layer->mutex — the same shape as ovc_file_write_result.  The Rust
 * reference instead holds per-path source+destination locks across the whole
 * byte copy (mod.rs copy); this file has no per-path locks, so `if_source`
 * validity is preserved differently: the etag precondition is evaluated
 * against the staging pass's own before-fstat, the staged bytes are verified
 * unchanged after reading, and the publish window re-stats the source and
 * requires the same identity (ovc_file_stat_identity_equal) plus a locked
 * destination precondition re-verify before the rename becomes visible.
 *
 * `move_source` serves the cross-device rename fallback: the source is
 * unlinked inside the SAME critical section as the identity re-check and the
 * publish rename.  Retiring it in a separate lock acquisition would leave a
 * gap in which a concurrent write could publish new source content that the
 * unlink then silently destroys. */
static int ovc_file_copy_regular_staged(
    ovc_file_task *task,
    const char *source,
    const char *destination,
    const char *expected_source_etag,
    OvStoragePlugin_IfDestExistsTag if_dest,
    const char *expected_destination_etag,
    bool move_source,
    ovc_file_stat *out_info,
    OvStoragePlugin_Error **out_error)
{
    ovc_file source_file;
    ovc_file destination_file;
    ovc_file_stat before;
    ovc_file_stat after;
    uint8_t *buffer;
    char *temporary;
    uint64_t offset;
    bool published;
    OvStoragePlugin_Error *error;

    source_file = OVC_INVALID_FILE;
    destination_file = OVC_INVALID_FILE;
    buffer = NULL;
    temporary = NULL;
    published = false;
    error = NULL;
    if (task->staged_temporary != NULL) {
        /* An earlier attempt staged the copy and met a hold at publish. */
        temporary = task->staged_temporary;
        destination_file = task->staged_file;
        before = task->staged_stat;
        task->staged_temporary = NULL;
        task->staged_file = OVC_INVALID_FILE;
        goto publish;
    }
    if (ovc_file_cancelled(task)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                               "file copy was cancelled");
        goto done;
    }
    if (expected_source_etag != NULL) {
        ovc_file_stat named;

        /* A set if_source answers before the destination precondition, as
         * in the Rust reference (mod.rs copy): a missing source is NotFound
         * and a stale etag PreconditionFailed whatever the destination
         * holds.  The source is statted by path, as the reference stats it,
         * so one that exists but cannot be opened still leaves the
         * destination precondition to answer next.  The stat follows a
         * link, as the open below does, so both compare the etag of the
         * file the bytes come from.  The opened source's own fstat is
         * compared again below; that is the check the staged bytes rest
         * on. */
        if (ovc_file_native_stat_path_follow(source, &named) != 0) {
            error = ovc_file_native_error(errno,
                                          "stat copy source",
                                          source);
            goto done;
        }
        if (ovc_file_check_source_precondition(
                &named,
                expected_source_etag,
                OvStoragePlugin_ErrorCode_PreconditionFailed,
                &error) != 0) {
            goto done;
        }
    }
    /* Unlocked fast-fail so a doomed request does not stage a large copy;
     * the authoritative check re-runs under the mutex at publish. */
    if (ovc_file_check_destination_precondition(
            destination,
            if_dest,
            expected_destination_etag,
            &error) != 0) {
        goto done;
    }
    source_file = ovc_file_native_open_read(source);
    if (source_file == OVC_INVALID_FILE) {
        error = ovc_file_native_error(errno,
                                      "open copy source",
                                      source);
        goto done;
    }
    if (ovc_file_native_fstat(source_file, &before) != 0) {
        error = ovc_file_native_error(errno,
                                      "stat copy source",
                                      source);
        goto done;
    }
    if (!before.is_regular) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Unsupported,
                               "copy source is not a regular file");
        goto done;
    }
    if (ovc_file_check_source_precondition(&before,
                                           expected_source_etag,
                                           OvStoragePlugin_ErrorCode_PreconditionFailed,
                                           &error) != 0) {
        goto done;
    }
    if (!ovc_file_stage_temp(task,
                             destination,
                             &destination_file,
                             &temporary,
                             &error)) {
        goto done;
    }
    buffer = (uint8_t *)ovc_file_allocate(OVC_FILE_IO_CHUNK_SIZE);
    offset = 0;
    while (offset < before.size) {
        size_t wanted;
        ovc_ssize_t received;
        size_t written;

        if (ovc_file_cancelled(task)) {
            error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                                   "file copy was cancelled");
            goto done;
        }
        wanted = before.size - offset > OVC_FILE_IO_CHUNK_SIZE
                     ? OVC_FILE_IO_CHUNK_SIZE
                     : (size_t)(before.size - offset);
        received = ovc_pread(source_file, buffer, wanted, offset);
        if (received < 0) {
            error = ovc_file_native_error(errno,
                                          "read copy source",
                                          source);
            goto done;
        }
        if (received == 0) {
            error = ovc_file_error(OvStoragePlugin_ErrorCode_ObjectModified,
                                   "copy source became shorter while reading");
            goto done;
        }
        written = 0;
        while (written < (size_t)received) {
            ovc_ssize_t count;

            count = ovc_pwrite(destination_file,
                               buffer + written,
                               (size_t)received - written,
                               offset + (uint64_t)written);
            if (count < 0) {
                error = ovc_file_native_error(errno,
                                              "write staged copy",
                                              temporary);
                goto done;
            }
            if (count == 0) {
                error = ovc_file_error(OvStoragePlugin_ErrorCode_Transient,
                                       "staged copy made no write progress");
                goto done;
            }
            written += (size_t)count;
        }
        offset += (uint64_t)received;
    }
    if (ovc_file_native_fstat(source_file, &after) != 0) {
        error = ovc_file_native_error(errno,
                                      "stat copy source after read",
                                      source);
        goto done;
    }
    if (!ovc_file_stat_identity_equal(&before, &after)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_ObjectModified,
                               "copy source changed while reading");
        goto done;
    }
    /* Permissions are copied by path while the staging handle stays open: the
     * handle keeps its staging lock until the rename publishes the bytes, and
     * Win32 attribute writes are exempt from share-mode checks. */
    if (ovc_file_native_copy_permissions(source, temporary) != 0) {
        error = ovc_file_native_error(errno,
                                      "copy source permissions",
                                      source);
        goto done;
    }
    if (ovc_file_native_sync(destination_file) != 0) {
        error = ovc_file_native_error(errno,
                                      "sync staged copy",
                                      temporary);
        goto done;
    }
    if (ovc_file_native_close(source_file) != 0) {
        source_file = OVC_INVALID_FILE;
        error = ovc_file_native_error(errno,
                                      "close copy source",
                                      source);
        goto done;
    }
    source_file = OVC_INVALID_FILE;

    /* Publish window: only these re-checks and the rename hold the layer
     * mutex. */
publish:
    ovc_file_layer_lock(task->layer);
    {
        ovc_file_stat current;

        if (ovc_file_cancelled(task)) {
            error = ovc_file_error(
                OvStoragePlugin_ErrorCode_Cancelled,
                "file copy was cancelled before publish");
        } else if (ovc_file_native_stat_path(source, &current) != 0) {
            error = ovc_file_native_error(errno,
                                          "re-stat copy source at publish",
                                          source);
        } else if (!ovc_file_stat_identity_equal(&before, &current)) {
            /* The staged bytes do not describe the live source any more;
             * publishing them would also bypass a satisfied-at-staging
             * if_source precondition. */
            error = ovc_file_error(
                OvStoragePlugin_ErrorCode_ObjectModified,
                "copy source changed before publish");
        } else if (ovc_file_check_destination_precondition(
                       destination,
                       if_dest,
                       expected_destination_etag,
                       &error) == 0) {
            if (ovc_file_native_rename_replace(temporary,
                                               destination) != 0) {
                error = ovc_file_native_error(errno,
                                              "publish copied file",
                                              destination);
            } else {
                published = true;
                /* The handle, and the lock it carries, close once the rename
                 * has published; the lock's range never overlaps content, so
                 * a reader that already found the object is unaffected. */
                (void)ovc_file_native_close(destination_file);
                destination_file = OVC_INVALID_FILE;
                if (ovc_file_native_sync_parent(destination) != 0) {
                    error = ovc_file_error(
                        OvStoragePlugin_ErrorCode_CommitAmbiguous,
                        "copied file was published but its directory sync failed for `%s`: %s",
                        destination,
                        ovc_file_strerror(errno));
                } else {
                    if (ovc_file_native_stat_path(destination,
                                                  out_info) != 0) {
                        error = ovc_file_native_error(errno,
                                                      "stat copied file",
                                                      destination);
                    }
                    if (error == NULL && move_source) {
                        /* Still inside the publish critical section: the
                         * identity re-check above proved the source is the
                         * staged content, and the held mutex keeps every
                         * other publish window out until the unlink lands.
                         * Failures here leave both names visible, so they
                         * report CommitAmbiguous — the file's convention for
                         * a transfer that committed but did not finish. */
                        if (ovc_file_native_unlink(source) != 0) {
                            error = ovc_file_error(
                                OvStoragePlugin_ErrorCode_CommitAmbiguous,
                                "cross-device rename copied `%s` to `%s` but could not delete the source: %s",
                                source,
                                destination,
                                ovc_file_strerror(errno));
                        } else if (ovc_file_native_sync_parent(source) != 0) {
                            error = ovc_file_error(
                                OvStoragePlugin_ErrorCode_CommitAmbiguous,
                                "cross-device rename deleted the source but its directory sync failed: %s",
                                ovc_file_strerror(errno));
                        }
                    }
                }
            }
        }
    }
    if (ovc_file_resume_after_hold(task,
                                   ovc_file_layer_unlock(task->layer) &&
                                       !published,
                                   &error)) {
        task->staged_temporary = temporary;
        task->staged_file = destination_file;
        task->staged_stat = before;
        temporary = NULL;
        destination_file = OVC_INVALID_FILE;
    }

done:
    if (source_file != OVC_INVALID_FILE) {
        (void)ovc_file_native_close(source_file);
    }
    if (destination_file != OVC_INVALID_FILE) {
        (void)ovc_file_native_close(destination_file);
    }
    if (temporary != NULL && !published) {
        (void)ovc_file_native_unlink(temporary);
    }
    free(buffer);
    free(temporary);
    *out_error = error;
    return error == NULL && !task->resume_pending ? 0 : -1;
}

static OvStoragePlugin_Error *ovc_file_delete_result(ovc_file_task *task)
{
    char *path;
    ovc_file_stat info;
    OvStoragePlugin_Error *error;
    bool removed;

    error = NULL;
    removed = false;
    path = ovc_file_resolve_path(task->layer,
                                 task->address,
                                 NULL,
                                 &error);
    if (path == NULL) {
        return error;
    }
    ovc_file_layer_lock(task->layer);
    if (ovc_file_cancelled(task)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                               "file delete was cancelled");
    } else if (ovc_file_native_stat_path(path, &info) != 0) {
        int native_error;

        native_error = errno;
        if (native_error != ENOENT && native_error != ENOTDIR) {
            error = ovc_file_native_error(native_error,
                                          "stat file for delete",
                                          path);
        } else if (ovc_file_native_unlink(path) == 0) {
            /* stat(2) follows links.  A dangling symlink therefore looks
             * missing even though its directory entry still must be unlinked
             * for delete's Ok => name absent postcondition. */
            removed = true;
        } else if (errno != ENOENT && errno != ENOTDIR) {
            error = ovc_file_native_error(errno, "delete file", path);
        }
    } else if (ovc_file_check_source_precondition(
                   &info,
                   task->payload.delete_.if_match,
                   OvStoragePlugin_ErrorCode_PreconditionFailed,
                   &error) == 0) {
        if (ovc_file_native_unlink(path) == 0) {
            removed = true;
        } else {
            int native_error;

            native_error = errno;
            if (native_error != ENOENT && native_error != ENOTDIR) {
                error = ovc_file_native_error(native_error,
                                              "delete file",
                                              path);
            }
        }
    }
    if (error == NULL && removed &&
        ovc_file_native_sync_parent(path) != 0) {
        error = ovc_file_error(
            OvStoragePlugin_ErrorCode_CommitAmbiguous,
            "file was deleted but its directory sync failed for `%s`: %s",
            path,
            ovc_file_strerror(errno));
    }
    (void)ovc_file_resume_after_hold(
        task, ovc_file_layer_unlock(task->layer) && !removed, &error);
    free(path);
    return error;
}

static OvStoragePlugin_Error *ovc_file_copy_result(
    ovc_file_task *task,
    OvStoragePlugin_WriteStep **out)
{
    char *source;
    char *destination;
    ovc_file_stat info;
    OvStoragePlugin_WriteStep *result;
    OvStoragePlugin_Error *error;

    error = NULL;
    source = ovc_file_resolve_path(task->layer,
                                   task->payload.transfer.source,
                                   NULL,
                                   &error);
    if (source == NULL) {
        return error;
    }
    destination = ovc_file_resolve_path(task->layer,
                                        task->payload.transfer.destination,
                                        NULL,
                                        &error);
    if (destination == NULL) {
        free(source);
        return error;
    }
    result = NULL;
    /* The bulk byte copy stages unlocked; ovc_file_copy_regular_staged takes
     * the layer mutex only for its short publish window. */
    if (ovc_file_copy_regular_staged(task,
                                     source,
                                     destination,
                                     task->payload.transfer.if_source,
                                     task->payload.transfer.if_dest,
                                     task->payload.transfer.match_etag,
                                     false,
                                     &info,
                                     &error) == 0) {
        result = (OvStoragePlugin_WriteStep *)
            ovc_file_abi_callocate(1, sizeof(*result));
        result->tag = OvStoragePlugin_WriteStepTag_Done;
        error = ovc_file_object_info_fill(
            &result->done.info,
            task->payload.transfer.destination,
            OvStoragePlugin_InfoFields_ALL_BITS,
            &info);
        if (error != NULL) {
            ovc_abi_free(result);
            result = NULL;
        }
    }
    free(source);
    free(destination);
    if (error == NULL) {
        *out = result;
    }
    return error;
}

static OvStoragePlugin_Error *ovc_file_rename_result(ovc_file_task *task)
{
    char *source;
    char *destination;
    ovc_file_stat source_info;
    OvStoragePlugin_Error *error;
    bool moved;
    bool cross_device;
    bool source_is_connection_root;
    bool destination_is_connection_root;

    error = NULL;
    source = ovc_file_resolve_path_and_root_flag(
        task->layer,
        task->payload.transfer.source,
        &source_is_connection_root,
        &error);
    if (source == NULL) {
        return error;
    }
    destination = ovc_file_resolve_path_and_root_flag(
        task->layer,
        task->payload.transfer.destination,
        &destination_is_connection_root,
        &error);
    if (destination == NULL) {
        free(source);
        return error;
    }
    if (source_is_connection_root || destination_is_connection_root) {
        free(source);
        free(destination);
        return ovc_file_error(
            OvStoragePlugin_ErrorCode_PermissionDenied,
            "cannot rename a configured file root");
    }
    moved = false;
    cross_device = false;
    if (task->staged_temporary != NULL) {
        /* An earlier attempt staged the cross-device copy and met a hold at
         * its publish; resume there. */
        cross_device = true;
        goto copy;
    }
    ovc_file_layer_lock(task->layer);
    if (ovc_file_cancelled(task)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                               "file rename was cancelled");
    } else if (ovc_file_native_stat_path(source, &source_info) != 0) {
        error = ovc_file_native_error(errno,
                                      "stat rename source",
                                      source);
    } else if (ovc_file_check_source_precondition(
                   &source_info,
                   task->payload.transfer.if_source,
                   OvStoragePlugin_ErrorCode_PreconditionFailed,
                   &error) != 0 ||
               ovc_file_check_destination_precondition(
                   destination,
                   task->payload.transfer.if_dest,
                   task->payload.transfer.match_etag,
                   &error) != 0 ||
               ovc_file_make_parent_directories(destination, &error) != 0) {
        /* `error` is populated by the failed helper. */
    } else if (strcmp(source, destination) == 0) {
        /* A rename onto itself has nothing to move: the preconditions above
         * are satisfied and the object is already at its destination. */
        moved = true;
    } else if (ovc_file_native_rename_replace(source, destination) == 0) {
        moved = true;
        if (ovc_file_native_sync_parent(destination) != 0 ||
            ovc_file_native_sync_parent(source) != 0) {
            error = ovc_file_error(
                OvStoragePlugin_ErrorCode_CommitAmbiguous,
                "renamed file was published but a directory sync failed: %s",
                ovc_file_strerror(errno));
        }
    } else if (errno == EXDEV) {
        bool source_is_link;

        /* rename(2) cannot cross mount points.  The documented fallback is a
         * durable temp-sibling copy followed by source unlink.  It is
         * intentionally non-atomic: if the unlink fails, both names remain and
         * CommitAmbiguous tells the caller to reconcile. */
        if (ovc_file_native_path_is_link(source, &source_is_link) != 0) {
            error = ovc_file_native_error(errno,
                                          "inspect cross-device rename source",
                                          source);
        } else if (source_is_link) {
            /* A byte copy would silently turn the link into a regular file.
             * Preserve rename semantics by refusing this uncommon shape. */
            error = ovc_file_error(
                OvStoragePlugin_ErrorCode_Unsupported,
                "cross-device symlink rename is unsupported");
        } else if (source_info.is_directory) {
            error = ovc_file_error(
                OvStoragePlugin_ErrorCode_Unsupported,
                "cross-device directory rename is unsupported");
        } else {
            /* The bulk byte copy must not run under the layer mutex; fall
             * through to the staged copy below after unlocking. */
            cross_device = true;
        }
    } else {
        error = ovc_file_native_error(errno,
                                      "rename file",
                                      destination);
    }
    if (ovc_file_resume_after_hold(task,
                                   ovc_file_layer_unlock(task->layer) &&
                                       !moved,
                                   &error)) {
        free(source);
        free(destination);
        return NULL;
    }
copy:
    if (error == NULL && cross_device) {
        ovc_file_stat copied_info;

        /* Stage the fallback copy unlocked; the helper re-verifies the
         * source identity and the destination precondition under the mutex
         * at publish, so the checks made before rename(2) failed with EXDEV
         * cannot go stale unnoticed while the bytes are copied.  move_source
         * makes the helper retire the source inside that same critical
         * section: a write acknowledged after staging can never slip between
         * the publish and a separately-locked unlink and be destroyed. */
        if (ovc_file_copy_regular_staged(
                task,
                source,
                destination,
                task->payload.transfer.if_source,
                task->payload.transfer.if_dest,
                task->payload.transfer.match_etag,
                true,
                &copied_info,
                &error) == 0) {
            moved = true;
        }
    }
    free(source);
    free(destination);
    (void)moved;
    return error;
}

static OvStoragePlugin_Error *ovc_file_update_metadata_result(
    ovc_file_task *task,
    OvStoragePlugin_BackendItemInfo **out)
{
    char *path;
    OvStoragePlugin_Error *error;

    /* The address is still resolved first so a malformed or out-of-root URL
     * reports its own error rather than a blanket Unsupported, matching the
     * Rust host's update_metadata.  A resolvable address then has nothing to
     * patch: this backend stores no user metadata, whether or not the target
     * exists.  A host that needs attribution composes it in a layer over a
     * backend that stores the map. */
    (void)out;
    error = NULL;
    path = ovc_file_resolve_path(task->layer, task->address, NULL, &error);
    if (path == NULL) {
        return error;
    }
    free(path);
    return ovc_file_error(
        OvStoragePlugin_ErrorCode_Unsupported,
        "file update_metadata: backend stores no user metadata; target a "
        "backend that supports it");
}

static OvStoragePlugin_Error *ovc_file_materialize_result(
    ovc_file_task *task,
    OvStoragePlugin_LocalDelegate **out)
{
    char *path;
    char *canonical;
    ovc_file_stat info;
    OvStoragePlugin_LocalDelegate *result;
    OvStoragePlugin_Error *error;

    error = NULL;
    if (task->payload.read.has_range) {
        return ovc_file_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "materialize does not accept a byte range");
    }
    path = ovc_file_resolve_path(task->layer,
                                 task->address,
                                 NULL,
                                 &error);
    if (path == NULL) {
        return error;
    }
    canonical = NULL;
    result = NULL;
    ovc_file_layer_lock(task->layer);
    if (ovc_file_cancelled(task)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                               "file materialize was cancelled");
    } else if (ovc_file_native_stat_path(path, &info) != 0) {
        error = ovc_file_native_error(errno,
                                      "stat materialize target",
                                      path);
    } else if (info.is_directory) {
        /* Ahead of the special-file branch: a directory is a type mismatch
         * the caller can fix, so it gets InvalidArgument + guidance like the
         * Rust reference (mod.rs reject_directory_target), while FIFOs,
         * sockets and devices stay Unsupported below. */
        error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                               "materialize target is a directory; use list()");
    } else if (!info.is_regular) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Unsupported,
                               "only regular files can be materialized");
    } else if (ovc_file_check_source_precondition(
                   &info,
                   task->payload.read.if_match,
                   OvStoragePlugin_ErrorCode_PreconditionFailed,
                   &error) != 0) {
        /* `error` is populated by the failed helper. */
    } else {
        canonical = ovc_file_native_realpath(path);
        if (canonical == NULL) {
            error = ovc_file_native_error(errno,
                                          "resolve materialized file",
                                          path);
        } else {
            result = (OvStoragePlugin_LocalDelegate *)
                ovc_file_abi_callocate(1, sizeof(*result));
            result->path = ovc_file_owned_string(canonical);
            error = ovc_file_object_info_fill(&result->info,
                                              task->address,
                                              OvStoragePlugin_InfoFields_ALL_BITS,
                                              &info);
            if (error != NULL) {
                ovc_file_str_clear(&result->path);
                ovc_abi_free(result);
                result = NULL;
            }
        }
    }
    (void)ovc_file_layer_unlock(task->layer);
    free(canonical);
    free(path);
    if (error == NULL) {
        *out = result;
    }
    return error;
}

static OvStoragePlugin_Error *ovc_file_get_latest_version_result(
    ovc_file_task *task,
    OvStoragePlugin_ObjectInfo **out)
{
    OvStoragePlugin_ObjectInfo *result;
    OvStoragePlugin_Error *error;

    result = NULL;
    error = ovc_file_stat_result(task->layer,
                                 task->address,
                                 OvStoragePlugin_InfoFields_ALL_BITS,
                                 false,
                                 &result);
    if (error != NULL) {
        return error;
    }
    if (task->payload.read.if_match != NULL &&
        (!result->etag.present ||
         result->etag.value.len != strlen(task->payload.read.if_match) ||
         memcmp(result->etag.value.ptr,
                task->payload.read.if_match,
                result->etag.value.len) != 0)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_PreconditionFailed,
                               "latest-version etag does not match");
        ovc_file_error_set_identity(
            error,
            result->etag.present ? result->etag.value.ptr : NULL,
            result->etag.present ? result->etag.value.len : 0);
        ovc_file_object_info_clear(result);
        ovc_abi_free(result);
        return error;
    }
    /* A local filesystem has no historical pin syntax.  Its single-version
     * model exposes the live ObjectInfo as the only/latest version, leaving
     * `version` absent and the address unchanged. */
    *out = result;
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_list_versions_result(
    ovc_file_task *task,
    OvStoragePlugin_ListEntryStream **out)
{
    OvStoragePlugin_ObjectInfo *current;
    ovc_file_item_vector vector;
    OvStoragePlugin_Error *error;

    /* See get_latest_version: a local filesystem keeps one version, so the
     * live state is the sole entry of the stream and no synthetic
     * query-string pin is invented. */
    memset(&vector, 0, sizeof(vector));
    current = NULL;
    error = ovc_file_stat_result(task->layer,
                                 task->address,
                                 OvStoragePlugin_InfoFields_ALL_BITS,
                                 false,
                                 &current);
    if (error != NULL) {
        return error;
    }
    if (ovc_file_item_vector_push(&vector, current) != 0) {
        ovc_file_object_info_clear(current);
        ovc_abi_free(current);
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "could not collect the file version");
    }
    ovc_abi_free(current);
    error = ovc_file_list_stream_create(task, &vector, out);
    if (error != NULL) {
        ovc_file_item_vector_clear(&vector);
    }
    return error;
}

static OvStoragePlugin_Error *ovc_file_create_directory_result(
    ovc_file_task *task,
    OvStoragePlugin_BackendItemInfo **out)
{
    char *path;
    ovc_file_stat info;
    OvStoragePlugin_ObjectInfo object_info;
    OvStoragePlugin_BackendItemInfo *result;
    OvStoragePlugin_Error *error;
    bool is_connection_root;

    error = NULL;
    path = ovc_file_resolve_path_and_root_flag(task->layer,
                                               task->address,
                                               &is_connection_root,
                                               &error);
    if (path == NULL) {
        return error;
    }
    memset(&object_info, 0, sizeof(object_info));
    result = NULL;
    ovc_file_layer_lock(task->layer);
    if (ovc_file_cancelled(task)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                               "create_directory was cancelled");
    } else if (ovc_file_make_directories(path, &error) == 0 &&
               ovc_file_native_stat_path(path, &info) != 0) {
        error = ovc_file_native_error(errno,
                                      "stat created directory",
                                      path);
    } else if (error == NULL) {
        error = ovc_file_object_info_fill(&object_info,
                                          task->address,
                                          OvStoragePlugin_InfoFields_ALL_BITS,
                                          &info);
        if (error == NULL) {
            result = (OvStoragePlugin_BackendItemInfo *)
                ovc_file_abi_callocate(1, sizeof(*result));
            ovc_file_backend_item_info_take(result, &object_info);
        }
    }
    (void)ovc_file_resume_after_hold(
        task, ovc_file_layer_unlock(task->layer), &error);
    ovc_file_object_info_clear(&object_info);
    free(path);
    if (error == NULL) {
        *out = result;
    }
    return error;
}

#if defined(_WIN32)
static char *ovc_file_wide_name_to_utf8(const wchar_t *wide);
#endif

/* delete_directory support: verify the directory holds no entries, then
 * rmdir it.  This backend owns nothing inside a directory -- `.ovstorage-meta`
 * and every other name are ordinary content -- so the scan has no skip set:
 * every entry blocks the removal, and the scan reaches the verdict the rmdir
 * would while reporting it as DirectoryNotEmpty on every platform.
 *
 * A link at the addressed path is refused before the scan, so the scan never
 * runs through a link and rmdir's ENOTDIR never reaches the errno table as
 * NotFound.
 *
 * An atomic-write staging temp is the case that makes the scan matter: it is
 * hidden from list and watch because it is not yet an object, but the kernel
 * counts it, so a directory holding an in-flight write is reported here as
 * the DirectoryNotEmpty it is.  An entry created after the scan still fails
 * the rmdir with ENOTEMPTY, which the errno table maps to the same
 * DirectoryNotEmpty.
 *
 * A staging temp is decided by the lock its writer holds, not by its name.
 * The writer takes an exclusive advisory lock on the temp at creation and
 * releases it after the rename that publishes it, so a temp whose lock the
 * removal can take was left by a writer that died without unwinding, whatever
 * pid now wears the number in its name, and the removal clears it.  A temp
 * whose lock is held is a write in flight and refuses the removal as
 * DirectoryNotEmpty naming that write.  Every temp is probed before any is
 * removed, so a refusal destroys nothing.  Enumeration still hides the temp
 * and URL resolution still refuses
 * to address it; the removal is the one API call that clears it.  Only a
 * name the backend's own generator can emit is set aside
 * (ovc_file_is_clearable_staging_temp_name); any other entry, hidden or not,
 * keeps the honest DirectoryNotEmpty. */

/* Owned basenames collected by the delete scan; plain realloc/free. */
typedef struct ovc_file_name_list {
    char **names;
    size_t len;
    size_t capacity;
} ovc_file_name_list;

static int ovc_file_name_list_push(ovc_file_name_list *list, const char *name)
{
    size_t length;
    char *copy;

    if (list->len == list->capacity) {
        size_t next_capacity;
        char **next;

        next_capacity = list->capacity == 0 ? 4 : list->capacity * 2;
        if (next_capacity < list->capacity ||
            next_capacity > SIZE_MAX / sizeof(*next)) {
            ovc_errno_set(ENOMEM);
            return -1;
        }
        next = (char **)realloc(list->names, next_capacity * sizeof(*next));
        if (next == NULL) {
            ovc_errno_set(ENOMEM);
            return -1;
        }
        list->names = next;
        list->capacity = next_capacity;
    }
    length = strlen(name);
    copy = (char *)ovc_file_allocate(length + 1);
    memcpy(copy, name, length + 1);
    list->names[list->len++] = copy;
    return 0;
}

static void ovc_file_name_list_free(ovc_file_name_list *list)
{
    size_t index;

    for (index = 0; index < list->len; ++index) {
        free(list->names[index]);
    }
    free(list->names);
    list->names = NULL;
    list->len = 0;
    list->capacity = 0;
}

typedef enum ovc_file_staging_probe {
    /* The name is gone: its writer published or unlinked it since the scan. */
    OVC_FILE_STAGING_GONE = 0,
    /* Another handle holds the lock: a write in flight. */
    OVC_FILE_STAGING_LIVE = 1,
    /* This handle holds the lock; the writer is gone. */
    OVC_FILE_STAGING_ORPHAN = 2,
    /* Not a regular file, not openable, or no advisory locks: not shown to
     * be an orphan, so not unlinked. */
    OVC_FILE_STAGING_UNCLASSIFIABLE = 3
} ovc_file_staging_probe;

static OvStoragePlugin_Error *ovc_file_in_flight_write_refusal(void)
{
    return ovc_file_error(OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                          "directory holds an in-flight write");
}

static OvStoragePlugin_Error *ovc_file_unclassifiable_refusal(const char *what)
{
    return ovc_file_error(OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                          "directory holds %s",
                          what);
}

/* A temp the scan saw is gone: its writer published it as the child object
 * or unlinked it.  Either way the directory is not the one the scan judged,
 * and proceeding would rmdir over a child just published. */
static OvStoragePlugin_Error *ovc_file_directory_changed_refusal(void)
{
    return ovc_file_error(OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                          "directory changed while it was being removed");
}

#define OVC_FILE_NOT_A_REGULAR_FILE \
    "an entry wearing a staging temp name that is not a regular file"

/* Descriptor exhaustion is deterministic for the caller, so it is reported as
 * ResourceExhausted rather than the retryable code the errno table gives an
 * unknown errno. */
static OvStoragePlugin_Error *ovc_file_staging_probe_error(int native_error,
                                                           const char *action,
                                                           const char *path)
{
#ifdef EMFILE
    if (native_error == EMFILE) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "too many open files while probing staging temps");
    }
#endif
#ifdef ENFILE
    if (native_error == ENFILE) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "too many open files while probing staging temps");
    }
#endif
    return ovc_file_native_error(native_error, action, path);
}

/* Open, inspect and lock one staging temp, holding a single descriptor.  On
 * ORPHAN the locked handle is returned in *out_handle for the caller to
 * unlink under and close; every other verdict closes it here.  The open
 * never follows a link, so a symlink wearing the name is refused rather than
 * probed through, and never blocks, so a fifo cannot hold it. */
static ovc_file_staging_probe ovc_file_probe_staging_temp(
    const char *full,
    ovc_file *out_handle,
    const char **out_what,
    OvStoragePlugin_Error **out_error)
{
    ovc_file handle;
    ovc_file_stat info;
    int native_error;
    bool exists;
    bool is_regular;

    *out_handle = OVC_INVALID_FILE;
    *out_what = NULL;
    *out_error = NULL;
    /* Classify before opening, so a socket, a fifo or a link wearing the
     * name is refused on its kind and never reaches an open whose errno
     * would read as retryable. */
    if (ovc_file_native_probe_kind(full, &exists, &is_regular) != 0) {
        *out_error = ovc_file_staging_probe_error(errno,
                                                  "classify staging temp",
                                                  full);
        return OVC_FILE_STAGING_UNCLASSIFIABLE;
    }
    if (!exists) {
        return OVC_FILE_STAGING_GONE;
    }
    if (!is_regular) {
        *out_what = OVC_FILE_NOT_A_REGULAR_FILE;
        return OVC_FILE_STAGING_UNCLASSIFIABLE;
    }
    handle = ovc_file_native_open_probe(full, OVC_FILE_PROBE_READ_WRITE);
    if (handle == OVC_INVALID_FILE &&
        (errno == EACCES || errno == EPERM)) {
        /* A copy staged from a read-only or a write-only source carries
         * that mode; whichever side is allowed still carries the lock. */
        handle = ovc_file_native_open_probe(full, OVC_FILE_PROBE_READ);
    }
    if (handle == OVC_INVALID_FILE &&
        (errno == EACCES || errno == EPERM)) {
        handle = ovc_file_native_open_probe(full, OVC_FILE_PROBE_WRITE);
    }
    if (handle == OVC_INVALID_FILE) {
        native_error = errno;
        if (native_error == ENOENT) {
            return OVC_FILE_STAGING_GONE;
        }
        if (native_error == EACCES || native_error == EPERM) {
            *out_what = "an entry wearing a staging temp name that cannot be opened";
            return OVC_FILE_STAGING_UNCLASSIFIABLE;
        }
        /* An entry swapped since the classification: a link refuses the
         * no-follow open with ELOOP, a directory the read-write open with
         * EISDIR, a socket or a reader-less fifo with ENXIO.  None is the
         * backend's temp. */
#ifdef ELOOP
        if (native_error == ELOOP) {
            *out_what = OVC_FILE_NOT_A_REGULAR_FILE;
            return OVC_FILE_STAGING_UNCLASSIFIABLE;
        }
#endif
#ifdef EISDIR
        if (native_error == EISDIR) {
            *out_what = OVC_FILE_NOT_A_REGULAR_FILE;
            return OVC_FILE_STAGING_UNCLASSIFIABLE;
        }
#endif
#ifdef ENXIO
        if (native_error == ENXIO) {
            *out_what = OVC_FILE_NOT_A_REGULAR_FILE;
            return OVC_FILE_STAGING_UNCLASSIFIABLE;
        }
#endif
        *out_error = ovc_file_staging_probe_error(native_error,
                                                  "probe staging temp",
                                                  full);
        return OVC_FILE_STAGING_UNCLASSIFIABLE;
    }
    /* A staging temp is a regular file; a directory or a special file wearing
     * the name is not the backend's and is not unlinked. */
    if (ovc_file_native_fstat(handle, &info) != 0) {
        native_error = errno;
        (void)ovc_file_native_close(handle);
        *out_error = ovc_file_staging_probe_error(native_error,
                                                  "inspect staging temp",
                                                  full);
        return OVC_FILE_STAGING_UNCLASSIFIABLE;
    }
    if (!info.is_regular) {
        (void)ovc_file_native_close(handle);
        *out_what = OVC_FILE_NOT_A_REGULAR_FILE;
        return OVC_FILE_STAGING_UNCLASSIFIABLE;
    }
    if (ovc_file_native_lock_exclusive_nonblocking(handle) != 0) {
        native_error = errno;
        (void)ovc_file_native_close(handle);
        if (ovc_file_lock_is_held(native_error)) {
            return OVC_FILE_STAGING_LIVE;
        }
        if (ovc_file_lock_unsupported(native_error)) {
            *out_what = "a staging temp this filesystem cannot classify as orphaned";
            return OVC_FILE_STAGING_UNCLASSIFIABLE;
        }
        *out_error = ovc_file_staging_probe_error(native_error,
                                                  "lock staging temp",
                                                  full);
        return OVC_FILE_STAGING_UNCLASSIFIABLE;
    }
    *out_handle = handle;
    return OVC_FILE_STAGING_ORPHAN;
}

/* Turn a non-ORPHAN probe verdict into the caller's error. */
static OvStoragePlugin_Error *ovc_file_staging_probe_refusal(
    ovc_file_staging_probe verdict,
    const char *what,
    OvStoragePlugin_Error *error)
{
    switch (verdict) {
    case OVC_FILE_STAGING_GONE:
        return ovc_file_directory_changed_refusal();
    case OVC_FILE_STAGING_LIVE:
        return ovc_file_in_flight_write_refusal();
    case OVC_FILE_STAGING_UNCLASSIFIABLE:
        return error != NULL ? error : ovc_file_unclassifiable_refusal(what);
    default:
        return NULL;
    }
}

/* Clear the atomic-write staging temps the delete scan set aside, once each
 * is shown to belong to no live writer (see the block comment above).
 *
 * Two passes, one descriptor at a time, so the number of temps a removal can
 * clear is not bounded by the descriptor limit.  The first pass probes every
 * temp's lock and releases it; a write in flight, or an entry the probe
 * cannot classify, refuses the removal before anything is touched.  The
 * second pass takes each lock again and unlinks under it.  A name is never
 * created twice, so a temp free in the first pass has no writer to become
 * live in the second; a lock found busy there is another removal's probe and
 * is refused the same way.
 *
 * A temp the scan saw but the probe no longer finds is refused too: the way
 * a temp vanishes is its writer's rename publishing it as a child object.
 * The directory is not the one the scan judged, so the scan's verdict does
 * not carry.
 *
 * Removal is by path, never through the probe handle: a writer that renames
 * its temp into place between the probe's open and its lock leaves the probe
 * holding the published inode, and the by-path unlink then finds no such
 * name, where a handle-based delete would destroy the object just published.
 *
 * An entry the probe cannot show to be an orphan — of the wrong kind, not
 * openable, or on a filesystem without advisory locks — refuses the removal
 * as the DirectoryNotEmpty the kernel would report at the rmdir, rather than
 * risk a write in flight or surface a raw errno as retryable. */
static OvStoragePlugin_Error *ovc_file_directory_clear_orphaned_staging_temps(
    const char *path,
    const ovc_file_name_list *temps)
{
    size_t index;
    unsigned int pass;

    for (pass = 0; pass < 2; ++pass) {
        for (index = 0; index < temps->len; ++index) {
            char *full;
            ovc_file handle;
            const char *what;
            OvStoragePlugin_Error *error;
            ovc_file_staging_probe verdict;

            full = ovc_path_join(path, temps->names[index]);
            if (full == NULL) {
                return ovc_file_native_error(errno,
                                             "build staging temp path",
                                             path);
            }
            verdict = ovc_file_probe_staging_temp(full, &handle, &what, &error);
            if (verdict != OVC_FILE_STAGING_ORPHAN) {
                error = ovc_file_staging_probe_refusal(verdict, what, error);
                free(full);
                if (error != NULL) {
                    return error;
                }
                continue;
            }
            error = NULL;
            if (pass == 1) {
                if (ovc_file_native_clear_readonly(full) != 0) {
                    error = errno == ENOENT
                                ? ovc_file_directory_changed_refusal()
                                : ovc_file_staging_probe_error(
                                      errno, "clear staging temp attributes", full);
                } else if (ovc_file_native_unlink(full) != 0) {
                    error = errno == ENOENT
                                ? ovc_file_directory_changed_refusal()
                                : ovc_file_staging_probe_error(
                                      errno, "remove orphaned staging temp", full);
                }
            }
            /* Win32 completes the unlink at close, ahead of the rmdir. */
            (void)ovc_file_native_close(handle);
            free(full);
            if (error != NULL) {
                return error;
            }
        }
    }
    return NULL;
}

#if defined(_WIN32)

static OvStoragePlugin_Error *ovc_file_directory_reject_visible_entries(
    const char *path)
{
    char *pattern;
    wchar_t *pattern_wide;
    WIN32_FIND_DATAW entry;
    HANDLE find;
    OvStoragePlugin_Error *error;
    ovc_file_name_list temps;

    pattern = ovc_path_join(path, "*");
    if (pattern == NULL) {
        return ovc_file_native_error(errno, "build delete scan pattern", path);
    }
    pattern_wide = ovc_file_utf8_to_wide(pattern);
    free(pattern);
    if (pattern_wide == NULL) {
        return ovc_file_native_error(errno, "encode delete scan pattern", path);
    }
    find = FindFirstFileW(pattern_wide, &entry);
    free(pattern_wide);
    if (find == INVALID_HANDLE_VALUE) {
        DWORD native_error;

        native_error = GetLastError();
        if (native_error == ERROR_FILE_NOT_FOUND) {
            return NULL;
        }
        ovc_win32_set_errno(native_error);
        return ovc_file_native_error(errno, "scan directory for delete", path);
    }
    error = NULL;
    memset(&temps, 0, sizeof(temps));
    do {
        char *name;

        name = ovc_file_wide_name_to_utf8(entry.cFileName);
        if (name == NULL) {
            error = ovc_file_native_error(errno,
                                          "decode directory entry",
                                          path);
            break;
        }
        if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
            if (ovc_file_is_clearable_staging_temp_name(name)) {
                if (ovc_file_name_list_push(&temps, name) != 0) {
                    error = ovc_file_native_error(errno,
                                                  "collect staging temps",
                                                  path);
                    free(name);
                    break;
                }
            } else {
                error = ovc_file_error(
                    OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                    "directory is not empty");
                free(name);
                break;
            }
        }
        free(name);
    } while (FindNextFileW(find, &entry));
    if (error == NULL && GetLastError() != ERROR_NO_MORE_FILES) {
        ovc_win32_set_errno(GetLastError());
        error = ovc_file_native_error(errno,
                                      "iterate directory for delete",
                                      path);
    }
    FindClose(find);
    if (error == NULL) {
        error = ovc_file_directory_clear_orphaned_staging_temps(path, &temps);
    }
    ovc_file_name_list_free(&temps);
    return error;
}

/* True when the attributes describe a reparse point (junction or symlink):
 * such an entry is a link, and delete_directory refuses it rather than
 * enumerating through it -- FindFirstFileW would otherwise report the
 * target's contents as the link's own. */
#if !defined(IsReparseTagNameSurrogate)
#define IsReparseTagNameSurrogate(tag) (((tag) & 0x20000000) != 0)
#endif

/*
 * True only for a reparse point whose tag is a NAME SURROGATE (symlink,
 * mount point / junction): those redirect the namespace, so they are the
 * links std::fs::remove_dir_all removes without traversing.  Non-surrogate
 * directory reparse points -- OneDrive Files-On-Demand cloud placeholders,
 * ProjFS, WCI -- are real directories whose children live under them, and
 * the reference recurses into them; classifying them as links would call
 * RemoveDirectoryW on a non-empty directory (ERROR_DIR_NOT_EMPTY) and make
 * it permanently undeletable.  `reparse_tag` is WIN32_FIND_DATAW.dwReserved0
 * for a found entry (valid only when FILE_ATTRIBUTE_REPARSE_POINT is set).
 */
static bool ovc_file_win32_attributes_are_link(DWORD attributes,
                                               DWORD reparse_tag)
{
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
           IsReparseTagNameSurrogate(reparse_tag);
}

static int ovc_file_delete_target_is_link(const char *path,
                                          bool *out_is_link)
{
    wchar_t *wide;
    HANDLE handle;
    FILE_ATTRIBUTE_TAG_INFO tag_info;

    *out_is_link = false;
    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return -1;
    }
    handle = CreateFileW(wide,
                         FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE |
                             FILE_SHARE_DELETE,
                         NULL,
                         OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT |
                             FILE_FLAG_BACKUP_SEMANTICS,
                         NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        DWORD native_error;

        native_error = GetLastError();
        free(wide);
        ovc_win32_set_errno(native_error);
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0;
        }
        return -1;
    }
    free(wide);
    if (!GetFileInformationByHandleEx(handle,
                                      FileAttributeTagInfo,
                                      &tag_info,
                                      sizeof(tag_info))) {
        DWORD native_error;

        native_error = GetLastError();
        (void)CloseHandle(handle);
        ovc_win32_set_errno(native_error);
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0;
        }
        return -1;
    }
    (void)CloseHandle(handle);
    *out_is_link = ovc_file_win32_attributes_are_link(
        tag_info.FileAttributes, tag_info.ReparseTag);
    return 0;
}

#else

static OvStoragePlugin_Error *ovc_file_directory_reject_visible_entries(
    const char *path)
{
    DIR *directory;
    struct dirent *entry;
    OvStoragePlugin_Error *error;
    ovc_file_name_list temps;

    directory = opendir(path);
    if (directory == NULL) {
        return ovc_file_native_error(errno,
                                     "scan directory for delete",
                                     path);
    }
    error = NULL;
    memset(&temps, 0, sizeof(temps));
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            errno = 0;
            continue;
        }
        if (ovc_file_is_clearable_staging_temp_name(entry->d_name)) {
            if (ovc_file_name_list_push(&temps, entry->d_name) != 0) {
                error = ovc_file_native_error(errno,
                                              "collect staging temps",
                                              path);
                break;
            }
            errno = 0;
            continue;
        }
        error = ovc_file_error(OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                               "directory is not empty");
        break;
    }
    if (error == NULL && errno != 0) {
        error = ovc_file_native_error(errno,
                                      "iterate directory for delete",
                                      path);
    }
    (void)closedir(directory);
    if (error == NULL) {
        error = ovc_file_directory_clear_orphaned_staging_temps(path, &temps);
    }
    ovc_file_name_list_free(&temps);
    return error;
}

static int ovc_file_delete_target_is_link(const char *path,
                                          bool *out_is_link)
{
    bool exists;
    bool is_dir;

    if (ovc_file_native_lstat_kind(path,
                                   &exists,
                                   out_is_link,
                                   &is_dir) != 0) {
        return -1;
    }
    if (!exists) {
        *out_is_link = false;
    }
    return 0;
}

#endif

static OvStoragePlugin_Error *ovc_file_delete_directory_result(
    ovc_file_task *task)
{
    char *path;
    OvStoragePlugin_Error *error;
    bool is_connection_root;
    bool target_is_link;

    error = NULL;
    path = ovc_file_resolve_path_and_root_flag(task->layer,
                                               task->address,
                                               &is_connection_root,
                                               &error);
    if (path == NULL) {
        return error;
    }
    if (is_connection_root) {
        free(path);
        return ovc_file_error(
            OvStoragePlugin_ErrorCode_PermissionDenied,
            "cannot delete a configured file root");
    }
    ovc_file_layer_lock(task->layer);
    if (ovc_file_cancelled(task)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                               "delete_directory was cancelled");
    } else if (ovc_file_delete_target_is_link(path, &target_is_link) != 0) {
        error = ovc_file_native_error(errno,
                                      "inspect delete_directory target",
                                      path);
    } else if (target_is_link) {
        error = ovc_file_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "delete_directory target is a symlink; the entry is "
            "operator-configured on disk and delete_directory will not "
            "remove or follow it");
    } else {
        /* Refuse a directory that still holds entries before the rmdir so
         * the refusal carries DirectoryNotEmpty on every platform. */
        error = ovc_file_directory_reject_visible_entries(path);
        if (error == NULL && ovc_file_native_rmdir(path) != 0) {
            error = ovc_file_native_error(errno,
                                          "delete directory",
                                          path);
        }
        if (error == NULL && ovc_file_native_sync_parent(path) != 0) {
            error = ovc_file_error(
                OvStoragePlugin_ErrorCode_CommitAmbiguous,
                "directory was deleted but its parent sync failed for `%s`: %s",
                path,
                ovc_file_strerror(errno));
        }
    }
    (void)ovc_file_resume_after_hold(
        task, ovc_file_layer_unlock(task->layer), &error);
    free(path);
    return error;
}

static OvStoragePlugin_Error *ovc_file_check_access_result(
    ovc_file_task *task,
    OvStoragePlugin_AccessDecision **out)
{
    char *path;
    char *parent;
    ovc_file_stat info;
    ovc_file_stat parent_info;
    OvStoragePlugin_AccessDecision *result;
    OvStoragePlugin_Error *error;
    bool parent_readonly;
    bool is_connection_root;

    error = NULL;
    path = ovc_file_resolve_path_and_root_flag(task->layer,
                                               task->address,
                                               &is_connection_root,
                                               &error);
    if (path == NULL) {
        return error;
    }
    if (ovc_file_native_stat_path(path, &info) != 0) {
        error = ovc_file_native_error(errno,
                                      "stat access-check target",
                                      path);
        free(path);
        return error;
    }
    /* Reference decision model (mod.rs check_access): the TARGET's read-only
     * bit denies write and update_metadata unless it is a Win32 directory
     * (ovc_file_readonly_denies_writes); delete is denied when the target is
     * read-only or its parent denies writes (delete unlinks the dentry from
     * the parent, so a read-only parent denies it even for a writable file;
     * a Win32 parent's attribute does not).  A missing parent (filesystem
     * root) counts as writable, and read on an existing, stat-able entry is
     * never denied. */
    parent_readonly = false;
    if (task->payload.check_access.operations.delete_) {
        parent = ovc_file_parent_path(path);
        if (parent[0] != '\0' && strcmp(parent, path) != 0) {
            if (ovc_file_native_stat_path(parent, &parent_info) != 0) {
                error = ovc_file_native_error(errno,
                                              "stat access-check parent",
                                              parent);
                free(parent);
                free(path);
                return error;
            }
            parent_readonly = ovc_file_stat_denies_writes(&parent_info);
        }
        free(parent);
    }
    free(path);
    result = (OvStoragePlugin_AccessDecision *)
        ovc_file_abi_callocate(1, sizeof(*result));
    if (task->payload.check_access.operations.write &&
        ovc_file_stat_denies_writes(&info)) {
        result->denied_ops.write = true;
    }
    if (task->payload.check_access.operations.delete_ &&
        (info.readonly || parent_readonly)) {
        result->denied_ops.delete_ = true;
    }
    if (task->payload.check_access.operations.update_metadata &&
        ovc_file_stat_denies_writes(&info)) {
        /* The decision reports the filesystem's permission verdict only;
         * update_metadata itself is Unsupported on this backend (see
         * ovc_file_update_metadata_result), which is a capability answer
         * rather than an access one. */
        result->denied_ops.update_metadata = true;
    }
    result->allowed = !result->denied_ops.read &&
                      !result->denied_ops.write &&
                      !result->denied_ops.delete_ &&
                      !result->denied_ops.update_metadata;
    if (!result->allowed) {
        result->reason.present = true;
        result->reason.value = ovc_file_owned_string(
            "filesystem metadata denies at least one requested operation");
    }
    *out = result;
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Directory enumeration and decimal-offset pagination. */

/* True for an entry enumeration must hide: an atomic-write staging temp,
 * which is not yet a caller-visible object.  The delete-emptiness scan does
 * not consult this predicate: a staging temp is a real directory entry the
 * kernel counts, so the rmdir refuses while one is present.  The scan sets
 * aside only a name ovc_file_is_clearable_staging_temp_name accepts, for
 * ovc_file_directory_clear_orphaned_staging_temps to decide by the lock its
 * writer would hold: an orphan is unlinked under that lock and a write in
 * flight refuses the removal.  Every other entry is reported, so the
 * backend's notion of "empty" stays identical to the kernel's.  Every other
 * name, `.ovstorage-meta` included, is ordinary content: listed,
 * addressable, and counted by the scan. */
static bool ovc_file_is_internal_entry(const char *name)
{
    return ovc_file_is_atomic_temp_name_n(name, strlen(name));
}

static char *ovc_file_encode_url_segment(const char *name)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t length;
    size_t encoded_length;
    size_t index;
    size_t cursor;
    char *encoded;

    length = strlen(name);
    encoded_length = 0;
    for (index = 0; index < length; ++index) {
        unsigned char byte;

        byte = (unsigned char)name[index];
        encoded_length += ((byte >= 'a' && byte <= 'z') ||
                           (byte >= 'A' && byte <= 'Z') ||
                           (byte >= '0' && byte <= '9') || byte == '-' ||
                           byte == '_' || byte == '.' || byte == '~')
                              ? 1
                              : 3;
    }
    encoded = (char *)ovc_file_allocate(encoded_length + 1);
    cursor = 0;
    for (index = 0; index < length; ++index) {
        unsigned char byte;

        byte = (unsigned char)name[index];
        if ((byte >= 'a' && byte <= 'z') ||
            (byte >= 'A' && byte <= 'Z') ||
            (byte >= '0' && byte <= '9') || byte == '-' || byte == '_' ||
            byte == '.' || byte == '~') {
            encoded[cursor++] = (char)byte;
        } else {
            encoded[cursor++] = '%';
            encoded[cursor++] = hex[byte >> 4];
            encoded[cursor++] = hex[byte & 0x0f];
        }
    }
    encoded[cursor] = '\0';
    return encoded;
}

static char *ovc_file_join_address(const char *base,
                                   const char *name,
                                   bool directory)
{
    char *encoded;
    size_t base_length;
    size_t encoded_length;
    size_t length;
    size_t cursor;
    char *address;

    encoded = ovc_file_encode_url_segment(name);
    base_length = strlen(base);
    encoded_length = strlen(encoded);
    length = base_length + (base_length != 0 && base[base_length - 1] == '/'
                                ? 0
                                : 1) +
             encoded_length + (directory ? 1 : 0);
    address = (char *)ovc_file_allocate(length + 1);
    memcpy(address, base, base_length);
    cursor = base_length;
    if (cursor == 0 || address[cursor - 1] != '/') {
        address[cursor++] = '/';
    }
    memcpy(address + cursor, encoded, encoded_length);
    cursor += encoded_length;
    if (directory) {
        address[cursor++] = '/';
    }
    address[cursor] = '\0';
    free(encoded);
    return address;
}

/* The staging vector itself is host-internal (plain realloc/free): only the
 * ObjectInfo *contents* are ABI-owned, and they are moved into the
 * ABI-minted page array before the page crosses the ABI. */
static int ovc_file_item_vector_push(ovc_file_item_vector *vector,
                                     OvStoragePlugin_ObjectInfo *item)
{
    if (vector->len == vector->capacity) {
        size_t next_capacity;
        OvStoragePlugin_ObjectInfo *next;

        next_capacity = vector->capacity == 0 ? 16 : vector->capacity * 2;
        if (next_capacity < vector->capacity ||
            next_capacity > SIZE_MAX / sizeof(*next)) {
            return -1;
        }
        next = (OvStoragePlugin_ObjectInfo *)realloc(
            vector->items, next_capacity * sizeof(*next));
        if (next == NULL) {
            return -1;
        }
        vector->items = next;
        vector->capacity = next_capacity;
    }
    vector->items[vector->len++] = *item;
    memset(item, 0, sizeof(*item));
    return 0;
}

static void ovc_file_item_vector_clear(ovc_file_item_vector *vector)
{
    size_t index;

    for (index = 0; index < vector->len; ++index) {
        ovc_file_object_info_clear(&vector->items[index]);
    }
    free(vector->items);
    memset(vector, 0, sizeof(*vector));
}

#if defined(_WIN32)

static char *ovc_file_wide_name_to_utf8(const wchar_t *wide)
{
    int length;
    char *utf8;

    length = WideCharToMultiByte(CP_UTF8,
                                 WC_ERR_INVALID_CHARS,
                                 wide,
                                 -1,
                                 NULL,
                                 0,
                                 NULL,
                                 NULL);
    if (length <= 0) {
        ovc_win32_set_errno(GetLastError());
        return NULL;
    }
    utf8 = (char *)malloc((size_t)length);
    if (utf8 == NULL) {
        return NULL;
    }
    if (WideCharToMultiByte(CP_UTF8,
                            WC_ERR_INVALID_CHARS,
                            wide,
                            -1,
                            utf8,
                            length,
                            NULL,
                            NULL) <= 0) {
        DWORD error;

        error = GetLastError();
        free(utf8);
        ovc_win32_set_errno(error);
        return NULL;
    }
    return utf8;
}

static OvStoragePlugin_Error *ovc_file_collect_list(
    ovc_file_task *task,
    const char *path,
    const char *address,
    ovc_file_item_vector *items)
{
    char *pattern;
    wchar_t *pattern_wide;
    WIN32_FIND_DATAW entry;
    HANDLE find;
    OvStoragePlugin_Error *error;

    pattern = ovc_path_join(path, "*");
    if (pattern == NULL) {
        return ovc_file_native_error(errno, "build list pattern", path);
    }
    pattern_wide = ovc_file_utf8_to_wide(pattern);
    free(pattern);
    if (pattern_wide == NULL) {
        return ovc_file_native_error(errno, "encode list pattern", path);
    }
    find = FindFirstFileW(pattern_wide, &entry);
    free(pattern_wide);
    if (find == INVALID_HANDLE_VALUE) {
        DWORD native_error;

        native_error = GetLastError();
        if (native_error == ERROR_FILE_NOT_FOUND) {
            return NULL;
        }
        ovc_win32_set_errno(native_error);
        return ovc_file_native_error(errno, "list directory", path);
    }
    error = NULL;
    do {
        char *name;
        char *child_path;
        char *child_address;
        DWORD win32_error = ERROR_SUCCESS;
        ovc_file_stat native;
        OvStoragePlugin_ObjectInfo item;

        if (ovc_file_cancelled(task)) {
            error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                                   "file list was cancelled");
            break;
        }
        name = ovc_file_wide_name_to_utf8(entry.cFileName);
        if (name == NULL) {
            error = ovc_file_native_error(errno, "decode directory entry", path);
            break;
        }
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
            ovc_file_is_internal_entry(name)) {
            free(name);
            continue;
        }
        child_path = ovc_path_join(path, name);
        child_address = NULL;
        if (child_path == NULL) {
            error = ovc_file_native_error(errno,
                                          "stat directory entry",
                                          path);
            free(name);
            break;
        }
        if (ovc_file_native_stat_path_raw(child_path, &native,
                                          &win32_error, true) != 0) {
            /* Skip a vanished or delete-pending entry. For a paging file
             * that refuses an attribute query, the find record supplies
             * the attributes, size and write time. */
            if (ovc_file_stat_error_means_absent(errno)) {
                free(child_path);
                free(name);
                continue;
            }
            if (ovc_file_win32_stat_refused(win32_error)) {
                ovc_file_win32_find_record_stat(&entry, &native);
            } else {
                error = ovc_file_native_error(errno,
                                              "stat directory entry",
                                              child_path);
                free(child_path);
                free(name);
                break;
            }
        }
        child_address = ovc_file_join_address(address,
                                              name,
                                              native.is_directory);
        {
            OvStoragePlugin_Error *scope_error;
            char *checked_path;

            scope_error = NULL;
            checked_path = ovc_file_resolve_path(task->layer,
                                                 child_address,
                                                 NULL,
                                                 &scope_error);
            if (checked_path == NULL) {
                /* Skip entries that fail containment, such as a link to
                 * a target outside the root. A refused non-reparse child
                 * passes the walk-up check through its parent. */
                ovc_file_error_destroy(scope_error);
                free(child_address);
                free(child_path);
                free(name);
                continue;
            }
            free(checked_path);
        }
        memset(&item, 0, sizeof(item));
        error = ovc_file_object_info_fill(&item,
                                          child_address,
                                          task->payload.list.fields,
                                          &native);
        if (error != NULL) {
            free(child_address);
            free(child_path);
            free(name);
            break;
        }
        if (ovc_file_item_vector_push(items, &item) != 0) {
            ovc_file_object_info_clear(&item);
            error = ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                                   "file list is too large");
            free(child_address);
            free(child_path);
            free(name);
            break;
        }
        if (task->payload.list.recursive && native.is_directory &&
            (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            error = ovc_file_collect_list(task,
                                          child_path,
                                          child_address,
                                          items);
        }
        free(child_address);
        free(child_path);
        free(name);
        if (error != NULL) {
            break;
        }
    } while (FindNextFileW(find, &entry));
    if (error == NULL && GetLastError() != ERROR_NO_MORE_FILES) {
        ovc_win32_set_errno(GetLastError());
        error = ovc_file_native_error(errno, "iterate directory", path);
    }
    FindClose(find);
    return error;
}

#else

static OvStoragePlugin_Error *ovc_file_collect_list(
    ovc_file_task *task,
    const char *path,
    const char *address,
    ovc_file_item_vector *items)
{
    DIR *directory;
    struct dirent *entry;
    OvStoragePlugin_Error *error;

    directory = opendir(path);
    if (directory == NULL) {
        return ovc_file_native_error(errno, "list directory", path);
    }
    error = NULL;
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        char *child_path;
        char *child_address;
        struct stat link_info;
        ovc_file_stat native;
        OvStoragePlugin_ObjectInfo item;

        if (ovc_file_cancelled(task)) {
            error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                                   "file list was cancelled");
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0 ||
            ovc_file_is_internal_entry(entry->d_name)) {
            errno = 0;
            continue;
        }
        child_path = ovc_path_join(path, entry->d_name);
        if (child_path == NULL) {
            error = ovc_file_native_error(errno, "join directory entry", path);
            break;
        }
        if (fstatat(AT_FDCWD,
                    child_path,
                    &link_info,
                    AT_SYMLINK_NOFOLLOW) != 0) {
            if (ovc_file_stat_error_means_absent(errno)) {
                free(child_path);
                errno = 0;
                continue;
            }
            error = ovc_file_native_error(errno, "stat directory entry",
                                          child_path);
        } else if (ovc_file_native_stat_path(child_path, &native) != 0) {
            /* EACCES on a target path component also prevents the containment
             * realpath() below. Omit the link like a dangling link so its
             * siblings are still listed. */
            if (S_ISLNK(link_info.st_mode) ||
                ovc_file_stat_error_means_absent(errno)) {
                free(child_path);
                errno = 0;
                continue;
            }
            error = ovc_file_native_error(errno, "stat directory entry",
                                          child_path);
        }
        if (error != NULL) {
            free(child_path);
            break;
        }
        child_address = ovc_file_join_address(address,
                                              entry->d_name,
                                              native.is_directory);
        {
            OvStoragePlugin_Error *scope_error;
            char *checked_path;

            scope_error = NULL;
            checked_path = ovc_file_resolve_path(task->layer,
                                                 child_address,
                                                 NULL,
                                                 &scope_error);
            if (checked_path == NULL) {
                /* An entry whose re-resolve fails — typically an in-root
                 * symlink whose target lies outside the configured root —
                 * is SKIPPED rather than failing the whole listing.  The
                 * Rust reference lists such directories fine (it never
                 * containment-checks children); the containment error is
                 * reserved for operations that dereference an address. */
                ovc_file_error_destroy(scope_error);
                free(child_address);
                free(child_path);
                errno = 0;
                continue;
            }
            free(checked_path);
        }
        memset(&item, 0, sizeof(item));
        error = ovc_file_object_info_fill(&item,
                                          child_address,
                                          task->payload.list.fields,
                                          &native);
        if (error != NULL) {
            free(child_address);
            free(child_path);
            break;
        }
        if (ovc_file_item_vector_push(items, &item) != 0) {
            ovc_file_object_info_clear(&item);
            free(child_address);
            free(child_path);
            error = ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                                   "file list is too large");
            break;
        }
        if (task->payload.list.recursive && native.is_directory &&
            !S_ISLNK(link_info.st_mode)) {
            error = ovc_file_collect_list(task,
                                          child_path,
                                          child_address,
                                          items);
        }
        free(child_address);
        free(child_path);
        if (error != NULL) {
            break;
        }
        errno = 0;
    }
    if (error == NULL && errno != 0) {
        error = ovc_file_native_error(errno, "iterate directory", path);
    }
    (void)closedir(directory);
    return error;
}

#endif

static int ovc_file_compare_items(const void *left, const void *right)
{
    const OvStoragePlugin_ObjectInfo *left_info;
    const OvStoragePlugin_ObjectInfo *right_info;
    size_t common;
    int comparison;

    left_info = (const OvStoragePlugin_ObjectInfo *)left;
    right_info = (const OvStoragePlugin_ObjectInfo *)right;
    common = left_info->address.len < right_info->address.len
                 ? left_info->address.len
                 : right_info->address.len;
    comparison = memcmp(left_info->address.ptr,
                        right_info->address.ptr,
                        common);
    if (comparison != 0) {
        return comparison;
    }
    if (left_info->address.len < right_info->address.len) {
        return -1;
    }
    return left_info->address.len > right_info->address.len ? 1 : 0;
}

/*
 * The entry stream `list_stream` and `list_versions` return. The directory
 * walk still runs to completion on the runtime task -- the sorted order the
 * Rust reference guarantees needs every entry before the first one can be
 * yielded -- so the stream owns the sorted vector and hands entries out one
 * `next_fn` at a time. Between entries it polls the open-time cancel token,
 * which is the pull-iterator cancellation contract: a cancel ends the stream
 * with Cancelled and the entries already yielded are a prefix of the listing.
 */
typedef struct ovc_file_list_stream {
    ovc_file_item_vector items;
    size_t next;
    OvStoragePlugin_CancelTokenFFI cancel;
    bool has_cancel;
    bool exhausted;
} ovc_file_list_stream;

static bool ovc_file_list_stream_is_canceled(
    const ovc_file_list_stream *stream)
{
    return stream->has_cancel && stream->cancel.state != NULL &&
           stream->cancel.is_canceled != NULL &&
           stream->cancel.is_canceled(stream->cancel.state);
}

static uint32_t ovc_file_list_stream_next(
    void *state,
    OvStoragePlugin_ObjectInfo *out_item,
    OvStoragePlugin_Error *out_error)
{
    ovc_file_list_stream *stream;
    OvStoragePlugin_Error *error;

    stream = (ovc_file_list_stream *)state;
    if (stream->exhausted) {
        return OvStoragePlugin_StreamStep_Ended;
    }
    if (out_item == NULL) {
        stream->exhausted = true;
        error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                               "file list next needs item storage");
    } else if (ovc_file_list_stream_is_canceled(stream)) {
        stream->exhausted = true;
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                               "file list was cancelled");
    } else if (stream->next < stream->items.len) {
        *out_item = stream->items.items[stream->next];
        memset(&stream->items.items[stream->next], 0, sizeof(*out_item));
        ++stream->next;
        return OvStoragePlugin_StreamStep_Yielded;
    } else {
        stream->exhausted = true;
        return OvStoragePlugin_StreamStep_Ended;
    }
    if (out_error != NULL) {
        /* The payload moves into the caller's storage; only the heap shell
         * this file minted with the ABI allocator is released. */
        *out_error = *error;
        ovc_abi_free(error);
    } else {
        ovc_file_error_destroy(error);
    }
    return OvStoragePlugin_StreamStep_Failed;
}

static void ovc_file_list_stream_drop(void *state)
{
    ovc_file_list_stream *stream;

    stream = (ovc_file_list_stream *)state;
    if (stream == NULL) {
        return;
    }
    ovc_file_item_vector_clear(&stream->items);
    if (stream->has_cancel && stream->cancel.state != NULL &&
        stream->cancel.drop != NULL) {
        stream->cancel.drop(stream->cancel.state);
    }
    free(stream);
}

/* Wrap a fully collected, sorted item vector as the stream the slot returns.
 * The vector is moved into the stream on success and left intact on failure
 * so the caller can release it. */
static OvStoragePlugin_Error *ovc_file_list_stream_create(
    const ovc_file_task *task,
    ovc_file_item_vector *items,
    OvStoragePlugin_ListEntryStream **out)
{
    ovc_file_list_stream *state;
    OvStoragePlugin_ListEntryStream *shell;

    state = (ovc_file_list_stream *)calloc(1, sizeof(*state));
    if (state == NULL) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "could not allocate file list stream");
    }
    if (task->has_cancel && task->cancel.state != NULL &&
        task->cancel.clone != NULL) {
        state->cancel = task->cancel;
        state->cancel.state = task->cancel.clone(task->cancel.state);
        if (state->cancel.state == NULL) {
            free(state);
            return ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                                  "could not retain file list cancel token");
        }
        state->has_cancel = true;
    }
    /* The stream shell is returned across the ABI, so the host reclaims it
     * with ovc_abi_free. */
    shell = (OvStoragePlugin_ListEntryStream *)ovc_abi_alloc(sizeof(*shell));
    if (shell == NULL) {
        if (state->has_cancel && state->cancel.drop != NULL) {
            state->cancel.drop(state->cancel.state);
        }
        free(state);
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "could not allocate file list stream");
    }
    state->items = *items;
    memset(items, 0, sizeof(*items));
    memset(shell, 0, sizeof(*shell));
    shell->state = state;
    shell->next_fn = ovc_file_list_stream_next;
    shell->drop_fn = ovc_file_list_stream_drop;
    *out = shell;
    return NULL;
}

#if defined(OVC_FILE_BACKEND_TEST_MAIN) && !defined(_WIN32)
/* The drive mask the self-test hands a POSIX unscoped Layer. */
static uint32_t g_ovc_file_test_drive_mask;
#endif

/* The logical drives present, one bit per letter from bit 0 = `A`. */
static int ovc_file_logical_drive_mask(uint32_t *out_mask)
{
#if defined(_WIN32)
    DWORD mask;

    mask = GetLogicalDrives();
    if (mask == 0) {
        ovc_win32_set_errno(GetLastError());
        return -1;
    }
    *out_mask = (uint32_t)mask;
    return 0;
#elif defined(OVC_FILE_BACKEND_TEST_MAIN)
    *out_mask = g_ovc_file_test_drive_mask;
    return 0;
#else
    *out_mask = 0;
    ovc_errno_set(ENOSYS);
    return -1;
#endif
}

/* The entries of the synthetic `file:///` directory: one `file:///X:/`
 * directory per logical drive, in drive-letter order. */
static OvStoragePlugin_Error *ovc_file_drive_root_items(
    ovc_file_item_vector *out)
{
    uint32_t mask;
    unsigned int index;

    if (ovc_file_logical_drive_mask(&mask) != 0) {
        return ovc_file_native_error(errno,
                                     "enumerate logical drives",
                                     OVC_FILE_SCHEME_ROOT);
    }
    for (index = 0; index < 26U; ++index) {
        char address[sizeof("file:///A:/")];
        OvStoragePlugin_ObjectInfo item;

        if ((mask & (UINT32_C(1) << index)) == 0) {
            continue;
        }
        (void)snprintf(address,
                       sizeof(address),
                       "file:///%c:/",
                       (char)('A' + index));
        ovc_file_synthetic_directory_info(&item, address);
        if (ovc_file_item_vector_push(out, &item) != 0) {
            ovc_file_object_info_clear(&item);
            return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                                  "could not record a drive root entry");
        }
    }
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_list_result(
    ovc_file_task *task,
    OvStoragePlugin_ListEntryStream **out)
{
    char *path;
    ovc_file_stat root_info;
    ovc_file_item_vector vector;
    OvStoragePlugin_Error *error;

    memset(&vector, 0, sizeof(vector));
    error = NULL;
    if (ovc_file_is_scheme_root(task->address) &&
        ovc_file_layer_serves_scheme_root(task->layer, NULL, NULL)) {
        /* The root's capabilities advertise recursive listing, which its
         * drive descendants support; a recursive walk of the synthetic
         * container itself is the one request refused. */
        if (task->payload.list.recursive) {
            return ovc_file_error(
                OvStoragePlugin_ErrorCode_Unsupported,
                "recursive listing is not supported for the synthetic file "
                "root");
        }
        error = ovc_file_drive_root_items(&vector);
        if (error == NULL) {
            error = ovc_file_list_stream_create(task, &vector, out);
        }
        ovc_file_item_vector_clear(&vector);
        return error;
    }
    path = ovc_file_resolve_path(task->layer,
                                 task->address,
                                 NULL,
                                 &error);
    if (path == NULL) {
        return error;
    }
    if (ovc_file_native_stat_path(path, &root_info) != 0) {
        int native_error;

        native_error = errno;
        error = ovc_file_native_error(native_error,
                                      "stat list prefix",
                                      path);
        free(path);
        return error;
    }
    if (!root_info.is_directory) {
        free(path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                              "list prefix is not a directory");
    }
    error = ovc_file_collect_list(task,
                                  path,
                                  task->address,
                                  &vector);
    free(path);
    if (error != NULL) {
        ovc_file_item_vector_clear(&vector);
        return error;
    }
    if (ovc_file_cancelled(task)) {
        ovc_file_item_vector_clear(&vector);
        return ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                              "file list was cancelled");
    }
    if (vector.len > 1) {
        qsort(vector.items,
              vector.len,
              sizeof(*vector.items),
              ovc_file_compare_items);
    }
    if (ovc_file_cancelled(task)) {
        ovc_file_item_vector_clear(&vector);
        return ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                              "file list was cancelled");
    }
    error = ovc_file_list_stream_create(task, &vector, out);
    if (error != NULL) {
        ovc_file_item_vector_clear(&vector);
    }
    return error;
}

/* ------------------------------------------------------------------------- */
/* Layer state lifetime and connection-table operations. */

#if !defined(_WIN32) && !defined(__GNUC__) && !defined(__clang__)
static ovc_mutex g_ovc_file_reference_mutex = OVC_MUTEX_INITIALIZER;
#endif
static ovc_mutex g_ovc_file_connection_id_mutex = OVC_MUTEX_INITIALIZER;
static uint64_t g_ovc_file_connection_id;

static uint64_t ovc_file_next_connection_id(void)
{
    uint64_t id;

    (void)ovc_mutex_lock(&g_ovc_file_connection_id_mutex);
    id = g_ovc_file_connection_id++;
    (void)ovc_mutex_unlock(&g_ovc_file_connection_id_mutex);
    return id;
}

static bool ovc_file_reference_retain(volatile long *references)
{
#if defined(_WIN32)
    long current;

    current = InterlockedCompareExchange(references, 0, 0);
    for (;;) {
        long observed;

        if (current <= 0 || current == LONG_MAX) {
            return false;
        }
        observed = InterlockedCompareExchange(references,
                                              current + 1,
                                              current);
        if (observed == current) {
            return true;
        }
        current = observed;
    }
#elif defined(__GNUC__) || defined(__clang__)
    long current;

    current = __sync_val_compare_and_swap(references, 0L, 0L);
    for (;;) {
        if (current <= 0 || current == LONG_MAX) {
            return false;
        }
        if (__sync_bool_compare_and_swap(references,
                                         current,
                                         current + 1)) {
            return true;
        }
        current = __sync_val_compare_and_swap(references, 0L, 0L);
    }
#else
    bool retained;

    (void)ovc_mutex_lock(&g_ovc_file_reference_mutex);
    retained = *references > 0 && *references < LONG_MAX;
    if (retained) {
        ++*references;
    }
    (void)ovc_mutex_unlock(&g_ovc_file_reference_mutex);
    return retained;
#endif
}

static bool ovc_file_reference_release(volatile long *references)
{
#if defined(_WIN32)
    return InterlockedDecrement(references) == 0;
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_sub_and_fetch(references, 1L) == 0;
#else
    bool last;

    (void)ovc_mutex_lock(&g_ovc_file_reference_mutex);
    --*references;
    last = *references == 0;
    (void)ovc_mutex_unlock(&g_ovc_file_reference_mutex);
    return last;
#endif
}

static ovc_file_layer *ovc_file_layer_retain(ovc_file_layer *layer)
{
    if (layer == NULL ||
        !ovc_file_reference_retain(&layer->references.value)) {
        return NULL;
    }
    return layer;
}

#if defined(OVC_FILE_BACKEND_TEST_MAIN)
/* A Layer can retire on a runtime worker -- the task that outlives a
 * completion callback drops the last reference there -- so the test-only
 * destruction counter and any test read of a live reference count go
 * through the same primitives the reference count itself uses. */
static long ovc_file_test_counter_load(volatile long *counter)
{
#if defined(_WIN32)
    return InterlockedCompareExchange(counter, 0, 0);
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_val_compare_and_swap(counter, 0L, 0L);
#else
    long current;

    (void)ovc_mutex_lock(&g_ovc_file_reference_mutex);
    current = *counter;
    (void)ovc_mutex_unlock(&g_ovc_file_reference_mutex);
    return current;
#endif
}

static void ovc_file_test_counter_bump(volatile long *counter)
{
#if defined(_WIN32)
    (void)InterlockedIncrement(counter);
#elif defined(__GNUC__) || defined(__clang__)
    (void)__sync_add_and_fetch(counter, 1L);
#else
    (void)ovc_mutex_lock(&g_ovc_file_reference_mutex);
    ++*counter;
    (void)ovc_mutex_unlock(&g_ovc_file_reference_mutex);
#endif
}

static volatile long g_ovc_file_layer_test_destroy_count;
#endif

static void ovc_file_watch_hub_shutdown(ovc_file_layer *layer);
static void ovc_file_watch_test_hub_remember(ovc_file_watch_hub *hub);
static void ovc_file_watch_test_hub_forget(ovc_file_watch_hub *hub);
#if defined(_WIN32)
static void ovc_file_watch_native_win32_complete(ovc_file_watch_hub *hub,
                                                 OVERLAPPED *overlapped);
static void ovc_file_watch_test_note_teardown_drain(void);
static void ovc_file_watch_test_descent(const char *path, bool after_open);
#endif

static void ovc_file_layer_destroy_task(void *argument)
{
    ovc_file_layer *layer = (ovc_file_layer *)argument;
    ovc_file_watch_hub *hub = &layer->watch_hub;
    size_t index;

    if (hub->scheduler.joinable && ovc_thread_join(&hub->scheduler) != 0) {
        abort();
    }
    for (index = 0; index < hub->scanner_count; ++index) {
        if (hub->scanners[index].joinable &&
            ovc_thread_join(&hub->scanners[index]) != 0) {
            abort();
        }
    }
    free(hub->scanners);
    ovc_file_watch_test_hub_forget(hub);
#if defined(__linux__)
    /* Every group was destroyed with its members, which released each
     * descriptor; closing the instance drops any the kernel still holds. */
    if (hub->native_fd >= 0) {
        (void)close(hub->native_fd);
    }
    if (hub->wake_fd >= 0) {
        (void)close(hub->wake_fd);
    }
    for (index = 0; index < hub->native_watch_count; ++index) {
        free(hub->native_watches[index].groups);
    }
    free(hub->native_watches);
    free(hub->native_pending_removals);
#elif defined(_WIN32)
    if (hub->native_port != NULL) {
        /* Every group was destroyed with its members, which cancelled each
         * group's read. A read whose completion the scheduler had not
         * dequeued when it exited still owns its OVERLAPPED and buffer;
         * nothing else dequeues from the port now, so wait for each of
         * those packets here before the port closes. */
        while (hub->native_closing != NULL) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            OVERLAPPED *overlapped = NULL;
            if (!GetQueuedCompletionStatus(hub->native_port, &bytes, &key,
                                           &overlapped, INFINITE) &&
                overlapped == NULL) {
                abort();
            }
            if (overlapped != NULL) {
                ovc_file_watch_native_win32_complete(hub, overlapped);
                ovc_file_watch_test_note_teardown_drain();
            }
        }
        (void)CloseHandle(hub->native_port);
    }
#endif
    (void)ovc_cond_destroy(&hub->changed);
    (void)ovc_mutex_destroy(&hub->mutex);
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
    ovc_file_test_counter_bump(&g_ovc_file_layer_test_destroy_count);
#endif
    for (index = 0; index < layer->connection_count; ++index) {
        ovc_file_connection_destroy(&layer->connections[index]);
    }
    free(layer->connections);
    free(layer->name);
    (void)ovc_mutex_destroy(&layer->mutex);
    free(layer);
}

static void ovc_file_layer_release(ovc_file_layer *layer)
{
    if (layer != NULL &&
        ovc_file_reference_release(&layer->references.value)) {
        ovc_file_watch_hub_shutdown(layer);
    }
}

static int64_t ovc_file_now_unix_ms(void)
{
    time_t now;

    now = time(NULL);
    if (now < 0) {
        return 0;
    }
    if ((uint64_t)now > (uint64_t)INT64_MAX / UINT64_C(1000)) {
        return INT64_MAX;
    }
    return (int64_t)now * INT64_C(1000);
}

/* ------------------------------------------------------------------------- */
/* Shared directory scan hub and its push/pull members. */

static void ovc_file_watch_sync_success(int result)
{
    if (result != 0) {
        abort();
    }
}

static void ovc_file_watch_snapshot_clear(
    ovc_file_watch_snapshot *snapshot)
{
    size_t index;

    if (snapshot == NULL) {
        return;
    }
    for (index = 0; index < snapshot->len; ++index) {
        free(snapshot->items[index].address);
    }
    free(snapshot->items);
    memset(snapshot, 0, sizeof(*snapshot));
}

static void ovc_file_watch_changes_clear(ovc_file_watch_changes *changes)
{
    size_t index;

    if (changes == NULL) {
        return;
    }
    for (index = 0; index < changes->len; ++index) {
        free(changes->items[index].address);
    }
    free(changes->items);
    memset(changes, 0, sizeof(*changes));
}

#if defined(__linux__)
static void ovc_file_watch_dirs_clear(ovc_file_watch_dirs *dirs)
{
    size_t index;
    for (index = 0; index < dirs->len; ++index) {
        free(dirs->items[index].path);
    }
    free(dirs->items);
    memset(dirs, 0, sizeof(*dirs));
}
#endif

#if !defined(_WIN32)
/* Bookkeeping for the native source only: a list that cannot grow marks
 * itself exhausted and the scan goes on, so a member never sees an error
 * for it. */
static void ovc_file_watch_dirs_push(ovc_file_watch_dirs *dirs,
                                     const char *path,
                                     uint64_t device,
                                     uint64_t inode)
{
    ovc_file_watch_dir *item;
    if (dirs->exhausted) {
        return;
    }
    if (dirs->len == dirs->capacity) {
        size_t capacity = dirs->capacity == 0 ? 16 : dirs->capacity * 2;
        ovc_file_watch_dir *items = NULL;
        if (capacity > dirs->capacity && capacity <= SIZE_MAX / sizeof(*items)) {
            items = (ovc_file_watch_dir *)realloc(dirs->items,
                                                  capacity * sizeof(*items));
        }
        if (items == NULL) {
            dirs->exhausted = true;
            return;
        }
        dirs->items = items;
        dirs->capacity = capacity;
    }
    item = &dirs->items[dirs->len];
    item->path = ovc_file_string_duplicate(path);
    if (item->path == NULL) {
        dirs->exhausted = true;
        return;
    }
    item->device = device;
    item->inode = inode;
    ++dirs->len;
}
#endif

#if defined(__linux__)
static int ovc_file_watch_compare_dirs(const void *left, const void *right)
{
    return strcmp(((const ovc_file_watch_dir *)left)->path,
                  ((const ovc_file_watch_dir *)right)->path);
}
#endif

static OvStoragePlugin_Error *ovc_file_watch_snapshot_reserve(
    ovc_file_watch_snapshot *snapshot)
{
    size_t capacity;
    ovc_file_watch_entry *items;

    if (snapshot->len < snapshot->capacity) {
        return NULL;
    }
    capacity = snapshot->capacity == 0 ? 16 : snapshot->capacity * 2;
    if (capacity < snapshot->capacity ||
        capacity > SIZE_MAX / sizeof(*items)) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "file watch snapshot is too large");
    }
    items = (ovc_file_watch_entry *)realloc(
        snapshot->items, capacity * sizeof(*items));
    if (items == NULL) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "could not grow file watch snapshot");
    }
    snapshot->items = items;
    snapshot->capacity = capacity;
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_watch_snapshot_push(
    ovc_file_watch_snapshot *snapshot,
    const char *address,
    const ovc_file_stat *info)
{
    OvStoragePlugin_Error *error;
    ovc_file_watch_entry *entry;

    error = ovc_file_watch_snapshot_reserve(snapshot);
    if (error != NULL) {
        return error;
    }
    entry = &snapshot->items[snapshot->len];
    memset(entry, 0, sizeof(*entry));
    entry->address = ovc_file_string_duplicate(address);
    entry->info = *info;
    ++snapshot->len;
    return NULL;
}

#if defined(_WIN32)

/* The ntdll entry points the Windows scan uses, with the structures they
 * take, spelled out so that no driver-kit header is needed. Every supported
 * Windows exports all of them. */
typedef struct ovc_file_nt_unicode_string {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} ovc_file_nt_unicode_string;

typedef struct ovc_file_nt_object_attributes {
    ULONG Length;
    HANDLE RootDirectory;
    ovc_file_nt_unicode_string *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} ovc_file_nt_object_attributes;

typedef struct ovc_file_nt_io_status_block {
    ULONG_PTR Status;
    ULONG_PTR Information;
} ovc_file_nt_io_status_block;

typedef struct ovc_file_nt_network_open_information {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
} ovc_file_nt_network_open_information;

typedef LONG(WINAPI *ovc_file_nt_open_file_fn)(
    PHANDLE, ACCESS_MASK, ovc_file_nt_object_attributes *,
    ovc_file_nt_io_status_block *, ULONG, ULONG);
typedef LONG(WINAPI *ovc_file_nt_query_information_file_fn)(
    HANDLE, ovc_file_nt_io_status_block *, PVOID, ULONG, int);
typedef ULONG(WINAPI *ovc_file_nt_status_to_error_fn)(LONG);
typedef LONG(WINAPI *ovc_file_nt_last_status_fn)(void);

typedef struct ovc_file_ntdll {
    ovc_file_nt_open_file_fn open_file;
    ovc_file_nt_query_information_file_fn query_information;
    ovc_file_nt_status_to_error_fn status_to_error;
    ovc_file_nt_last_status_fn last_status;
} ovc_file_ntdll;

/* Published together before any call whose last NT status we inspect. */
static ovc_file_ntdll g_ovc_file_ntdll;

static BOOL CALLBACK ovc_file_win32_load_ntdll(INIT_ONCE *once, void *parameter,
                                               void **context)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    (void)once;
    (void)parameter;
    (void)context;
    if (ntdll != NULL) {
        g_ovc_file_ntdll.open_file = (ovc_file_nt_open_file_fn)GetProcAddress(
            ntdll, "NtOpenFile");
        g_ovc_file_ntdll.query_information =
            (ovc_file_nt_query_information_file_fn)GetProcAddress(
                ntdll, "NtQueryInformationFile");
        g_ovc_file_ntdll.status_to_error =
            (ovc_file_nt_status_to_error_fn)GetProcAddress(
                ntdll, "RtlNtStatusToDosError");
        g_ovc_file_ntdll.last_status = (ovc_file_nt_last_status_fn)GetProcAddress(
            ntdll, "RtlGetLastNtStatus");
    }
    return TRUE;
}

static void ovc_file_win32_prepare_ntdll(void)
{
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    (void)InitOnceExecuteOnce(&once, ovc_file_win32_load_ntdll, NULL, NULL);
}

#define OVC_FILE_NT_SYNCHRONOUS_IO_NONALERT 0x00000020UL
#define OVC_FILE_NT_OPEN_FOR_BACKUP_INTENT 0x00004000UL
#define OVC_FILE_NT_OPEN_REPARSE_POINT 0x00200000UL
#define OVC_FILE_NT_NETWORK_OPEN_INFORMATION 34
#define OVC_FILE_NT_STATUS_DELETE_PENDING ((LONG)0xC0000056L)

/* Whether the last failed call on this thread failed with
 * STATUS_DELETE_PENDING, which Win32 reports as ERROR_ACCESS_DENIED like a
 * real denial. Read from ntdll's RtlGetLastNtStatus, present on every
 * supported Windows; false when it cannot be read. */
static bool ovc_file_win32_last_status_delete_pending(void)
{
    return g_ovc_file_ntdll.last_status != NULL &&
           g_ovc_file_ntdll.last_status() == OVC_FILE_NT_STATUS_DELETE_PENDING;
}

/* Whether the entry at `path` is gone or on its way out: absent now, or
 * with its delete pending, either refusing the open with
 * STATUS_DELETE_PENDING or opening and reporting DeletePending. A real
 * denial of the attribute-only open is neither: the entry is there. */
static bool ovc_file_watch_win32_entry_departed(const char *path)
{
    wchar_t *wide = ovc_file_utf8_to_wide(path);
    FILE_STANDARD_INFO standard;
    HANDLE handle;
    bool pending;
    if (wide == NULL) {
        return false;
    }
    ovc_file_win32_prepare_ntdll();
    handle = CreateFileW(wide, FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                         NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        bool delete_pending = error == ERROR_ACCESS_DENIED &&
                              ovc_file_win32_last_status_delete_pending();
        free(wide);
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ||
               error == ERROR_DELETE_PENDING || delete_pending;
    }
    free(wide);
    pending = GetFileInformationByHandleEx(handle, FileStandardInfo, &standard,
                                           sizeof(standard)) &&
              standard.DeletePending;
    (void)CloseHandle(handle);
    return pending;
}

/* FILE_FULL_DIR_INFO and its information class (Windows 8), spelled out so
 * the header's _WIN32_WINNT floor need not rise for them. */
typedef struct ovc_file_win32_full_dir_info {
    DWORD NextEntryOffset;
    DWORD FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    DWORD FileAttributes;
    DWORD FileNameLength;
    DWORD EaSize;
    WCHAR FileName[1];
} ovc_file_win32_full_dir_info;
#define OVC_FILE_WIN32_FULL_DIRECTORY_INFO ((FILE_INFO_BY_HANDLE_CLASS)14)

/* Reads a directory's entries through a handle open on it. */
typedef struct ovc_file_win32_dir_reader {
    HANDLE directory;
    unsigned char *buffer;
    DWORD offset;
    bool buffered;
    /* FileFullDirectoryInfo until the file system refuses that class
     * (before Windows 8, some redirectors); FileIdBothDirectoryInfo then. */
    bool id_both;
} ovc_file_win32_dir_reader;

#define OVC_FILE_WIN32_DIR_BUFFER_SIZE 65536U

/* The next entry as a WIN32_FIND_DATAW (name, attributes, size and write
 * time filled): 1, 0 at the end, -1 with the Win32 error in *out_error. */
static int ovc_file_win32_dir_next(ovc_file_win32_dir_reader *reader,
                                   WIN32_FIND_DATAW *out,
                                   DWORD *out_error)
{
    const WCHAR *name;
    size_t name_length;
    DWORD next;
    LARGE_INTEGER size;
    LARGE_INTEGER write_time;
    DWORD attributes;
    while (!reader->buffered) {
        DWORD error;
        if (GetFileInformationByHandleEx(
                reader->directory,
                reader->id_both ? FileIdBothDirectoryInfo
                                : OVC_FILE_WIN32_FULL_DIRECTORY_INFO,
                reader->buffer, OVC_FILE_WIN32_DIR_BUFFER_SIZE)) {
            reader->offset = 0;
            reader->buffered = true;
            break;
        }
        error = GetLastError();
        if (error == ERROR_NO_MORE_FILES) {
            return 0;
        }
        if (!reader->id_both &&
            (error == ERROR_INVALID_PARAMETER ||
             error == ERROR_INVALID_FUNCTION || error == ERROR_NOT_SUPPORTED)) {
            reader->id_both = true;
            continue;
        }
        *out_error = error;
        return -1;
    }
    if (reader->id_both) {
        const FILE_ID_BOTH_DIR_INFO *entry =
            (const FILE_ID_BOTH_DIR_INFO *)(reader->buffer + reader->offset);
        name = entry->FileName;
        name_length = entry->FileNameLength / sizeof(WCHAR);
        next = entry->NextEntryOffset;
        size = entry->EndOfFile;
        write_time = entry->LastWriteTime;
        attributes = entry->FileAttributes;
    } else {
        const ovc_file_win32_full_dir_info *entry =
            (const ovc_file_win32_full_dir_info *)(reader->buffer +
                                                   reader->offset);
        name = entry->FileName;
        name_length = entry->FileNameLength / sizeof(WCHAR);
        next = entry->NextEntryOffset;
        size = entry->EndOfFile;
        write_time = entry->LastWriteTime;
        attributes = entry->FileAttributes;
    }
    memset(out, 0, sizeof(*out));
    if (name_length >= sizeof(out->cFileName) / sizeof(out->cFileName[0])) {
        *out_error = ERROR_FILENAME_EXCED_RANGE;
        return -1;
    }
    memcpy(out->cFileName, name, name_length * sizeof(WCHAR));
    out->cFileName[name_length] = L'\0';
    out->dwFileAttributes = attributes;
    out->nFileSizeHigh = (DWORD)((uint64_t)size.QuadPart >> 32);
    out->nFileSizeLow = (DWORD)((uint64_t)size.QuadPart & UINT64_C(0xffffffff));
    out->ftLastWriteTime.dwLowDateTime = write_time.LowPart;
    out->ftLastWriteTime.dwHighDateTime = (DWORD)write_time.HighPart;
    if (next == 0) {
        reader->buffered = false;
    } else {
        reader->offset += next;
    }
    return 1;
}

/* Describe the entry `name` of the directory open as `directory` by the file
 * itself. The entry is opened relative to that handle, so no path is walked
 * from a root and nothing but the listed directory is consulted, and a
 * reparse point standing there by now is opened as itself, never followed.
 * The size, write time and attributes come from the open file, so they are
 * current while a writer holds it open and whichever of its hard links was
 * written through. 0 with the attributes the entry has now in
 * `out_attributes`; -1 with the Win32 error in `out_error`, which is
 * ERROR_FILE_NOT_FOUND for an entry whose delete is pending. */
static int ovc_file_win32_stat_child(HANDLE directory,
                                     const wchar_t *name,
                                     ovc_file_stat *out,
                                     DWORD *out_attributes,
                                     DWORD *out_error)
{
    const ovc_file_ntdll *ntdll = &g_ovc_file_ntdll;
    ovc_file_nt_unicode_string unicode;
    ovc_file_nt_object_attributes attributes;
    ovc_file_nt_io_status_block io;
    ovc_file_nt_network_open_information info;
    HANDLE handle;
    size_t length;
    LONG status;
    FILETIME write_time;

    if (ovc_file_test_win32_attributes_refused(name, out_error)) {
        return -1;
    }
    ovc_file_win32_prepare_ntdll();
    if (ntdll->open_file == NULL || ntdll->query_information == NULL ||
        ntdll->status_to_error == NULL) {
        *out_error = ERROR_PROC_NOT_FOUND;
        return -1;
    }
    length = wcslen(name) * sizeof(wchar_t);
    if (length > 0xfffeU) {
        *out_error = ERROR_FILENAME_EXCED_RANGE;
        return -1;
    }
    unicode.Length = (USHORT)length;
    unicode.MaximumLength = (USHORT)length;
    unicode.Buffer = (PWSTR)name;
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = (ULONG)sizeof(attributes);
    attributes.RootDirectory = directory;
    attributes.ObjectName = &unicode;
    memset(&io, 0, sizeof(io));
    memset(&info, 0, sizeof(info));
    handle = NULL;
    status = ntdll->open_file(
        &handle, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes, &io,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OVC_FILE_NT_SYNCHRONOUS_IO_NONALERT |
            OVC_FILE_NT_OPEN_FOR_BACKUP_INTENT |
            OVC_FILE_NT_OPEN_REPARSE_POINT);
    if (status >= 0) {
        status = ntdll->query_information(
            handle, &io, &info, (ULONG)sizeof(info),
            OVC_FILE_NT_NETWORK_OPEN_INFORMATION);
        (void)CloseHandle(handle);
    }
    if (status < 0) {
        *out_error = status == OVC_FILE_NT_STATUS_DELETE_PENDING
            ? ERROR_FILE_NOT_FOUND
            : (DWORD)ntdll->status_to_error(status);
        return -1;
    }
    write_time.dwLowDateTime = info.LastWriteTime.LowPart;
    write_time.dwHighDateTime = (DWORD)info.LastWriteTime.HighPart;
    ovc_file_win32_info_to_stat(
        info.FileAttributes,
        (DWORD)((uint64_t)info.EndOfFile.QuadPart >> 32),
        (DWORD)((uint64_t)info.EndOfFile.QuadPart & UINT64_C(0xffffffff)),
        write_time, out);
    *out_attributes = info.FileAttributes;
    return 0;
}

static int ovc_file_watch_compare_entries(const void *left,
                                          const void *right);

/* The entry at `address` in a sorted snapshot, or NULL. */
static const ovc_file_watch_entry *ovc_file_watch_snapshot_find(
    const ovc_file_watch_snapshot *snapshot,
    const char *address)
{
    ovc_file_watch_entry key;
    if (snapshot->len == 0) {
        return NULL;
    }
    memset(&key, 0, sizeof(key));
    key.address = (char *)address;
    return (const ovc_file_watch_entry *)bsearch(
        &key, snapshot->items, snapshot->len, sizeof(*snapshot->items),
        ovc_file_watch_compare_entries);
}

/* Push an entry and the directory record it was listed with. */
static OvStoragePlugin_Error *ovc_file_watch_snapshot_push_listed(
    ovc_file_watch_snapshot *snapshot,
    const char *address,
    const ovc_file_stat *info,
    const WIN32_FIND_DATAW *record)
{
    OvStoragePlugin_Error *error =
        ovc_file_watch_snapshot_push(snapshot, address, info);
    if (error == NULL && record != NULL) {
        ovc_file_watch_entry *entry = &snapshot->items[snapshot->len - 1];
        entry->has_record = true;
        entry->record_attributes = record->dwFileAttributes;
        entry->record_size = ((uint64_t)record->nFileSizeHigh << 32) |
                             record->nFileSizeLow;
        entry->record_write_time =
            ((uint64_t)record->ftLastWriteTime.dwHighDateTime << 32) |
            record->ftLastWriteTime.dwLowDateTime;
    }
    return error;
}

/* Whether a scan woken by the port may keep the previous scan's description
 * of a file: the previous scan listed it with the same record. */
static bool ovc_file_watch_record_unchanged(
    const ovc_file_watch_entry *previous,
    const WIN32_FIND_DATAW *record)
{
    return previous != NULL && previous->has_record &&
           previous->record_attributes == record->dwFileAttributes &&
           previous->record_size == (((uint64_t)record->nFileSizeHigh << 32) |
                                     record->nFileSizeLow) &&
           previous->record_write_time ==
               (((uint64_t)record->ftLastWriteTime.dwHighDateTime << 32) |
                record->ftLastWriteTime.dwLowDateTime);
}

/* Scan the directory at `path`. It is opened once, and its entries are read
 * through that handle: a directory renamed away and replaced (by a junction,
 * say) after its parent was listed is not what the handle reads. Under a
 * contained root (`canonical_root` not NULL), the handle's final path must lie
 * inside it, so nothing outside the root is ever listed whatever the path
 * leads to at the moment it is opened. Below that check only reparse-point
 * entries can lead elsewhere, and only they are resolved to a final path.
 *
 * A file is described by the file itself, opened relative to the checked
 * handle (ovc_file_win32_stat_child), because NTFS updates a record's size
 * and write time lazily. If the open refuses access, the directory record
 * describes the file. With a `hint` (the group's previous snapshot, given
 * to a scan the port woke), a file listed with the same record as in the
 * hint keeps the hint's description, so such a scan opens
 * only the files that are new or changed in the listing. A change the
 * record does not show yet (a writer still holding the file open, a write
 * through another hard link) is reported by the next scan without a hint,
 * at most one group interval away. A directory's own size and write time
 * are never compared (see ovc_file_watch_diff), so its record describes
 * it. */
static OvStoragePlugin_Error *ovc_file_watch_scan_directory(
    ovc_file_layer *layer,
    bool recursive,
    const char *path,
    const char *written,
    const char *address,
    const char *canonical_root,
    const ovc_file_watch_snapshot *hint,
    ovc_file_watch_snapshot *snapshot,
    ovc_file_watch_dirs *dirs)
{
    (void)dirs;
    wchar_t *wide;
    WIN32_FIND_DATAW native_entry;
    ovc_file_win32_dir_reader reader;
    OvStoragePlugin_Error *error;
    DWORD read_error = ERROR_SUCCESS;
    int step;

    ovc_file_watch_test_descent(path, false);
    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        return ovc_file_native_error(errno,
                                     "encode watched directory",
                                     path);
    }
    memset(&reader, 0, sizeof(reader));
    reader.directory = CreateFileW(wide, FILE_LIST_DIRECTORY,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE |
                                       FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING,
                                   FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(wide);
    if (reader.directory == INVALID_HANDLE_VALUE) {
        ovc_win32_set_errno(GetLastError());
        return ovc_file_native_error(errno,
                                     "scan watched directory",
                                     path);
    }
    {
        /* A directory replaced by a file since its parent was listed is
         * gone as a directory. */
        BY_HANDLE_FILE_INFORMATION opened;
        if (GetFileInformationByHandle(reader.directory, &opened) &&
            (opened.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            (void)CloseHandle(reader.directory);
            return ovc_file_error(OvStoragePlugin_ErrorCode_NotFound,
                                  "watched directory is no longer a "
                                  "directory");
        }
    }
    if (canonical_root != NULL) {
        char *final_path = ovc_file_native_handle_realpath(reader.directory);
        bool inside = final_path != NULL &&
                      ovc_file_canonical_path_has_prefix(final_path,
                                                         canonical_root);
        if (final_path == NULL) {
            int saved_error = errno;
            (void)CloseHandle(reader.directory);
            return ovc_file_native_error(saved_error,
                                         "resolve watched directory",
                                         path);
        }
        free(final_path);
        if (!inside) {
            (void)CloseHandle(reader.directory);
            return ovc_file_error(
                OvStoragePlugin_ErrorCode_PermissionDenied,
                "file address resolves outside the configured root");
        }
    }
    ovc_file_watch_test_descent(path, true);
    reader.buffer = (unsigned char *)malloc(OVC_FILE_WIN32_DIR_BUFFER_SIZE);
    if (reader.buffer == NULL) {
        (void)CloseHandle(reader.directory);
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "could not allocate a directory buffer");
    }

    error = NULL;
    while ((step = ovc_file_win32_dir_next(&reader, &native_entry,
                                           &read_error)) > 0) {
        char *name;
        char *child_path;
        char *child_address;
        char *checked_path;
        ovc_file_stat info;
        DWORD child_error = ERROR_SUCCESS;
        int stat_errno = 0;
        bool contained;
        bool is_link;
        bool refused_link = false;
        OvStoragePlugin_Error *scope_error;

        name = ovc_file_wide_name_to_utf8(native_entry.cFileName);
        if (name == NULL) {
            error = ovc_file_native_error(errno,
                                          "decode watched entry",
                                          path);
            break;
        }
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
            ovc_file_is_internal_entry(name)) {
            free(name);
        } else {
            memset(&info, 0, sizeof(info));
            child_path = ovc_path_join(path, name);
            child_address = NULL;
            is_link = (native_entry.dwFileAttributes &
                       FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (!is_link && (native_entry.dwFileAttributes &
                             FILE_ATTRIBUTE_DIRECTORY) != 0) {
                ovc_file_win32_info_to_stat(native_entry.dwFileAttributes,
                                            native_entry.nFileSizeHigh,
                                            native_entry.nFileSizeLow,
                                            native_entry.ftLastWriteTime,
                                            &info);
            } else if (!is_link) {
                /* Never looked up by name from the root: whatever stands at
                 * the path by then, a link out of the root included, is not
                 * what the checked handle lists. */
                const ovc_file_watch_entry *previous = NULL;
                DWORD live_attributes = 0;
                if (hint != NULL) {
                    char *file_address =
                        ovc_file_join_address(address, name, false);
                    if (file_address != NULL) {
                        previous = ovc_file_watch_snapshot_find(hint,
                                                                file_address);
                        free(file_address);
                    }
                }
                if (ovc_file_watch_record_unchanged(previous, &native_entry)) {
                    info = previous->info;
                } else {
                    int result = ovc_file_win32_stat_child(
                        reader.directory, native_entry.cFileName, &info,
                        &live_attributes, &child_error);
                    if (result == 0) {
                        /* A replacement reparse point needs a scope check. */
                        is_link = (live_attributes &
                                   FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                    } else if (ovc_file_win32_stat_refused(child_error)) {
                        /* ovc_file_collect_list describes this entry from
                         * the same record, so a list subscription receives
                         * the current description when the record changes. */
                        ovc_file_win32_find_record_stat(&native_entry, &info);
                        child_error = ERROR_SUCCESS;
                    }
                }
            }
            if (is_link && child_path != NULL &&
                ovc_file_native_stat_path_raw(child_path, &info,
                                              &child_error, true) != 0) {
                if (ovc_file_win32_stat_refused(child_error)) {
                    /* A replacement link already has its own attributes from
                     * stat_child. A link seen in the listing has its record. */
                    if ((native_entry.dwFileAttributes &
                         FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        ovc_file_win32_find_record_stat(&native_entry, &info);
                    }
                    refused_link = true;
                    child_error = ERROR_SUCCESS;
                } else if (child_error == ERROR_SUCCESS) {
                    /* The path could not be encoded; its errno says why. */
                    child_error = ERROR_NOT_ENOUGH_MEMORY;
                    stat_errno = errno;
                }
            }
            if (child_path == NULL || child_error != ERROR_SUCCESS) {
                int native_error;

                native_error = child_path == NULL ? errno
                    : stat_errno != 0 ? stat_errno
                    : ovc_win32_errno_for(child_error);
                if (child_path != NULL &&
                    (native_error == ENOENT || native_error == ENOTDIR)) {
                    free(child_path);
                    free(name);
                    goto next_watch_entry;
                }
                error = ovc_file_native_error(
                    native_error,
                    "stat watched entry",
                    child_path == NULL ? path : child_path);
                free(child_path);
                free(name);
                break;
            }
            child_address = ovc_file_join_address(address,
                                                  name,
                                                  info.is_directory);
            scope_error = NULL;
            checked_path = NULL;
            /* Only a reparse point can lead outside the directory that
             * lists it, and the scan starts at a root it has just checked
             * and descends only into directories that are not reparse
             * points, so every other entry is contained already. Resolving
             * each one opens it, which is most of a scan's cost on Windows. */
            contained = true;
            if (is_link) {
                checked_path = ovc_file_resolve_path(layer,
                                                     child_address,
                                                     NULL,
                                                     &scope_error);
                /* The entry is described from `child_path`, and its
                 * address need not resolve to that path: a narrower root
                 * that folds case can spell the address as another entry.
                 * So the path described is itself held to the jail. */
                if (checked_path != NULL && canonical_root != NULL &&
                    ovc_file_validate_canonical_scope(child_path,
                                                      canonical_root,
                                                      &scope_error) != 0) {
                    free(checked_path);
                    checked_path = NULL;
                }
                contained = checked_path != NULL;
            }
            if (!contained &&
                ((refused_link && scope_error->code ==
                                      OvStoragePlugin_ErrorCode_PermissionDenied) ||
                 ovc_file_watch_win32_entry_departed(child_path))) {
                /* Omit a refused link whose containment cannot be verified,
                 * as list does. An entry deleted between the enumeration and
                 * this check is also absent from the snapshot. */
                ovc_file_error_destroy(scope_error);
            } else if (!contained) {
                error = scope_error;
            } else if (info.is_directory) {
                error = ovc_file_watch_snapshot_push_listed(
                    snapshot, child_address, &info,
                    is_link ? NULL : &native_entry);
                if (error == NULL && recursive &&
                    (native_entry.dwFileAttributes &
                     FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                    /* A subdirectory may lie under a jail its parent does
                     * not: a `confine_to_root` root below an unconfined
                     * watched one. The handles opened from there on are
                     * held to the innermost jail around it, under either
                     * spelling: the one the watch wrote and the one the
                     * root that serves it gave. */
                    char *child_jail = NULL;
                    char *written_child = NULL;
                    const char *child_written =
                        ovc_file_watch_written_child(written, path, name,
                                                     child_path,
                                                     &written_child);
                    const char *child_root;

                    if (child_written == NULL) {
                        error = ovc_file_native_error(errno,
                                                      "join watched entry",
                                                      written);
                    } else if (!ovc_file_innermost_jail(layer, child_written,
                                                        child_path,
                                                        &child_jail) ||
                               !ovc_file_narrower_jail(child_jail,
                                                       canonical_root,
                                                       &child_root)) {
                        /* Nothing below is inside every jail. */
                        error = ovc_file_error(
                            OvStoragePlugin_ErrorCode_PermissionDenied,
                            "file address resolves outside the configured "
                            "root");
                    } else {
                        error = ovc_file_watch_scan_directory(layer,
                                                              recursive,
                                                              child_path,
                                                              child_written,
                                                              child_address,
                                                              child_root,
                                                              hint,
                                                              snapshot,
                                                              dirs);
                    }
                    free(written_child);
                    free(child_jail);
                    /* A subdirectory removed since the listing is absent,
                     * as a vanished entry is above. */
                    if (error != NULL &&
                        (error->code == OvStoragePlugin_ErrorCode_NotFound ||
                         (error->code ==
                              OvStoragePlugin_ErrorCode_PermissionDenied &&
                          ovc_file_watch_win32_entry_departed(child_path)))) {
                        ovc_file_error_destroy(error);
                        error = NULL;
                    }
                }
            } else {
                error = ovc_file_watch_snapshot_push_listed(
                    snapshot, child_address, &info,
                    is_link ? NULL : &native_entry);
            }
            free(checked_path);
            free(child_address);
            free(child_path);
            free(name);
            if (error != NULL) {
                break;
            }
        }

next_watch_entry:
        ;
    }
    if (error == NULL && step < 0) {
        ovc_win32_set_errno(read_error);
        error = ovc_file_native_error(errno,
                                      "iterate watched directory",
                                      path);
    }
    free(reader.buffer);
    (void)CloseHandle(reader.directory);
    return error;
}

#else

/* How often a scan under a jail resolves a path anew, when what the path
 * names changes while it is being looked up, before the scan is refused. */
#define OVC_FILE_WATCH_LOOKUP_ATTEMPTS 3

/* Open a directory to look names up in it only. */
#if defined(O_PATH)
#define OVC_FILE_OPEN_SEARCH O_PATH
#elif defined(O_SEARCH)
#define OVC_FILE_OPEN_SEARCH O_SEARCH
#else
#define OVC_FILE_OPEN_SEARCH O_RDONLY
#endif

#if defined(OVC_FILE_BACKEND_TEST_MAIN)
/* One-shot hooks of a jailed scan, for a test that changes the directory
 * tree at that point: a path has been resolved and is about to be looked
 * up; a link entry is about to be described; an entry seen not
 * to be a link is about to be described. */
static void (*g_ovc_file_watch_test_resolved)(const char *canonical);
static void (*g_ovc_file_watch_test_link)(const char *name);
static void (*g_ovc_file_watch_test_entry)(const char *name);

static void ovc_file_watch_test_run(void (**hook)(const char *),
                                    const char *value)
{
    void (*run)(const char *) = *hook;

    *hook = NULL;
    if (run != NULL) {
        run(value);
    }
}
#else
#define ovc_file_watch_test_run(hook, value) ((void)0)
#endif

/* Whether a lookup failed because a name no longer leads where the resolved
 * path said: it is gone, or is no longer a directory, or has become a
 * link. */
static bool ovc_file_jail_lookup_replaced(int lookup_error)
{
    return lookup_error == ENOENT || lookup_error == ENOTDIR ||
           lookup_error == ELOOP;
}

/* Look up `canonical`, a resolved absolute path, one name at a time from
 * the top of the file system and following no link. A pathname read a
 * second time can run through a name that was replaced by a link since it
 * was resolved. That holds for the names above a jail as for those below
 * it: a jail can lie below a directory that others rename in (a root nested
 * in a wider root, or below the watched directory), and a lookup that began
 * at the jail's path would then begin outside. So every name is looked up,
 * and for a `canonical` that begins with a jail (see ovc_file_jail_resolve)
 * what this reaches is beneath that jail whatever the names have come to
 * be. `out_info`, when given, receives what the last name is, which is not
 * a link. `out_directory`, when given, receives the last name opened as a
 * directory to list. Returns 0, or -1 with errno (see
 * ovc_file_jail_lookup_replaced). */
static int ovc_file_jail_lookup(const char *canonical,
                                struct stat *out_info,
                                int *out_directory)
{
    char *names = ovc_file_string_duplicate(canonical);
    char *name = names;
    const char *last = ".";
    int parent;
    int result = -1;
    int saved;

    while (*name == '/') {
        ++name;
    }
    parent = open("/", OVC_FILE_OPEN_SEARCH | O_DIRECTORY | O_CLOEXEC);
    while (parent >= 0 && *name != '\0') {
        char *next = strchr(name, '/');
        int child;

        if (next == NULL) {
            last = name;
            break;
        }
        *next = '\0';
        child = openat(parent, name, OVC_FILE_OPEN_SEARCH | O_DIRECTORY |
                                         O_NOFOLLOW | O_CLOEXEC);
        saved = errno;
        (void)close(parent);
        errno = saved;
        parent = child;
        name = next + 1;
        while (*name == '/') {
            ++name;
        }
    }
    if (parent >= 0) {
        struct stat info;

        if (fstatat(parent, last, &info, AT_SYMLINK_NOFOLLOW) != 0) {
            /* errno is the lookup's. */
        } else if (S_ISLNK(info.st_mode)) {
            errno = ELOOP;
        } else if (out_directory != NULL &&
                   (*out_directory = openat(parent, last,
                                            O_RDONLY | O_DIRECTORY |
                                                O_NOFOLLOW | O_CLOEXEC)) < 0) {
            /* errno is the open's. */
        } else {
            if (out_info != NULL) {
                *out_info = info;
            }
            result = 0;
        }
        saved = errno;
        (void)close(parent);
        errno = saved;
    }
    saved = errno;
    free(names);
    errno = saved;
    return result;
}

/* Resolve `path`, hold the result to `jail` and look it up following no
 * link (see ovc_file_jail_lookup). The resolved path only says where to
 * look: what is opened or described is what that lookup found, so a name
 * replaced between the two cannot lead it out. A path that changes under
 * the lookup is resolved again, so a rename inside the jail does not end a
 * watch. `*out_canonical`, when given, receives the resolved path; the
 * caller frees it. Returns NULL, or the error: PermissionDenied for a path
 * that resolves outside the jail, the native error otherwise. */
static OvStoragePlugin_Error *ovc_file_jail_resolve(const char *path,
                                                    const char *jail,
                                                    const char *operation,
                                                    struct stat *out_info,
                                                    int *out_directory,
                                                    char **out_canonical)
{
    int attempt;

    for (attempt = 1;; ++attempt) {
        char *canonical = ovc_file_native_realpath(path);
        int lookup_error;

        if (canonical == NULL) {
            return ovc_file_native_error(errno, operation, path);
        }
        if (!ovc_file_canonical_path_has_prefix(canonical, jail)) {
            free(canonical);
            break;
        }
        ovc_file_watch_test_run(&g_ovc_file_watch_test_resolved, canonical);
        if (ovc_file_jail_lookup(canonical, out_info, out_directory) == 0) {
            if (out_canonical != NULL) {
                *out_canonical = canonical;
            } else {
                free(canonical);
            }
            return NULL;
        }
        lookup_error = errno;
        free(canonical);
        if (!ovc_file_jail_lookup_replaced(lookup_error)) {
            return ovc_file_native_error(lookup_error, operation, path);
        }
        if (attempt == OVC_FILE_WATCH_LOOKUP_ATTEMPTS) {
            break;
        }
    }
    return ovc_file_error(OvStoragePlugin_ErrorCode_PermissionDenied,
                          "file address resolves outside the configured root");
}

/* Open the directory a scan lists. Under a `jail` it is opened by a lookup
 * that follows no link (see ovc_file_jail_resolve): `path` may run
 * through a link, and a link redirected since the watch was opened would
 * list a directory outside the jail whose ordinary entries nothing else
 * checks. `*out_canonical` then receives where the directory is, for the
 * links it lists; the caller frees it. */
static OvStoragePlugin_Error *ovc_file_watch_open_directory(
    const char *path,
    const char *jail,
    DIR **out_directory,
    char **out_canonical)
{
    OvStoragePlugin_Error *error;
    int descriptor = -1;

    *out_directory = NULL;
    *out_canonical = NULL;
    if (jail == NULL) {
        *out_directory = opendir(path);
        return *out_directory != NULL
            ? NULL
            : ovc_file_native_error(errno, "scan watched directory", path);
    }
    error = ovc_file_jail_resolve(path, jail, "scan watched directory", NULL,
                                  &descriptor, out_canonical);
    if (error != NULL) {
        return error;
    }
    *out_directory = fdopendir(descriptor);
    if (*out_directory == NULL) {
        int open_error = errno;

        (void)close(descriptor);
        free(*out_canonical);
        *out_canonical = NULL;
        return ovc_file_native_error(open_error, "scan watched directory",
                                     path);
    }
    return NULL;
}

/* Describe what the link `name`, listed in the jailed directory at
 * `directory`, leads to. The description comes from the lookup that holds
 * the target to the jail, not from the handle the link was listed through:
 * the two could reach different files if the directory was replaced since
 * it was opened. Returns 1 with `*out_info`, 0 for a target that is gone
 * (the link is omitted, as a dangling one is), or -1 with `*out_error`. */
static int ovc_file_watch_jailed_link(const char *directory,
                                      const char *name,
                                      const char *jail,
                                      struct stat *out_info,
                                      OvStoragePlugin_Error **out_error)
{
    char *link_path = ovc_path_join(directory, name);
    OvStoragePlugin_Error *error;

    if (link_path == NULL) {
        *out_error = ovc_file_native_error(errno, "join watched entry",
                                           directory);
        return -1;
    }
    ovc_file_watch_test_run(&g_ovc_file_watch_test_link, name);
    error = ovc_file_jail_resolve(link_path, jail, "resolve file path",
                                  out_info, NULL, NULL);
    free(link_path);
    if (error == NULL) {
        return 1;
    }
    if (error->code == OvStoragePlugin_ErrorCode_NotFound) {
        ovc_file_error_destroy(error);
        return 0;
    }
    *out_error = error;
    return -1;
}

static OvStoragePlugin_Error *ovc_file_watch_scan_directory(
    ovc_file_layer *layer,
    bool recursive,
    const char *path,
    const char *written,
    const char *address,
    const char *jail,
    ovc_file_watch_snapshot *snapshot,
    ovc_file_watch_dirs *dirs)
{
    DIR *directory;
    char *canonical;
    OvStoragePlugin_Error *error;

    error = ovc_file_watch_open_directory(path, jail, &directory,
                                          &canonical);
    if (error != NULL) {
        return error;
    }
    for (;;) {
        struct dirent *native_entry;
        char *child_path;
        char *child_address;
        char *checked_path;
        struct stat link_info;
        struct stat target_info;
        ovc_file_stat info;
        OvStoragePlugin_Error *scope_error;

        errno = 0;
        native_entry = readdir(directory);
        if (native_entry == NULL) {
            if (errno != 0) {
                error = ovc_file_native_error(errno,
                                              "iterate watched directory",
                                              path);
            }
            break;
        }
        if (strcmp(native_entry->d_name, ".") == 0 ||
            strcmp(native_entry->d_name, "..") == 0 ||
            ovc_file_is_internal_entry(native_entry->d_name)) {
            continue;
        }
        child_path = ovc_path_join(path, native_entry->d_name);
        if (child_path == NULL) {
            error = ovc_file_native_error(errno,
                                          "join watched entry",
                                          path);
            break;
        }
        /* An entry is described through the handle that lists it, so it
         * is an entry of the directory the jail was checked against even
         * when `path` has come to lead elsewhere since. */
        if (fstatat(dirfd(directory),
                    native_entry->d_name,
                    &link_info,
                    AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                free(child_path);
                continue;
            }
            error = ovc_file_native_error(errno, "stat watched entry",
                                          child_path);
        } else if (jail != NULL && !S_ISLNK(link_info.st_mode)) {
            /* Under a jail an entry seen not to be a link is described as
             * it was seen. A second look that follows links would describe
             * whatever a link put in its place meanwhile leads to. */
            ovc_file_watch_test_run(&g_ovc_file_watch_test_entry,
                                    native_entry->d_name);
            if (ovc_file_stat_from_posix(&link_info, &info) != 0) {
                error = ovc_file_native_error(errno, "stat watched entry",
                                              child_path);
            }
        } else if (fstatat(dirfd(directory), native_entry->d_name,
                           &target_info, 0) != 0 ||
                   ovc_file_stat_from_posix(&target_info, &info) != 0) {
            /* EACCES on a target path component also prevents the containment
             * realpath() below. Omit the link like a dangling link so the
             * scan can report changes to its siblings. */
            if (S_ISLNK(link_info.st_mode) ||
                errno == ENOENT || errno == ENOTDIR) {
                free(child_path);
                continue;
            }
            error = ovc_file_native_error(errno, "stat watched entry",
                                          child_path);
        } else if (jail != NULL) {
            /* Only a link leads out of the directory, which is inside the
             * jail: its target is held to the jail and described from
             * there. */
            int described = ovc_file_watch_jailed_link(
                canonical, native_entry->d_name, jail, &target_info, &error);

            if (described == 0) {
                free(child_path);
                continue;
            }
            if (described > 0 &&
                ovc_file_stat_from_posix(&target_info, &info) != 0) {
                error = ovc_file_native_error(errno, "stat watched entry",
                                              child_path);
            }
        }
        if (error != NULL) {
            free(child_path);
            break;
        }
        child_address = ovc_file_join_address(address,
                                              native_entry->d_name,
                                              info.is_directory);
        scope_error = NULL;
        checked_path = ovc_file_resolve_path(layer,
                                             child_address,
                                             NULL,
                                             &scope_error);
        /* The entry's address need not resolve to the entry described: a
         * narrower root that folds case can spell the address as another
         * entry. So the address is checked as an address here, and what is
         * described was held to the jail above, by the directory that lists
         * it (see ovc_file_watch_open_directory) or, for a link, by its
         * target. */
        if (checked_path == NULL) {
            error = scope_error;
        } else if (info.is_directory) {
            error = ovc_file_watch_snapshot_push(snapshot,
                                                 child_address,
                                                 &info);
            if (error == NULL && recursive &&
                !S_ISLNK(link_info.st_mode)) {
                /* Recorded before the descent, so the list names every
                 * directory whose contents this snapshot covers. */
                /* A subdirectory may lie under a jail its parent does not:
                 * a `confine_to_root` root below an unconfined watched one.
                 * The scan from there on is held to the innermost jail
                 * around it, under either spelling: the one the watch wrote
                 * and the one the root that serves it gave. */
                char *child_jail = NULL;
                char *written_child = NULL;
                const char *child_written;
                const char *child_scan_jail;

                if (dirs != NULL) {
                    ovc_file_watch_dirs_push(dirs, child_path,
                                             (uint64_t)link_info.st_dev,
                                             (uint64_t)link_info.st_ino);
                }
                child_written = ovc_file_watch_written_child(
                    written, path, native_entry->d_name, child_path,
                    &written_child);
                if (child_written == NULL) {
                    error = ovc_file_native_error(errno, "join watched entry",
                                                  written);
                } else if (!ovc_file_innermost_jail(layer, child_written,
                                                    child_path, &child_jail) ||
                           !ovc_file_narrower_jail(child_jail, jail,
                                                   &child_scan_jail)) {
                    /* Nothing below is inside every jail. */
                    error = ovc_file_error(
                        OvStoragePlugin_ErrorCode_PermissionDenied,
                        "file address resolves outside the configured root");
                } else {
                    error = ovc_file_watch_scan_directory(layer,
                                                          recursive,
                                                          child_path,
                                                          child_written,
                                                          child_address,
                                                          child_scan_jail,
                                                          snapshot,
                                                          dirs);
                }
                free(written_child);
                free(child_jail);
                if (error != NULL &&
                    error->code == OvStoragePlugin_ErrorCode_NotFound) {
                    ovc_file_error_destroy(error);
                    error = NULL;
                }
            }
        } else {
            error = ovc_file_watch_snapshot_push(snapshot,
                                                 child_address,
                                                 &info);
        }
        free(checked_path);
        free(child_address);
        free(child_path);
        if (error != NULL) {
            break;
        }
    }
    free(canonical);
    (void)closedir(directory);
    return error;
}

#endif

static int ovc_file_watch_compare_entries(const void *left,
                                          const void *right)
{
    const ovc_file_watch_entry *left_entry;
    const ovc_file_watch_entry *right_entry;

    left_entry = (const ovc_file_watch_entry *)left;
    right_entry = (const ovc_file_watch_entry *)right;
    return strcmp(left_entry->address, right_entry->address);
}

/* `dirs`, when given, receives the directories a recursive scan descended
 * into (the root excluded); it is cleared first and left as scanned even when
 * the scan fails. `hint`, when given, is the group's previous snapshot, whose
 * descriptions a Windows scan may keep for files whose directory record is
 * unchanged (see ovc_file_watch_scan_directory); elsewhere every entry is
 * stat'ed and it is unused. `jail` is the innermost jail the watch's own
 * address resolved under, or NULL, and `written_path` the directory as that
 * address wrote it, or NULL when it wrote `path` (see
 * ovc_file_watch_group). */
static OvStoragePlugin_Error *ovc_file_watch_snapshot_scan(
    ovc_file_layer *layer,
    const char *path,
    const char *written_path,
    const char *jail,
    bool recursive,
    const ovc_file_watch_snapshot *hint,
    ovc_file_watch_snapshot *snapshot,
    ovc_file_watch_dirs *dirs)
{
    OvStoragePlugin_Error *error;
    ovc_file_stat info;
    char *address;
    char *spelled_jail;
    const char *scan_jail;

    memset(snapshot, 0, sizeof(*snapshot));
    if (dirs != NULL) {
        memset(dirs, 0, sizeof(*dirs));
    }
    /* In particular, Win32's empty-directory enumeration must not hide a
     * missing root. Every member receives the root's native NotFound. */
    if (ovc_file_native_stat_path(path, &info) != 0) {
        return ovc_file_native_error(errno, "stat watched directory", path);
    }
    if (!info.is_directory) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                              "file watch prefix is not a directory");
    }
#if defined(_WIN32)
    {
        /* The watched path still resolves as an address. */
        char *root_address = ovc_file_path_to_url(path, true);
        char *checked;
        error = NULL;
        checked = ovc_file_resolve_path(layer, root_address, NULL, &error);
        free(root_address);
        if (checked == NULL) {
            return error;
        }
        free(checked);
    }
#endif
#if !defined(_WIN32)
    if (dirs != NULL) {
        struct stat root_info;
        if (stat(path, &root_info) != 0) {
            return ovc_file_native_error(errno, "stat watched directory", path);
        }
        dirs->root_device = (uint64_t)root_info.st_dev;
        dirs->root_inode = (uint64_t)root_info.st_ino;
    }
#endif
    /* The jail the scan holds to: the inner one of `jail` and the innermost
     * jail that encloses the directory under either spelling, the one the
     * watch wrote and `path`. The entries a scan describes are held to it,
     * and so is every directory it lists, on the handle it lists through
     * (see ovc_file_watch_scan_directory). A jail holds for a path a narrower,
     * unconfined root serves, as in address resolution, whichever spelling
     * that root gave the path; a path no jail encloses follows its links.
     * The connections may have changed since the watch was opened, and two
     * roots that fold case can enclose one spelling: when two of the jails
     * enclose neither one another, nothing is inside both and the scan is
     * refused. */
    if (written_path == NULL) {
        written_path = path;
    }
    spelled_jail = NULL;
    if (!ovc_file_innermost_jail(layer, written_path, path, &spelled_jail) ||
        !ovc_file_narrower_jail(jail, spelled_jail, &scan_jail)) {
        free(spelled_jail);
        return ovc_file_error(
            OvStoragePlugin_ErrorCode_PermissionDenied,
            "file address resolves outside the configured root");
    }
    address = ovc_file_path_to_url(path, true);
#if defined(_WIN32)
    error = ovc_file_watch_scan_directory(layer, recursive, path,
                                           written_path, address, scan_jail,
                                           hint, snapshot, dirs);
#else
    (void)hint;
    error = ovc_file_watch_scan_directory(layer, recursive, path,
                                           written_path, address, scan_jail,
                                           snapshot, dirs);
#endif
    free(spelled_jail);
    free(address);
    if (error != NULL) {
        ovc_file_watch_snapshot_clear(snapshot);
        return error;
    }
    if (snapshot->len > 1) {
        size_t kept = 1;
        size_t index;
        qsort(snapshot->items, snapshot->len, sizeof(*snapshot->items),
              ovc_file_watch_compare_entries);
        /* readdir over a directory being modified can return an entry
         * twice (tmpfs does, under concurrent unlinks). The snapshot is a
         * set keyed by address, or the diff against it would report the
         * repeated entry as Created again and later as Deleted. */
        for (index = 1; index < snapshot->len; ++index) {
            if (strcmp(snapshot->items[index].address,
                       snapshot->items[kept - 1].address) == 0) {
                free(snapshot->items[index].address);
                continue;
            }
            snapshot->items[kept++] = snapshot->items[index];
        }
        snapshot->len = kept;
    }
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_watch_changes_push(
    ovc_file_watch_changes *changes,
    const char *address,
    OvStoragePlugin_ChangeKind kind,
    const ovc_file_stat *current)
{
    size_t capacity;
    ovc_file_watch_change *items;
    ovc_file_watch_change *change;

    if (changes->len == changes->capacity) {
        capacity = changes->capacity == 0 ? 8 : changes->capacity * 2;
        if (capacity < changes->capacity ||
            capacity > SIZE_MAX / sizeof(*items)) {
            return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                                  "file watch diff is too large");
        }
        items = (ovc_file_watch_change *)realloc(
            changes->items, capacity * sizeof(*items));
        if (items == NULL) {
            return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                                  "could not grow file watch diff");
        }
        changes->items = items;
        changes->capacity = capacity;
    }
    change = &changes->items[changes->len++];
    memset(change, 0, sizeof(*change));
    change->address = ovc_file_string_duplicate(address);
    change->kind = kind;
    change->at_unix_ms = ovc_file_now_unix_ms();
    if (current != NULL) {
        change->has_current = true;
        change->current = *current;
    }
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_watch_diff(
    const ovc_file_watch_snapshot *previous,
    const ovc_file_watch_snapshot *current,
    ovc_file_watch_changes *changes)
{
    size_t old_index;
    size_t new_index;
    OvStoragePlugin_Error *error;

    memset(changes, 0, sizeof(*changes));
    old_index = 0;
    new_index = 0;
    error = NULL;
    while (old_index < previous->len || new_index < current->len) {
        const ovc_file_watch_entry *old_entry;
        const ovc_file_watch_entry *new_entry;
        int comparison;

        old_entry = old_index < previous->len
                        ? &previous->items[old_index]
                        : NULL;
        new_entry = new_index < current->len
                        ? &current->items[new_index]
                        : NULL;
        if (old_entry == NULL) {
            comparison = 1;
        } else if (new_entry == NULL) {
            comparison = -1;
        } else {
            comparison = strcmp(old_entry->address, new_entry->address);
        }

        if (comparison < 0) {
            error = ovc_file_watch_changes_push(
                changes,
                old_entry->address,
                OvStoragePlugin_ChangeKind_Deleted,
                NULL);
            ++old_index;
        } else if (comparison > 0) {
            error = ovc_file_watch_changes_push(
                changes,
                new_entry->address,
                OvStoragePlugin_ChangeKind_Created,
                &new_entry->info);
            ++new_index;
        } else {
            /* A directory's inode metadata changes when its children change,
             * but watch_directory reports object changes, not directory
             * roll-ups. Keep directories in the snapshot so their own
             * creation and deletion are observable, while suppressing
             * metadata-only changes for an entry that remains a directory. */
            if (!old_entry->info.is_directory &&
                (old_entry->info.size != new_entry->info.size ||
                 old_entry->info.mtime_unix_nanos !=
                     new_entry->info.mtime_unix_nanos)) {
                error = ovc_file_watch_changes_push(
                    changes,
                    new_entry->address,
                    OvStoragePlugin_ChangeKind_Modified,
                    &new_entry->info);
            }
            ++old_index;
            ++new_index;
        }
        if (error != NULL) {
            ovc_file_watch_changes_clear(changes);
            return error;
        }
    }
    return NULL;
}

static void ovc_file_watch_fill_change(
    const ovc_file_watch_change *change,
    OvStoragePlugin_BackendChangeEvent *out_item)
{
    char *etag;

    memset(out_item, 0, sizeof(*out_item));
    out_item->tag = OvStoragePlugin_BackendChangeEventTag_Object;
    out_item->object.address = ovc_file_owned_string(change->address);
    out_item->object.kind = change->kind;
    if (change->has_current) {
        /* ovc_file_etag mints a host-internal string; the change event
         * crosses the ABI, so copy the etag onto the ABI allocator. */
        etag = ovc_file_etag(&change->current);
        out_item->object.etag.present = true;
        out_item->object.etag.value = ovc_file_owned_string(etag);
        free(etag);
        if (!change->current.is_directory) {
            out_item->object.size.present = true;
            out_item->object.size.value = change->current.size;
        }
        out_item->object.mtime_unix_ms.present = true;
        out_item->object.mtime_unix_ms.value =
            change->current.mtime_unix_ms;
    }
    out_item->object.at_unix_ms = change->at_unix_ms;
}

/* The hook and counter are private cross-TU test seams. Baseline scans do not
 * contribute: the counter measures shared scheduler work. */
static ovc_mutex g_ovc_file_watch_test_mutex = OVC_MUTEX_INITIALIZER;
static size_t g_ovc_file_watch_scans;
static char *g_ovc_file_watch_block_path;
static ovc_completion_latch *g_ovc_file_watch_block_release;
static size_t g_ovc_file_watch_scan_threads;
static ovc_cond g_ovc_file_watch_test_changed = OVC_COND_INITIALIZER;
static bool g_ovc_file_watch_test_round_requested;
static bool g_ovc_file_watch_test_round_completed;
static size_t g_ovc_file_watch_test_round_scans;
/* Hook flags read on hot paths (activation, each inotify_add_watch and
 * statfs classification, each drain of the inotify instance). They are
 * atomic so checking them does not serialize Layers on the test mutex. */
static volatile long g_ovc_file_watch_test_force_remote;
static volatile long g_ovc_file_watch_test_fail_watch;
static volatile long g_ovc_file_watch_test_overflow;
/* Guarded by the test mutex. */
static size_t g_ovc_file_watch_test_overflows;
/* Consumed by the next member activation, which waits on it first. */
static ovc_completion_latch *volatile g_ovc_file_watch_test_activation_hold;
#if defined(_WIN32)
static volatile long g_ovc_file_test_refusal_armed;
/* The test mutex protects the name and the error as a pair. */
static wchar_t *g_ovc_file_test_refused_name;
static DWORD g_ovc_file_test_refused_error;
/* Windows directory handles a native watch holds open, the handles closed by
 * the completion of their cancelled read, and those of them closed by the
 * hub's teardown after its scheduler exited. */
static volatile long g_ovc_file_watch_test_native_open;
static volatile long g_ovc_file_watch_test_native_closed_on_completion;
static volatile long g_ovc_file_watch_test_native_drained_at_teardown;
/* While set, every scheduler sleeps on its condition variable instead of
 * its completion port, so completion packets stay queued. */
static volatile long g_ovc_file_watch_test_hold_completions;
/* Schedulers inside (or about to enter) a wait on their completion port. */
static volatile long g_ovc_file_watch_test_port_waiters;
/* Scans whose PermissionDenied was withheld as the watch's own doing. */
static volatile long g_ovc_file_watch_test_withheld_denials;
/* Under the test mutex: how long each live scan of a native group sleeps
 * before it scans, the live scans of native groups started, and the
 * shortest time from one live scan's end to its group's next live scan. */
static uint64_t g_ovc_file_watch_test_live_scan_delay_ms;
static size_t g_ovc_file_watch_test_live_scans;
static uint64_t g_ovc_file_watch_test_live_scan_min_gap_ns;
#endif

#if defined(__linux__) || defined(_WIN32)
static long ovc_file_watch_flag_load(volatile long *flag)
{
#if defined(_WIN32)
    return InterlockedCompareExchange(flag, 0L, 0L);
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_val_compare_and_swap(flag, 0L, 0L);
#else
    long value;
    (void)ovc_mutex_lock(&g_ovc_file_reference_mutex);
    value = *flag;
    (void)ovc_mutex_unlock(&g_ovc_file_reference_mutex);
    return value;
#endif
}
#endif

static long ovc_file_watch_flag_exchange(volatile long *flag, long value)
{
#if defined(_WIN32)
    return InterlockedExchange(flag, value);
#elif defined(__GNUC__) || defined(__clang__)
    long previous = __sync_val_compare_and_swap(flag, 0L, 0L);
    while (!__sync_bool_compare_and_swap(flag, previous, value)) {
        previous = __sync_val_compare_and_swap(flag, 0L, 0L);
    }
    return previous;
#else
    long previous;
    (void)ovc_mutex_lock(&g_ovc_file_reference_mutex);
    previous = *flag;
    *flag = value;
    (void)ovc_mutex_unlock(&g_ovc_file_reference_mutex);
    return previous;
#endif
}

static ovc_completion_latch *ovc_file_watch_latch_exchange(
    ovc_completion_latch *volatile *slot, ovc_completion_latch *value)
{
#if defined(_WIN32)
    return (ovc_completion_latch *)InterlockedExchangePointer(
        (PVOID volatile *)slot, (PVOID)value);
#elif defined(__GNUC__) || defined(__clang__)
    ovc_completion_latch *previous = __sync_val_compare_and_swap(slot, NULL, NULL);
    while (!__sync_bool_compare_and_swap(slot, previous, value)) {
        previous = __sync_val_compare_and_swap(slot, NULL, NULL);
    }
    return previous;
#else
    ovc_completion_latch *previous;
    (void)ovc_mutex_lock(&g_ovc_file_reference_mutex);
    previous = *slot;
    *slot = value;
    (void)ovc_mutex_unlock(&g_ovc_file_reference_mutex);
    return previous;
#endif
}

/* The source each live group settled on, keyed like the group. A record is
 * written when a group arms or falls back and removed when the group is
 * destroyed, so a test reads the state of the group it watches, never a
 * stale value from an earlier test or another group. */
/* Keyed by (hub, path, recursive): two Layers watching one path keep
 * separate records, and a lookup by path alone finds the newest. */
typedef struct ovc_file_watch_test_mode {
    struct ovc_file_watch_test_mode *next;
    ovc_file_watch_hub *hub;
    /* The live group the record describes. A detached group whose last
     * scan is still running may share the key with its successor; only
     * the owner's destruction removes the record. */
    const ovc_file_watch_group *group;
    char *path;
    bool recursive;
    int mode;
} ovc_file_watch_test_mode;
static ovc_file_watch_test_mode *g_ovc_file_watch_test_modes;

/* Every live hub, so a process-wide hook can wake each scheduler. A hub is
 * listed from Layer creation until just before its descriptors close. */
typedef struct ovc_file_watch_test_hub {
    struct ovc_file_watch_test_hub *next;
    ovc_file_watch_hub *hub;
} ovc_file_watch_test_hub;
static ovc_file_watch_test_hub *g_ovc_file_watch_test_hubs;

static void ovc_file_watch_hub_wake(ovc_file_watch_hub *hub);

static void ovc_file_watch_test_hub_remember(ovc_file_watch_hub *hub)
{
    ovc_file_watch_test_hub *link =
        (ovc_file_watch_test_hub *)ovc_file_callocate(1, sizeof(*link));
    link->hub = hub;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    link->next = g_ovc_file_watch_test_hubs;
    g_ovc_file_watch_test_hubs = link;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

static void ovc_file_watch_test_hub_forget(ovc_file_watch_hub *hub)
{
    ovc_file_watch_test_hub **link;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    for (link = &g_ovc_file_watch_test_hubs; *link != NULL;
         link = &(*link)->next) {
        if ((*link)->hub == hub) {
            ovc_file_watch_test_hub *found = *link;
            *link = found->next;
            free(found);
            break;
        }
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

/* Wake every scheduler so it notices a hook flag at once. Called with the
 * test mutex held; the hub mutex is never taken under it (the scheduler
 * holds them in the opposite order), and a listed hub's descriptors stay
 * open because a hub is forgotten before they close. */
static void ovc_file_watch_test_wake_hubs_locked(void)
{
    ovc_file_watch_test_hub *link;
    for (link = g_ovc_file_watch_test_hubs; link != NULL; link = link->next) {
        ovc_file_watch_hub_wake(link->hub);
    }
}

/* Whether a test's spelling of a path names a group's path. On Windows
 * either separator matches either and letters match without regard to case,
 * as the filesystem matches them, so `C:/tmp/a` finds the group `C:\tmp\a`. */
static bool ovc_file_watch_test_path_equal(const char *left, const char *right)
{
#if defined(_WIN32)
    for (;; ++left, ++right) {
        char a = *left;
        char b = *right;
        if (ovc_path_is_separator(a) && ovc_path_is_separator(b)) {
            continue;
        }
        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (char)(b - 'A' + 'a');
        }
        if (a != b) {
            return false;
        }
        if (a == '\0') {
            return true;
        }
    }
#else
    return strcmp(left, right) == 0;
#endif
}

/* `hub` NULL matches any hub (the newest record first). */
static ovc_file_watch_test_mode **ovc_file_watch_test_mode_find_locked(
    const ovc_file_watch_hub *hub, const char *path, bool recursive)
{
    ovc_file_watch_test_mode **link;
    for (link = &g_ovc_file_watch_test_modes; *link != NULL;
         link = &(*link)->next) {
        if ((hub == NULL || (*link)->hub == hub) &&
            (*link)->recursive == recursive &&
            ovc_file_watch_test_path_equal((*link)->path, path)) {
            break;
        }
    }
    return link;
}

static void ovc_file_watch_test_record_source(ovc_file_watch_hub *hub,
                                              const ovc_file_watch_group *group,
                                              int mode)
{
    ovc_file_watch_test_mode **link;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    link = ovc_file_watch_test_mode_find_locked(hub, group->path,
                                                group->recursive);
    if (*link == NULL) {
        ovc_file_watch_test_mode *record =
            (ovc_file_watch_test_mode *)calloc(1, sizeof(*record));
        if (record != NULL) {
            record->path = ovc_file_string_duplicate(group->path);
            if (record->path == NULL) {
                free(record);
                record = NULL;
            }
        }
        if (record == NULL) {
            ovc_file_watch_sync_success(
                ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
            return;
        }
        record->recursive = group->recursive;
        record->hub = hub;
        record->next = g_ovc_file_watch_test_modes;
        g_ovc_file_watch_test_modes = record;
        link = &g_ovc_file_watch_test_modes;
    }
    (*link)->group = group;
    (*link)->mode = mode;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

static void ovc_file_watch_test_forget_source(const ovc_file_watch_hub *hub,
                                              const ovc_file_watch_group *group)
{
    ovc_file_watch_test_mode **link;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    link = ovc_file_watch_test_mode_find_locked(hub, group->path,
                                                group->recursive);
    if (*link != NULL && (*link)->group == group) {
        ovc_file_watch_test_mode *record = *link;
        *link = record->next;
        free(record->path);
        free(record);
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

/* Private C-harness hooks for the native-source contract tests. They are
 * process-local and compiled into every build so the cc-test harness, which
 * links the shipped sources, can reach them. */
void ovc_file_watch_test_force_remote_filesystem(bool force)
{
    (void)ovc_file_watch_flag_exchange(&g_ovc_file_watch_test_force_remote,
                                       force ? 1L : 0L);
}

void ovc_file_watch_test_fail_next_native_watch(void)
{
    (void)ovc_file_watch_flag_exchange(&g_ovc_file_watch_test_fail_watch, 1L);
}

/* The source of the live group for `native_path` (trailing separators
 * ignored) and `recursive`: 1 native, 0 polling, -1 when no such group has
 * settled yet. A group settles on its first scan, so a test waits for a
 * non-negative answer rather than reading it right after open. */
int ovc_file_watch_test_source_mode(const char *native_path, bool recursive)
{
    char *path = ovc_file_string_duplicate(native_path);
    ovc_file_watch_test_mode **link;
    int mode = -1;
    size_t length;
    if (path == NULL) {
        return -1;
    }
    length = strlen(path);
    while (length > 1 && ovc_path_is_separator(path[length - 1])) {
        path[--length] = '\0';
    }
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    link = ovc_file_watch_test_mode_find_locked(NULL, path, recursive);
    if (*link != NULL) {
        mode = (*link)->mode;
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    free(path);
    return mode;
}

static ovc_file_watch_group *ovc_file_watch_group_find_locked(
    ovc_file_watch_hub *hub, const char *path, bool recursive);
static bool ovc_file_watch_group_quiesce_locked(ovc_file_watch_hub *hub,
                                                ovc_file_watch_group *group,
                                                uint64_t deadline);

/* Wait until nothing that already happened can still start a scan of the
 * live group for `native_path` and `recursive`: no scan in flight, no
 * wake-up pending or due, and (native mode) nothing unread on the inotify
 * descriptor or in the group's completed directory read. Returns 0 when
 * quiet, 1 at the deadline, -1 when no such group has settled. */
int ovc_file_watch_test_quiesce(const char *native_path, bool recursive,
                                uint64_t timeout_ns)
{
    char *path = ovc_file_string_duplicate(native_path);
    ovc_file_watch_test_mode **link;
    ovc_file_watch_hub *hub = NULL;
    ovc_file_watch_group *group;
    size_t length;
    int result;
    if (path == NULL) {
        return -1;
    }
    length = strlen(path);
    while (length > 1 && ovc_path_is_separator(path[length - 1])) {
        path[--length] = '\0';
    }
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    link = ovc_file_watch_test_mode_find_locked(NULL, path, recursive);
    if (*link != NULL) {
        char *group_path = ovc_file_string_duplicate((*link)->path);
        if (group_path != NULL) {
            /* The group is keyed by its own spelling of the path. */
            free(path);
            path = group_path;
            hub = (*link)->hub;
        }
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    if (hub == NULL) {
        free(path);
        return -1;
    }
    /* The record's hub outlives its group, and the group is looked up by
     * key under the hub lock, so neither pointer is trusted past its
     * lifetime. */
    ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
    group = ovc_file_watch_group_find_locked(hub, path, recursive);
    if (group == NULL) {
        result = -1;
    } else {
        result = ovc_file_watch_group_quiesce_locked(
                     hub, group, ovc_monotonic_ns() + timeout_ns) ? 0 : 1;
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
    free(path);
    return result;
}

/* Hold the next member activation (a push member becomes ready only when
 * its opening callback has returned) until `hold` completes, so a test can
 * act on the directory while the member exists but is not yet ready. */
void ovc_file_watch_test_hold_next_activation(ovc_completion_latch *hold)
{
    (void)ovc_file_watch_latch_exchange(&g_ovc_file_watch_test_activation_hold,
                                        hold);
}

/* Simulate a kernel queue overflow: on Linux the next batch of native
 * events the scheduler reads is discarded unread and replaced by
 * IN_Q_OVERFLOW; on Windows the records of the next directory read that
 * completes with any are discarded and it completes as an overflow does,
 * with zero bytes. The flag is consumed only
 * when records were actually discarded, so the loss is real whenever the
 * hook was armed before the activity it should lose. */
void ovc_file_watch_test_inject_overflow(void)
{
    (void)ovc_file_watch_flag_exchange(&g_ovc_file_watch_test_overflow, 1L);
}

/* Keep (or stop keeping) every scheduler off its completion port, so a
 * test can have cancelled reads' packets still queued when a hub's
 * scheduler exits. Windows only; a no-op elsewhere. */
void ovc_file_watch_test_hold_completions(bool hold)
{
#if defined(_WIN32)
    (void)ovc_file_watch_flag_exchange(&g_ovc_file_watch_test_hold_completions,
                                       hold ? 1L : 0L);
    /* A scheduler registers as a port waiter before it reads the flag, so
     * once none is registered after the flag is set, none can enter its
     * port until the hold ends; until then each is woken out of its wait. */
    for (;;) {
        ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
        ovc_file_watch_test_wake_hubs_locked();
        ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
        if (!hold ||
            ovc_file_watch_flag_load(&g_ovc_file_watch_test_port_waiters) == 0) {
            break;
        }
        Sleep(1);
    }
#else
    (void)hold;
#endif
}

#if defined(_WIN32)
/* Whether the scheduler may wait on its port: false while a test holds
 * completions. On true the caller is registered as a port waiter and
 * unregisters when its wait returns. */
static bool ovc_file_watch_test_enter_port_wait(void)
{
    (void)InterlockedIncrement(&g_ovc_file_watch_test_port_waiters);
    if (ovc_file_watch_flag_load(&g_ovc_file_watch_test_hold_completions) != 0) {
        (void)InterlockedDecrement(&g_ovc_file_watch_test_port_waiters);
        return false;
    }
    return true;
}

static void ovc_file_watch_test_note_live_scan(uint64_t previous_end_ns,
                                               uint64_t start_ns)
{
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    ++g_ovc_file_watch_test_live_scans;
    if (previous_end_ns != 0 && start_ns >= previous_end_ns &&
        start_ns - previous_end_ns < g_ovc_file_watch_test_live_scan_min_gap_ns) {
        g_ovc_file_watch_test_live_scan_min_gap_ns = start_ns - previous_end_ns;
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

static void ovc_file_watch_test_slow_live_scan(void)
{
    uint64_t delay_ms;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    delay_ms = g_ovc_file_watch_test_live_scan_delay_ms;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    if (delay_ms != 0) {
        Sleep((DWORD)delay_ms);
    }
}

static void ovc_file_watch_test_note_withheld_denial(void)
{
    (void)InterlockedIncrement(&g_ovc_file_watch_test_withheld_denials);
}

static void ovc_file_watch_test_note_teardown_drain(void)
{
    (void)InterlockedIncrement(&g_ovc_file_watch_test_native_drained_at_teardown);
}
#endif

/* Make every live scan of a native group sleep `delay_ms` before it scans,
 * standing in for a tree whose live scan outlasts the group interval, and
 * restart the live-scan record (Windows; a no-op elsewhere). */
void ovc_file_watch_test_slow_live_scans(uint64_t delay_ms)
{
#if defined(_WIN32)
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    g_ovc_file_watch_test_live_scan_delay_ms = delay_ms;
    g_ovc_file_watch_test_live_scans = 0;
    g_ovc_file_watch_test_live_scan_min_gap_ns = UINT64_MAX;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
#else
    (void)delay_ms;
#endif
}

/* The live scans of native groups started since the record was restarted,
 * and the shortest time from a live scan's end to its group's next live scan
 * start (UINT64_MAX when there was no such pair). Windows; 0 and UINT64_MAX
 * elsewhere. */
void ovc_file_watch_test_live_scan_record(size_t *live_scans,
                                          uint64_t *min_gap_ns)
{
#if defined(_WIN32)
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    *live_scans = g_ovc_file_watch_test_live_scans;
    *min_gap_ns = g_ovc_file_watch_test_live_scan_min_gap_ns;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
#else
    *live_scans = 0;
    *min_gap_ns = UINT64_MAX;
#endif
}

/* Scans whose PermissionDenied the scanner withheld because a handle of the
 * watch kept the deleted root delete-pending (Windows; 0 elsewhere). */
size_t ovc_file_watch_test_withheld_denials(void)
{
#if defined(_WIN32)
    return (size_t)ovc_file_watch_flag_load(
        &g_ovc_file_watch_test_withheld_denials);
#else
    return 0;
#endif
}

/* Handles closed by a hub's teardown draining its port (Windows; 0
 * elsewhere). */
size_t ovc_file_watch_test_native_teardown_drains(void)
{
#if defined(_WIN32)
    return (size_t)ovc_file_watch_flag_load(
        &g_ovc_file_watch_test_native_drained_at_teardown);
#else
    return 0;
#endif
}

/* The Windows native watch counters: directory handles open now, and
 * handles closed so far by the completion packet of their cancelled read.
 * Both stay 0 elsewhere. */
void ovc_file_watch_test_native_handles(size_t *open_handles,
                                        size_t *closed_on_completion)
{
#if defined(_WIN32)
    *open_handles = (size_t)ovc_file_watch_flag_load(
        &g_ovc_file_watch_test_native_open);
    *closed_on_completion = (size_t)ovc_file_watch_flag_load(
        &g_ovc_file_watch_test_native_closed_on_completion);
#else
    *open_handles = 0;
    *closed_on_completion = 0;
#endif
}

#if defined(__linux__) || defined(_WIN32)
static bool ovc_file_watch_test_overflow_armed(void)
{
    return ovc_file_watch_flag_load(&g_ovc_file_watch_test_overflow) != 0;
}

static void ovc_file_watch_test_overflow_consumed(void)
{
    (void)ovc_file_watch_flag_exchange(&g_ovc_file_watch_test_overflow, 0L);
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    ++g_ovc_file_watch_test_overflows;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}
#endif

/* Injected overflows that took effect (records actually discarded). */
size_t ovc_file_watch_test_overflows_injected(void)
{
    size_t count;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    count = g_ovc_file_watch_test_overflows;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    return count;
}

/* Isolated single-hub tests request one complete scheduler round. The
 * scheduler drains existing work, expires every group's deadline, and waits
 * for that work to finish before returning the exact scan-count delta. */
size_t ovc_file_watch_test_scan_round(void)
{
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(30000000000);
    size_t scans;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    g_ovc_file_watch_test_round_completed = false;
    g_ovc_file_watch_test_round_requested = true;
    ovc_file_watch_test_wake_hubs_locked();
    while (!g_ovc_file_watch_test_round_completed) {
        uint64_t now = ovc_monotonic_ns();
        int result;
        if (now >= deadline) {
            abort();
        }
        result = ovc_cond_timedwait_ns(&g_ovc_file_watch_test_changed,
                                       &g_ovc_file_watch_test_mutex,
                                       deadline - now);
        if (result != 0 && result != ETIMEDOUT) {
            abort();
        }
    }
    scans = g_ovc_file_watch_test_round_scans;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    return scans;
}

size_t ovc_file_watch_scan_count(void)
{
    size_t count;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    count = g_ovc_file_watch_scans;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    return count;
}

#if defined(_WIN32)
void ovc_file_test_win32_refuse_attributes(const char *name, unsigned long error)
{
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    free(g_ovc_file_test_refused_name);
    g_ovc_file_test_refused_name = name == NULL ? NULL : ovc_utf8_to_wide(name);
    g_ovc_file_test_refused_error = error;
    (void)ovc_file_watch_flag_exchange(&g_ovc_file_test_refusal_armed,
                                       g_ovc_file_test_refused_name != NULL);
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

static bool ovc_file_test_win32_attributes_refused(const wchar_t *path_or_name,
                                                   DWORD *out_error)
{
    bool refused = false;
    /* The mutex below orders access to the name and error. */
#if defined(_MSC_VER)
    long armed = ReadNoFence(&g_ovc_file_test_refusal_armed);
#else
    long armed = __atomic_load_n(&g_ovc_file_test_refusal_armed, __ATOMIC_RELAXED);
#endif

    if (armed == 0) {
        return false;
    }
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    if (g_ovc_file_test_refused_name != NULL &&
        _wcsicmp(ovc_file_win32_final_component(path_or_name),
                 g_ovc_file_test_refused_name) == 0) {
        *out_error = g_ovc_file_test_refused_error;
        refused = true;
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    return refused;
}
#endif

void ovc_file_watch_test_block_scans(const char *native_path,
                                    ovc_completion_latch *release)
{
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    free(g_ovc_file_watch_block_path);
    g_ovc_file_watch_block_path = ovc_file_string_duplicate(native_path);
    g_ovc_file_watch_block_release = release;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

static void ovc_file_watch_scan_started(const char *path)
{
    ovc_completion_latch *release = NULL;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    ++g_ovc_file_watch_scans;
    if (g_ovc_file_watch_block_path != NULL &&
        ovc_file_watch_test_path_equal(path, g_ovc_file_watch_block_path)) {
        release = g_ovc_file_watch_block_release;
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    if (release != NULL) {
        ovc_file_watch_sync_success(ovc_completion_latch_wait(release));
    }
}

/* One-shot: the next scan about to open the directory at this path for
 * listing (or, for the listing hold, about to list it once the opened
 * handle has passed its checks) completes `reached` and waits for
 * `release` first. */
static char *g_ovc_file_watch_descent_path;
static bool g_ovc_file_watch_descent_after_open;
static ovc_completion_latch *g_ovc_file_watch_descent_reached;
static ovc_completion_latch *g_ovc_file_watch_descent_release;

static void ovc_file_watch_test_hold_at(const char *native_path,
                                        bool after_open,
                                        ovc_completion_latch *reached,
                                        ovc_completion_latch *release)
{
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    free(g_ovc_file_watch_descent_path);
    g_ovc_file_watch_descent_path =
        native_path == NULL ? NULL : ovc_file_string_duplicate(native_path);
    g_ovc_file_watch_descent_after_open = after_open;
    g_ovc_file_watch_descent_reached = reached;
    g_ovc_file_watch_descent_release = release;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

void ovc_file_watch_test_hold_descent(const char *native_path,
                                      ovc_completion_latch *reached,
                                      ovc_completion_latch *release)
{
    ovc_file_watch_test_hold_at(native_path, false, reached, release);
}

void ovc_file_watch_test_hold_listing(const char *native_path,
                                      ovc_completion_latch *reached,
                                      ovc_completion_latch *release)
{
    ovc_file_watch_test_hold_at(native_path, true, reached, release);
}

/* The next `scans` scans of the group at this path end as if the root were
 * delete-pending: PermissionDenied, with the root reported as departed. */
static char *g_ovc_file_watch_denial_path;
static unsigned g_ovc_file_watch_denial_scans;

void ovc_file_watch_test_simulate_root_denial(const char *native_path,
                                              unsigned scans)
{
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    free(g_ovc_file_watch_denial_path);
    g_ovc_file_watch_denial_path =
        native_path == NULL ? NULL : ovc_file_string_duplicate(native_path);
    g_ovc_file_watch_denial_scans = native_path == NULL ? 0 : scans;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
}

#if defined(_WIN32)
static bool ovc_file_watch_test_take_root_denial(const char *path)
{
    bool take = false;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    if (g_ovc_file_watch_denial_scans != 0 &&
        g_ovc_file_watch_denial_path != NULL &&
        ovc_file_watch_test_path_equal(path, g_ovc_file_watch_denial_path)) {
        take = true;
        if (--g_ovc_file_watch_denial_scans == 0) {
            free(g_ovc_file_watch_denial_path);
            g_ovc_file_watch_denial_path = NULL;
        }
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    return take;
}

static void ovc_file_watch_test_descent(const char *path, bool after_open)
{
    ovc_completion_latch *reached = NULL;
    ovc_completion_latch *release = NULL;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    if (g_ovc_file_watch_descent_path != NULL &&
        g_ovc_file_watch_descent_after_open == after_open &&
        ovc_file_watch_test_path_equal(path, g_ovc_file_watch_descent_path)) {
        reached = g_ovc_file_watch_descent_reached;
        release = g_ovc_file_watch_descent_release;
        free(g_ovc_file_watch_descent_path);
        g_ovc_file_watch_descent_path = NULL;
        g_ovc_file_watch_descent_reached = NULL;
        g_ovc_file_watch_descent_release = NULL;
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    if (reached != NULL) {
        ovc_file_watch_sync_success(ovc_completion_latch_complete(reached));
    }
    if (release != NULL) {
        ovc_file_watch_sync_success(ovc_completion_latch_wait(release));
    }
}
#endif

static size_t ovc_file_watch_scan_thread_count(void)
{
    size_t count;
    ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
    if (g_ovc_file_watch_scan_threads == 0) {
        const char *value = getenv("OVSTORAGE_C_WATCH_SCAN_THREADS");
        size_t parsed = 0;
        g_ovc_file_watch_scan_threads = 2;
        /* Bound an accidental configuration to a small scan pool. Invalid
         * values use the default; the process reads the environment once. */
        if (value != NULL && *value != '\0') {
            while (*value >= '0' && *value <= '9' && parsed <= 64) {
                parsed = parsed * 10 + (size_t)(*value++ - '0');
            }
            if (*value == '\0' && parsed > 0 && parsed <= 64) {
                g_ovc_file_watch_scan_threads = parsed;
            }
        }
    }
    count = g_ovc_file_watch_scan_threads;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
    return count;
}

static bool ovc_file_watch_thread_is_self(const ovc_thread *thread)
{
    if (!thread->joinable) {
        return false;
    }
#if defined(_WIN32)
    return GetThreadId(thread->handle) == GetCurrentThreadId();
#else
    return pthread_equal(thread->handle, pthread_self()) != 0;
#endif
}

static void ovc_file_watch_thread_detach(ovc_thread *thread)
{
    if (!thread->joinable) {
        return;
    }
#if defined(_WIN32)
    if (!CloseHandle(thread->handle)) {
        abort();
    }
#else
    ovc_file_watch_sync_success(pthread_detach(thread->handle));
#endif
    thread->joinable = 0;
}

static void ovc_file_watch_hub_shutdown(ovc_file_layer *layer)
{
    ovc_file_watch_hub *hub = &layer->watch_hub;
    size_t index;
    bool self;

    ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
    hub->shutdown = true;
    ovc_file_watch_hub_wake(hub);
    self = ovc_file_watch_thread_is_self(&hub->scheduler);
    for (index = 0; index < hub->scanner_count; ++index) {
        self = self || ovc_file_watch_thread_is_self(&hub->scanners[index]);
    }
    if (self) {
        /* We are on a hub thread and cannot join ourselves; submit the
         * teardown to a runtime worker instead. */
        if (ovc_runtime_submit(ovc_file_layer_destroy_task, layer) != 0) {
            hub->destroy_on_exit = true;
            ovc_file_watch_thread_detach(&hub->scheduler);
            for (index = 0; index < hub->scanner_count; ++index) {
                ovc_file_watch_thread_detach(&hub->scanners[index]);
            }
        }
        ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
        return;
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
    ovc_file_layer_destroy_task(layer);
}

/* Called with the hub locked, immediately before returning from a hub thread. */
static void ovc_file_watch_thread_exit(ovc_file_layer *layer)
{
    ovc_file_watch_hub *hub = &layer->watch_hub;
    bool destroy;
    --hub->live_threads;
    destroy = hub->destroy_on_exit && hub->live_threads == 0;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
    if (destroy) {
        ovc_file_layer_destroy_task(layer);
    }
}

static ovc_file_watch_snapshot_ref *ovc_file_watch_snapshot_new(void)
{
    ovc_file_watch_snapshot_ref *snapshot =
        (ovc_file_watch_snapshot_ref *)ovc_file_callocate(1, sizeof(*snapshot));
    snapshot->references.value = 1L;
    return snapshot;
}

static void ovc_file_watch_snapshot_release(ovc_file_watch_snapshot_ref *ref)
{
    if (ref != NULL && ovc_file_reference_release(&ref->references.value)) {
        ovc_file_watch_snapshot_clear(&ref->snapshot);
        free(ref);
    }
}

static void ovc_file_watch_member_retain(ovc_file_watch_member *member)
{
    if (!ovc_file_reference_retain(&member->references.value)) {
        abort();
    }
}

static void ovc_file_watch_member_release(ovc_file_watch_member *member)
{
    ovc_file_layer *layer;
    if (!ovc_file_reference_release(&member->references.value)) {
        return;
    }
    /* Never run this final release in the cancel callback or with the hub
     * locked: unregister waits for an in-flight callback to return. */
    if (member->has_cancel) {
        if (member->cancel_subscription != 0) {
            member->cancel.unregister_callback(member->cancel.state,
                                               member->cancel_subscription);
        }
        member->cancel.drop(member->cancel.state);
    }
    ovc_file_watch_snapshot_release(member->last);
    ovc_file_watch_changes_clear(&member->pending);
    ovc_file_error_destroy(member->error);
    free(member->path);
    free(member->written_path);
    free(member->jail);
    free(member->address);
    ovc_file_watch_sync_success(ovc_cond_destroy(&member->changed));
    layer = member->layer;
    free(member);
    ovc_file_layer_release(layer);
}

static uint64_t ovc_file_watch_deadline(uint64_t now, uint64_t interval_ms)
{
    if (interval_ms > (UINT64_MAX - now) / UINT64_C(1000000)) {
        return UINT64_MAX;
    }
    return now + interval_ms * UINT64_C(1000000);
}

#if defined(__linux__)
static void ovc_file_watch_native_dirs_release(ovc_file_watch_hub *hub,
                                               ovc_file_watch_group *group);
#elif defined(_WIN32)
static void ovc_file_watch_native_win32_release(ovc_file_watch_hub *hub,
                                                ovc_file_watch_group *group);
static bool ovc_file_watch_native_win32_holds(const ovc_file_watch_hub *hub,
                                              const ovc_file_watch_group *group);
#endif
#if defined(__linux__) || defined(_WIN32)
static uint64_t ovc_file_watch_native_backstop_ms(const ovc_file_watch_hub *hub);
static void ovc_file_watch_group_wake(ovc_file_watch_group *group);
#endif

/* Wake the scheduler. It sleeps in poll() on Linux, on the completion port
 * on Windows and on the condition variable elsewhere (or when the native
 * source is off); a deadline change, a new or departed member, a finished
 * scan and shutdown all come through here. */
static void ovc_file_watch_hub_wake(ovc_file_watch_hub *hub)
{
    ovc_file_watch_sync_success(ovc_cond_broadcast(&hub->changed));
#if defined(__linux__)
    if (hub->wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t written = write(hub->wake_fd, &one, sizeof(one));
        (void)written;
    }
#elif defined(_WIN32)
    /* One queued wake-up packet is enough: the scheduler clears the flag
     * when it dequeues the packet and then re-reads all state. */
    if (hub->native_port != NULL &&
        InterlockedExchange(&hub->native_wake_posted, 1L) == 0L &&
        !PostQueuedCompletionStatus(hub->native_port, 0,
                                    OVC_FILE_NATIVE_WIN32_WAKE_KEY, NULL)) {
        (void)InterlockedExchange(&hub->native_wake_posted, 0L);
    }
#endif
}

static void ovc_file_watch_group_destroy(ovc_file_watch_hub *hub,
                                         ovc_file_watch_group *group)
{
#if defined(__linux__)
    ovc_file_watch_native_dirs_release(hub, group);
#elif defined(_WIN32)
    ovc_file_watch_native_win32_release(hub, group);
#else
    (void)hub;
#endif
    ovc_file_watch_test_forget_source(hub, group);
    ovc_file_watch_snapshot_release(group->latest);
    free(group->path);
    free(group->written_path);
    free(group->jail);
    free(group);
}

/* The cadence a group rescans at when nothing wakes it: the fastest member's
 * interval, raised to the native backstop while the native source is armed. */
static uint64_t ovc_file_watch_group_interval(const ovc_file_watch_hub *hub,
                                              const ovc_file_watch_group *group)
{
    uint64_t interval = group->interval_ms;
#if defined(__linux__) || defined(_WIN32)
    if (group->source == OVC_FILE_WATCH_SOURCE_NATIVE) {
        uint64_t backstop = ovc_file_watch_native_backstop_ms(hub);
        if (interval < backstop) {
            interval = backstop;
        }
    }
#else
    (void)hub;
#endif
    return interval;
}

/* Follow the fastest live member. The deadline moves only when the interval
 * itself changes: a join or leave that leaves the cadence alone leaves the
 * pending scan where it was, so membership churn cannot postpone it. */
static void ovc_file_watch_group_cadence(ovc_file_watch_hub *hub,
                                         ovc_file_watch_group *group)
{
    ovc_file_watch_member *member;
    uint64_t interval = UINT64_MAX;
    for (member = group->members; member != NULL; member = member->next) {
        if (member->poll_interval_ms < interval) {
            interval = member->poll_interval_ms;
        }
    }
    if (interval != group->interval_ms) {
        group->interval_ms = interval;
        group->next_due_ns = ovc_file_watch_deadline(
            ovc_monotonic_ns(), ovc_file_watch_group_interval(hub, group));
    }
}

/* The group owns one reference per member. Retire that reference on the
 * scheduler so cancellation never unregisters its own callback. */
static void ovc_file_watch_member_detach(ovc_file_watch_member *member)
{
    ovc_file_watch_hub *hub = &member->layer->watch_hub;
    ovc_file_watch_group *group = member->group;
    ovc_file_watch_member **link;
    if (group == NULL) {
        return;
    }
    for (link = &group->members; *link != member; link = &(*link)->next) {
    }
    *link = member->next;
    member->next = NULL;
    member->group = NULL;
    member->retired_next = hub->retired;
    hub->retired = member;
    if (group->members == NULL) {
        ovc_file_watch_group **group_link;
        for (group_link = &hub->groups; *group_link != group;
             group_link = &(*group_link)->next) {
        }
        *group_link = group->next;
        if (!group->scan_in_flight) {
            ovc_file_watch_group_destroy(hub, group);
        }
    } else {
        ovc_file_watch_group_cadence(hub, group);
    }
    ovc_file_watch_hub_wake(hub);
}

/* Claim terminal delivery under the hub lock, then invoke the sink outside it.
 * A delivery pin (or the cancel registration) keeps member alive throughout. */
static bool ovc_file_watch_member_terminal(ovc_file_watch_member *member,
                                          OvStoragePlugin_Error *error)
{
    member->state = OVC_FILE_WATCH_TERMINATED;
    member->error = error;
    ovc_file_watch_member_detach(member);
    ovc_file_watch_sync_success(ovc_cond_broadcast(&member->changed));
    return member->push && member->ready;
}

static void ovc_file_watch_push_terminal(ovc_file_watch_member *member)
{
    OvStoragePlugin_Error *error = member->error;
    member->error = NULL;
    member->sink.on_terminal(member->sink.context,
                             error == NULL ? OvStoragePlugin_StreamStep_Ended
                                           : OvStoragePlugin_StreamStep_Failed,
                             error);
}

static void ovc_file_watch_cancel_callback(void *user_data)
{
    ovc_file_watch_member *member = (ovc_file_watch_member *)user_data;
    ovc_file_watch_hub *hub = &member->layer->watch_hub;
    bool terminal = false;
    ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
    if (member->state != OVC_FILE_WATCH_TERMINATED) {
        member->canceled = true;
        ovc_file_watch_member_detach(member);
        if (member->state != OVC_FILE_WATCH_DELIVERING) {
            member->state = OVC_FILE_WATCH_CANCELLED;
            if (member->ready) {
                terminal = ovc_file_watch_member_terminal(member, NULL);
            }
        }
        ovc_file_watch_sync_success(ovc_cond_broadcast(&member->changed));
    }
    ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
    if (terminal) {
        ovc_file_watch_push_terminal(member);
    }
}

static void ovc_file_watch_member_activate(ovc_file_watch_member *member)
{
    ovc_file_watch_hub *hub = &member->layer->watch_hub;
    bool terminal = false;
    ovc_completion_latch *hold = ovc_file_watch_latch_exchange(
        &g_ovc_file_watch_test_activation_hold, NULL);
    if (hold != NULL) {
        ovc_file_watch_sync_success(ovc_completion_latch_wait(hold));
    }
    ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
    member->ready = true;
    if (member->state == OVC_FILE_WATCH_TERMINATED) {
        /* A scan may fail while the opening callback is still running. Its
         * error belongs to this member, but delivery waits for completion. */
        terminal = member->push;
    } else if (member->canceled &&
               member->state != OVC_FILE_WATCH_DELIVERING) {
        terminal = ovc_file_watch_member_terminal(member, NULL);
    }
#if defined(__linux__) || defined(_WIN32)
    else if (member->group != NULL &&
             member->group->source != OVC_FILE_WATCH_SOURCE_POLLING) {
        /* A scan that ran while the opening callback was still out skipped
         * this member as not ready, and a native group rescans only on the
         * next notification or at the backstop. Rescan now, so the diff
         * against this member's baseline is delivered promptly. */
        ovc_file_watch_group_wake(member->group);
    }
#endif
    ovc_file_watch_hub_wake(hub);
    ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
    if (terminal) {
        ovc_file_watch_push_terminal(member);
    }
}

static bool ovc_file_watch_scans_in_flight(ovc_file_watch_hub *hub)
{
    ovc_file_watch_group *group;
    for (group = hub->groups; group != NULL; group = group->next) {
        if (group->scan_in_flight) {
            return true;
        }
    }
    return false;
}

#if defined(__linux__) || defined(_WIN32)
/* OVSTORAGE_C_WATCH_NATIVE=0 turns the native source off for hubs started
 * afterwards; their groups poll at the member interval. */
static bool ovc_file_watch_native_enabled(void)
{
    const char *value = getenv("OVSTORAGE_C_WATCH_NATIVE");
    return value == NULL || strcmp(value, "0") != 0;
}

/* OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS, read once per hub start. Anything
 * but a positive integer selects the 1000 ms default. */
static uint64_t ovc_file_watch_native_backstop_env_ms(void)
{
    const char *value = getenv("OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS");
    char *end;
    unsigned long long parsed;
    if (value == NULL || value[0] == '\0') {
        return UINT64_C(1000);
    }
    errno = 0;
    parsed = strtoull(value, &end, 10);
    if (errno != 0 || *end != '\0' || parsed == 0 ||
        parsed > UINT64_MAX / UINT64_C(1000000)) {
        return UINT64_C(1000);
    }
    return (uint64_t)parsed;
}

static uint64_t ovc_file_watch_native_backstop_ms(const ovc_file_watch_hub *hub)
{
    return hub->native_backstop_ms;
}

static void ovc_file_watch_group_wake(ovc_file_watch_group *group)
{
    if (group->scan_in_flight) {
        group->wake_pending = true;
    } else {
        group->next_due_ns = 0;
    }
}

/* Let go of every native watch the group holds: its inotify descriptors on
 * Linux, its directory handle on Windows. */
static void ovc_file_watch_native_forget(ovc_file_watch_hub *hub,
                                         ovc_file_watch_group *group)
{
#if defined(__linux__)
    ovc_file_watch_native_dirs_release(hub, group);
#else
    ovc_file_watch_native_win32_release(hub, group);
#endif
}

/* Forget every watch of a NATIVE group and have its next scan re-arm it.
 * Used when its root watch is dead or no longer trusted. */
static void ovc_file_watch_native_disarm(ovc_file_watch_hub *hub,
                                         ovc_file_watch_group *group)
{
    ovc_file_watch_native_forget(hub, group);
    if (group->source == OVC_FILE_WATCH_SOURCE_NATIVE) {
        group->source = OVC_FILE_WATCH_SOURCE_UNARMED;
    }
}

/* Settle the group on polling for its life and say so once. The pending
 * deadline is pulled in to the member cadence, which the native backstop had
 * stretched. */
static void ovc_file_watch_native_fallback(ovc_file_watch_hub *hub,
                                           ovc_file_watch_group *group,
                                           const char *reason)
{
    char message[1024];
    uint64_t deadline;
    ovc_file_watch_native_forget(hub, group);
    group->source = OVC_FILE_WATCH_SOURCE_POLLING;
    (void)snprintf(message, sizeof(message),
                   "%s; the file watch on %s polls at the member interval",
                   reason, group->path);
    ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_WARN, "ovstorage.file.watch",
                      message);
    ovc_file_watch_test_record_source(hub, group, 0);
    deadline = ovc_file_watch_deadline(ovc_monotonic_ns(), group->interval_ms);
    if (deadline < group->next_due_ns) {
        group->next_due_ns = deadline;
    }
}

#endif

#if defined(__linux__)
/* Never follow a symlink that replaced a subdirectory between the scan and
 * the add (IN_DONT_FOLLOW), ignore events for unlinked children
 * (IN_EXCL_UNLINK) and refuse anything but a directory (IN_ONLYDIR). The
 * root is the caller's own path and may itself be a symlink, which the scan
 * follows, so its watch follows it too. */
#define OVC_FILE_NATIVE_WATCH_MASK                                        \
    (IN_CREATE | IN_DELETE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM |  \
     IN_MOVED_TO | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | \
     IN_EXCL_UNLINK)

static ovc_file_watch_source ovc_file_watch_source_initial(
    const ovc_file_watch_hub *hub)
{
    return hub->native_fd >= 0 ? OVC_FILE_WATCH_SOURCE_UNARMED
                               : OVC_FILE_WATCH_SOURCE_POLLING;
}

/* inotify reports only changes made through this kernel, so a directory on a
 * network or userspace filesystem keeps polling at the member cadence. A
 * filesystem whose type cannot be read is treated as remote. */
static bool ovc_file_watch_remote_filesystem(const char *path)
{
    struct statfs info;
    if (ovc_file_watch_flag_load(&g_ovc_file_watch_test_force_remote) != 0) {
        return true;
    }
    if (statfs(path, &info) != 0) {
        /* A directory that vanished is not remote: the add that follows
         * reports ENOENT and the group stays unarmed. Any other failure to
         * read the filesystem type keeps the conservative answer. */
        return errno != ENOENT && errno != ENOTDIR;
    }
    switch ((unsigned long)info.f_type) {
    case 0x6969UL:     /* NFS */
    case 0xff534d42UL: /* CIFS (SMB1) */
    case 0xfe534d42UL: /* SMB2 and SMB3 */
    case 0x517bUL:     /* smbfs */
    case 0x01021997UL: /* 9p */
    case 0x5346414fUL: /* OpenAFS */
    case 0x6b414653UL: /* kAFS */
    case 0x00c36400UL: /* Ceph */
    case 0x65735546UL: /* FUSE: remote and userspace filesystems */
        return true;
    default:
        return false;
    }
}

static void ovc_file_watch_native_unwatch(ovc_file_watch_hub *hub,
                                          int descriptor);

/* A watch on `path` on this hub's instance: the descriptor, or -errno. */
static int ovc_file_watch_native_add_watch(ovc_file_watch_hub *hub,
                                           const char *path,
                                           bool follow)
{
    int descriptor;
    uint32_t mask = OVC_FILE_NATIVE_WATCH_MASK;
    if (ovc_file_watch_flag_exchange(&g_ovc_file_watch_test_fail_watch, 0L) != 0) {
        return -ENOSPC;
    }
    if (!follow) {
        mask |= IN_DONT_FOLLOW;
    }
    descriptor = inotify_add_watch(hub->native_fd, path, mask);
    return descriptor < 0 ? -errno : descriptor;
}

/* Lower bound of `descriptor` in the hub's sorted table. */
static size_t ovc_file_watch_native_watch_index(const ovc_file_watch_hub *hub,
                                                int descriptor,
                                                bool *found)
{
    size_t low = 0;
    size_t high = hub->native_watch_count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (hub->native_watches[middle].descriptor < descriptor) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    *found = low < hub->native_watch_count &&
             hub->native_watches[low].descriptor == descriptor;
    return low;
}

static void ovc_file_watch_native_watch_remove_at(ovc_file_watch_hub *hub,
                                                  size_t index)
{
    free(hub->native_watches[index].groups);
    memmove(&hub->native_watches[index], &hub->native_watches[index + 1],
            (hub->native_watch_count - index - 1) *
                sizeof(*hub->native_watches));
    --hub->native_watch_count;
}

/* Record that `group` holds `descriptor`. Returns 0 or ENOMEM. */
static int ovc_file_watch_native_hold(ovc_file_watch_hub *hub,
                                      ovc_file_watch_group *group,
                                      int descriptor)
{
    bool found;
    size_t index = ovc_file_watch_native_watch_index(hub, descriptor, &found);
    ovc_file_native_watch *watch;
    if (!found) {
        if (hub->native_watch_count == hub->native_watch_capacity) {
            size_t capacity = hub->native_watch_capacity == 0
                ? 16 : hub->native_watch_capacity * 2;
            ovc_file_native_watch *watches;
            if (capacity > SIZE_MAX / sizeof(*watches)) {
                return ENOMEM;
            }
            watches = (ovc_file_native_watch *)realloc(
                hub->native_watches, capacity * sizeof(*watches));
            if (watches == NULL) {
                return ENOMEM;
            }
            hub->native_watches = watches;
            hub->native_watch_capacity = capacity;
        }
        memmove(&hub->native_watches[index + 1], &hub->native_watches[index],
                (hub->native_watch_count - index) *
                    sizeof(*hub->native_watches));
        ++hub->native_watch_count;
        watch = &hub->native_watches[index];
        memset(watch, 0, sizeof(*watch));
        watch->descriptor = descriptor;
    } else {
        watch = &hub->native_watches[index];
    }
    if (watch->count == watch->capacity) {
        size_t capacity = watch->capacity == 0 ? 2 : watch->capacity * 2;
        ovc_file_watch_group **groups = NULL;
        if (capacity <= SIZE_MAX / sizeof(*groups)) {
            groups = (ovc_file_watch_group **)realloc(
                watch->groups, capacity * sizeof(*groups));
        }
        if (groups == NULL) {
            if (watch->count == 0) {
                ovc_file_watch_native_watch_remove_at(hub, index);
            }
            return ENOMEM;
        }
        watch->groups = groups;
        watch->capacity = capacity;
    }
    watch->groups[watch->count++] = group;
    return 0;
}

/* Let go of one hold. The kernel watch goes with the last hold unless the
 * kernel already dropped it (IN_IGNORED). */
static void ovc_file_watch_native_release(ovc_file_watch_hub *hub,
                                          ovc_file_watch_group *group,
                                          int descriptor,
                                          bool kernel_gone)
{
    bool found;
    size_t index = ovc_file_watch_native_watch_index(hub, descriptor, &found);
    ovc_file_native_watch *watch;
    size_t position;
    if (!found) {
        return;
    }
    watch = &hub->native_watches[index];
    for (position = 0; position < watch->count; ++position) {
        if (watch->groups[position] == group) {
            break;
        }
    }
    if (position == watch->count) {
        return;
    }
    watch->groups[position] = watch->groups[--watch->count];
    if (watch->count == 0) {
        ovc_file_watch_native_watch_remove_at(hub, index);
        if (!kernel_gone) {
            ovc_file_watch_native_unwatch(hub, descriptor);
        }
    }
}

/* Take a descriptor nobody holds out of the kernel, unless an unlocked add
 * is in progress: it may be handed this very descriptor (one per inode), so
 * the removal waits until the add has been applied. */
static void ovc_file_watch_native_unwatch(ovc_file_watch_hub *hub,
                                          int descriptor)
{
    size_t index;
    if (hub->native_adds_in_flight == 0) {
        (void)inotify_rm_watch(hub->native_fd, descriptor);
        return;
    }
    for (index = 0; index < hub->native_pending_count; ++index) {
        if (hub->native_pending_removals[index] == descriptor) {
            return;
        }
    }
    if (hub->native_pending_count == hub->native_pending_capacity) {
        size_t capacity = hub->native_pending_capacity == 0
            ? 8 : hub->native_pending_capacity * 2;
        int *pending = NULL;
        if (capacity <= SIZE_MAX / sizeof(*pending)) {
            pending = (int *)realloc(hub->native_pending_removals,
                                     capacity * sizeof(*pending));
        }
        if (pending == NULL) {
            /* Remove it now and move the epoch: an add in progress that is
             * handed this descriptor would hold a dead watch, so it settles
             * its group on polling instead. */
            (void)inotify_rm_watch(hub->native_fd, descriptor);
            ++hub->native_add_epoch;
            return;
        }
        hub->native_pending_removals = pending;
        hub->native_pending_capacity = capacity;
    }
    hub->native_pending_removals[hub->native_pending_count++] = descriptor;
}

/* Under the hub lock, around an unlocked inotify_add_watch. Returns the
 * epoch the add starts in; a result is trusted only if the epoch is still
 * the same when it is applied. */
static uint64_t ovc_file_watch_native_adds_begin(ovc_file_watch_hub *hub)
{
    ++hub->native_adds_in_flight;
    return hub->native_add_epoch;
}

static bool ovc_file_watch_native_add_trusted(const ovc_file_watch_hub *hub,
                                              uint64_t epoch)
{
    return hub->native_add_epoch == epoch;
}

/* Under the hub lock, once the add's result is applied or discarded. The
 * last add in progress removes every queued descriptor nothing holds. */
static void ovc_file_watch_native_adds_end(ovc_file_watch_hub *hub)
{
    size_t index;
    if (--hub->native_adds_in_flight != 0) {
        return;
    }
    for (index = 0; index < hub->native_pending_count; ++index) {
        bool found;
        (void)ovc_file_watch_native_watch_index(
            hub, hub->native_pending_removals[index], &found);
        if (!found) {
            (void)inotify_rm_watch(hub->native_fd,
                                   hub->native_pending_removals[index]);
        }
    }
    hub->native_pending_count = 0;
}

/* Remove a kernel watch that no group holds (an add that could not be
 * recorded). A descriptor another group holds is theirs and stays. */
static void ovc_file_watch_native_discard(ovc_file_watch_hub *hub,
                                          int descriptor)
{
    bool found;
    (void)ovc_file_watch_native_watch_index(hub, descriptor, &found);
    if (!found) {
        ovc_file_watch_native_unwatch(hub, descriptor);
    }
}

static void ovc_file_watch_native_dir_remove(ovc_file_watch_hub *hub,
                                             ovc_file_watch_group *group,
                                             size_t index,
                                             bool kernel_gone)
{
    ovc_file_native_dir *dir = &group->native_dirs[index];
    ovc_file_watch_native_release(hub, group, dir->descriptor, kernel_gone);
    free(dir->path);
    memmove(dir, dir + 1,
            (group->native_dir_count - index - 1) * sizeof(*dir));
    --group->native_dir_count;
}

static void ovc_file_watch_native_dirs_release(ovc_file_watch_hub *hub,
                                               ovc_file_watch_group *group)
{
    while (group->native_dir_count > 0) {
        ovc_file_watch_native_dir_remove(hub, group,
                                         group->native_dir_count - 1, false);
    }
    free(group->native_dirs);
    group->native_dirs = NULL;
    group->native_dir_capacity = 0;
}

/* Record a watched directory. Takes ownership of `path` on every return. */
static int ovc_file_watch_native_dir_add(ovc_file_watch_hub *hub,
                                         ovc_file_watch_group *group,
                                         char *path,
                                         int descriptor,
                                         uint64_t device,
                                         uint64_t inode)
{
    ovc_file_native_dir *dir;
    int result;
    if (group->native_dir_count == group->native_dir_capacity) {
        size_t capacity = group->native_dir_capacity == 0
            ? 8 : group->native_dir_capacity * 2;
        ovc_file_native_dir *dirs = NULL;
        if (capacity <= SIZE_MAX / sizeof(*dirs)) {
            dirs = (ovc_file_native_dir *)realloc(group->native_dirs,
                                                  capacity * sizeof(*dirs));
        }
        if (dirs == NULL) {
            free(path);
            return ENOMEM;
        }
        group->native_dirs = dirs;
        group->native_dir_capacity = capacity;
    }
    result = ovc_file_watch_native_hold(hub, group, descriptor);
    if (result != 0) {
        free(path);
        return result;
    }
    dir = &group->native_dirs[group->native_dir_count++];
    dir->path = path;
    dir->descriptor = descriptor;
    dir->device = device;
    dir->inode = inode;
    return 0;
}

static int ovc_file_watch_compare_native_dirs(const void *left,
                                              const void *right)
{
    return strcmp(((const ovc_file_native_dir *)left)->path,
                  ((const ovc_file_native_dir *)right)->path);
}

/* Keep the root at index 0 and the subdirectories sorted by path behind it. */
static void ovc_file_watch_native_dirs_sort(ovc_file_watch_group *group)
{
    if (group->native_dir_count > 2) {
        qsort(group->native_dirs + 1, group->native_dir_count - 1,
              sizeof(*group->native_dirs),
              ovc_file_watch_compare_native_dirs);
    }
}

static const char *ovc_file_watch_native_failure_reason(int error)
{
    switch (error) {
    case ENOSPC:
        return "the inotify watch limit (fs.inotify.max_user_watches) is reached";
    case ENOMEM:
        return "out of memory for inotify watches";
    default:
        return "inotify_add_watch failed";
    }
}

typedef struct ovc_file_native_arm {
    int descriptor;
    int error;
    bool remote;
    uint64_t device;
    uint64_t inode;
} ovc_file_native_arm;

/* Attempt the root watch, without the hub lock: stat and classify the
 * directory, then ask the kernel for the watch. */
static void ovc_file_watch_native_arm_root(ovc_file_watch_hub *hub,
                                           const char *path,
                                           ovc_file_native_arm *arm)
{
    struct stat info;
    memset(arm, 0, sizeof(*arm));
    arm->descriptor = -1;
    if (stat(path, &info) != 0) {
        arm->error = errno;
        return;
    }
    if (!S_ISDIR(info.st_mode)) {
        arm->error = ENOTDIR;
        return;
    }
    arm->device = (uint64_t)info.st_dev;
    arm->inode = (uint64_t)info.st_ino;
    if (ovc_file_watch_remote_filesystem(path)) {
        arm->remote = true;
        return;
    }
    arm->descriptor = ovc_file_watch_native_add_watch(hub, path, true);
    if (arm->descriptor < 0) {
        arm->error = -arm->descriptor;
        arm->descriptor = -1;
    }
}

/* Record the attempt under the hub lock. A root that is not a directory
 * right now leaves the group unarmed: the scan reports it, and a later scan
 * retries once something stands there again. Every other failure settles the
 * group on polling. */
static void ovc_file_watch_native_arm_apply(ovc_file_watch_hub *hub,
                                            ovc_file_watch_group *group,
                                            const ovc_file_native_arm *arm,
                                            uint64_t epoch)
{
    char *path;
    if (group->source != OVC_FILE_WATCH_SOURCE_UNARMED ||
        group->members == NULL) {
        if (arm->descriptor >= 0) {
            ovc_file_watch_native_discard(hub, arm->descriptor);
        }
        return;
    }
    if (!ovc_file_watch_native_add_trusted(hub, epoch)) {
        if (arm->descriptor >= 0) {
            ovc_file_watch_native_discard(hub, arm->descriptor);
        }
        ovc_file_watch_native_fallback(
            hub, group,
            "an inotify watch was removed while this one was being added");
        return;
    }
    if (arm->remote) {
        ovc_file_watch_native_fallback(
            hub, group,
            "the directory is on a remote or userspace filesystem");
        return;
    }
    if (arm->error == ENOENT || arm->error == ENOTDIR) {
        return;
    }
    if (arm->error != 0) {
        ovc_file_watch_native_fallback(
            hub, group, ovc_file_watch_native_failure_reason(arm->error));
        return;
    }
    path = ovc_file_string_duplicate(group->path);
    if (path == NULL ||
        ovc_file_watch_native_dir_add(hub, group, path, arm->descriptor,
                                      arm->device, arm->inode) != 0) {
        ovc_file_watch_native_discard(hub, arm->descriptor);
        ovc_file_watch_native_fallback(hub, group,
                                       "out of memory for inotify watches");
        return;
    }
    group->source = OVC_FILE_WATCH_SOURCE_NATIVE;
    ovc_file_watch_test_record_source(hub, group, 1);
    /* The kernel watch existed before the snapshot, but its events were
     * dropped until this hold was recorded. One follow-up scan covers a
     * change made between the snapshot and now. */
    group->wake_pending = true;
}

typedef struct ovc_file_native_pending {
    char *path;
    uint64_t device;
    uint64_t inode;
    int descriptor;
    int error;
    bool remote;
} ovc_file_native_pending;

typedef struct ovc_file_native_plan {
    ovc_file_native_pending *items;
    size_t len;
    size_t capacity;
    uint64_t root_device;
} ovc_file_native_plan;

static void ovc_file_watch_native_plan_clear(ovc_file_native_plan *plan)
{
    size_t index;
    for (index = 0; index < plan->len; ++index) {
        free(plan->items[index].path);
    }
    free(plan->items);
    memset(plan, 0, sizeof(*plan));
}

/* Takes ownership of `path` on every return. */
static int ovc_file_watch_native_plan_push(ovc_file_native_plan *plan,
                                           char *path,
                                           uint64_t device,
                                           uint64_t inode)
{
    ovc_file_native_pending *item;
    if (plan->len == plan->capacity) {
        size_t capacity = plan->capacity == 0 ? 8 : plan->capacity * 2;
        ovc_file_native_pending *items = NULL;
        if (capacity <= SIZE_MAX / sizeof(*items)) {
            items = (ovc_file_native_pending *)realloc(
                plan->items, capacity * sizeof(*items));
        }
        if (items == NULL) {
            free(path);
            return ENOMEM;
        }
        plan->items = items;
        plan->capacity = capacity;
    }
    item = &plan->items[plan->len++];
    memset(item, 0, sizeof(*item));
    item->path = path;
    item->device = device;
    item->inode = inode;
    item->descriptor = -1;
    return 0;
}

/* Under the hub lock, for a native recursive group: drop the watches on
 * directories the scan no longer saw or saw replaced by another inode, and
 * list the directories that need a watch. Paths move from `dirs` into the
 * plan. Returns 0 or ENOMEM. */
static int ovc_file_watch_native_reconcile_plan(ovc_file_watch_hub *hub,
                                                ovc_file_watch_group *group,
                                                ovc_file_watch_dirs *dirs,
                                                ovc_file_native_plan *plan)
{
    size_t index = 1;
    size_t scanned = 0;
    memset(plan, 0, sizeof(*plan));
    plan->root_device = group->native_dirs[0].device;
    if (dirs->len > 1) {
        qsort(dirs->items, dirs->len, sizeof(*dirs->items),
              ovc_file_watch_compare_dirs);
    }
    while (index < group->native_dir_count || scanned < dirs->len) {
        int order;
        if (index == group->native_dir_count) {
            order = 1;
        } else if (scanned == dirs->len) {
            order = -1;
        } else {
            order = strcmp(group->native_dirs[index].path,
                           dirs->items[scanned].path);
        }
        if (order < 0) {
            ovc_file_watch_native_dir_remove(hub, group, index, false);
            continue;
        }
        if (order == 0) {
            const ovc_file_native_dir *dir = &group->native_dirs[index];
            const ovc_file_watch_dir *seen = &dirs->items[scanned];
            if (dir->device == seen->device && dir->inode == seen->inode) {
                ++index;
                ++scanned;
                continue;
            }
            ovc_file_watch_native_dir_remove(hub, group, index, false);
        }
        {
            ovc_file_watch_dir *seen = &dirs->items[scanned++];
            char *path = seen->path;
            seen->path = NULL;
            if (ovc_file_watch_native_plan_push(plan, path, seen->device,
                                                seen->inode) != 0) {
                return ENOMEM;
            }
        }
    }
    return 0;
}

/* Without the hub lock: ask the kernel for each planned watch. A directory on
 * another device than the root is classified first, once per device. */
static void ovc_file_watch_native_reconcile_install(ovc_file_watch_hub *hub,
                                                    ovc_file_native_plan *plan)
{
    uint64_t checked_device = plan->root_device;
    bool checked_remote = false;
    size_t index;
    for (index = 0; index < plan->len; ++index) {
        ovc_file_native_pending *item = &plan->items[index];
        if (item->device != plan->root_device) {
            if (item->device != checked_device) {
                checked_device = item->device;
                checked_remote = ovc_file_watch_remote_filesystem(item->path);
            }
            if (checked_remote) {
                item->remote = true;
                continue;
            }
        }
        item->descriptor = ovc_file_watch_native_add_watch(hub, item->path,
                                                           false);
        if (item->descriptor < 0) {
            item->error = -item->descriptor;
            item->descriptor = -1;
        }
    }
}

/* Under the hub lock: record the planned watches. Returns true when one was
 * added, so the caller schedules a follow-up scan covering whatever changed
 * in that directory between the scan reading it and the watch existing. */
static bool ovc_file_watch_native_reconcile_apply(ovc_file_watch_hub *hub,
                                                  ovc_file_watch_group *group,
                                                  ovc_file_native_plan *plan,
                                                  uint64_t epoch)
{
    bool keep = group->source == OVC_FILE_WATCH_SOURCE_NATIVE &&
                group->members != NULL;
    bool added = false;
    size_t index;
    if (keep && !ovc_file_watch_native_add_trusted(hub, epoch)) {
        ovc_file_watch_native_fallback(
            hub, group,
            "an inotify watch was removed while these were being added");
        keep = false;
    }
    for (index = 0; index < plan->len; ++index) {
        ovc_file_native_pending *item = &plan->items[index];
        char *path;
        if (!keep) {
            if (item->descriptor >= 0) {
                ovc_file_watch_native_discard(hub, item->descriptor);
            }
            continue;
        }
        if (item->remote) {
            ovc_file_watch_native_fallback(
                hub, group,
                "a remote or userspace filesystem is mounted inside the "
                "recursive watch");
            keep = false;
            continue;
        }
        if (item->descriptor < 0) {
            if (item->error == ENOENT || item->error == ENOTDIR) {
                continue;
            }
            ovc_file_watch_native_fallback(
                hub, group, ovc_file_watch_native_failure_reason(item->error));
            keep = false;
            continue;
        }
        path = item->path;
        item->path = NULL;
        if (ovc_file_watch_native_dir_add(hub, group, path, item->descriptor,
                                          item->device, item->inode) != 0) {
            ovc_file_watch_native_discard(hub, item->descriptor);
            ovc_file_watch_native_fallback(
                hub, group, "out of memory for inotify watches");
            keep = false;
            continue;
        }
        added = true;
    }
    if (keep) {
        ovc_file_watch_native_dirs_sort(group);
    }
    return keep && added;
}

/* The kernel dropped the watch (IN_IGNORED), is about to (IN_DELETE_SELF),
 * or the directory moved so the watch no longer describes the path
 * (IN_MOVE_SELF). Every holder forgets it and rescans. A group whose root it
 * was drops its whole watch set and returns to UNARMED, so the next scan
 * re-arms whatever now stands at the path. */
static void ovc_file_watch_native_lost(ovc_file_watch_hub *hub,
                                       int descriptor,
                                       bool kernel_gone)
{
    bool found;
    size_t index = ovc_file_watch_native_watch_index(hub, descriptor, &found);
    while (found) {
        ovc_file_watch_group *group = hub->native_watches[index].groups[0];
        size_t position = 0;
        bool removed = false;
        while (position < group->native_dir_count) {
            if (group->native_dirs[position].descriptor != descriptor) {
                ++position;
            } else if (position == 0) {
                ovc_file_watch_native_disarm(hub, group);
                removed = true;
            } else {
                ovc_file_watch_native_dir_remove(hub, group, position,
                                                 kernel_gone);
                removed = true;
            }
        }
        if (!removed) {
            /* A hold without an entry cannot happen; never spin on one. */
            ovc_file_watch_native_release(hub, group, descriptor, kernel_gone);
        }
        ovc_file_watch_group_wake(group);
        index = ovc_file_watch_native_watch_index(hub, descriptor, &found);
    }
}

/* Drain the inotify instance under the hub lock and wake the groups the
 * events concern. Queue overflow, real or injected, disarms and wakes every
 * group: the kernel drops IN_IGNORED and IN_DELETE_SELF with the rest when
 * its queue is full, so after an overflow no held descriptor is known to be
 * alive, and the rescan every group gets anyway re-arms it. */
static void ovc_file_watch_native_events(ovc_file_watch_hub *hub)
{
    char buffer[16384];
    ssize_t length;
    bool overflow = false;
    bool discard = ovc_file_watch_test_overflow_armed();
    bool discarded = false;
    while ((length = read(hub->native_fd, buffer, sizeof(buffer))) > 0) {
        size_t offset = 0;
        if (discard) {
            discarded = true;
            continue;
        }
        while (offset + sizeof(struct inotify_event) <= (size_t)length) {
            struct inotify_event event;
            bool found;
            size_t index;
            size_t position;
            memcpy(&event, buffer + offset, sizeof(event));
            if ((size_t)event.len > (size_t)length - offset - sizeof(event)) {
                /* A truncated record cannot be read; the backstop scan
                 * reconciles whatever it announced. */
                break;
            }
            offset += sizeof(event) + event.len;
            if ((event.mask & IN_Q_OVERFLOW) != 0) {
                overflow = true;
                continue;
            }
            index = ovc_file_watch_native_watch_index(hub, event.wd, &found);
            if (!found) {
                continue;
            }
            for (position = 0; position < hub->native_watches[index].count;
                 ++position) {
                ovc_file_watch_group_wake(
                    hub->native_watches[index].groups[position]);
            }
            if ((event.mask & (IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF)) != 0) {
                ovc_file_watch_native_lost(hub, event.wd,
                                           (event.mask & IN_IGNORED) != 0);
            }
        }
    }
    if (discarded) {
        ovc_file_watch_test_overflow_consumed();
        overflow = true;
    }
    if (overflow) {
        ovc_file_watch_group *group;
        for (group = hub->groups; group != NULL; group = group->next) {
            ovc_file_watch_native_disarm(hub, group);
            ovc_file_watch_group_wake(group);
        }
    }
}
#elif defined(_WIN32)
/* ReadDirectoryChangesW reports these changes to the children of the watched
 * directory, and to its whole subtree for a recursive group: a name created,
 * removed or renamed, and a size, write time or attribute (the read-only bit)
 * changed. The records themselves are never parsed: a completion only wakes
 * the group, and its scan decides what changed. */
#define OVC_FILE_NATIVE_WIN32_FILTER                                       \
    (FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |           \
     FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE |              \
     FILE_NOTIFY_CHANGE_ATTRIBUTES)
/* At the 64 KiB a network redirector accepts. A burst of records that does
 * not fit completes as an overflow, which wakes the group the same way. */
#define OVC_FILE_NATIVE_WIN32_BUFFER_SIZE 65536U
/* Completions the scheduler takes from the port per wake-up. */
#define OVC_FILE_NATIVE_WIN32_BATCH 16U

static ovc_file_watch_source ovc_file_watch_source_initial(
    const ovc_file_watch_hub *hub)
{
    return hub->native_port != NULL ? OVC_FILE_WATCH_SOURCE_UNARMED
                                    : OVC_FILE_WATCH_SOURCE_POLLING;
}

/* A directory on a network share keeps polling at the member cadence: the
 * redirector forwards change notifications only for changes the server
 * reports, and not every server does. UNC paths are remote; a drive-letter
 * path is remote when its volume's drive type is DRIVE_REMOTE (a mapped
 * drive), and a volume whose type cannot be read is treated as remote. */
static bool ovc_file_watch_remote_filesystem(const wchar_t *path)
{
    size_t length = wcslen(path);
    wchar_t *volume;
    const wchar_t *root;
    UINT type;
    if (ovc_file_watch_flag_load(&g_ovc_file_watch_test_force_remote) != 0) {
        return true;
    }
    if (wcsncmp(path, L"\\\\?\\UNC\\", 8) == 0 ||
        (path[0] == L'\\' && path[1] == L'\\' && path[2] != L'?' &&
         path[2] != L'.')) {
        return true;
    }
    /* The volume path is a prefix of `path` plus a trailing separator. */
    if (length > (size_t)MAXDWORD - 2) {
        return true;
    }
    volume = (wchar_t *)malloc((length + 2) * sizeof(*volume));
    if (volume == NULL) {
        return true;
    }
    if (!GetVolumePathNameW(path, volume, (DWORD)(length + 2))) {
        free(volume);
        return true;
    }
    /* GetDriveTypeW wants a root such as `C:\`; strip the extended-length
     * prefix from a drive root. */
    root = volume;
    if (wcsncmp(volume, L"\\\\?\\", 4) == 0 && volume[4] != L'\0' &&
        volume[5] == L':') {
        root = volume + 4;
    }
    type = GetDriveTypeW(root);
    free(volume);
    return type == DRIVE_REMOTE || type == DRIVE_UNKNOWN ||
           type == DRIVE_NO_ROOT_DIR;
}

/* The identity of an open file or directory: false when it cannot be read. */
static bool ovc_file_watch_win32_handle_identity(HANDLE handle,
                                                 DWORD identity[3])
{
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(handle, &info)) {
        return false;
    }
    identity[0] = info.dwVolumeSerialNumber;
    identity[1] = info.nFileIndexHigh;
    identity[2] = info.nFileIndexLow;
    return true;
}

/* The identity of the directory standing at `path` now: false when it cannot
 * be read (gone, or held by a pending delete). An attribute-only open is not
 * subject to sharing modes. */
static bool ovc_file_watch_win32_path_identity(const char *path,
                                               DWORD identity[3])
{
    wchar_t *wide = ovc_file_utf8_to_wide(path);
    HANDLE handle;
    bool known;
    if (wide == NULL) {
        return false;
    }
    handle = CreateFileW(wide, FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                         NULL);
    free(wide);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    known = ovc_file_watch_win32_handle_identity(handle, identity);
    (void)CloseHandle(handle);
    return known;
}

static bool ovc_file_watch_win32_same_identity(
    const ovc_file_native_win32_watch *watch, const DWORD identity[3])
{
    return watch->volume_serial == identity[0] &&
           watch->index_high == identity[1] &&
           watch->index_low == identity[2];
}

/* Close a watch with no read outstanding. */
static void ovc_file_watch_native_win32_free(ovc_file_native_win32_watch *watch)
{
    if (watch->pending) {
        /* The kernel still owns the OVERLAPPED and the buffer. */
        abort();
    }
    (void)CloseHandle(watch->directory);
    free(watch->buffer);
    free(watch->path);
    free(watch);
    (void)InterlockedDecrement(&g_ovc_file_watch_test_native_open);
}

/* Issue the overlapped read. Returns 0 or the Win32 error. */
static DWORD ovc_file_watch_native_win32_read(ovc_file_native_win32_watch *watch,
                                              bool recursive)
{
    memset(&watch->overlapped, 0, sizeof(watch->overlapped));
    if (!ReadDirectoryChangesW(watch->directory, watch->buffer,
                               OVC_FILE_NATIVE_WIN32_BUFFER_SIZE,
                               recursive ? TRUE : FALSE,
                               OVC_FILE_NATIVE_WIN32_FILTER, NULL,
                               &watch->overlapped, NULL)) {
        DWORD error = GetLastError();
        return error == 0 ? ERROR_INVALID_FUNCTION : error;
    }
    watch->pending = true;
    return 0;
}

/* Let go of the group's watch, under the hub lock. A watch with a read
 * outstanding is cancelled and parked on the closing list: its handle closes
 * and its memory is freed only when the read's completion packet arrives, so
 * the kernel never writes to freed memory and no packet names a freed
 * OVERLAPPED. */
static void ovc_file_watch_native_win32_release(ovc_file_watch_hub *hub,
                                                ovc_file_watch_group *group)
{
    ovc_file_native_win32_watch *watch = group->native_watch;
    if (watch == NULL) {
        return;
    }
    group->native_watch = NULL;
    ++group->native_generation;
    watch->group = NULL;
    if (!watch->pending) {
        ovc_file_watch_native_win32_free(watch);
        return;
    }
    /* ERROR_NOT_FOUND means the read already completed: its packet is
     * queued, and the wait is the same. */
    (void)CancelIoEx(watch->directory, &watch->overlapped);
    watch->closing_next = hub->native_closing;
    hub->native_closing = watch;
}

static const char *ovc_file_watch_native_failure_reason(DWORD error)
{
    switch (error) {
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return "out of memory for a directory change notification";
    case ERROR_NO_SYSTEM_RESOURCES:
    case ERROR_NONPAGED_SYSTEM_RESOURCES:
        return "the system is out of resources for directory change "
               "notifications";
    case ERROR_INVALID_FUNCTION:
    case ERROR_NOT_SUPPORTED:
        return "the filesystem does not report directory changes";
    default:
        return "ReadDirectoryChangesW could not watch the directory";
    }
}

/* Settle the group on polling after a failure to open or read the directory,
 * naming the Win32 error. */
static void ovc_file_watch_native_arm_failed(ovc_file_watch_hub *hub,
                                             ovc_file_watch_group *group,
                                             DWORD error)
{
    char reason[160];
    (void)snprintf(reason, sizeof(reason), "%s (Win32 error %lu)",
                   ovc_file_watch_native_failure_reason(error),
                   (unsigned long)error);
    ovc_file_watch_native_fallback(hub, group, reason);
}

typedef struct ovc_file_native_arm {
    ovc_file_native_win32_watch *watch;
    DWORD error;
    bool remote;
} ovc_file_native_arm;

/* Open the group's directory, without the hub lock: classify it, open it for
 * change notification and associate the handle with the hub's port. The
 * share mode grants delete, so the watched directory and everything in it
 * stay deletable and renamable while it is watched. The read itself is
 * issued under the hub lock, once the watch belongs to the group. */
static void ovc_file_watch_native_arm_root(ovc_file_watch_hub *hub,
                                           const char *path,
                                           ovc_file_native_arm *arm)
{
    ovc_file_native_win32_watch *watch;
    wchar_t *wide;
    HANDLE directory;
    DWORD identity[3];
    memset(arm, 0, sizeof(*arm));
    wide = ovc_file_utf8_to_wide(path);
    if (wide == NULL) {
        arm->error = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }
    if (ovc_file_watch_remote_filesystem(wide)) {
        free(wide);
        arm->remote = true;
        return;
    }
    if (ovc_file_watch_flag_exchange(&g_ovc_file_watch_test_fail_watch, 0L) != 0) {
        free(wide);
        arm->error = ERROR_NO_SYSTEM_RESOURCES;
        return;
    }
    directory = CreateFileW(wide, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE |
                                FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                            NULL);
    free(wide);
    if (directory == INVALID_HANDLE_VALUE) {
        arm->error = GetLastError();
        return;
    }
    if (!ovc_file_watch_win32_handle_identity(directory, identity)) {
        arm->error = GetLastError();
        (void)CloseHandle(directory);
        return;
    }
    if (CreateIoCompletionPort(directory, hub->native_port, 0, 0) == NULL) {
        arm->error = GetLastError();
        (void)CloseHandle(directory);
        return;
    }
    watch = (ovc_file_native_win32_watch *)calloc(1, sizeof(*watch));
    if (watch != NULL) {
        watch->buffer = malloc(OVC_FILE_NATIVE_WIN32_BUFFER_SIZE);
        watch->path = ovc_file_string_duplicate(path);
    }
    if (watch == NULL || watch->buffer == NULL || watch->path == NULL) {
        if (watch != NULL) {
            free(watch->buffer);
            free(watch->path);
        }
        free(watch);
        (void)CloseHandle(directory);
        arm->error = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }
    watch->directory = directory;
    watch->volume_serial = identity[0];
    watch->index_high = identity[1];
    watch->index_low = identity[2];
    (void)InterlockedIncrement(&g_ovc_file_watch_test_native_open);
    arm->watch = watch;
}

/* Record the attempt under the hub lock. A directory that is missing or
 * being deleted right now leaves the group unarmed: the scan reports it, and
 * a later scan retries once a directory stands there again. A failure on a
 * directory still in place settles the group on polling. */
static void ovc_file_watch_native_arm_apply(ovc_file_watch_hub *hub,
                                            ovc_file_watch_group *group,
                                            ovc_file_native_arm *arm)
{
    ovc_file_native_win32_watch *watch = arm->watch;
    DWORD error;
    arm->watch = NULL;
    if (group->source != OVC_FILE_WATCH_SOURCE_UNARMED ||
        group->members == NULL) {
        if (watch != NULL) {
            ovc_file_watch_native_win32_free(watch);
        }
        return;
    }
    if (arm->remote) {
        ovc_file_watch_native_fallback(
            hub, group, "the directory is on a network share");
        return;
    }
    if (watch == NULL) {
        if (arm->error == ERROR_FILE_NOT_FOUND ||
            arm->error == ERROR_PATH_NOT_FOUND ||
            arm->error == ERROR_DIRECTORY ||
            ovc_file_watch_win32_entry_departed(group->path)) {
            return;
        }
        ovc_file_watch_native_arm_failed(hub, group, arm->error);
        return;
    }
    error = ovc_file_watch_native_win32_read(watch, group->recursive);
    if (error != 0) {
        DWORD identity[3] = {0, 0, 0};
        bool in_place =
            ovc_file_watch_win32_path_identity(group->path, identity) &&
            ovc_file_watch_win32_same_identity(watch, identity);
        ovc_file_watch_native_win32_free(watch);
        if (in_place) {
            ovc_file_watch_native_arm_failed(hub, group, error);
        }
        return;
    }
    watch->group = group;
    group->native_watch = watch;
    group->source = OVC_FILE_WATCH_SOURCE_NATIVE;
    ovc_file_watch_test_record_source(hub, group, 1);
    /* The read records changes from the moment it is issued, after the
     * snapshot. One follow-up scan covers a change made between the
     * snapshot and now. */
    group->wake_pending = true;
}

/* A directory read completed, under the hub lock on the scheduler (or in
 * the hub's teardown once the scheduler has exited). A watch its group let
 * go of closes now: this packet was its read's last use of the OVERLAPPED
 * and the buffer. Otherwise the group is woken and the read re-armed:
 *   - records, or an overflow (ERROR_NOTIFY_ENUM_DIR, or success with zero
 *     bytes): the group rescans in full, which is all an overflow needs;
 *   - ERROR_ACCESS_DENIED, ERROR_NOTIFY_CLEANUP or ERROR_DELETE_PENDING
 *     (the directory was deleted), or a cancelled read: the handle closes at
 *     once, so a pending delete completes before the rescan, which reports
 *     each member's NotFound or re-arms whatever stands at the path then;
 *   - anything else settles the group on polling. */
static void ovc_file_watch_native_win32_complete(ovc_file_watch_hub *hub,
                                                 OVERLAPPED *overlapped)
{
    ovc_file_native_win32_watch *watch = CONTAINING_RECORD(
        overlapped, ovc_file_native_win32_watch, overlapped);
    ovc_file_watch_group *group = watch->group;
    DWORD bytes = 0;
    DWORD error = 0;
    if (!GetOverlappedResult(watch->directory, &watch->overlapped, &bytes,
                             FALSE)) {
        error = GetLastError();
    }
    watch->pending = false;
    if (group == NULL) {
        ovc_file_native_win32_watch **link;
        for (link = &hub->native_closing; *link != NULL;
             link = &(*link)->closing_next) {
            if (*link == watch) {
                *link = watch->closing_next;
                break;
            }
        }
        /* A group at the same path whose scan met this handle's pending
         * delete is waiting for the close (see
         * ovc_file_watch_native_win32_holds): rescan it now. */
        for (group = hub->groups; group != NULL; group = group->next) {
            if (strcmp(group->path, watch->path) == 0 &&
                !ovc_file_watch_native_win32_holds(hub, group)) {
                group->native_awaiting_close = false;
                ovc_file_watch_group_wake(group);
            }
        }
        ovc_file_watch_native_win32_free(watch);
        (void)InterlockedIncrement(
            &g_ovc_file_watch_test_native_closed_on_completion);
        return;
    }
    if (error == 0 && bytes != 0 && ovc_file_watch_test_overflow_armed()) {
        /* The hook discards the records, as a buffer overflow does. */
        ovc_file_watch_test_overflow_consumed();
        bytes = 0;
    }
    if (error == 0 && bytes == 0) {
        error = ERROR_NOTIFY_ENUM_DIR;
    }
    ovc_file_watch_group_wake(group);
    if (error == 0 || error == ERROR_NOTIFY_ENUM_DIR) {
        error = ovc_file_watch_native_win32_read(watch, group->recursive);
        if (error == 0) {
            return;
        }
    }
    if (error == ERROR_ACCESS_DENIED || error == ERROR_NOTIFY_CLEANUP ||
        error == ERROR_DELETE_PENDING || error == ERROR_OPERATION_ABORTED ||
        error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
        ovc_file_watch_native_disarm(hub, group);
        return;
    }
    {
        /* Any other failure: if the watched directory is no longer the one
         * at the path, it is gone like the cases above, and the rescan
         * decides. Only a failure on a directory still in place settles
         * the group on polling, so a read that keeps failing never loops
         * through re-arming. */
        DWORD identity[3] = {0, 0, 0};
        if (!ovc_file_watch_win32_path_identity(group->path, identity) ||
            !ovc_file_watch_win32_same_identity(watch, identity)) {
            ovc_file_watch_native_disarm(hub, group);
            return;
        }
        ovc_file_watch_native_arm_failed(hub, group, error);
    }
}

/* Whether the group's read has completed and its packet is not yet
 * processed: the kernel updates the OVERLAPPED before queuing the packet. */
static bool ovc_file_watch_native_win32_unread(const ovc_file_watch_group *group)
{
    return group->native_watch != NULL && group->native_watch->pending &&
           HasOverlappedIoCompleted(&group->native_watch->overlapped);
}

/* Whether a handle of this hub still holds the group's directory open: its
 * own watch, or a released one waiting for its cancelled read. A directory
 * deleted while such a handle is open stays delete-pending, and every lookup
 * of it fails with ERROR_ACCESS_DENIED, until the handle closes. */
static bool ovc_file_watch_native_win32_holds(const ovc_file_watch_hub *hub,
                                              const ovc_file_watch_group *group)
{
    const ovc_file_native_win32_watch *watch;
    if (group->native_watch != NULL) {
        return true;
    }
    for (watch = hub->native_closing; watch != NULL;
         watch = watch->closing_next) {
        if (strcmp(watch->path, group->path) == 0) {
            return true;
        }
    }
    return false;
}
#else
static ovc_file_watch_source ovc_file_watch_source_initial(
    const ovc_file_watch_hub *hub)
{
    (void)hub;
    return OVC_FILE_WATCH_SOURCE_POLLING;
}
#endif

static ovc_file_watch_group *ovc_file_watch_group_find_locked(
    ovc_file_watch_hub *hub, const char *path, bool recursive)
{
    ovc_file_watch_group *group;
    for (group = hub->groups; group != NULL; group = group->next) {
        if (group->recursive == recursive && strcmp(group->path, path) == 0) {
            return group;
        }
    }
    return NULL;
}

/* Called with the hub locked; returns false at the deadline. */
static bool ovc_file_watch_group_quiesce_locked(ovc_file_watch_hub *hub,
                                                ovc_file_watch_group *group,
                                                uint64_t deadline)
{
    for (;;) {
        bool busy = group->scan_in_flight || group->wake_pending ||
                    group->next_due_ns == 0;
#if defined(__linux__)
        if (!busy && hub->native_fd >= 0) {
            struct pollfd pending;
            pending.fd = hub->native_fd;
            pending.events = POLLIN;
            pending.revents = 0;
            busy = poll(&pending, 1, 0) > 0;
        }
#elif defined(_WIN32)
        if (!busy) {
            busy = ovc_file_watch_native_win32_unread(group);
        }
#endif
        if (!busy) {
            return true;
        }
        if (ovc_monotonic_ns() >= deadline) {
            return false;
        }
        (void)ovc_cond_timedwait_ns(&hub->changed, &hub->mutex,
                                   UINT64_C(1000000));
    }
}

static void ovc_file_watch_scheduler(void *argument)
{
    ovc_file_layer *layer = (ovc_file_layer *)argument;
    ovc_file_watch_hub *hub = &layer->watch_hub;
    ovc_runtime_thread_enter();
    ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
    for (;;) {
        ovc_file_watch_group *group;
        uint64_t now;
        uint64_t earliest = UINT64_MAX;
        bool test_round;
        size_t scans_before = 0;
        if (hub->retired != NULL) {
            ovc_file_watch_member *retired = hub->retired;
            hub->retired = NULL;
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            while (retired != NULL) {
                ovc_file_watch_member *next = retired->retired_next;
                ovc_file_watch_member_release(retired);
                retired = next;
            }
            ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
            /* Another cancellation may have queued retirement while the
             * lock was released. Recheck before sleeping on its signal. */
            continue;
        }
        if (hub->shutdown) {
            ovc_file_watch_thread_exit(layer);
            return;
        }
        ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
        test_round = g_ovc_file_watch_test_round_requested;
        g_ovc_file_watch_test_round_requested = false;
        ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
        if (test_round) {
            while (ovc_file_watch_scans_in_flight(hub)) {
                ovc_file_watch_sync_success(ovc_cond_wait(&hub->changed, &hub->mutex));
            }
            scans_before = ovc_file_watch_scan_count();
            for (group = hub->groups; group != NULL; group = group->next) {
                group->next_due_ns = 0;
            }
        }
        now = ovc_monotonic_ns();
        for (group = hub->groups; group != NULL; group = group->next) {
            if (group->scan_in_flight) {
                continue;
            }
#if defined(_WIN32)
            if (group->native_awaiting_close) {
                /* Started by the closing handle's completion. */
                continue;
            }
#endif
            if (test_round) {
                group->next_due_ns = 0;
            }
            if (group->next_due_ns <= now) {
                group->scan_in_flight = true;
                ++group->scan_serial;
                group->due_next = NULL;
                if (hub->due_tail == NULL) {
                    hub->due_head = group;
                } else {
                    hub->due_tail->due_next = group;
                }
                hub->due_tail = group;
                ovc_file_watch_sync_success(ovc_cond_broadcast(&hub->changed));
            } else if (group->next_due_ns < earliest) {
                earliest = group->next_due_ns;
            }
        }
        if (test_round) {
            while (ovc_file_watch_scans_in_flight(hub)) {
                ovc_file_watch_sync_success(ovc_cond_wait(&hub->changed, &hub->mutex));
            }
            ovc_file_watch_sync_success(ovc_mutex_lock(&g_ovc_file_watch_test_mutex));
            g_ovc_file_watch_test_round_scans = g_ovc_file_watch_scans - scans_before;
            g_ovc_file_watch_test_round_completed = true;
            ovc_file_watch_sync_success(ovc_cond_broadcast(&g_ovc_file_watch_test_changed));
            ovc_file_watch_sync_success(ovc_mutex_unlock(&g_ovc_file_watch_test_mutex));
            continue;
        }
#if defined(__linux__)
        if (hub->wake_fd >= 0) {
            /* Sleep on the wake-up eventfd and, when native notifications
             * are on, the inotify instance, until the earliest deadline. */
            struct pollfd descriptors[2];
            nfds_t count = 1;
            int timeout_ms = -1;
            descriptors[0].fd = hub->wake_fd;
            descriptors[0].events = POLLIN;
            descriptors[0].revents = 0;
            if (hub->native_fd >= 0) {
                descriptors[1].fd = hub->native_fd;
                descriptors[1].events = POLLIN;
                descriptors[1].revents = 0;
                count = 2;
            }
            if (earliest != UINT64_MAX) {
                uint64_t wait_ns = earliest > now ? earliest - now : 0;
                uint64_t wait_ms = wait_ns / UINT64_C(1000000);
                if (wait_ns % UINT64_C(1000000) != 0) {
                    ++wait_ms;
                }
                timeout_ms = wait_ms > (uint64_t)INT_MAX ? INT_MAX : (int)wait_ms;
            }
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            (void)poll(descriptors, count, timeout_ms);
            ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
            if ((descriptors[0].revents & POLLIN) != 0) {
                uint64_t signal_value;
                while (read(hub->wake_fd, &signal_value, sizeof(signal_value)) ==
                       (ssize_t)sizeof(signal_value)) {
                }
            }
            if (count == 2 && (descriptors[1].revents & POLLIN) != 0) {
                ovc_file_watch_native_events(hub);
            }
        } else
#elif defined(_WIN32)
        if (hub->native_port != NULL &&
            ovc_file_watch_test_enter_port_wait()) {
            /* Sleep on the completion port until the earliest deadline.
             * Directory reads and wake-ups both arrive there. */
            OVERLAPPED_ENTRY entries[OVC_FILE_NATIVE_WIN32_BATCH];
            ULONG count = 0;
            ULONG index;
            DWORD timeout_ms = INFINITE;
            if (earliest != UINT64_MAX) {
                uint64_t wait_ns = earliest > now ? earliest - now : 0;
                uint64_t wait_ms = wait_ns / UINT64_C(1000000);
                if (wait_ns % UINT64_C(1000000) != 0) {
                    ++wait_ms;
                }
                timeout_ms = wait_ms >= (uint64_t)INFINITE
                    ? INFINITE - 1 : (DWORD)wait_ms;
            }
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            if (!GetQueuedCompletionStatusEx(hub->native_port, entries,
                                             OVC_FILE_NATIVE_WIN32_BATCH,
                                             &count, timeout_ms, FALSE)) {
                count = 0;
            }
            (void)InterlockedDecrement(&g_ovc_file_watch_test_port_waiters);
            ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
            for (index = 0; index < count; ++index) {
                if (entries[index].lpOverlapped == NULL) {
                    (void)InterlockedExchange(&hub->native_wake_posted, 0L);
                } else {
                    ovc_file_watch_native_win32_complete(
                        hub, entries[index].lpOverlapped);
                }
            }
        } else
#endif
        if (earliest == UINT64_MAX) {
            ovc_file_watch_sync_success(ovc_cond_wait(&hub->changed, &hub->mutex));
        } else {
            uint64_t wait_ns = earliest > now ? earliest - now : 1;
            int result;
            if (wait_ns > OVC_FILE_WATCH_WAIT_CHUNK_NS) {
                wait_ns = OVC_FILE_WATCH_WAIT_CHUNK_NS;
            }
            result = ovc_cond_timedwait_ns(&hub->changed, &hub->mutex, wait_ns);
            if (result != 0 && result != ETIMEDOUT) {
                abort();
            }
        }
    }
}

/* Snapshots use the resolved path's URL for sharing. Each member presents
 * events under the prefix with which it opened, including URL escaping. */
static void ovc_file_watch_project_changes(ovc_file_watch_member *member,
                                           ovc_file_watch_changes *changes)
{
    char *prefix = ovc_file_path_to_url(member->path, true);
    size_t prefix_len = strlen(prefix);
    size_t address_len = strlen(member->address);
    size_t index;
    bool slash = address_len != 0 && member->address[address_len - 1] == '/';
    for (index = 0; index < changes->len; ++index) {
        ovc_file_watch_change *change = &changes->items[index];
        const char *suffix = change->address + prefix_len;
        size_t len = address_len + (slash ? 0 : 1) + strlen(suffix) + 1;
        char *address = (char *)ovc_file_allocate(len);
        (void)snprintf(address, len, "%s%s%s", member->address,
                       slash ? "" : "/", suffix);
        free(change->address);
        change->address = address;
    }
    free(prefix);
}

static OvStoragePlugin_Error *ovc_file_watch_queue_changes(
    ovc_file_watch_member *member, ovc_file_watch_changes *changes)
{
    size_t pending = member->pending.len - member->pending.next;
    size_t index;
    /* Scans keep advancing the private baseline while the gap awaits delivery.
     * No buffered event from the gap may follow its Lapsed marker. */
    if (member->lapsed_pending) {
        return NULL;
    }
    if (changes->len > OVC_FILE_WATCH_PENDING_ENTRIES - pending) {
        member->lapsed_since_unix_ms = pending != 0
            ? member->pending.items[member->pending.next].at_unix_ms
            : changes->items[0].at_unix_ms;
        ovc_file_watch_changes_clear(&member->pending);
        member->lapsed_pending = true;
    } else if (pending == 0) {
        ovc_file_watch_changes_clear(&member->pending);
        member->pending = *changes;
        memset(changes, 0, sizeof(*changes));
    } else {
        if (member->pending.next != 0) {
            memmove(member->pending.items,
                    member->pending.items + member->pending.next,
                    pending * sizeof(*member->pending.items));
            member->pending.len = pending;
            member->pending.next = 0;
        }
        for (index = 0; index < changes->len; ++index) {
            ovc_file_watch_change *change = &changes->items[index];
            OvStoragePlugin_Error *error = ovc_file_watch_changes_push(
                &member->pending, change->address, change->kind,
                change->has_current ? &change->current : NULL);
            if (error != NULL) {
                return error;
            }
            member->pending.items[member->pending.len - 1].at_unix_ms =
                change->at_unix_ms;
        }
    }
    ovc_file_watch_sync_success(ovc_cond_broadcast(&member->changed));
    return NULL;
}

static void ovc_file_watch_scanner(void *argument)
{
    ovc_file_layer *layer = (ovc_file_layer *)argument;
    ovc_file_watch_hub *hub = &layer->watch_hub;
    ovc_runtime_thread_enter();
    ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
    for (;;) {
        ovc_file_watch_group *group;
        ovc_file_watch_snapshot_ref *snapshot;
        OvStoragePlugin_Error *scan_error;
        /* The scan's outcome is withheld from the members and its snapshot
         * dropped; a rescan follows. */
        bool discard = false;
#if defined(__linux__)
        ovc_file_watch_dirs dirs;
        ovc_file_native_arm arm_result;
        uint64_t add_epoch = 0;
        bool arm;
        bool collect_dirs;
        memset(&dirs, 0, sizeof(dirs));
#elif defined(_WIN32)
        ovc_file_native_arm arm_result;
        DWORD identity[3] = {0, 0, 0};
        bool identity_known = false;
        bool arm = false;
        bool validate = false;
        bool arm_opened = false;
        bool held_before = false;
        bool root_departed = false;
        uint64_t generation_before = 0;
        uint64_t scan_started_ns = 0;
        ovc_file_watch_snapshot_ref *hint = NULL;
        memset(&arm_result, 0, sizeof(arm_result));
#endif
        while (hub->due_head == NULL && !hub->shutdown) {
            ovc_file_watch_sync_success(ovc_cond_wait(&hub->changed, &hub->mutex));
        }
        /* Even after shutdown, drain empty queued groups so their ownership
         * is retired before the hub is destroyed. */
        if (hub->due_head == NULL) {
            ovc_file_watch_thread_exit(layer);
            return;
        }
        group = hub->due_head;
        hub->due_head = group->due_next;
        if (hub->due_head == NULL) {
            hub->due_tail = NULL;
        }
        if (group->members == NULL) {
            ovc_file_watch_group_destroy(hub, group);
            continue;
        }
#if defined(__linux__)
        arm = group->source == OVC_FILE_WATCH_SOURCE_UNARMED;
        /* The list also carries the root identity the scan saw, so every
         * native scan re-validates the root watch. */
        collect_dirs = arm || group->source == OVC_FILE_WATCH_SOURCE_NATIVE;
        if (arm) {
            add_epoch = ovc_file_watch_native_adds_begin(hub);
        }
#elif defined(_WIN32)
        arm = group->source == OVC_FILE_WATCH_SOURCE_UNARMED;
        /* Every native scan re-validates that the watched directory is the
         * one at the path. */
        validate = group->source == OVC_FILE_WATCH_SOURCE_NATIVE;
        held_before = ovc_file_watch_native_win32_holds(hub, group);
        generation_before = group->native_generation;
        /* See live_started_ns: a native scan within one interval of the
         * last live scan's end, with no join since that scan started, keeps
         * the last description of a file whose record has not changed. */
        scan_started_ns = ovc_monotonic_ns();
        if (validate && group->latest != NULL &&
            group->live_started_ns >= group->joined_ns &&
            scan_started_ns <
                ovc_file_watch_deadline(group->live_ended_ns,
                                        ovc_file_watch_group_interval(hub,
                                                                      group))) {
            hint = group->latest;
            if (!ovc_file_reference_retain(&hint->references.value)) {
                abort();
            }
        } else if (validate) {
            ovc_file_watch_test_note_live_scan(group->live_ended_ns,
                                               scan_started_ns);
        }
#endif
        ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
#if defined(__linux__)
        if (arm) {
            /* Before the snapshot, so nothing can change under the root
             * between the scan reading it and the watch existing. */
            ovc_file_watch_native_arm_root(hub, group->path, &arm_result);
        }
#elif defined(_WIN32)
        if (arm) {
            /* Before the snapshot, so the identity check below compares the
             * opened directory with the one the scan read. */
            ovc_file_watch_native_arm_root(hub, group->path, &arm_result);
        }
#endif
#if defined(_WIN32)
        if (validate && hint == NULL) {
            ovc_file_watch_test_slow_live_scan();
        }
#endif
        snapshot = ovc_file_watch_snapshot_new();
        ovc_file_watch_scan_started(group->path);
        scan_error = ovc_file_watch_snapshot_scan(layer, group->path,
                                                  group->written_path,
                                                  group->jail,
                                                  group->recursive,
#if defined(_WIN32)
                                                  hint == NULL
                                                      ? NULL
                                                      : &hint->snapshot,
#else
                                                  NULL,
#endif
                                                  &snapshot->snapshot,
#if defined(__linux__)
                                                  collect_dirs ? &dirs : NULL
#else
                                                  NULL
#endif
                                                  );
#if defined(_WIN32)
        if (scan_error == NULL && (arm || validate)) {
            identity_known = ovc_file_watch_win32_path_identity(group->path,
                                                                identity);
        }
        if (scan_error != NULL &&
            scan_error->code == OvStoragePlugin_ErrorCode_PermissionDenied) {
            root_departed = ovc_file_watch_win32_entry_departed(group->path);
        }
        if (ovc_file_watch_test_take_root_denial(group->path)) {
            ovc_file_error_destroy(scan_error);
            scan_error = ovc_file_error(
                OvStoragePlugin_ErrorCode_PermissionDenied,
                "simulated denial of a delete-pending root");
            root_departed = true;
        }
        arm_opened = arm_result.watch != NULL;
#endif
        ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
#if defined(__linux__)
        if (arm) {
            /* A root replaced between the arm and the scan leaves the group
             * unarmed; the follow-up scan arms whatever stands there now. */
            if (scan_error == NULL && arm_result.descriptor >= 0 &&
                (arm_result.device != dirs.root_device ||
                 arm_result.inode != dirs.root_inode)) {
                ovc_file_watch_native_discard(hub, arm_result.descriptor);
                group->wake_pending = true;
            } else {
                ovc_file_watch_native_arm_apply(hub, group, &arm_result,
                                                add_epoch);
            }
            ovc_file_watch_native_adds_end(hub);
        } else if (scan_error == NULL &&
                   group->source == OVC_FILE_WATCH_SOURCE_NATIVE &&
                   (group->native_dirs[0].device != dirs.root_device ||
                    group->native_dirs[0].inode != dirs.root_inode)) {
            /* The watched root inode is not the directory at the path any
             * more (replaced while its IN_MOVE_SELF or IN_DELETE_SELF was
             * lost to an overflow, say). Re-arm on the follow-up scan. */
            ovc_file_watch_native_disarm(hub, group);
            group->wake_pending = true;
        }
        /* Subdirectory watches are reconciled from the scan's own directory
         * list; the kernel calls run without the hub lock, as the scan did. */
        if (scan_error == NULL && collect_dirs && dirs.exhausted &&
            group->source == OVC_FILE_WATCH_SOURCE_NATIVE &&
            group->members != NULL) {
            ovc_file_watch_native_fallback(
                hub, group, "out of memory for inotify watches");
        }
        if (scan_error == NULL && collect_dirs && group->recursive &&
            group->source == OVC_FILE_WATCH_SOURCE_NATIVE &&
            group->members != NULL) {
            ovc_file_native_plan plan;
            if (ovc_file_watch_native_reconcile_plan(hub, group, &dirs,
                                                     &plan) != 0) {
                ovc_file_watch_native_fallback(
                    hub, group, "out of memory for inotify watches");
            } else if (plan.len > 0) {
                add_epoch = ovc_file_watch_native_adds_begin(hub);
                ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
                ovc_file_watch_native_reconcile_install(hub, &plan);
                ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
                if (ovc_file_watch_native_reconcile_apply(hub, group, &plan,
                                                          add_epoch)) {
                    group->wake_pending = true;
                }
                ovc_file_watch_native_adds_end(hub);
            }
            ovc_file_watch_native_plan_clear(&plan);
        }
        ovc_file_watch_dirs_clear(&dirs);
#elif defined(_WIN32)
        if (arm && scan_error != NULL) {
            /* A failed scan arms nothing: its members end, or it is retried
             * below and the rescan arms. */
            if (arm_result.watch != NULL) {
                ovc_file_watch_native_win32_free(arm_result.watch);
            }
        } else if (arm) {
            /* A directory replaced at the path between the open and the scan
             * leaves the group unarmed; the follow-up scan arms whatever
             * stands there now. */
            if (arm_result.watch != NULL && identity_known &&
                !ovc_file_watch_win32_same_identity(arm_result.watch,
                                                    identity)) {
                ovc_file_watch_native_win32_free(arm_result.watch);
                group->wake_pending = true;
            } else {
                ovc_file_watch_native_arm_apply(hub, group, &arm_result);
            }
        } else if (validate && identity_known &&
                   group->source == OVC_FILE_WATCH_SOURCE_NATIVE &&
                   group->native_watch != NULL &&
                   !ovc_file_watch_win32_same_identity(group->native_watch,
                                                       identity)) {
            /* The watched directory is not the one at the path any more: it
             * was renamed away and another put in its place, which reports
             * nothing to the old directory's read. Re-arm on the follow-up
             * scan. */
            ovc_file_watch_native_disarm(hub, group);
            group->wake_pending = true;
        }
        if (scan_error != NULL &&
            scan_error->code == OvStoragePlugin_ErrorCode_PermissionDenied &&
            group->members != NULL && root_departed) {
            bool ours = held_before || arm_opened ||
                        group->native_generation != generation_before ||
                        ovc_file_watch_native_win32_holds(hub, group);
            /* The root refused the scan as a deleted directory does while a
             * handle keeps its delete pending. If a handle of ours was open
             * during the scan (or still is), withhold the denial once, let
             * go of the handle and rescan once it is closed, which reports
             * NotFound, or the denial again and then for good. A handle with
             * no read outstanding is closed by the disarm and the rescan
             * follows at once; one whose cancelled read is still out wakes
             * the group when its completion closes it. Otherwise the read
             * already ended with the delete and our handle closed before
             * this scan: the deleter's or another process's handle keeps
             * the name delete-pending. There is nothing of ours to release
             * or await, and the directory cannot come back, so report
             * NotFound as ovc_file_win32_stat_child does for delete-pending
             * entries. */
            if (!ours) {
                ovc_file_error_destroy(scan_error);
                scan_error = ovc_file_error(
                    OvStoragePlugin_ErrorCode_NotFound,
                    "watched directory %s was deleted", group->path);
            } else if (!group->native_retried) {
                group->native_retried = true;
                ovc_file_watch_native_disarm(hub, group);
                if (ovc_file_watch_native_win32_holds(hub, group)) {
                    /* Any wake-up already queued, the backstop and a joining
                     * member wait too: a rescan before the close would meet
                     * the same delete-pending root. */
                    group->native_awaiting_close = true;
                    group->wake_pending = false;
                } else {
                    group->wake_pending = true;
                }
                ovc_file_watch_test_note_withheld_denial();
                ovc_file_error_destroy(scan_error);
                scan_error = NULL;
                discard = true;
            }
        } else if (scan_error == NULL) {
            group->native_retried = false;
        }
#endif
        while (!discard) {
            ovc_file_watch_member *member;
            ovc_file_watch_changes changes;
            OvStoragePlugin_Error *error;
            bool terminal;
            size_t index;
            for (member = group->members; member != NULL; member = member->next) {
                if ((member->ready || scan_error != NULL) &&
                    member->state == OVC_FILE_WATCH_ACTIVE &&
                    member->scan_serial != group->scan_serial) {
                    break;
                }
            }
            if (member == NULL) {
                break;
            }
            member->scan_serial = group->scan_serial;
            member->state = OVC_FILE_WATCH_DELIVERING;
            ovc_file_watch_member_retain(member);
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
            if (scan_error != NULL && member->test_error_delivery_release != NULL) {
                ovc_file_watch_sync_success(ovc_cond_broadcast(&member->changed));
                ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
                ovc_file_watch_sync_success(ovc_completion_latch_wait(
                    member->test_error_delivery_release));
                ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
            }
#endif
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            memset(&changes, 0, sizeof(changes));
            /* File scan errors have only code/message, each member gets its
             * own ABI allocation and may release it independently. */
            error = scan_error == NULL
                ? ovc_file_watch_diff(&member->last->snapshot,
                                       &snapshot->snapshot, &changes)
                : ovc_file_error(scan_error->code, "%.*s",
                                  (int)scan_error->message_len,
                                  scan_error->message_ptr);
            if (error == NULL) {
                ovc_file_watch_project_changes(member, &changes);
                if (member->push) {
                    for (index = 0; index < changes.len; ++index) {
                        OvStoragePlugin_BackendChangeEvent event;
                        bool canceled;
                        ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
                        canceled = member->canceled;
                        ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
                        if (canceled) {
                            break;
                        }
                        ovc_file_watch_fill_change(&changes.items[index], &event);
                        member->sink.on_event(member->sink.context, event);
                    }
                }
            }
            ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
            if (member->canceled) {
                ovc_file_error_destroy(error);
                error = NULL;
            } else if (error == NULL && !member->push) {
                error = ovc_file_watch_queue_changes(member, &changes);
            }
            ovc_file_watch_snapshot_release(member->last);
            if (!ovc_file_reference_retain(&snapshot->references.value)) {
                abort();
            }
            member->last = snapshot;
            terminal = false;
            if (member->canceled || error != NULL) {
                terminal = ovc_file_watch_member_terminal(member, error);
            } else {
                member->state = OVC_FILE_WATCH_ACTIVE;
            }
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            ovc_file_watch_changes_clear(&changes);
            if (terminal) {
                ovc_file_watch_push_terminal(member);
            }
            ovc_file_watch_member_release(member);
            ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
        }
#if defined(_WIN32)
        if (!discard && scan_error == NULL && hint == NULL) {
            group->live_started_ns = scan_started_ns;
            group->live_ended_ns = ovc_monotonic_ns();
        }
        ovc_file_watch_snapshot_release(hint);
#endif
        ovc_file_error_destroy(scan_error);
        if (discard) {
            ovc_file_watch_snapshot_release(snapshot);
        } else {
            ovc_file_watch_snapshot_release(group->latest);
            group->latest = snapshot;
        }
        group->scan_in_flight = false;
        if (group->members == NULL) {
            ovc_file_watch_group_destroy(hub, group);
        } else if (group->wake_pending) {
            /* Wake-ups that arrived during the scan coalesce into exactly
             * one follow-up scan. */
            group->wake_pending = false;
            group->next_due_ns = 0;
        } else {
            uint64_t interval = ovc_file_watch_group_interval(hub, group);
            group->next_due_ns = ovc_file_watch_deadline(ovc_monotonic_ns(),
                                                         interval);
#if defined(_WIN32)
            if (group->source == OVC_FILE_WATCH_SOURCE_NATIVE) {
                /* No later than one interval after the last live scan
                 * ended. */
                uint64_t live_due = ovc_file_watch_deadline(
                    group->live_ended_ns, interval);
                if (live_due < group->next_due_ns) {
                    group->next_due_ns = live_due;
                }
            }
#endif
        }
        ovc_file_watch_hub_wake(hub);
    }
}

/* Called and returned with the hub locked. Failed startup joins its partial
 * pool outside the lock; other openers wait until the hub is restartable.
 * The opening member retains the Layer throughout this cleanup. */
static int ovc_file_watch_hub_start(ovc_file_layer *layer)
{
    ovc_file_watch_hub *hub = &layer->watch_hub;
    size_t count;
    int result = 0;
    while (hub->starting) {
        ovc_file_watch_sync_success(ovc_cond_wait(&hub->changed, &hub->mutex));
    }
    if (hub->shutdown) {
        return EIO;
    }
    if (hub->scheduler_started) {
        return 0;
    }
#if defined(__linux__)
    /* Without the eventfd the scheduler sleeps on the condition variable
     * and the native source stays off: a watch that can poll still opens. */
    hub->native_backstop_ms = ovc_file_watch_native_backstop_env_ms();
    if (hub->wake_fd < 0 && ovc_file_watch_native_enabled()) {
        hub->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (hub->wake_fd >= 0 && hub->native_fd < 0) {
            hub->native_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        }
        if (hub->native_fd < 0) {
            ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_WARN,
                              "ovstorage.file.watch",
                              "inotify is unavailable; file watches on this "
                              "Layer poll at the member interval");
        }
    }
#elif defined(_WIN32)
    /* Without the port the scheduler sleeps on the condition variable and
     * the native source stays off: a watch that can poll still opens. One
     * concurrent thread: only the scheduler dequeues. */
    hub->native_backstop_ms = ovc_file_watch_native_backstop_env_ms();
    if (hub->native_port == NULL && ovc_file_watch_native_enabled()) {
        hub->native_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL,
                                                  0, 1);
        if (hub->native_port == NULL) {
            ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_WARN,
                              "ovstorage.file.watch",
                              "an I/O completion port is unavailable; file "
                              "watches on this Layer poll at the member "
                              "interval");
        }
    }
#endif
    count = ovc_file_watch_scan_thread_count();
    hub->scanners = (ovc_thread *)calloc(count, sizeof(*hub->scanners));
    if (hub->scanners == NULL) {
        return ENOMEM;
    }
    while (hub->scanner_count < count) {
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
        if (hub->test_fail_thread == hub->scanner_count + 1) {
            result = EAGAIN;
        } else
#endif
        result = ovc_thread_create(&hub->scanners[hub->scanner_count],
                                   ovc_file_watch_scanner, layer);
        if (result != 0) {
            break;
        }
        ++hub->scanner_count;
        ++hub->live_threads;
    }
    if (result == 0) {
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
        if (hub->test_fail_thread == hub->scanner_count + 1) {
            result = EAGAIN;
        } else
#endif
        result = ovc_thread_create(&hub->scheduler, ovc_file_watch_scheduler,
                                   layer);
        if (result == 0) {
            hub->scheduler_started = true;
            ++hub->live_threads;
        }
    }
    if (result != 0) {
        size_t index;
        hub->starting = true;
        hub->shutdown = true;
        ovc_file_watch_sync_success(ovc_cond_broadcast(&hub->changed));
        ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
        for (index = 0; index < hub->scanner_count; ++index) {
            ovc_file_watch_sync_success(ovc_thread_join(&hub->scanners[index]));
        }
        free(hub->scanners);
        ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
        hub->scanners = NULL;
        hub->scanner_count = 0;
        hub->shutdown = false;
        hub->starting = false;
        ovc_file_watch_sync_success(ovc_cond_broadcast(&hub->changed));
    }
    return result;
}

/* Whether `member` can share `group`'s scans: the same directory, written
 * the same way, held to the same jail. A scan checks what it descends into
 * against the jails of the spelling its watches wrote, so watches that
 * wrote the directory differently may be held to different roots below it
 * and scan apart. */
static bool ovc_file_watch_group_serves(const ovc_file_watch_group *group,
                                        const ovc_file_watch_member *member)
{
    return group->recursive == member->recursive &&
           strcmp(group->path, member->path) == 0 &&
           strcmp(group->written_path, member->written_path) == 0 &&
           (group->jail == NULL) == (member->jail == NULL) &&
           (group->jail == NULL || strcmp(group->jail, member->jail) == 0);
}

static ovc_file_watch_member *ovc_file_watch_member_create(
    ovc_file_layer *layer,
    const char *address,
    const OvStoragePlugin_WatchDirectoryOptions *options,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    const OvStoragePlugin_ChangeSink *sink,
    OvStoragePlugin_Error **out_error)
{
    ovc_file_watch_hub *hub = &layer->watch_hub;
    ovc_file_watch_member *member;
    ovc_file_watch_group *group;
    ovc_file_stat root_info;
    int result;

    *out_error = NULL;
    member = (ovc_file_watch_member *)calloc(1, sizeof(*member));
    if (member == NULL) {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                                    "could not allocate file watch member");
        return NULL;
    }
    if (ovc_cond_init(&member->changed) != 0) {
        free(member);
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                                    "could not initialize file watch condition");
        return NULL;
    }
    member->references.value = 1L;
    member->layer = ovc_file_layer_retain(layer);
    member->address = ovc_file_string_duplicate(address);
    member->recursive = options->recursive;
    member->poll_interval_ms = options->poll_interval_ms < OVC_FILE_MIN_WATCH_POLL_MS
        ? OVC_FILE_MIN_WATCH_POLL_MS : options->poll_interval_ms;
    member->push = sink != NULL;
    if (sink != NULL) {
        member->sink = *sink;
    }
    if (member->layer == NULL) {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                                    "could not retain file Layer for watch");
        goto failed;
    }
    if (cancel != NULL && cancel->state != NULL) {
        if (cancel->is_canceled == NULL || cancel->register_callback == NULL ||
            cancel->unregister_callback == NULL || cancel->clone == NULL ||
            cancel->drop == NULL) {
            *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                                        "file watch received an incomplete cancel token");
            goto failed;
        }
        member->cancel = *cancel;
        member->cancel.state = cancel->clone(cancel->state);
        if (member->cancel.state == NULL) {
            *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                                        "could not retain file watch cancel token");
            goto failed;
        }
        member->has_cancel = true;
        member->cancel_subscription = member->cancel.register_callback(
            member->cancel.state, ovc_file_watch_cancel_callback, member);
    }
    /* The jail the address resolved under comes back with the path, from
     * the one reading of the connections that chose both, and is kept for
     * the scans: `path` is spelled by the root that serves it, and a jail
     * the address met as written may not enclose that spelling. */
    member->path = ovc_file_resolve_path_impl(layer, address, NULL, out_error,
                                              NULL, &member->jail);
    if (member->path == NULL) {
        goto failed;
    }
    member->written_path = ovc_file_url_to_path(address, out_error);
    if (member->written_path == NULL) {
        goto failed;
    }
    ovc_file_watch_trim_separators(member->path);
    ovc_file_watch_trim_separators(member->written_path);
    if (ovc_file_native_stat_path(member->path, &root_info) != 0) {
        *out_error = ovc_file_native_error(errno, "stat watched directory",
                                            member->path);
        goto failed;
    }
    if (!root_info.is_directory) {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                    "file watch prefix is not a directory");
        goto failed;
    }
    if (member->has_cancel && member->cancel.is_canceled(member->cancel.state)) {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                                    "file watch was cancelled");
        goto failed;
    }
    /* A private baseline is mandatory even when a matching group exists. */
    member->last = ovc_file_watch_snapshot_new();
    *out_error = ovc_file_watch_snapshot_scan(layer, member->path,
                                              member->written_path,
                                              member->jail,
                                              member->recursive, NULL,
                                              &member->last->snapshot, NULL);
    if (*out_error != NULL) {
        goto failed;
    }
    ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
    if (member->canceled) {
        ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                                    "file watch was cancelled");
        goto failed;
    }
    result = ovc_file_watch_hub_start(layer);
    if (result != 0 || member->canceled) {
        ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
        *out_error = result != 0
            ? ovc_file_native_error(result, "start file watch hub", member->path)
            : ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                              "file watch was cancelled");
        goto failed;
    }
    for (group = hub->groups; group != NULL; group = group->next) {
        if (ovc_file_watch_group_serves(group, member)) {
            break;
        }
    }
    if (group == NULL) {
        group = (ovc_file_watch_group *)ovc_file_callocate(1, sizeof(*group));
        group->path = ovc_file_string_duplicate(member->path);
        group->written_path =
            ovc_file_string_duplicate(member->written_path);
        group->jail = ovc_file_string_duplicate(member->jail);
        group->recursive = member->recursive;
        group->source = ovc_file_watch_source_initial(hub);
        if (group->source == OVC_FILE_WATCH_SOURCE_POLLING) {
            ovc_file_watch_test_record_source(hub, group, 0);
        }
        group->next = hub->groups;
        hub->groups = group;
    }
    member->group = group;
    member->next = group->members;
    /* Joining an in-flight scan must not diff against an older snapshot
     * than this member's baseline. It participates in the next scan. */
    member->scan_serial = group->scan_serial;
    group->members = member;
#if defined(_WIN32)
    /* The group's next scan is live (see live_started_ns). */
    group->joined_ns = ovc_monotonic_ns();
#endif
    ovc_file_watch_member_retain(member);
    ovc_file_watch_group_cadence(hub, group);
    /* An unarmed group scans at once: that scan arms the native source and
     * covers whatever changed between this member's baseline and arming. A
     * native group scans at once too: a change between the baseline and
     * this join may have been scanned before the member was linked, and
     * nothing else would scan again before the backstop. Moving a deadline
     * earlier never postpones a scan, so the cadence rule holds. */
    if (group->source == OVC_FILE_WATCH_SOURCE_UNARMED) {
        group->next_due_ns = 0;
    }
#if defined(__linux__) || defined(_WIN32)
    else if (group->source == OVC_FILE_WATCH_SOURCE_NATIVE) {
        ovc_file_watch_group_wake(group);
    }
#endif
    ovc_file_watch_hub_wake(hub);
    ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
    return member;

failed:
    ovc_file_watch_member_release(member);
    return NULL;
}

#if defined(OVC_FILE_BACKEND_TEST_MAIN)
static unsigned int g_ovc_file_watch_test_drop_count;
#endif

static void ovc_file_watch_drop(void *state)
{
    ovc_file_watch_member *member = (ovc_file_watch_member *)state;
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
    ++g_ovc_file_watch_test_drop_count;
#endif
    ovc_file_watch_cancel_callback(member);
    ovc_file_watch_member_release(member);
}

static uint32_t ovc_file_watch_next(
    void *state,
    OvStoragePlugin_BackendChangeEvent *out_item,
    OvStoragePlugin_Error *out_error)
{
    ovc_file_watch_member *member = (ovc_file_watch_member *)state;
    ovc_file_watch_hub *hub = &member->layer->watch_hub;
    OvStoragePlugin_Error *error = NULL;
    ovc_file_watch_sync_success(ovc_mutex_lock(&hub->mutex));
#if defined(OVC_FILE_BACKEND_TEST_MAIN)
    if (member->test_wait_entered != NULL) {
        ovc_completion_latch *entered = member->test_wait_entered;
        member->test_wait_entered = NULL;
        ovc_file_watch_sync_success(ovc_completion_latch_complete(entered));
    }
#endif
    for (;;) {
        if (member->exhausted || member->canceled) {
            member->exhausted = true;
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            return OvStoragePlugin_StreamStep_Ended;
        }
        if (member->lapsed_pending) {
            if (out_item == NULL) {
                error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                        "file watch next needs item storage");
                break;
            }
            memset(out_item, 0, sizeof(*out_item));
            out_item->tag = OvStoragePlugin_BackendChangeEventTag_Lapsed;
            out_item->lapsed.since_unix_ms.present = true;
            out_item->lapsed.since_unix_ms.value = member->lapsed_since_unix_ms;
            member->lapsed_pending = false;
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            return OvStoragePlugin_StreamStep_Yielded;
        }
        if (member->pending.next < member->pending.len) {
            ovc_file_watch_change change;
            if (out_item == NULL) {
                error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                        "file watch next needs item storage");
                break;
            }
            change = member->pending.items[member->pending.next];
            member->pending.items[member->pending.next++].address = NULL;
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            ovc_file_watch_fill_change(&change, out_item);
            free(change.address);
            return OvStoragePlugin_StreamStep_Yielded;
        }
        if (member->error != NULL) {
            error = member->error;
            member->error = NULL;
            break;
        }
        if (member->state == OVC_FILE_WATCH_TERMINATED) {
            member->exhausted = true;
            ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
            return OvStoragePlugin_StreamStep_Ended;
        }
        ovc_file_watch_sync_success(ovc_cond_wait(&member->changed, &hub->mutex));
    }
    member->exhausted = true;
    ovc_file_watch_sync_success(ovc_mutex_unlock(&hub->mutex));
    ovc_file_watch_cancel_callback(member);
    if (out_error != NULL) {
        *out_error = *error;
        ovc_abi_free(error);
    } else {
        ovc_file_error_destroy(error);
    }
    return OvStoragePlugin_StreamStep_Failed;
}


static int ovc_file_layer_reserve_connections(ovc_file_layer *layer)
{
    size_t capacity;
    ovc_file_connection *connections;

    if (layer->connection_count < layer->connection_capacity) {
        return 0;
    }
    capacity = layer->connection_capacity == 0
                   ? 4
                   : layer->connection_capacity * 2;
    if (capacity < layer->connection_capacity ||
        capacity > SIZE_MAX / sizeof(*connections)) {
        return -1;
    }
    connections = (ovc_file_connection *)realloc(
        layer->connections, capacity * sizeof(*connections));
    if (connections == NULL) {
        return -1;
    }
    memset(connections + layer->connection_capacity,
           0,
           (capacity - layer->connection_capacity) * sizeof(*connections));
    layer->connections = connections;
    layer->connection_capacity = capacity;
    return 0;
}

/* Complete the connection `pending` describes, whose root fields are set,
 * from the request, and record it on the Layer.  Takes ownership of the
 * strings `pending` holds and leaves it empty. */
static OvStoragePlugin_Error *ovc_file_add_connection_record(
    ovc_file_task *task,
    ovc_file_connection *pending,
    OvStoragePlugin_Connection **out)
{
    ovc_file_connection connection;
    OvStoragePlugin_Connection *result;
    char identifier[128];
    int identifier_length;

    connection = *pending;
    memset(pending, 0, sizeof(*pending));
    connection.display_name = ovc_file_string_duplicate(
        task->payload.add_connection.display_name == NULL
            ? OVC_FILE_DEFAULT_CONNECTION_NAME
            : task->payload.add_connection.display_name);
    connection.persisted = task->payload.add_connection.persisted;
    connection.case_insensitive = task->payload.add_connection.case_insensitive;
    connection.confine_to_root = task->payload.add_connection.confine_to_root;
    connection.held_name_wait_ms =
        task->payload.add_connection.held_name_wait_ms;
    connection.last_probed_unix_ms = ovc_file_now_unix_ms();

    ovc_file_layer_lock(task->layer);
    identifier_length = snprintf(identifier,
                                 sizeof(identifier),
                                 "file-%lu-%llu",
                                 ovc_file_process_id(),
                                 (unsigned long long)
                                     ovc_file_next_connection_id());
    if (identifier_length < 0 ||
        (size_t)identifier_length >= sizeof(identifier) ||
        ovc_file_layer_reserve_connections(task->layer) != 0) {
        (void)ovc_file_layer_unlock(task->layer);
        ovc_file_connection_destroy(&connection);
        return ovc_file_error(OvStoragePlugin_ErrorCode_ResourceExhausted,
                              "could not record file connection");
    }
    connection.id = ovc_file_string_duplicate(identifier);
    task->layer->connections[task->layer->connection_count++] = connection;
    result = (OvStoragePlugin_Connection *)
        ovc_file_abi_callocate(1, sizeof(*result));
    ovc_file_connection_to_ffi(
        &task->layer->connections[task->layer->connection_count - 1],
        task->layer->name,
        result);
    (void)ovc_file_layer_unlock(task->layer);
    *out = result;
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_add_connection_result(
    ovc_file_task *task,
    OvStoragePlugin_Connection **out)
{
    char *root_url;
    char *root_path;
    char *canonical_root;
    ovc_file_stat root_info;
    ovc_file_connection connection;
    OvStoragePlugin_Error *error;

    if (strcmp(task->payload.add_connection.target,
               task->layer->name) != 0) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_NotFound,
                              "target file layer was not found");
    }
    if (strcmp(task->payload.add_connection.backend_kind,
               OVC_FILE_KIND) != 0) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                              "connection backend_kind must be file");
    }
    if (task->payload.add_connection.root == NULL) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                              "file connection needs root config");
    }
    error = NULL;
    memset(&connection, 0, sizeof(connection));
    if (task->layer->synthetic_scheme_root &&
        ovc_file_is_scheme_root(task->payload.add_connection.root)) {
        /* Every spelling of the synthetic root is one root, published as
         * `file:///`.  It names no native directory, so there is nothing to
         * stat or canonicalize. */
        connection.root_url = ovc_file_string_duplicate(OVC_FILE_SCHEME_ROOT);
        connection.root_path = ovc_file_string_duplicate("");
        connection.canonical_root = ovc_file_string_duplicate("");
        connection.scheme_root = true;
        return ovc_file_add_connection_record(task, &connection, out);
    }
    root_url = ovc_file_root_url_from_config(
        task->payload.add_connection.root, &root_path, &error);
    if (root_url == NULL) {
        return error;
    }
    if (ovc_file_native_stat_path(root_path, &root_info) != 0) {
        int native_error;

        native_error = errno;
        error = ovc_file_native_error(native_error,
                                      "stat configured file root",
                                      root_path);
        free(root_url);
        free(root_path);
        return error;
    }
    if (!root_info.is_directory) {
        free(root_url);
        free(root_path);
        return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                              "configured file root is not a directory");
    }
    canonical_root = ovc_file_native_realpath(root_path);
    if (canonical_root == NULL) {
        int native_error;

        native_error = errno;
        error = ovc_file_native_error(native_error,
                                      "resolve configured file root",
                                      root_path);
        free(root_url);
        free(root_path);
        return error;
    }

    connection.root_url = root_url;
    connection.root_path = root_path;
    connection.canonical_root = canonical_root;
    return ovc_file_add_connection_record(task, &connection, out);
}

static OvStoragePlugin_Error *ovc_file_remove_connection_result(
    ovc_file_task *task)
{
    size_t index;
    ovc_file_connection removed;
    bool found;

    if (strcmp(task->payload.connection_key.target,
               task->layer->name) != 0) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_NotFound,
                              "target file layer was not found");
    }
    memset(&removed, 0, sizeof(removed));
    found = false;
    ovc_file_layer_lock(task->layer);
    for (index = 0; index < task->layer->connection_count; ++index) {
        if (strcmp(task->layer->connections[index].id,
                   task->payload.connection_key.id) == 0) {
            removed = task->layer->connections[index];
            if (index + 1 < task->layer->connection_count) {
                memmove(&task->layer->connections[index],
                        &task->layer->connections[index + 1],
                        (task->layer->connection_count - index - 1) *
                            sizeof(*task->layer->connections));
            }
            --task->layer->connection_count;
            memset(&task->layer->connections[task->layer->connection_count],
                   0,
                   sizeof(*task->layer->connections));
            found = true;
            break;
        }
    }
    (void)ovc_file_layer_unlock(task->layer);
    if (!found) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_NotFound,
                              "file connection was not found");
    }
    ovc_file_connection_destroy(&removed);
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_update_credentials_result(
    ovc_file_task *task,
    OvStoragePlugin_Connection **out)
{
    size_t index;
    OvStoragePlugin_Connection *result;

    if (strcmp(task->payload.connection_key.target,
               task->layer->name) != 0) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_NotFound,
                              "target file layer was not found");
    }
    result = NULL;
    ovc_file_layer_lock(task->layer);
    for (index = 0; index < task->layer->connection_count; ++index) {
        if (strcmp(task->layer->connections[index].id,
                   task->payload.connection_key.id) == 0) {
            /* File connections are anonymous. Credentials are securely
             * discarded in the synchronous prologue and the record is
             * returned unchanged. */
            result = (OvStoragePlugin_Connection *)
                ovc_file_abi_callocate(1, sizeof(*result));
            ovc_file_connection_to_ffi(&task->layer->connections[index],
                                       task->layer->name, result);
            break;
        }
    }
    (void)ovc_file_layer_unlock(task->layer);
    if (result == NULL) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_NotFound,
                              "file connection was not found");
    }
    *out = result;
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Runtime tasks. */

/* Root queries can probe inline; list snapshots run on I/O workers. */
static OvStoragePlugin_Error *ovc_file_root_info_for_result(
    ovc_file_layer *layer,
    const char *address,
    bool *needs_io,
    OvStoragePlugin_RootInfo **out)
{
    ovc_file_connection connection;
    char *path;
    OvStoragePlugin_Error *error;
    OvStoragePlugin_RootInfo *info;
    bool serves_scheme_root;

    if (address == NULL) {
        return ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                              "root_info_for URL is invalid");
    }
    memset(&connection, 0, sizeof(connection));
    error = NULL;
    /* The synthetic root needs no resolution, and answers with the
     * connection that owns it, if any; any other address must still name a
     * valid path before the synthetic root claims it. */
    serves_scheme_root = ovc_file_is_scheme_root(address) &&
        ovc_file_layer_serves_scheme_root(layer, &connection, needs_io);
    if (needs_io != NULL && *needs_io) {
        return NULL;
    }
    if (!serves_scheme_root) {
        path = ovc_file_resolve_path_impl(layer, address, &connection,
                                          &error, needs_io, NULL);
        free(path);
        if (error != NULL || (needs_io != NULL && *needs_io)) {
            return error;
        }
    }
    info = (OvStoragePlugin_RootInfo *)ovc_file_abi_allocate(sizeof(*info));
    if (connection.root_url == NULL) {
        /* No connection owns the address: the Layer is unscoped. */
        ovc_file_scheme_root_info_fill(info);
        *out = info;
        return NULL;
    }
    ovc_file_root_info_fill(&connection, layer->name, info);
    ovc_file_connection_destroy(&connection);
    *out = info;
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_list_address_roots_result(
    ovc_file_task *task,
    OvStoragePlugin_ListAddressRootsResult **out)
{
    ovc_file_layer *layer;
    OvStoragePlugin_ListAddressRootsResult *envelope;
    size_t index;

    layer = task->layer;
    envelope = (OvStoragePlugin_ListAddressRootsResult *)
        ovc_file_abi_allocate(sizeof(*envelope));
    memset(envelope, 0, sizeof(*envelope));
    envelope->updates = NULL;
    ovc_file_layer_lock(layer);
    if (layer->synthetic_scheme_root &&
        layer->connection_count == 0) {
        /* An unscoped Layer publishes the synthetic root, not one route per
         * drive. */
        envelope->snapshot.roots.len = 1;
        envelope->snapshot.roots.ptr =
            (OvStoragePlugin_RootInfo *)ovc_file_abi_callocate(
                1, sizeof(*envelope->snapshot.roots.ptr));
        ovc_file_scheme_root_info_fill(&envelope->snapshot.roots.ptr[0]);
        (void)ovc_file_layer_unlock(layer);
        envelope->snapshot.updates = false;
        *out = envelope;
        return NULL;
    }
    envelope->snapshot.roots.len = layer->connection_count;
    envelope->snapshot.roots.ptr =
        (OvStoragePlugin_RootInfo *)ovc_file_abi_callocate(
            layer->connection_count == 0 ? 1 : layer->connection_count,
            sizeof(*envelope->snapshot.roots.ptr));
    for (index = 0; index < layer->connection_count; ++index) {
        ovc_file_root_info_fill(&layer->connections[index],
                                layer->name,
                                &envelope->snapshot.roots.ptr[index]);
    }
    (void)ovc_file_layer_unlock(layer);
    envelope->snapshot.updates = false;
    *out = envelope;
    return NULL;
}

static OvStoragePlugin_Error *ovc_file_list_connections_result(
    ovc_file_task *task,
    OvStoragePlugin_ListConnectionsResult **out)
{
    ovc_file_layer *layer;
    OvStoragePlugin_ListConnectionsResult *envelope;
    size_t index;

    layer = task->layer;
    envelope = (OvStoragePlugin_ListConnectionsResult *)
        ovc_file_abi_allocate(sizeof(*envelope));
    memset(envelope, 0, sizeof(*envelope));
    envelope->updates = NULL;
    ovc_file_layer_lock(layer);
    envelope->snapshot.connections.len = layer->connection_count;
    envelope->snapshot.connections.ptr = (OvStoragePlugin_Connection *)
        ovc_file_abi_callocate(layer->connection_count == 0
                                   ? 1
                                   : layer->connection_count,
                               sizeof(*envelope->snapshot.connections.ptr));
    for (index = 0; index < layer->connection_count; ++index) {
        ovc_file_connection_to_ffi(&layer->connections[index], layer->name,
                                   &envelope->snapshot.connections.ptr[index]);
    }
    (void)ovc_file_layer_unlock(layer);
    envelope->snapshot.updates = false;
    *out = envelope;
    return NULL;
}

/* The operation ended (cancelled) between a held publish and its next
 * attempt: the staged sibling is never published, so remove it and close
 * the handle that carries its staging lock. */
static void ovc_file_task_discard_staged(ovc_file_task *task)
{
    if (task->staged_temporary != NULL) {
        (void)ovc_file_native_unlink(task->staged_temporary);
        (void)ovc_file_native_close(task->staged_file);
        free(task->staged_temporary);
        task->staged_temporary = NULL;
        task->staged_file = OVC_INVALID_FILE;
    }
}

static void ovc_file_task_destroy(ovc_file_task *task)
{
    if (task == NULL) {
        return;
    }
    if (task->has_cancel && task->cancel.state != NULL &&
        task->cancel.drop != NULL) {
        task->cancel.drop(task->cancel.state);
    }
    ovc_file_task_discard_staged(task);
    free(task->address);
    switch (task->kind) {
    case OVC_FILE_TASK_READ:
    case OVC_FILE_TASK_MATERIALIZE:
    case OVC_FILE_TASK_GET_LATEST_VERSION:
        free(task->payload.read.if_match);
        break;
    case OVC_FILE_TASK_WRITE:
        /* The body buffer is STOLEN from the moved request in
         * ovc_file_layer_write; the dispatcher minted it with
         * ovc_abi_alloc, so it is released with ovc_abi_free. */
        ovc_abi_free(task->payload.write.bytes);
        free(task->payload.write.match_etag);
        break;
    case OVC_FILE_TASK_DELETE:
        free(task->payload.delete_.if_match);
        break;
    case OVC_FILE_TASK_COPY:
    case OVC_FILE_TASK_RENAME:
        free(task->payload.transfer.source);
        free(task->payload.transfer.destination);
        free(task->payload.transfer.if_source);
        free(task->payload.transfer.match_etag);
        free(task->payload.transfer.message);
        break;
    case OVC_FILE_TASK_UPDATE_METADATA:
        free(task->payload.update_metadata.if_match);
        ovc_file_key_value_list_clear(
            &task->payload.update_metadata.set);
        ovc_file_string_list_clear(
            &task->payload.update_metadata.remove);
        free(task->payload.update_metadata.message);
        break;
    case OVC_FILE_TASK_ADD_CONNECTION:
        free(task->payload.add_connection.target);
        free(task->payload.add_connection.backend_kind);
        free(task->payload.add_connection.root);
        free(task->payload.add_connection.display_name);
        break;
    case OVC_FILE_TASK_REMOVE_CONNECTION:
    case OVC_FILE_TASK_UPDATE_CREDENTIALS:
        free(task->payload.connection_key.target);
        free(task->payload.connection_key.id);
        break;
    case OVC_FILE_TASK_STAT:
    case OVC_FILE_TASK_CHECK_ACCESS:
    case OVC_FILE_TASK_CREATE_DIRECTORY:
    case OVC_FILE_TASK_DELETE_DIRECTORY:
    case OVC_FILE_TASK_LIST:
    case OVC_FILE_TASK_LIST_VERSIONS:
    default:
        break;
    }
    ovc_file_layer_release(task->layer);
    free(task);
}

static ovc_file_task *ovc_file_task_create(
    ovc_file_task_kind kind,
    ovc_file_layer *layer,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_file_task *task;

    task = (ovc_file_task *)ovc_file_callocate(1, sizeof(*task));
    task->kind = kind;
    task->layer = ovc_file_layer_retain(layer);
    task->on_complete = on_complete;
    task->user_data = user_data;
    if (task->layer == NULL) {
        free(task);
        return NULL;
    }
    if (cancel != NULL && cancel->state != NULL) {
        task->cancel = *cancel;
        if (cancel->clone == NULL) {
            ovc_file_task_destroy(task);
            return NULL;
        }
        task->cancel.state = cancel->clone(cancel->state);
        if (task->cancel.state == NULL) {
            ovc_file_task_destroy(task);
            return NULL;
        }
        task->has_cancel = true;
    }
    return task;
}

/* One attempt at `task`. Returns true once the task completed (its callback
 * ran and it is destroyed), false when a locked step met a transient hold
 * and asked to run again at task->resume_at_ns
 * (ovc_file_resume_after_hold). */
static bool ovc_file_task_attempt(ovc_file_task *task)
{
    OvStoragePlugin_Error *error;
    void *result;

    error = NULL;
    result = NULL;
    task->resume_pending = false;
#if defined(_WIN32)
    g_ovc_file_win32_error = NULL;
#endif
    if (ovc_file_cancelled(task)) {
        error = ovc_file_error(OvStoragePlugin_ErrorCode_Cancelled,
                               "file operation was cancelled");
    } else {
        switch (task->kind) {
        case OVC_FILE_TASK_STAT: {
            OvStoragePlugin_ObjectInfo *typed_result;

            typed_result = NULL;
            if (ovc_file_is_scheme_root(task->address) &&
                ovc_file_layer_serves_scheme_root(task->layer, NULL, NULL)) {
                /* The synthetic root answers with the canonical spelling,
                 * whichever one the caller used, as the Rust host does. */
                typed_result = (OvStoragePlugin_ObjectInfo *)
                    ovc_file_abi_callocate(1, sizeof(*typed_result));
                ovc_file_synthetic_directory_info(typed_result,
                                                  OVC_FILE_SCHEME_ROOT);
            } else {
                error = ovc_file_stat_result(
                    task->layer,
                    task->address,
                    task->payload.stat.fields,
                    true,
                    &typed_result);
            }
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_READ: {
            OvStoragePlugin_ReadResult *typed_result;

            typed_result = NULL;
            error = ovc_file_read_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_WRITE: {
            OvStoragePlugin_WriteResult *typed_result;

            typed_result = NULL;
            error = ovc_file_write_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_LIST: {
            OvStoragePlugin_ListEntryStream *typed_result;

            typed_result = NULL;
            error = ovc_file_list_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_DELETE:
            error = ovc_file_delete_result(task);
            break;
        case OVC_FILE_TASK_COPY: {
            OvStoragePlugin_WriteStep *typed_result;

            typed_result = NULL;
            error = ovc_file_copy_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_RENAME:
            error = ovc_file_rename_result(task);
            break;
        case OVC_FILE_TASK_UPDATE_METADATA: {
            OvStoragePlugin_BackendItemInfo *typed_result;

            typed_result = NULL;
            error = ovc_file_update_metadata_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_CHECK_ACCESS: {
            OvStoragePlugin_AccessDecision *typed_result;

            typed_result = NULL;
            error = ovc_file_check_access_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_MATERIALIZE: {
            OvStoragePlugin_LocalDelegate *typed_result;

            typed_result = NULL;
            error = ovc_file_materialize_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_LIST_VERSIONS: {
            OvStoragePlugin_ListEntryStream *typed_result;

            typed_result = NULL;
            error = ovc_file_list_versions_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_GET_LATEST_VERSION: {
            OvStoragePlugin_ObjectInfo *typed_result;

            typed_result = NULL;
            error = ovc_file_get_latest_version_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_CREATE_DIRECTORY: {
            OvStoragePlugin_BackendItemInfo *typed_result;

            typed_result = NULL;
            error = ovc_file_create_directory_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_DELETE_DIRECTORY:
            error = ovc_file_delete_directory_result(task);
            break;
        case OVC_FILE_TASK_ADD_CONNECTION: {
            OvStoragePlugin_Connection *typed_result;

            typed_result = NULL;
            error = ovc_file_add_connection_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_REMOVE_CONNECTION:
            error = ovc_file_remove_connection_result(task);
            break;
        case OVC_FILE_TASK_UPDATE_CREDENTIALS: {
            OvStoragePlugin_Connection *typed_result;

            typed_result = NULL;
            error = ovc_file_update_credentials_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_ROOT_INFO_FOR: {
            OvStoragePlugin_RootInfo *typed_result;

            typed_result = NULL;
            error = ovc_file_root_info_for_result(task->layer, task->address,
                                              NULL, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_LIST_ADDRESS_ROOTS: {
            OvStoragePlugin_ListAddressRootsResult *typed_result;

            typed_result = NULL;
            error = ovc_file_list_address_roots_result(task, &typed_result);
            result = typed_result;
            break;
        }
        case OVC_FILE_TASK_LIST_CONNECTIONS: {
            OvStoragePlugin_ListConnectionsResult *typed_result;

            typed_result = NULL;
            error = ovc_file_list_connections_result(task, &typed_result);
            result = typed_result;
            break;
        }
        default:
            error = ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                                   "unknown file runtime task");
            break;
        }
    }
    if (task->resume_pending) {
        return false;
    }
#if defined(_WIN32)
    /* The same stage and Win32 error the message carries, as a debug line,
     * so a log shows which call refused even when the caller drops the
     * error. */
    if (error != NULL && error == g_ovc_file_win32_error &&
        error->message_len < SIZE_MAX - sizeof(OVC_FILE_WIN32_LOG_PREFIX)) {
        char *line;

        line = (char *)malloc(sizeof(OVC_FILE_WIN32_LOG_PREFIX) +
                              error->message_len);
        if (line != NULL) {
            memcpy(line, OVC_FILE_WIN32_LOG_PREFIX,
                   sizeof(OVC_FILE_WIN32_LOG_PREFIX) - 1);
            memcpy(line + sizeof(OVC_FILE_WIN32_LOG_PREFIX) - 1,
                   error->message_ptr, error->message_len);
            line[sizeof(OVC_FILE_WIN32_LOG_PREFIX) - 1 + error->message_len] =
                '\0';
            ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_DEBUG,
                              OVC_FILE_WIN32_LOG_TARGET,
                              line);
            free(line);
        }
    }
    g_ovc_file_win32_error = NULL;
#endif
    /* Before the callback, so a caller that sees the result sees no staged
     * sibling left behind by an earlier attempt. */
    ovc_file_task_discard_staged(task);
    if (error == NULL) {
        task->on_complete(OvStoragePlugin_FFI_STATUS_OK,
                          result,
                          NULL,
                          task->user_data);
    } else {
        task->on_complete(OvStoragePlugin_FFI_STATUS_ERR,
                          NULL,
                          error,
                          task->user_data);
    }
    ovc_file_task_destroy(task);
    return true;
}

/* Run `task` on a runtime worker. An attempt that met a transient hold is
 * queued again for its due time rather than waited for here, so the worker
 * goes back to the queue. */
static void ovc_file_task_run(void *argument)
{
    ovc_file_task *task;

    task = (ovc_file_task *)argument;
    while (!ovc_file_task_attempt(task)) {
        uint64_t now;

        if (ovc_runtime_submit_after(task->resume_at_ns,
                                     ovc_file_task_run,
                                     task) == 0) {
            return;
        }
        /* The runtime could not queue the next attempt: wait for it here
         * rather than abandon the operation. */
        now = ovc_monotonic_ns();
        if (task->resume_at_ns > now) {
            ovc_sleep_ns(task->resume_at_ns - now);
        }
    }
}

static void ovc_file_submit_task(ovc_file_task *task)
{
    if (task == NULL) {
        return;
    }
    if (ovc_runtime_submit(ovc_file_task_run, task) != 0) {
        OvStoragePlugin_OnComplete on_complete;
        void *user_data;

        on_complete = task->on_complete;
        user_data = task->user_data;
        ovc_file_task_destroy(task);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "file operation could not be queued");
    }
}

static bool ovc_file_slice_equals(const OvStoragePlugin_Str *slice,
                                  const char *value)
{
    size_t length;

    length = strlen(value);
    return slice != NULL && slice->ptr != NULL && slice->len == length &&
           memcmp(slice->ptr, value, length) == 0;
}

static char *ovc_file_find_string_config(
    const OvStoragePlugin_List_ConnectionConfigEntry *config,
    const char *key,
    bool *wrong_type)
{
    size_t index;
    char *result;

    result = NULL;
    *wrong_type = false;
    for (index = 0; index < config->len; ++index) {
        if (!ovc_file_slice_equals(&config->ptr[index].key, key)) {
            continue;
        }
        free(result);
        result = NULL;
        if (config->ptr[index].value.tag !=
            OvStoragePlugin_ConfigValueTag_String) {
            *wrong_type = true;
        } else {
            result = ovc_file_string_from_slice(
                &config->ptr[index].value.string_value);
            if (result == NULL) {
                *wrong_type = true;
            }
        }
    }
    return result;
}

static bool ovc_file_case_insensitive_config(
    const OvStoragePlugin_List_ConnectionConfigEntry *config,
    bool *wrong_type)
{
    size_t index;
    bool result = OVC_FILE_CASE_INSENSITIVE_DEFAULT;

    *wrong_type = false;
    for (index = 0; index < config->len; ++index) {
        if (!ovc_file_slice_equals(&config->ptr[index].key, "case_insensitive")) {
            continue;
        }
        if (config->ptr[index].value.tag != OvStoragePlugin_ConfigValueTag_Bool) {
            *wrong_type = true;
        } else {
            result = config->ptr[index].value.bool_value;
        }
    }
    return result;
}

/* The `confine_to_root` connection config: a boolean, false when absent. */
static bool ovc_file_confine_to_root_config(
    const OvStoragePlugin_List_ConnectionConfigEntry *config,
    bool *wrong_type)
{
    size_t index;
    bool result = false;

    *wrong_type = false;
    for (index = 0; index < config->len; ++index) {
        if (!ovc_file_slice_equals(&config->ptr[index].key, "confine_to_root")) {
            continue;
        }
        if (config->ptr[index].value.tag != OvStoragePlugin_ConfigValueTag_Bool) {
            *wrong_type = true;
        } else {
            result = config->ptr[index].value.bool_value;
        }
    }
    return result;
}

/* The `held_name_wait_ms` connection config: a non-negative integer, or the
 * schema default when absent. */
static int64_t ovc_file_held_name_wait_config(
    const OvStoragePlugin_List_ConnectionConfigEntry *config,
    bool *invalid)
{
    size_t index;
    int64_t result = OVC_FILE_HELD_NAME_WAIT_MS_DEFAULT;

    *invalid = false;
    for (index = 0; index < config->len; ++index) {
        if (!ovc_file_slice_equals(&config->ptr[index].key,
                                   "held_name_wait_ms")) {
            continue;
        }
        if (config->ptr[index].value.tag != OvStoragePlugin_ConfigValueTag_Int ||
            config->ptr[index].value.int_value < 0) {
            *invalid = true;
        } else {
            result = config->ptr[index].value.int_value;
        }
    }
    return result;
}

/* ------------------------------------------------------------------------- */
/* Layer identity and the synchronous list_kinds introspection slot. */

static void ovc_file_layer_drop(void *state)
{
    ovc_file_layer_release((ovc_file_layer *)state);
}

static void ovc_file_layer_name(void *state, OvStoragePlugin_Str *out)
{
    ovc_file_layer *layer;

    layer = (ovc_file_layer *)state;
    *out = ovc_file_owned_string(layer->name);
}

/* The file backend has no runtime configuration. Only its own instance name
 * answers Unsupported; any other name answers NotFound so a router keeps
 * searching its later children for the target layer. */
static void ovc_file_layer_update_layer_config(
    void *state,
    const OvStoragePlugin_UpdateLayerConfigRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_file_layer *layer;
    bool owned;

    (void)cancel;
    if (request == NULL || request->struct_size < sizeof(*request)) {
        ovstorage_plugin_update_layer_config_request_release(request);
        ovc_file_complete_code(
            on_complete,
            user_data,
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "update_layer_config request struct_size is too small");
        return;
    }
    layer = (ovc_file_layer *)state;
    owned = ovc_file_slice_equals(&request->target, layer->name);
    ovstorage_plugin_update_layer_config_request_release(request);
    if (owned) {
        ovc_file_complete_code(
            on_complete,
            user_data,
            OvStoragePlugin_ErrorCode_Unsupported,
            "file Layer configuration is not mutable at runtime");
        return;
    }
    ovc_file_complete_code(on_complete,
                           user_data,
                           OvStoragePlugin_ErrorCode_NotFound,
                           "target layer not found");
}

static void ovc_file_layer_descriptor(
    void *state,
    OvStoragePlugin_LayerKindDescriptor *out)
{
    (void)state;
    ovc_file_descriptor_fill(out);
}

static void ovc_file_layer_owned_targets(
    void *state,
    OvStoragePlugin_List_Str *out)
{
    ovc_file_layer *layer;

    layer = (ovc_file_layer *)state;
    out->ptr = (OvStoragePlugin_Str *)
        ovc_file_abi_callocate(1, sizeof(*out->ptr));
    out->len = 1;
    out->ptr[0] = ovc_file_owned_string(layer->name);
}

static OvStoragePlugin_Error *ovc_file_layer_list_kinds(
    void *state,
    const OvStoragePlugin_Extensions *extensions,
    OvStoragePlugin_List_LayerKindDescriptor *out)
{
    (void)state;
    (void)extensions;
    out->ptr = (OvStoragePlugin_LayerKindDescriptor *)
        ovc_file_abi_callocate(1, sizeof(*out->ptr));
    out->len = 1;
    ovc_file_descriptor_fill(&out->ptr[0]);
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Async Layer-slot prologues.  The ABI transfers nested request ownership. */
















static void ovc_file_task_fail(ovc_file_task *task,
                               OvStoragePlugin_ErrorCode code,
                               const char *message)
{
    OvStoragePlugin_OnComplete on_complete;
    void *user_data;

    on_complete = task->on_complete;
    user_data = task->user_data;
    ovc_file_task_destroy(task);
    ovc_file_complete_code(on_complete, user_data, code, message);
}

static bool ovc_file_layer_root_info_for_cached(
    void *state,
    const OvStoragePlugin_RootInfoForRequest *request,
    OvStoragePlugin_RootInfo **out,
    OvStoragePlugin_Error **out_error)
{
    char *address;
    OvStoragePlugin_RootInfo *result = NULL;
    OvStoragePlugin_Error *error;
    bool needs_io = false;

    if (request == NULL || request->struct_size < sizeof(*request)) {
        *out_error = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                    "root_info_for request struct_size is too small");
        return true;
    }
    address = ovc_file_string_from_slice(&request->url);
    error = ovc_file_root_info_for_result((ovc_file_layer *)state, address,
                                          &needs_io, &result);
    free(address);
    if (needs_io) {
        return false;
    }
    *out = result;
    *out_error = error;
    return true;
}

/* The three runtime-state introspection slots are async and cancellable like
 * the data ops: each async slot validates the request prefix, then queues an
 * I/O task. list_kinds is synchronous (fixed manifest metadata, no I/O). */
static void ovc_file_layer_root_info_for(
    void *state,
    const OvStoragePlugin_RootInfoForRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_RootInfoForRequest moved;
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_root_info_for_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "root_info_for request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_ROOT_INFO_FOR,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovc_file_str_clear(&moved.url);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    task->address = ovc_file_string_from_slice(&moved.url);
    ovc_file_str_clear(&moved.url);
    if (task->address == NULL) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "root_info_for URL is invalid");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_list_address_roots(
    void *state,
    const OvStoragePlugin_ListAddressRootsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix reaches,
         * which is what makes it safe on the very struct this branch is
         * rejecting. */
        ovstorage_plugin_list_address_roots_request_release(request);
        ovc_file_complete_code(
            on_complete,
            user_data,
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "list_address_roots request struct_size is too small");
        return;
    }
    task = ovc_file_task_create(OVC_FILE_TASK_LIST_ADDRESS_ROOTS,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_list_connections(
    void *state,
    const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix reaches,
         * which is what makes it safe on the very struct this branch is
         * rejecting. */
        ovstorage_plugin_list_connections_request_release(request);
        ovc_file_complete_code(
            on_complete,
            user_data,
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "list_connections request struct_size is too small");
        return;
    }
    task = ovc_file_task_create(OVC_FILE_TASK_LIST_CONNECTIONS,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_stat(
    void *state,
    const OvStoragePlugin_StatRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_StatRequest moved;
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_stat_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "stat request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_STAT,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovc_file_str_clear(&moved.address);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    task->address = ovc_file_string_from_slice(&moved.address);
    task->payload.stat.fields = moved.options.fields;
    ovc_file_str_clear(&moved.address);
    if (task->address == NULL) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "stat address is invalid");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_read(
    void *state,
    const OvStoragePlugin_ReadRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_ReadRequest moved;
    ovc_file_task *task;
    bool invalid;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_read_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "read request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_READ,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_read_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    invalid = false;
    task->address = ovc_file_string_from_slice(&moved.address);
    if (task->address == NULL) {
        invalid = true;
    }
    if (moved.options.if_match.present) {
        task->payload.read.if_match =
            ovc_file_string_from_slice(&moved.options.if_match.value);
        if (task->payload.read.if_match == NULL) {
            invalid = true;
        }
    }
    if (moved.options.range.present) {
        task->payload.read.has_range = true;
        task->payload.read.range_start = moved.options.range.value.start;
        task->payload.read.has_range_end =
            moved.options.range.value.end_inclusive.present;
        if (task->payload.read.has_range_end) {
            task->payload.read.range_end =
                moved.options.range.value.end_inclusive.value;
        }
    }
    ovstorage_plugin_read_request_release(&moved);
    if (invalid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "read request contains an invalid string");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_write(
    void *state,
    const OvStoragePlugin_WriteRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_WriteRequest moved;
    ovc_file_task *task;
    bool invalid;
    bool unsupported_body;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_write_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "write request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_WRITE,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_write_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    invalid = false;
    unsupported_body = moved.body.tag != OvStoragePlugin_BodyTag_Bytes;
    /* This backend stores no user metadata.  A present-but-empty map asks
     * for nothing and is accepted; a non-empty map is refused by the task
     * once the address has resolved, so an address error wins over the
     * refusal exactly as it does on the Rust host, and nothing touches disk
     * either way. */
    task->payload.write.refuse_user_metadata =
        moved.options.user_metadata.present &&
        moved.options.user_metadata.value.len > 0;
    task->address = ovc_file_string_from_slice(&moved.address);
    if (task->address == NULL) {
        invalid = true;
    }
    if (!unsupported_body) {
        if (moved.body.bytes.ptr == NULL) {
            invalid = true;
        } else {
            /* The ABI transfers nested request ownership to the callee, so
             * STEAL the body buffer instead of deep-copying it: copying
             * would transiently double peak memory for the largest buffer
             * this backend ever handles.  ovc_file_task_destroy releases it
             * with ovc_abi_free, matching the dispatcher's mint. */
            task->payload.write.len = moved.body.bytes.len;
            task->payload.write.bytes = moved.body.bytes.ptr;
            moved.body.bytes.ptr = NULL;
            moved.body.bytes.len = 0;
        }
    }
    task->payload.write.if_dest = moved.options.if_dest.tag;
    if (moved.options.if_dest.tag ==
        OvStoragePlugin_IfDestExistsTag_MatchEtag) {
        task->payload.write.match_etag = ovc_file_string_from_slice(
            &moved.options.if_dest.match_etag.etag);
        if (task->payload.write.match_etag == NULL) {
            invalid = true;
        }
    }
    /* File has no version annotation slot; message is intentionally ignored. */
    ovstorage_plugin_write_request_release(&moved);
    if (unsupported_body) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_Unsupported,
                           "buffered file write requires a Bytes body");
        return;
    }
    if (invalid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "write request contains an invalid value");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_list_stream(
    void *state,
    const OvStoragePlugin_ListRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_ListRequest moved;
    ovc_file_task *task;
    bool invalid;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_list_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "list request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_LIST,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_list_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    invalid = false;
    task->address = ovc_file_string_from_slice(&moved.prefix);
    if (task->address == NULL) {
        invalid = true;
    }
    task->payload.list.recursive = moved.options.recursive;
    task->payload.list.fields = moved.options.fields;
    ovstorage_plugin_list_request_release(&moved);
    if (invalid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "list request contains an invalid string");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_delete(
    void *state,
    const OvStoragePlugin_DeleteRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_DeleteRequest moved;
    ovc_file_task *task;
    bool invalid;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_delete_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "delete request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_DELETE,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_delete_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    invalid = false;
    task->address = ovc_file_string_from_slice(&moved.address);
    if (task->address == NULL) {
        invalid = true;
    }
    if (moved.options.if_match.present) {
        task->payload.delete_.if_match =
            ovc_file_string_from_slice(&moved.options.if_match.value);
        if (task->payload.delete_.if_match == NULL) {
            invalid = true;
        }
    }
    ovstorage_plugin_delete_request_release(&moved);
    if (invalid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "delete request contains an invalid string");
        return;
    }
    ovc_file_submit_task(task);
}

static bool ovc_file_transfer_task_fill(
    ovc_file_task *task,
    const OvStoragePlugin_Str *source,
    const OvStoragePlugin_Str *destination,
    const OvStoragePlugin_Optional_Str *if_source,
    const OvStoragePlugin_IfDestExistsV1 *if_dest,
    const OvStoragePlugin_Optional_Str *message)
{
    bool valid;

    valid = true;
    task->payload.transfer.source = ovc_file_string_from_slice(source);
    task->payload.transfer.destination =
        ovc_file_string_from_slice(destination);
    if (task->payload.transfer.source == NULL ||
        task->payload.transfer.destination == NULL) {
        valid = false;
    }
    if (if_source->present) {
        task->payload.transfer.if_source =
            ovc_file_string_from_slice(&if_source->value);
        if (task->payload.transfer.if_source == NULL) {
            valid = false;
        }
    }
    task->payload.transfer.if_dest = if_dest->tag;
    if (if_dest->tag == OvStoragePlugin_IfDestExistsTag_MatchEtag) {
        task->payload.transfer.match_etag =
            ovc_file_string_from_slice(&if_dest->match_etag.etag);
        if (task->payload.transfer.match_etag == NULL) {
            valid = false;
        }
    } else if (if_dest->tag != OvStoragePlugin_IfDestExistsTag_Overwrite &&
               if_dest->tag != OvStoragePlugin_IfDestExistsTag_Fail) {
        valid = false;
    }
    if (message->present) {
        task->payload.transfer.message =
            ovc_file_string_from_slice(&message->value);
        if (task->payload.transfer.message == NULL) {
            valid = false;
        }
    }
    return valid;
}

static void ovc_file_layer_copy(
    void *state,
    const OvStoragePlugin_CopyRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_CopyRequest moved;
    ovc_file_task *task;
    bool valid;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_copy_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "copy request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_COPY,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_copy_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    valid = ovc_file_transfer_task_fill(task,
                                        &moved.source,
                                        &moved.destination,
                                        &moved.options.if_source,
                                        &moved.options.if_dest,
                                        &moved.options.message);
    ovstorage_plugin_copy_request_release(&moved);
    if (!valid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "copy request contains an invalid value");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_rename(
    void *state,
    const OvStoragePlugin_RenameRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_RenameRequest moved;
    ovc_file_task *task;
    bool valid;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_rename_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "rename request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_RENAME,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_rename_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    valid = ovc_file_transfer_task_fill(task,
                                        &moved.source,
                                        &moved.destination,
                                        &moved.options.if_source,
                                        &moved.options.if_dest,
                                        &moved.options.message);
    ovstorage_plugin_rename_request_release(&moved);
    if (!valid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "rename request contains an invalid value");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_update_metadata(
    void *state,
    const OvStoragePlugin_UpdateMetadataRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_UpdateMetadataRequest moved;
    ovc_file_task *task;
    bool valid;
    bool exhausted;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_update_metadata_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "update_metadata request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_UPDATE_METADATA,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_update_metadata_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    valid = true;
    exhausted = false;
    task->address = ovc_file_string_from_slice(&moved.address);
    if (task->address == NULL) {
        valid = false;
    }
    if (moved.options.if_match.present) {
        task->payload.update_metadata.if_match =
            ovc_file_string_from_slice(&moved.options.if_match.value);
        if (task->payload.update_metadata.if_match == NULL) {
            valid = false;
        }
    }
    if (!ovc_file_key_value_list_clone(
            &moved.options.user_metadata_set,
            &task->payload.update_metadata.set,
            &exhausted) ||
        !ovc_file_string_list_clone(
            &moved.options.user_metadata_remove,
            &task->payload.update_metadata.remove,
            &exhausted)) {
        valid = false;
    }
    if (moved.options.message.present) {
        task->payload.update_metadata.message =
            ovc_file_string_from_slice(&moved.options.message.value);
        if (task->payload.update_metadata.message == NULL) {
            valid = false;
        }
    }
    ovstorage_plugin_update_metadata_request_release(&moved);
    if (exhausted) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_ResourceExhausted,
                           "not enough memory to copy the metadata patch");
        return;
    }
    if (!valid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "update_metadata request contains an invalid value");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_check_access(
    void *state,
    const OvStoragePlugin_CheckAccessRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_CheckAccessRequest moved;
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_check_access_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "check_access request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_CHECK_ACCESS,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_check_access_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    task->address = ovc_file_string_from_slice(&moved.address);
    task->payload.check_access.operations = moved.operations;
    ovstorage_plugin_check_access_request_release(&moved);
    if (task->address == NULL) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "check_access address is invalid");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_read_like(
    void *state,
    const OvStoragePlugin_ReadRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data,
    ovc_file_task_kind kind,
    const char *label)
{
    OvStoragePlugin_ReadRequest moved;
    ovc_file_task *task;
    bool valid;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix reaches,
         * which is what makes it safe on the very struct this branch is
         * rejecting. */
        ovstorage_plugin_read_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               label);
        return;
    }
    moved = *request;
    task = ovc_file_task_create(kind,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_read_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    valid = true;
    task->address = ovc_file_string_from_slice(&moved.address);
    if (task->address == NULL) {
        valid = false;
    }
    if (moved.options.if_match.present) {
        task->payload.read.if_match =
            ovc_file_string_from_slice(&moved.options.if_match.value);
        if (task->payload.read.if_match == NULL) {
            valid = false;
        }
    }
    if (moved.options.range.present) {
        task->payload.read.has_range = true;
        task->payload.read.range_start = moved.options.range.value.start;
        task->payload.read.has_range_end =
            moved.options.range.value.end_inclusive.present;
        if (task->payload.read.has_range_end) {
            task->payload.read.range_end =
                moved.options.range.value.end_inclusive.value;
        }
    }
    ovstorage_plugin_read_request_release(&moved);
    if (!valid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "read-shaped request contains an invalid string");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_materialize(
    void *state,
    const OvStoragePlugin_ReadRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_file_layer_read_like(state,
                             request,
                             cancel,
                             on_complete,
                             user_data,
                             OVC_FILE_TASK_MATERIALIZE,
                             "materialize request struct_size is too small");
}

static void ovc_file_layer_get_latest_version(
    void *state,
    const OvStoragePlugin_ReadRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_file_layer_read_like(
        state,
        request,
        cancel,
        on_complete,
        user_data,
        OVC_FILE_TASK_GET_LATEST_VERSION,
        "get_latest_version request struct_size is too small");
}

static void ovc_file_layer_list_versions(
    void *state,
    const OvStoragePlugin_ListVersionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_ListVersionsRequest moved;
    ovc_file_task *task;
    bool valid;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_list_versions_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "list_versions request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_LIST_VERSIONS,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_list_versions_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    valid = true;
    task->address = ovc_file_string_from_slice(&moved.address);
    if (task->address == NULL) {
        valid = false;
    }
    ovstorage_plugin_list_versions_request_release(&moved);
    if (!valid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "list_versions request contains an invalid string");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_watch_open(
    void *state,
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    const OvStoragePlugin_ChangeSink *sink,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_WatchDirectoryRequest moved;
    OvStoragePlugin_WatchDirectoryOptions options;
    char *address;
    ovc_file_watch_member *watcher;
    OvStoragePlugin_BackendChangeStream *stream;
    OvStoragePlugin_Error *error;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix reaches,
         * which is what makes it safe on the very struct this branch is
         * rejecting. */
        ovstorage_plugin_watch_directory_request_release(request);
        ovc_file_complete_code(
            on_complete,
            user_data,
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "watch_directory request struct_size is too small");
        return;
    }
    moved = *request;
    options = moved.options;
    address = ovc_file_string_from_slice(&moved.prefix);
    ovstorage_plugin_watch_directory_request_release(&moved);
    if (address == NULL) {
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "watch_directory prefix is invalid");
        return;
    }

    error = NULL;
    watcher = ovc_file_watch_member_create((ovc_file_layer *)state,
                                      address,
                                      &options,
                                      cancel,
                                      sink,
                                      &error);
    free(address);
    if (watcher == NULL) {
        ovc_file_complete_error(on_complete, user_data, error);
        return;
    }
    if (sink != NULL) {
        on_complete(OvStoragePlugin_FFI_STATUS_OK, NULL, NULL, user_data);
        /* The creator pin spans completion, including cancellation in the
         * completion callback. A sink cannot be touched before it returns. */
        ovc_file_watch_member_activate(watcher);
        ovc_file_watch_member_release(watcher);
        return;
    }
    /* The stream shell is returned across the ABI, so the host reclaims it
     * with ovc_abi_free; the mint is fallible and its failure is handled
     * below. */
    stream = (OvStoragePlugin_BackendChangeStream *)ovc_abi_alloc(
        sizeof(*stream));
    if (stream == NULL) {
        ovc_file_watch_cancel_callback(watcher);
        ovc_file_watch_member_release(watcher);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_ResourceExhausted,
                               "could not allocate file watch stream");
        return;
    }
    memset(stream, 0, sizeof(*stream));
    stream->state = watcher;
    stream->next_fn = ovc_file_watch_next;
    stream->drop_fn = ovc_file_watch_drop;
    ovc_file_watch_member_activate(watcher);
    on_complete(OvStoragePlugin_FFI_STATUS_OK,
                stream,
                NULL,
                user_data);
}

static void ovc_file_layer_watch_directory(
    void *state,
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    ovc_file_layer_watch_open(state, request, cancel, NULL, on_complete, user_data);
}

static void ovc_file_layer_watch_directory_push(
    const OvStoragePlugin_LayerHandle *owner,
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    const OvStoragePlugin_ChangeSink *sink,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    if (sink == NULL || sink->struct_size < sizeof(*sink) ||
        sink->on_event == NULL || sink->on_terminal == NULL) {
        ovstorage_plugin_watch_directory_request_release(request);
        ovc_file_complete_code(on_complete, user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "file watch needs a complete change sink");
        return;
    }
    ovc_file_layer_watch_open(owner->state, request, cancel, sink, on_complete, user_data);
}

static void ovc_file_layer_create_directory(
    void *state,
    const OvStoragePlugin_CreateDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_CreateDirectoryRequest moved;
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options) ||
        request->options._reserved != 0) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix reaches,
         * which is what makes it safe on the very struct this branch is
         * rejecting. */
        ovstorage_plugin_create_directory_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "create_directory request is invalid");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_CREATE_DIRECTORY,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_create_directory_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    task->address = ovc_file_string_from_slice(&moved.address);
    ovstorage_plugin_create_directory_request_release(&moved);
    if (task->address == NULL) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "create_directory address is invalid");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_delete_directory(
    void *state,
    const OvStoragePlugin_DeleteDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_DeleteDirectoryRequest moved;
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request) ||
        request->options.struct_size < sizeof(request->options) ||
        request->options._reserved != 0) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix reaches,
         * which is what makes it safe on the very struct this branch is
         * rejecting. */
        ovstorage_plugin_delete_directory_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "delete_directory request is invalid");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_DELETE_DIRECTORY,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_delete_directory_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    task->address = ovc_file_string_from_slice(&moved.address);
    ovstorage_plugin_delete_directory_request_release(&moved);
    if (task->address == NULL) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "delete_directory address is invalid");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_add_connection(
    void *state,
    const OvStoragePlugin_LayerConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_LayerConnectionRequest moved;
    ovc_file_task *task;
    bool invalid;
    bool wrong_type;
    bool case_wrong_type;
    bool confine_wrong_type;
    bool held_name_wait_invalid;
    char *prefix;
    bool prefix_wrong_type;
    bool unsupported_prefix;

    if (request == NULL || request->struct_size < sizeof(*request)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_layer_connection_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "add_connection request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_ADD_CONNECTION,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_layer_connection_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    invalid = false;
    task->payload.add_connection.target =
        ovc_file_string_from_slice(&moved.target);
    task->payload.add_connection.backend_kind =
        ovc_file_string_from_slice(&moved.connection.backend_kind);
    task->payload.add_connection.root = ovc_file_find_string_config(
        &moved.connection.config, "root", &wrong_type);
    if (wrong_type) {
        invalid = true;
    }
    task->payload.add_connection.case_insensitive = ovc_file_case_insensitive_config(
        &moved.connection.config, &case_wrong_type);
    task->payload.add_connection.confine_to_root = ovc_file_confine_to_root_config(
        &moved.connection.config, &confine_wrong_type);
    task->payload.add_connection.held_name_wait_ms =
        ovc_file_held_name_wait_config(&moved.connection.config,
                                       &held_name_wait_invalid);
    /* The Rust backend narrows the route and containment scope with the
     * `prefix` config. This backend does not implement that narrowing yet;
     * ignoring the key would silently widen access to the whole root, so a
     * request that carries it must fail loudly instead. */
    prefix = ovc_file_find_string_config(
        &moved.connection.config, "prefix", &prefix_wrong_type);
    unsupported_prefix = prefix != NULL || prefix_wrong_type;
    free(prefix);
    if (moved.connection.display_name.present) {
        task->payload.add_connection.display_name =
            ovc_file_string_from_slice(&moved.connection.display_name.value);
        if (task->payload.add_connection.display_name == NULL) {
            invalid = true;
        }
    }
    task->payload.add_connection.persisted = moved.connection.persist;
    if (task->payload.add_connection.target == NULL ||
        task->payload.add_connection.backend_kind == NULL) {
        invalid = true;
    }
    ovstorage_plugin_layer_connection_request_release(&moved);
    if (unsupported_prefix) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "the file connection `prefix` config is not "
                           "supported by the pure-C backend");
        return;
    }
    if (case_wrong_type) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "file connection `case_insensitive` must be a boolean");
        return;
    }
    if (confine_wrong_type) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "file connection `confine_to_root` must be a boolean");
        return;
    }
    if (held_name_wait_invalid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "file connection `held_name_wait_ms` must be a "
                           "non-negative integer");
        return;
    }
    if (invalid) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "file connection config is invalid");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_remove_connection(
    void *state,
    const OvStoragePlugin_RemoveConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_ConnectionKey moved;
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_remove_connection_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "remove_connection request struct_size is too small");
        return;
    }
    /* Adopt the key; `extensions` stays borrowed by the caller (the file
     * backend has no extension-sensitive behavior, so it never reads it). */
    moved = request->key;
    task = ovc_file_task_create(OVC_FILE_TASK_REMOVE_CONNECTION,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovc_file_connection_key_clear(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    task->payload.connection_key.target =
        ovc_file_string_from_slice(&moved.target);
    task->payload.connection_key.id =
        ovc_file_string_from_slice(&moved.id);
    ovc_file_connection_key_clear(&moved);
    if (task->payload.connection_key.target == NULL ||
        task->payload.connection_key.id == NULL) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "remove_connection key is invalid");
        return;
    }
    ovc_file_submit_task(task);
}

static void ovc_file_layer_update_credentials(
    void *state,
    const OvStoragePlugin_UpdateConnectionCredentialsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    OvStoragePlugin_UpdateConnectionCredentialsRequest moved;
    ovc_file_task *task;

    if (request == NULL || request->struct_size < sizeof(*request)) {
        /* The slot already owns this request, so declining it still owes a
         * release. The release reads only what the caller's prefix
         * reaches, which is what makes it safe on the very struct this
         * branch is rejecting. */
        ovstorage_plugin_update_connection_credentials_request_release(request);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               "update_credentials request struct_size is too small");
        return;
    }
    moved = *request;
    task = ovc_file_task_create(OVC_FILE_TASK_UPDATE_CREDENTIALS,
                                (ovc_file_layer *)state,
                                cancel,
                                on_complete,
                                user_data);
    if (task == NULL) {
        ovstorage_plugin_update_connection_credentials_request_release(&moved);
        ovc_file_complete_code(on_complete,
                               user_data,
                               OvStoragePlugin_ErrorCode_Internal,
                               "could not retain file Layer");
        return;
    }
    task->payload.connection_key.target =
        ovc_file_string_from_slice(&moved.key.target);
    task->payload.connection_key.id =
        ovc_file_string_from_slice(&moved.key.id);
    ovstorage_plugin_update_connection_credentials_request_release(&moved);
    if (task->payload.connection_key.target == NULL ||
        task->payload.connection_key.id == NULL) {
        ovc_file_task_fail(task,
                           OvStoragePlugin_ErrorCode_InvalidArgument,
                           "update_credentials key is invalid");
        return;
    }
    ovc_file_submit_task(task);
}

/* ------------------------------------------------------------------------- */
/* Built-in factory and Registry seeding. */

/* Whether a create_backend config entry carries the host's product identity
 * rather than a file setting.  Every host stamps `ovstorage_product_name`
 * and `ovstorage_product_version` into every backend layer config when the
 * application declared an identity, so their presence never means the layer
 * declared settings of its own.  The file backend emits no product token,
 * so it validates the type and drops the pair; a non-string value is a
 * caller error, matching the Rust `ProductIdentity::take` contract. */
static bool ovc_file_config_entry_is_product_identity(
    const OvStoragePlugin_ConnectionConfigEntry *entry)
{
    return ovc_file_slice_equals(&entry->key, "ovstorage_product_name") ||
           ovc_file_slice_equals(&entry->key, "ovstorage_product_version");
}

static OvStoragePlugin_FfiStatus ovc_file_create_backend(
    void *plugin_state,
    const OvStoragePlugin_CreateBackendRequest *request,
    OvStoragePlugin_LayerHandle *out,
    OvStoragePlugin_Error **err)
{
    OvStoragePlugin_CreateBackendRequest moved;
    char *kind;
    char *instance_id;
    ovc_file_layer *layer;
    size_t index;
    bool layer_config_present;
    const OvStoragePlugin_ConnectionConfigEntry *wrong_typed_identity;

    (void)plugin_state;
    if (err != NULL) {
        *err = NULL;
    }
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (request == NULL || request->struct_size < sizeof(*request) ||
        out == NULL || err == NULL) {
        if (err != NULL) {
            *err = ovc_file_error(OvStoragePlugin_ErrorCode_InvalidArgument,
                                  "file create_backend request is invalid");
        }
        return OvStoragePlugin_FFI_STATUS_ERR;
    }
    moved = *request;
    kind = ovc_file_string_from_slice(&moved.kind);
    instance_id = ovc_file_string_from_slice(&moved.instance_id);
    layer_config_present = false;
    wrong_typed_identity = NULL;
    for (index = 0; index < moved.config.len; ++index) {
        const OvStoragePlugin_ConnectionConfigEntry *entry;

        entry = &moved.config.ptr[index];
        if (!ovc_file_config_entry_is_product_identity(entry)) {
            layer_config_present = true;
        } else if (entry->value.tag != OvStoragePlugin_ConfigValueTag_String &&
                   wrong_typed_identity == NULL) {
            wrong_typed_identity = entry;
        }
    }
    if (wrong_typed_identity != NULL) {
        *err = ovc_file_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "product identity '%.*s' must be a string",
            (int)(wrong_typed_identity->key.len > 64
                      ? 64
                      : wrong_typed_identity->key.len),
            wrong_typed_identity->key.ptr);
        free(kind);
        free(instance_id);
        ovc_file_create_request_clear(&moved);
        return OvStoragePlugin_FFI_STATUS_ERR;
    }
    if (kind == NULL || instance_id == NULL || instance_id[0] == '\0' ||
        strcmp(kind, OVC_FILE_KIND) != 0 || layer_config_present) {
        free(kind);
        free(instance_id);
        ovc_file_create_request_clear(&moved);
        *err = ovc_file_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "file create_backend needs kind=file, a name, and no Layer config "
            "beyond the reserved product identity keys");
        return OvStoragePlugin_FFI_STATUS_ERR;
    }
    free(kind);
    ovc_file_create_request_clear(&moved);

    layer = (ovc_file_layer *)ovc_file_callocate(1, sizeof(*layer));
#if defined(__linux__)
    layer->watch_hub.native_fd = -1;
    layer->watch_hub.wake_fd = -1;
#endif
    layer->references.value = 1L;
    layer->name = instance_id;
    layer->synthetic_scheme_root = OVC_FILE_SYNTHETIC_SCHEME_ROOT;
    if (ovc_mutex_init(&layer->mutex) != 0) {
        free(layer->name);
        free(layer);
        *err = ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                              "could not initialize file Layer mutex");
        return OvStoragePlugin_FFI_STATUS_ERR;
    }

    if (ovc_mutex_init(&layer->watch_hub.mutex) != 0) {
        (void)ovc_mutex_destroy(&layer->mutex);
        free(layer->name);
        free(layer);
        *err = ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                              "could not initialize file watch hub mutex");
        return OvStoragePlugin_FFI_STATUS_ERR;
    }
    if (ovc_cond_init(&layer->watch_hub.changed) != 0) {
        (void)ovc_mutex_destroy(&layer->watch_hub.mutex);
        (void)ovc_mutex_destroy(&layer->mutex);
        free(layer->name);
        free(layer);
        *err = ovc_file_error(OvStoragePlugin_ErrorCode_Internal,
                              "could not initialize file watch hub condition");
        return OvStoragePlugin_FFI_STATUS_ERR;
    }
    ovc_file_watch_test_hub_remember(&layer->watch_hub);

    /* The copied default is the source of every unimplemented slot. */
    layer->vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    layer->vtable.drop = ovc_file_layer_drop;
    layer->vtable.name = ovc_file_layer_name;
    layer->vtable.descriptor = ovc_file_layer_descriptor;
    layer->vtable.owned_targets = ovc_file_layer_owned_targets;
    layer->vtable.root_info_for = ovc_file_layer_root_info_for;
    layer->vtable.root_info_for_cached = ovc_file_layer_root_info_for_cached;
    layer->vtable.list_kinds = ovc_file_layer_list_kinds;
    layer->vtable.list_address_roots = ovc_file_layer_list_address_roots;
    layer->vtable.stat = ovc_file_layer_stat;
    layer->vtable.read = ovc_file_layer_read;
    layer->vtable.write = ovc_file_layer_write;
    layer->vtable.delete_ = ovc_file_layer_delete;
    layer->vtable.copy = ovc_file_layer_copy;
    layer->vtable.rename = ovc_file_layer_rename;
    layer->vtable.update_metadata = ovc_file_layer_update_metadata;
    layer->vtable.check_access = ovc_file_layer_check_access;
    layer->vtable.materialize = ovc_file_layer_materialize;
    layer->vtable.list_stream = ovc_file_layer_list_stream;
    layer->vtable.list_versions = ovc_file_layer_list_versions;
    layer->vtable.get_latest_version =
        ovc_file_layer_get_latest_version;
    layer->vtable.watch_directory = ovc_file_layer_watch_directory;
    layer->vtable.watch_directory_push = ovc_file_layer_watch_directory_push;
    layer->vtable.create_directory = ovc_file_layer_create_directory;
    layer->vtable.delete_directory = ovc_file_layer_delete_directory;
    layer->vtable.add_connection = ovc_file_layer_add_connection;
    layer->vtable.remove_connection = ovc_file_layer_remove_connection;
    layer->vtable.list_connections = ovc_file_layer_list_connections;
    layer->vtable.update_connection_credentials =
        ovc_file_layer_update_credentials;
    layer->vtable.update_layer_config = ovc_file_layer_update_layer_config;

    out->state = layer;
    out->vtable = &layer->vtable;
    return OvStoragePlugin_FFI_STATUS_OK;
}

static void ovc_file_builtin_plugin_drop(void *plugin_state)
{
    (void)plugin_state;
}

static char g_ovc_file_kind[] = OVC_FILE_KIND;
static char g_ovc_file_display_name[] = OVC_FILE_DISPLAY_NAME;
static char g_ovc_file_description[] = OVC_FILE_DESCRIPTION;
static char g_ovc_file_root_key[] = "root";
static char g_ovc_file_root_display_name[] = "Root";
static char g_ovc_file_root_help[] =
    "file:// root or absolute filesystem path exposed by this connection";
static char g_ovc_file_root_example[] = "file:///tmp/ovstorage/";
static char g_ovc_file_case_key[] = "case_insensitive";
static char g_ovc_file_case_display_name[] = "Case insensitive";
static char g_ovc_file_case_help[] =
    "Match root paths with ASCII case folding; defaults to true on Windows";
static OvStoragePlugin_CredentialField g_ovc_file_empty_credential_schema;
static OvStoragePlugin_CredentialMethod g_ovc_file_empty_credential_methods;

static OvStoragePlugin_ConfigField g_ovc_file_config_fields[] = {{
    .key = {g_ovc_file_root_key, sizeof(g_ovc_file_root_key) - 1},
    .display_name = {g_ovc_file_root_display_name,
                     sizeof(g_ovc_file_root_display_name) - 1},
    .kind = {.tag = OvStoragePlugin_ConfigFieldKindTag_Url},
    .required = true,
    .help = {true,
             {g_ovc_file_root_help, sizeof(g_ovc_file_root_help) - 1}},
    .example = {
        true,
        {g_ovc_file_root_example, sizeof(g_ovc_file_root_example) - 1}},
}, {
    .key = {g_ovc_file_case_key, sizeof(g_ovc_file_case_key) - 1},
    .display_name = {g_ovc_file_case_display_name,
                     sizeof(g_ovc_file_case_display_name) - 1},
    .kind = {.tag = OvStoragePlugin_ConfigFieldKindTag_Bool},
    .default_ = {true, {.tag = OvStoragePlugin_ConfigValueTag_Bool,
                        .bool_value = OVC_FILE_CASE_INSENSITIVE_DEFAULT}},
    .help = {true,
             {g_ovc_file_case_help, sizeof(g_ovc_file_case_help) - 1}},
}};

static const OvStoragePlugin_LayerKindDescriptor
    g_ovc_file_builtin_descriptor = {
        .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
        .layer_type = OvStoragePlugin_LayerType_Backend,
        .accepts_connections = true,
        /* Mirrors ovc_file_descriptor_fill: no user metadata is stored. */
        .supports_user_metadata = false,
        .kind = {g_ovc_file_kind, sizeof(g_ovc_file_kind) - 1},
        .display_name = {g_ovc_file_display_name,
                         sizeof(g_ovc_file_display_name) - 1},
        .description = {
            true,
            {g_ovc_file_description, sizeof(g_ovc_file_description) - 1}},
        .config_schema = {g_ovc_file_config_fields, 2},
        .credential_schema = {&g_ovc_file_empty_credential_schema, 0},
        .credential_methods = {&g_ovc_file_empty_credential_methods, 0},
        .auth_capable = false,
};

static const OvStoragePlugin_PluginVTableV1 g_ovc_file_builtin_vtable = {
    .struct_size = sizeof(OvStoragePlugin_PluginVTableV1),
    .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
    .drop = ovc_file_builtin_plugin_drop,
    .create_backend = ovc_file_create_backend,
    .create_wrapper = NULL,
    .create_router = NULL,
};

ovstorage_status_t ovstorage_c_register_builtin_kinds(
    ovstorage_registry_t *registry,
    ovstorage_error_t *out_error)
{
    return ovc_registry_register_builtin_kind(
        registry,
        &g_ovc_file_builtin_descriptor,
        NULL,
        &g_ovc_file_builtin_vtable,
        out_error);
}

#if defined(OVC_FILE_BACKEND_TEST_MAIN)

#include <assert.h>

#include "temp_dir.h"

#if !defined(_WIN32)
#include <sys/socket.h>
#include <sys/un.h>
#endif

#if defined(NDEBUG)
#error "OVC_FILE_BACKEND_TEST_MAIN requires assertions to be enabled"
#endif

typedef struct ovc_file_test_completion {
    ovc_completion_latch latch;
    int32_t status;
    void *result;
    OvStoragePlugin_Error *error;
} ovc_file_test_completion;

/* The production definition lives in registry.c.  The focused backend test
 * links no registry implementation, but file_backend.c's public seeding hook
 * still needs a definition at link time. */
ovstorage_status_t ovc_registry_register_builtin_kind(
    ovstorage_registry_t *registry,
    const OvStoragePlugin_LayerKindDescriptor *descriptor,
    void *plugin_state,
    const OvStoragePlugin_PluginVTableV1 *plugin_vtable,
    ovstorage_error_t *out_error)
{
    (void)registry;
    (void)descriptor;
    (void)plugin_state;
    (void)plugin_vtable;
    (void)out_error;
    return OVSTORAGE_STATUS_OK;
}

static void ovc_file_test_complete(int32_t status,
                                   void *result,
                                   OvStoragePlugin_Error *error,
                                   void *user_data)
{
    ovc_file_test_completion *completion;

    completion = (ovc_file_test_completion *)user_data;
    completion->status = status;
    completion->result = result;
    completion->error = error;
    assert(ovc_completion_latch_complete(&completion->latch) == 0);
}

static void ovc_file_test_completion_init(
    ovc_file_test_completion *completion)
{
    memset(completion, 0, sizeof(*completion));
    assert(ovc_completion_latch_init(&completion->latch) == 0);
}

static void ovc_file_test_completion_wait(
    ovc_file_test_completion *completion)
{
    assert(ovc_completion_latch_wait(&completion->latch) == 0);
    assert(ovc_completion_latch_destroy(&completion->latch) == 0);
}

/* Wait for an async op and require it succeeded.
 *
 * `what` names the operation, and a failure prints it alongside the status and
 * the producer's message before asserting. The assertion itself sits in this
 * shared helper, so its file and line identify the helper rather than any of
 * the callers -- without the label, a failure on a remote runner says only
 * that one of them failed, and discards the error that says why. */
static void ovc_file_test_expect_success(
    const char *what,
    ovc_file_test_completion *completion)
{
    ovc_file_test_completion_wait(completion);
    if (completion->status != OvStoragePlugin_FFI_STATUS_OK ||
        completion->error != NULL) {
        const char *message = "(none)";

        if (completion->error != NULL && completion->error->message_ptr != NULL) {
            message = (const char *)completion->error->message_ptr;
        }
        (void)fprintf(stderr,
                      "%s failed: status=%d message=%s\n",
                      what,
                      (int)completion->status,
                      message);
        (void)fflush(stderr);
    }
    assert(completion->status == OvStoragePlugin_FFI_STATUS_OK);
    assert(completion->error == NULL);
}

static OvStoragePlugin_CreateBackendRequest
ovc_file_test_create_backend_request(void)
{
    OvStoragePlugin_CreateBackendRequest request;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.kind = ovc_file_owned_string(OVC_FILE_KIND);
    request.instance_id = ovc_file_owned_string("files");
    request.config.ptr = (OvStoragePlugin_ConnectionConfigEntry *)
        ovc_file_abi_allocate(sizeof(*request.config.ptr));
    request.config.len = 0;
    return request;
}

static OvStoragePlugin_LayerConnectionRequest
ovc_file_test_add_request(const char *root_url)
{
    OvStoragePlugin_LayerConnectionRequest request;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.target = ovc_file_owned_string("files");
    request.connection.backend_kind = ovc_file_owned_string(OVC_FILE_KIND);
    request.connection.config.ptr = (OvStoragePlugin_ConnectionConfigEntry *)
        ovc_file_abi_callocate(1, sizeof(*request.connection.config.ptr));
    request.connection.config.len = 1;
    request.connection.config.ptr[0].key = ovc_file_owned_string("root");
    request.connection.config.ptr[0].value.tag =
        OvStoragePlugin_ConfigValueTag_String;
    request.connection.config.ptr[0].value.string_value =
        ovc_file_owned_string(root_url);
    request.connection.credentials.entries.ptr =
        (OvStoragePlugin_SecretBundleEntry *)ovc_file_abi_allocate(
            sizeof(*request.connection.credentials.entries.ptr));
    request.connection.credentials.entries.len = 0;
    request.connection.persist = false;
    return request;
}

/* `ovc_file_test_add_request` with `confine_to_root = true`. */
static OvStoragePlugin_LayerConnectionRequest
ovc_file_test_add_confined_request(const char *root_url)
{
    OvStoragePlugin_LayerConnectionRequest request;
    OvStoragePlugin_ConnectionConfigEntry *config;

    request = ovc_file_test_add_request(root_url);
    config = (OvStoragePlugin_ConnectionConfigEntry *)ovc_file_abi_callocate(
        2, sizeof(*config));
    config[0] = request.connection.config.ptr[0];
    config[1].key = ovc_file_owned_string("confine_to_root");
    config[1].value.tag = OvStoragePlugin_ConfigValueTag_Bool;
    config[1].value.bool_value = true;
    ovc_abi_free(request.connection.config.ptr);
    request.connection.config.ptr = config;
    request.connection.config.len = 2;
    return request;
}

static void ovc_file_test_write(OvStoragePlugin_LayerHandle *handle,
                                const char *address,
                                const uint8_t *bytes,
                                size_t length)
{
    OvStoragePlugin_WriteRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_WriteResult *result;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.body.tag = OvStoragePlugin_BodyTag_Bytes;
    /* The plugin steals this buffer and frees it with ovc_abi_free. */
    request.body.bytes.ptr = (uint8_t *)
        ovc_file_abi_allocate(length == 0 ? 1 : length);
    request.body.bytes.len = length;
    if (length != 0) {
        memcpy(request.body.bytes.ptr, bytes, length);
    } else {
        request.body.bytes.ptr[0] = 0;
    }
    request.options.struct_size = sizeof(request.options);
    request.options.if_dest.tag = OvStoragePlugin_IfDestExistsTag_Overwrite;
    ovc_file_test_completion_init(&completion);
    handle->vtable->write(handle->state,
                          &request,
                          NULL,
                          ovc_file_test_complete,
                          &completion);
    ovc_file_test_expect_success("write", &completion);
    result = (OvStoragePlugin_WriteResult *)completion.result;
    assert(result != NULL);
    assert(result->info.size.present);
    assert(result->info.size.value == length);
    ovc_file_object_info_clear(&result->info);
    ovc_abi_free(result);
}

static void ovc_file_test_stat(OvStoragePlugin_LayerHandle *handle,
                               const char *address,
                               size_t expected_size)
{
    OvStoragePlugin_StatRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_ObjectInfo *result;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    request.options.fields = OvStoragePlugin_InfoFields_SIZE_BITS;
    ovc_file_test_completion_init(&completion);
    handle->vtable->stat(handle->state,
                         &request,
                         NULL,
                         ovc_file_test_complete,
                         &completion);
    ovc_file_test_expect_success("stat", &completion);
    result = (OvStoragePlugin_ObjectInfo *)completion.result;
    assert(result != NULL);
    assert(result->kind == OvStoragePlugin_ObjectKindV1_File);
    assert(!result->user_metadata.present);
    assert(result->size.present);
    assert(result->size.value == expected_size);
    assert(result->mtime_unix_ms.present);
    ovc_file_object_info_clear(result);
    ovc_abi_free(result);
}

static void ovc_file_test_read(OvStoragePlugin_LayerHandle *handle,
                               const char *address,
                               const uint8_t *expected,
                               size_t expected_length)
{
    OvStoragePlugin_ReadRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_ReadResult *result;

    /* A whole-object read returns a LocalDelegate; the delegate's canonical
     * path must serve the bytes. */
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->read(handle->state,
                         &request,
                         NULL,
                         ovc_file_test_complete,
                         &completion);
    ovc_file_test_expect_success("read", &completion);
    result = (OvStoragePlugin_ReadResult *)completion.result;
    assert(result != NULL);
    assert(result->tag == OvStoragePlugin_ReadResultTag_LocalDelegate);
    assert(result->local_delegate.info.size.present);
    assert(result->local_delegate.info.size.value == expected_length);
    {
        char *path;
        ovc_file file;
        uint8_t *bytes;
        ovc_ssize_t count;

        path = ovc_file_string_from_slice(&result->local_delegate.path);
        assert(path != NULL);
        file = ovc_file_native_open_read(path);
        assert(file != OVC_INVALID_FILE);
        bytes = (uint8_t *)ovc_file_allocate(
            expected_length == 0 ? 1 : expected_length);
        count = ovc_pread(file, bytes, expected_length, 0);
        assert(count == (ovc_ssize_t)expected_length);
        assert(memcmp(bytes, expected, expected_length) == 0);
        assert(ovc_file_native_close(file) == 0);
        free(bytes);
        free(path);
    }
    ovc_file_str_clear(&result->local_delegate.path);
    ovc_file_object_info_clear(&result->local_delegate.info);
    ovc_abi_free(result);

    /* A ranged read (here: the full window) is the only path that buffers
     * bytes, and it returns them as Bytes. */
    if (expected_length != 0) {
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.address = ovc_file_owned_string(address);
        request.options.struct_size = sizeof(request.options);
        request.options.range.present = true;
        request.options.range.value.start = 0;
        request.options.range.value.end_inclusive.present = true;
        request.options.range.value.end_inclusive.value =
            expected_length - 1;
        ovc_file_test_completion_init(&completion);
        handle->vtable->read(handle->state,
                             &request,
                             NULL,
                             ovc_file_test_complete,
                             &completion);
        ovc_file_test_expect_success("read", &completion);
        result = (OvStoragePlugin_ReadResult *)completion.result;
        assert(result != NULL);
        assert(result->tag == OvStoragePlugin_ReadResultTag_Bytes);
        assert(result->bytes.bytes.len == expected_length);
        assert(memcmp(result->bytes.bytes.ptr,
                      expected,
                      expected_length) == 0);
        ovc_file_bytes_clear(&result->bytes.bytes, false);
        ovc_file_object_info_clear(&result->bytes.info);
        ovc_abi_free(result);
    }
}

/* Open the streamed listing the `list_stream` slot returns. */
static OvStoragePlugin_ListEntryStream *ovc_file_test_list_open(
    OvStoragePlugin_LayerHandle *handle,
    const char *prefix,
    uint32_t fields,
    const OvStoragePlugin_CancelTokenFFI *cancel)
{
    OvStoragePlugin_ListRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_ListEntryStream *stream;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.prefix = ovc_file_owned_string(prefix);
    request.options.struct_size = sizeof(request.options);
    request.options.fields = fields;
    ovc_file_test_completion_init(&completion);
    handle->vtable->list_stream(handle->state,
                                &request,
                                cancel,
                                ovc_file_test_complete,
                                &completion);
    ovc_file_test_expect_success("list", &completion);
    stream = (OvStoragePlugin_ListEntryStream *)completion.result;
    assert(stream != NULL);
    assert(stream->state != NULL);
    assert(stream->next_fn == ovc_file_list_stream_next);
    assert(stream->drop_fn == ovc_file_list_stream_drop);
    return stream;
}

/* Pull every entry until the stream ends, then release the stream the way
 * the host does (drop_fn, then the ABI shell). A Failed step is a test
 * failure: the callers here list directories that exist. */
static void ovc_file_test_drain_list(OvStoragePlugin_ListEntryStream *stream,
                                     ovc_file_item_vector *out)
{
    for (;;) {
        OvStoragePlugin_ObjectInfo item;
        OvStoragePlugin_Error error;
        uint32_t step;

        memset(&item, 0, sizeof(item));
        memset(&error, 0, sizeof(error));
        step = stream->next_fn(stream->state, &item, &error);
        if (step == OvStoragePlugin_StreamStep_Ended) {
            break;
        }
        assert(step == OvStoragePlugin_StreamStep_Yielded);
        assert(ovc_file_item_vector_push(out, &item) == 0);
    }
    /* Ended is terminal: a further pull stays Ended. */
    {
        OvStoragePlugin_ObjectInfo item;
        OvStoragePlugin_Error error;

        memset(&item, 0, sizeof(item));
        assert(stream->next_fn(stream->state, &item, &error) ==
               OvStoragePlugin_StreamStep_Ended);
    }
    stream->drop_fn(stream->state);
    ovc_abi_free(stream);
}

static void ovc_file_test_list(OvStoragePlugin_LayerHandle *handle,
                               const char *root_url)
{
    OvStoragePlugin_ListEntryStream *stream;
    ovc_file_item_vector listed;
    size_t index;
    ovstorage_cancel_token_t *token;
    OvStoragePlugin_CancelTokenFFI cancel;
    OvStoragePlugin_ObjectInfo item;
    OvStoragePlugin_Error error;

    /* Every child arrives once, in byte order, each as its own entry. */
    memset(&listed, 0, sizeof(listed));
    stream = ovc_file_test_list_open(handle, root_url,
                                     OvStoragePlugin_InfoFields_USER_METADATA_BITS,
                                     NULL);
    ovc_file_test_drain_list(stream, &listed);
    assert(listed.len == 2);
    for (index = 0; index < listed.len; ++index) {
        assert(listed.items[index].user_metadata.present);
        assert(listed.items[index].user_metadata.value.len == 0);
        assert(!listed.items[index].versioned_address.present);
        if (index > 0) {
            assert(ovc_file_compare_items(&listed.items[index - 1],
                                          &listed.items[index]) < 0);
        }
    }
    ovc_file_item_vector_clear(&listed);

    /* A token cancelled before the first pull ends the stream with
     * Cancelled: the entries already collected are never presented as the
     * whole directory. Dropping the stream releases what was not pulled. */
    token = ovstorage_create_cancel_token();
    assert(token != NULL);
    cancel = ovc_cancel_token_mint(token);
    stream = ovc_file_test_list_open(handle, root_url, 0, &cancel);
    cancel.drop(cancel.state);
    ovstorage_request_cancellation(token);
    memset(&item, 0, sizeof(item));
    memset(&error, 0, sizeof(error));
    assert(stream->next_fn(stream->state, &item, &error) ==
           OvStoragePlugin_StreamStep_Failed);
    assert(error.code == OvStoragePlugin_ErrorCode_Cancelled);
    ovc_pval_error_clear(&error);
    assert(stream->next_fn(stream->state, &item, &error) ==
           OvStoragePlugin_StreamStep_Ended);
    stream->drop_fn(stream->state);
    ovc_abi_free(stream);
    ovstorage_destroy_cancel_token(token);
}

static void ovc_file_test_empty_list(OvStoragePlugin_LayerHandle *handle,
                                     const char *root_url)
{
    OvStoragePlugin_ListEntryStream *stream;
    ovc_file_item_vector listed;

    memset(&listed, 0, sizeof(listed));
    stream = ovc_file_test_list_open(handle, root_url, 0, NULL);
    ovc_file_test_drain_list(stream, &listed);
    assert(listed.len == 0);
    ovc_file_item_vector_clear(&listed);
}

static void ovc_file_test_introspection(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    OvStoragePlugin_Str name;
    OvStoragePlugin_LayerKindDescriptor descriptor;
    OvStoragePlugin_List_Str owned;
    OvStoragePlugin_List_LayerKindDescriptor kinds;
    OvStoragePlugin_Error *error;
    size_t index;

    memset(&name, 0, sizeof(name));
    handle->vtable->name(handle->state, &name);
    assert(name.len == 5);
    assert(memcmp(name.ptr, "files", 5) == 0);
    ovc_file_str_clear(&name);

    memset(&descriptor, 0, sizeof(descriptor));
    handle->vtable->descriptor(handle->state, &descriptor);
    assert(descriptor.layer_type == OvStoragePlugin_LayerType_Backend);
    assert(descriptor.accepts_connections);
    assert(descriptor.config_schema.len == 4);
    assert(descriptor.config_schema.ptr[3].kind.tag ==
           OvStoragePlugin_ConfigFieldKindTag_Bool);
    assert(descriptor.config_schema.ptr[3].default_.present);
    assert(!descriptor.config_schema.ptr[3].default_.value.bool_value);
    assert(descriptor.config_schema.ptr[2].kind.tag ==
           OvStoragePlugin_ConfigFieldKindTag_Integer);
    assert(descriptor.config_schema.ptr[2].default_.value.int_value ==
           OVC_FILE_HELD_NAME_WAIT_MS_DEFAULT);
    assert(descriptor.config_schema.ptr[1].kind.tag ==
           OvStoragePlugin_ConfigFieldKindTag_Bool);
    assert(descriptor.config_schema.ptr[1].default_.present);
    assert(descriptor.config_schema.ptr[1].default_.value.bool_value ==
           OVC_FILE_CASE_INSENSITIVE_DEFAULT);
    ovc_file_descriptor_clear(&descriptor);

    memset(&owned, 0, sizeof(owned));
    handle->vtable->owned_targets(handle->state, &owned);
    assert(owned.len == 1);
    assert(owned.ptr[0].len == 5);
    ovc_file_str_clear(&owned.ptr[0]);
    ovc_abi_free(owned.ptr);

    memset(&kinds, 0, sizeof(kinds));
    error = handle->vtable->list_kinds(handle->state, NULL, &kinds);
    assert(error == NULL);
    assert(kinds.len == 1);
    ovc_file_descriptor_clear(&kinds.ptr[0]);
    ovc_abi_free(kinds.ptr);

    {
        OvStoragePlugin_ListAddressRootsRequest request;
        ovc_file_test_completion completion;
        OvStoragePlugin_ListAddressRootsResult *result;

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        ovc_file_test_completion_init(&completion);
        handle->vtable->list_address_roots(handle->state,
                                           &request,
                                           NULL,
                                           ovc_file_test_complete,
                                           &completion);
        ovc_file_test_expect_success("introspection", &completion);
        result =
            (OvStoragePlugin_ListAddressRootsResult *)completion.result;
        assert(result != NULL);
        assert(result->updates == NULL);
        assert(!result->snapshot.updates);
        assert(result->snapshot.roots.len == 1);
        assert(result->snapshot.roots.ptr[0].root.len == strlen(root_url));
        for (index = 0; index < result->snapshot.roots.len; ++index) {
            assert(result->snapshot.roots.ptr[index].case_insensitive ==
                   OVC_FILE_CASE_INSENSITIVE_DEFAULT);
            /* Every route this backend owns serves its bytes in place. */
            assert(result->snapshot.roots.ptr[index].flags ==
                   OvStoragePlugin_RootInfo_READS_IN_PLACE);
            ovc_file_root_info_clear(&result->snapshot.roots.ptr[index]);
        }
        ovc_abi_free(result->snapshot.roots.ptr);
        ovc_abi_free(result);
    }

    {
        OvStoragePlugin_RootInfoForRequest request;
        ovc_file_test_completion completion;
        OvStoragePlugin_RootInfo *result;

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.url = ovc_file_owned_string(root_url);
        ovc_file_test_completion_init(&completion);
        handle->vtable->root_info_for(handle->state,
                                      &request,
                                      NULL,
                                      ovc_file_test_complete,
                                      &completion);
        ovc_file_test_expect_success("introspection", &completion);
        result = (OvStoragePlugin_RootInfo *)completion.result;
        assert(result != NULL);
        assert(result->connection_id.present);
        assert(result->case_insensitive == OVC_FILE_CASE_INSENSITIVE_DEFAULT);
        assert(result->flags == OvStoragePlugin_RootInfo_READS_IN_PLACE);
        /* A connection-owned root reports its owning target = the layer
         * INSTANCE name ("files", deliberately different from the "file"
         * kind), NOT the descriptor kind; the clear below frees that owning
         * `Optional<Str>` (exercised leak-clean under the sanitizer gate). */
        assert(result->owning_target.present);
        assert(result->owning_target.value.len == 5);
        assert(memcmp(result->owning_target.value.ptr, "files", 5) == 0);
        assert(result->source.tag ==
               OvStoragePlugin_RouteSourceTag_ConnectionContributed);
        ovc_file_root_info_clear(result);
        ovc_abi_free(result);
    }
}

/* Add the connection `request` describes and return its id. */
static char *ovc_file_test_connection_id_for(
    OvStoragePlugin_LayerHandle *handle,
    OvStoragePlugin_LayerConnectionRequest request)
{
    ovc_file_test_completion completion;
    OvStoragePlugin_Connection *connection;
    char *id;

    ovc_file_test_completion_init(&completion);
    handle->vtable->add_connection(handle->state,
                                   &request,
                                   NULL,
                                   ovc_file_test_complete,
                                   &completion);
    ovc_file_test_expect_success("connection_id", &completion);
    connection = (OvStoragePlugin_Connection *)completion.result;
    assert(connection != NULL);
    assert(connection->current_addresses.len == 1);
    assert(connection->auth_state.tag ==
           OvStoragePlugin_ConnectionAuthStateTag_Anonymous);
    /* A connection reports the layer INSTANCE name a connection op routes by
     * ("files", deliberately different from the "file" kind) -- the same value
     * this layer's roots report and `owned_targets` publishes. The clear below
     * frees that owning `Optional<Str>` (leak-clean under the sanitizer gate). */
    assert(connection->owning_target.present);
    assert(connection->owning_target.value.len == 5);
    assert(memcmp(connection->owning_target.value.ptr, "files", 5) == 0);
    id = ovc_file_string_from_slice(&connection->id.id);
    assert(id != NULL);
    ovc_file_connection_ffi_clear(connection);
    ovc_abi_free(connection);
    return id;
}

static char *ovc_file_test_connection_id(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    return ovc_file_test_connection_id_for(
        handle, ovc_file_test_add_request(root_url));
}

/* A connection whose root folds letter case, as a `confine_to_root` jail
 * when `confined`. */
#if !defined(_WIN32)
static char *ovc_file_test_folding_connection_id(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url,
    bool confined)
{
    OvStoragePlugin_LayerConnectionRequest request =
        confined ? ovc_file_test_add_confined_request(root_url)
                 : ovc_file_test_add_request(root_url);
    size_t len = request.connection.config.len;
    OvStoragePlugin_ConnectionConfigEntry *config =
        (OvStoragePlugin_ConnectionConfigEntry *)ovc_file_abi_callocate(
            len + 1, sizeof(*config));

    memcpy(config, request.connection.config.ptr, len * sizeof(*config));
    config[len].key = ovc_file_owned_string("case_insensitive");
    config[len].value.tag = OvStoragePlugin_ConfigValueTag_Bool;
    config[len].value.bool_value = true;
    ovc_abi_free(request.connection.config.ptr);
    request.connection.config.ptr = config;
    request.connection.config.len = len + 1;
    return ovc_file_test_connection_id_for(handle, request);
}
#endif

/* A connection whose root is a `confine_to_root` jail. */
static char *ovc_file_test_confined_connection_id(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    return ovc_file_test_connection_id_for(
        handle, ovc_file_test_add_confined_request(root_url));
}

static void ovc_file_test_connections(OvStoragePlugin_LayerHandle *handle,
                                      const char *connection_id)
{
    OvStoragePlugin_UpdateConnectionCredentialsRequest update;
    OvStoragePlugin_RemoveConnectionRequest remove;
    ovc_file_test_completion completion;
    OvStoragePlugin_Connection *connection;
    size_t index;

    {
        OvStoragePlugin_ListConnectionsRequest request;
        OvStoragePlugin_ListConnectionsResult *result;

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        ovc_file_test_completion_init(&completion);
        handle->vtable->list_connections(handle->state,
                                         &request,
                                         NULL,
                                         ovc_file_test_complete,
                                         &completion);
        ovc_file_test_expect_success("connections", &completion);
        result = (OvStoragePlugin_ListConnectionsResult *)completion.result;
        assert(result != NULL);
        assert(result->updates == NULL);
        assert(result->snapshot.connections.len == 1);
        for (index = 0; index < result->snapshot.connections.len; ++index) {
            /* Every listed row carries it, not only the one `add_connection`
             * handed back -- a caller that meets a connection through the
             * listing is the one that had to discover its owner by probing. */
            assert(result->snapshot.connections.ptr[index].owning_target
                       .present);
            assert(memcmp(result->snapshot.connections.ptr[index]
                              .owning_target.value.ptr,
                          "files",
                          5) == 0);
            ovc_file_connection_ffi_clear(
                &result->snapshot.connections.ptr[index]);
        }
        ovc_abi_free(result->snapshot.connections.ptr);
        ovc_abi_free(result);
    }

    memset(&update, 0, sizeof(update));
    update.struct_size = sizeof(update);
    update.key.target = ovc_file_owned_string("files");
    update.key.id = ovc_file_owned_string(connection_id);
    update.credentials.entries.ptr = (OvStoragePlugin_SecretBundleEntry *)
        ovc_file_abi_allocate(sizeof(*update.credentials.entries.ptr));
    update.credentials.entries.len = 0;
    ovc_file_test_completion_init(&completion);
    handle->vtable->update_connection_credentials(
        handle->state,
        &update,
        NULL,
        ovc_file_test_complete,
        &completion);
    ovc_file_test_expect_success("connections", &completion);
    connection = (OvStoragePlugin_Connection *)completion.result;
    assert(connection != NULL);
    assert(connection->id.id.len == strlen(connection_id));
    assert(connection->owning_target.present);
    assert(memcmp(connection->owning_target.value.ptr, "files", 5) == 0);
    ovc_file_connection_ffi_clear(connection);
    ovc_abi_free(connection);

    memset(&remove, 0, sizeof(remove));
    remove.struct_size = sizeof(remove);
    remove.key.target = ovc_file_owned_string("files");
    remove.key.id = ovc_file_owned_string(connection_id);
    ovc_file_test_completion_init(&completion);
    handle->vtable->remove_connection(handle->state,
                                      &remove,
                                      NULL,
                                      ovc_file_test_complete,
                                      &completion);
    ovc_file_test_expect_success("connections", &completion);
    assert(completion.result == NULL);
}

static void ovc_file_backend_item_info_clear(
    OvStoragePlugin_BackendItemInfo *info)
{
    OvStoragePlugin_ObjectInfo object;

    memset(&object, 0, sizeof(object));
    object.kind = info->kind;
    object.etag = info->etag;
    object.version = info->version;
    object.size = info->size;
    object.mtime_unix_ms = info->mtime_unix_ms;
    object.checksums = info->checksums;
    object.effective_permissions = info->effective_permissions;
    object.system_metadata = info->system_metadata;
    object.user_metadata = info->user_metadata;
    object.modified_by = info->modified_by;
    object.versioned_address = info->versioned_address;
    ovc_file_object_info_clear(&object);
    memset(info, 0, sizeof(*info));
}

static void ovc_file_test_copy(OvStoragePlugin_LayerHandle *handle,
                               const char *source,
                               const char *destination,
                               size_t expected_size)
{
    OvStoragePlugin_CopyRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_WriteStep *result;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.source = ovc_file_owned_string(source);
    request.destination = ovc_file_owned_string(destination);
    request.options.struct_size = sizeof(request.options);
    request.options.if_dest.tag =
        OvStoragePlugin_IfDestExistsTag_Overwrite;
    ovc_file_test_completion_init(&completion);
    handle->vtable->copy(handle->state,
                         &request,
                         NULL,
                         ovc_file_test_complete,
                         &completion);
    ovc_file_test_expect_success("copy", &completion);
    result = (OvStoragePlugin_WriteStep *)completion.result;
    assert(result != NULL);
    assert(result->tag == OvStoragePlugin_WriteStepTag_Done);
    assert(result->done.info.size.present);
    assert(result->done.info.size.value == expected_size);
    assert(result->done.info.user_metadata.present);
    assert(result->done.info.user_metadata.value.len == 0);
    ovc_file_object_info_clear(&result->done.info);
    ovc_abi_free(result);
}

static void ovc_file_test_rename(OvStoragePlugin_LayerHandle *handle,
                                 const char *source,
                                 const char *destination)
{
    OvStoragePlugin_RenameRequest request;
    ovc_file_test_completion completion;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.source = ovc_file_owned_string(source);
    request.destination = ovc_file_owned_string(destination);
    request.options.struct_size = sizeof(request.options);
    request.options.if_dest.tag =
        OvStoragePlugin_IfDestExistsTag_Overwrite;
    ovc_file_test_completion_init(&completion);
    handle->vtable->rename(handle->state,
                           &request,
                           NULL,
                           ovc_file_test_complete,
                           &completion);
    ovc_file_test_expect_success("rename", &completion);
    assert(completion.result == NULL);
}

static void ovc_file_test_delete(OvStoragePlugin_LayerHandle *handle,
                                 const char *address)
{
    OvStoragePlugin_DeleteRequest request;
    ovc_file_test_completion completion;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->delete_(handle->state,
                            &request,
                            NULL,
                            ovc_file_test_complete,
                            &completion);
    ovc_file_test_expect_success("delete", &completion);
    assert(completion.result == NULL);
}

typedef struct ovc_file_test_watch_next {
    OvStoragePlugin_BackendChangeStream *stream;
    ovc_completion_latch entered;
    uint32_t step;
    OvStoragePlugin_BackendChangeEvent event;
    OvStoragePlugin_Error error;
} ovc_file_test_watch_next;

static void ovc_file_test_watch_event_clear(
    OvStoragePlugin_BackendChangeEvent *event)
{
    if (event->tag == OvStoragePlugin_BackendChangeEventTag_Object) {
        ovc_file_str_clear(&event->object.address);
        if (event->object.etag.present) {
            ovc_file_str_clear(&event->object.etag.value);
        }
        if (event->object.version.present) {
            ovc_file_str_clear(&event->object.version.value);
        }
    }
    memset(event, 0, sizeof(*event));
}

static void ovc_file_test_watch_next_run(void *argument)
{
    ovc_file_test_watch_next *call;

    call = (ovc_file_test_watch_next *)argument;
    call->step = call->stream->next_fn(call->stream->state,
                                       &call->event,
                                       &call->error);
}

static void ovc_file_test_watch_next_start(
    ovc_file_test_watch_next *call,
    OvStoragePlugin_BackendChangeStream *stream,
    ovc_thread *thread)
{
    memset(call, 0, sizeof(*call));
    call->stream = stream;
    assert(ovc_completion_latch_init(&call->entered) == 0);
    assert(((ovc_file_watch_member *)stream->state)->test_wait_entered == NULL);
    ((ovc_file_watch_member *)stream->state)->test_wait_entered =
        &call->entered;
    assert(ovc_thread_create(thread,
                             ovc_file_test_watch_next_run,
                             call) == 0);
    assert(ovc_completion_latch_wait(&call->entered) == 0);
    assert(ovc_completion_latch_destroy(&call->entered) == 0);
}

static OvStoragePlugin_BackendChangeStream *ovc_file_test_watch_open(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url,
    uint64_t poll_interval_ms,
    const OvStoragePlugin_CancelTokenFFI *cancel)
{
    OvStoragePlugin_WatchDirectoryRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_BackendChangeStream *stream;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.prefix = ovc_file_owned_string(root_url);
    request.options.struct_size = sizeof(request.options);
    request.options.poll_interval_ms = poll_interval_ms;
    ovc_file_test_completion_init(&completion);
    handle->vtable->watch_directory(handle->state,
                                    &request,
                                    cancel,
                                    ovc_file_test_complete,
                                    &completion);
    ovc_file_test_expect_success("watch_open", &completion);
    stream = (OvStoragePlugin_BackendChangeStream *)completion.result;
    assert(stream != NULL);
    assert(stream->state != NULL);
    assert(stream->next_fn == ovc_file_watch_next);
    assert(stream->drop_fn == ovc_file_watch_drop);
    return stream;
}

static void ovc_file_test_watch_drop_once(
    OvStoragePlugin_BackendChangeStream *stream)
{
    unsigned int before;

    before = g_ovc_file_watch_test_drop_count;
    stream->drop_fn(stream->state);
    assert(g_ovc_file_watch_test_drop_count == before + 1);
    ovc_abi_free(stream);
}

static void ovc_file_test_watch_created(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    static const uint8_t payload[] = "watched";
    static const uint8_t updated_payload[] = "watched and modified";
    OvStoragePlugin_BackendChangeStream *stream;
    ovc_file_test_watch_next call;
    ovc_thread thread;
    char *address;

    stream = ovc_file_test_watch_open(handle, root_url, 0, NULL);
    assert(((ovc_file_watch_member *)stream->state)->poll_interval_ms ==
           OVC_FILE_MIN_WATCH_POLL_MS);
    ovc_file_test_watch_next_start(&call, stream, &thread);
    address = ovc_file_join_address(root_url, "watch-created.txt", false);
    ovc_file_test_write(handle, address, payload, sizeof(payload) - 1);
    assert(ovc_thread_join(&thread) == 0);
    assert(call.step == OvStoragePlugin_StreamStep_Yielded);
    assert(call.event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(call.event.object.kind == OvStoragePlugin_ChangeKind_Created);
    assert(call.event.object.address.len == strlen(address));
    assert(memcmp(call.event.object.address.ptr,
                  address,
                  strlen(address)) == 0);
    assert(call.event.object.etag.present);
    assert(call.event.object.size.present);
    assert(call.event.object.size.value == sizeof(payload) - 1);
    assert(call.event.object.mtime_unix_ms.present);
    ovc_file_test_watch_event_clear(&call.event);

    ovc_file_test_watch_next_start(&call, stream, &thread);
    ovc_file_test_write(handle,
                        address,
                        updated_payload,
                        sizeof(updated_payload) - 1);
    assert(ovc_thread_join(&thread) == 0);
    assert(call.step == OvStoragePlugin_StreamStep_Yielded);
    assert(call.event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(call.event.object.kind == OvStoragePlugin_ChangeKind_Modified);
    assert(call.event.object.size.present);
    assert(call.event.object.size.value == sizeof(updated_payload) - 1);
    ovc_file_test_watch_event_clear(&call.event);

    ovc_file_test_watch_next_start(&call, stream, &thread);
    ovc_file_test_delete(handle, address);
    assert(ovc_thread_join(&thread) == 0);
    assert(call.step == OvStoragePlugin_StreamStep_Yielded);
    assert(call.event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(call.event.object.kind == OvStoragePlugin_ChangeKind_Deleted);
    assert(!call.event.object.etag.present);
    assert(!call.event.object.size.present);
    assert(!call.event.object.mtime_unix_ms.present);
    ovc_file_test_watch_event_clear(&call.event);

    ovc_file_test_watch_drop_once(stream);
    free(address);
}

static void ovc_file_test_watch_cancel(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    ovstorage_cancel_token_t *token;
    OvStoragePlugin_CancelTokenFFI cancel;
    OvStoragePlugin_BackendChangeStream *stream;
    ovc_file_test_watch_next call;
    ovc_thread thread;
    uint64_t started;
    uint64_t elapsed;
    OvStoragePlugin_BackendChangeEvent event;
    OvStoragePlugin_Error error;

    token = ovstorage_create_cancel_token();
    assert(token != NULL);
    cancel = ovc_cancel_token_mint(token);
    stream = ovc_file_test_watch_open(handle,
                                      root_url,
                                      UINT64_C(30000),
                                      &cancel);
    cancel.drop(cancel.state);

    ovc_file_test_watch_next_start(&call, stream, &thread);
    started = ovc_monotonic_ns();
    assert(started != 0);
    ovstorage_request_cancellation(token);
    assert(ovc_thread_join(&thread) == 0);
    elapsed = ovc_monotonic_ns() - started;
    assert(call.step == OvStoragePlugin_StreamStep_Ended);
    assert(elapsed < UINT64_C(2000000000));

    memset(&event, 0, sizeof(event));
    memset(&error, 0, sizeof(error));
    assert(stream->next_fn(stream->state, &event, &error) ==
           OvStoragePlugin_StreamStep_Ended);
    ovc_file_test_watch_drop_once(stream);
    ovstorage_destroy_cancel_token(token);
}

/* An async op's task holds its own counted reference on the layer and
 * releases it only *after* its completion callback returns, so a completion
 * that woke this thread does not prove the worker is done with the layer.
 * A test that wants the next handle it takes to be the layer's sole other
 * owner waits here first: the reference count falling back to the Layer
 * handle's single reference is the observable proof.  A timeout means the
 * worker never retired, which is a failure, not a reason to continue. */
static void ovc_file_test_await_sole_layer_reference(
    OvStoragePlugin_LayerHandle *handle)
{
    ovc_file_layer *layer;
    ovc_mutex mutex;
    ovc_cond condition;
    uint64_t started;
    uint64_t deadline;

    layer = (ovc_file_layer *)handle->state;
    started = ovc_monotonic_ns();
    assert(started != 0);
    deadline = started + UINT64_C(30000000000);
    assert(ovc_mutex_init(&mutex) == 0);
    assert(ovc_cond_init(&condition) == 0);
    assert(ovc_mutex_lock(&mutex) == 0);
    while (ovc_file_test_counter_load(&layer->references.value) != 1L) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&condition, &mutex, UINT64_C(200000));
    }
    assert(ovc_mutex_unlock(&mutex) == 0);
    assert(ovc_cond_destroy(&condition) == 0);
    assert(ovc_mutex_destroy(&mutex) == 0);
}

/* The change stream a completed watch hands back is a derived handle: the
 * host owns it and may drop its Layer reference while still draining the
 * stream.  The watcher's own counted reference on the layer is what keeps
 * that legal, so this drives the whole sequence against a Layer handle of
 * its own -- open, drop the Layer, drain, drop the stream -- and pins both
 * that the layer survives the Layer drop and that the stream drop is what
 * finally retires it. */
/* Whether a plugin error's bounded message names `needle`. */
static bool ovc_file_test_message_contains(const OvStoragePlugin_Error *error,
                                           const char *needle)
{
    char *message;
    bool found;

    message = (char *)ovc_file_allocate(error->message_len + 1);
    memcpy(message, error->message_ptr, error->message_len);
    message[error->message_len] = '\0';
    found = strstr(message, needle) != NULL;
    free(message);
    return found;
}

/* A create_backend request the host stamped with the product identity
 * carries a non-empty config that holds no file setting.  The factory
 * separates the reserved pair -- accepting the strings, refusing another
 * type -- and still refuses a key the file backend does not accept. */
static OvStoragePlugin_CreateBackendRequest
ovc_file_test_create_backend_request_with_config(
    const char *first_key,
    const OvStoragePlugin_ConfigValue *first_value,
    const char *second_key,
    const OvStoragePlugin_ConfigValue *second_value)
{
    OvStoragePlugin_CreateBackendRequest request;

    request = ovc_file_test_create_backend_request();
    ovc_abi_free(request.config.ptr);
    request.config.ptr = (OvStoragePlugin_ConnectionConfigEntry *)
        ovc_file_abi_callocate(2, sizeof(*request.config.ptr));
    request.config.len = second_key == NULL ? 1 : 2;
    request.config.ptr[0].key = ovc_file_owned_string(first_key);
    request.config.ptr[0].value = *first_value;
    if (second_key != NULL) {
        request.config.ptr[1].key = ovc_file_owned_string(second_key);
        request.config.ptr[1].value = *second_value;
    }
    return request;
}

static void ovc_file_test_create_backend_separates_product_identity(void)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *factory_error;
    OvStoragePlugin_FfiStatus factory_status;
    OvStoragePlugin_ConfigValue name;
    OvStoragePlugin_ConfigValue version;
    OvStoragePlugin_ConfigValue number;

    memset(&name, 0, sizeof(name));
    name.tag = OvStoragePlugin_ConfigValueTag_String;
    name.string_value = ovc_file_owned_string("Kit");
    memset(&version, 0, sizeof(version));
    version.tag = OvStoragePlugin_ConfigValueTag_String;
    version.string_value = ovc_file_owned_string("107.1");
    create = ovc_file_test_create_backend_request_with_config(
        "ovstorage_product_name", &name, "ovstorage_product_version", &version);
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    factory_status = ovc_file_create_backend(NULL,
                                             &create,
                                             &handle,
                                             &factory_error);
    assert(factory_status == OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
    assert(handle.state != NULL);
    handle.vtable->drop(handle.state);

    /* A version alone is the shape a host declaring only a version stamps. */
    memset(&version, 0, sizeof(version));
    version.tag = OvStoragePlugin_ConfigValueTag_String;
    version.string_value = ovc_file_owned_string("107.1");
    create = ovc_file_test_create_backend_request_with_config(
        "ovstorage_product_version", &version, NULL, NULL);
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    factory_status = ovc_file_create_backend(NULL,
                                             &create,
                                             &handle,
                                             &factory_error);
    assert(factory_status == OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
    assert(handle.state != NULL);
    handle.vtable->drop(handle.state);

    memset(&number, 0, sizeof(number));
    number.tag = OvStoragePlugin_ConfigValueTag_Int;
    number.int_value = 107;
    create = ovc_file_test_create_backend_request_with_config(
        "ovstorage_product_name", &number, NULL, NULL);
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    factory_status = ovc_file_create_backend(NULL,
                                             &create,
                                             &handle,
                                             &factory_error);
    assert(factory_status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(factory_error != NULL);
    assert(factory_error->code == OvStoragePlugin_ErrorCode_InvalidArgument);
    assert(ovc_file_test_message_contains(factory_error,
                                          "'ovstorage_product_name'"));
    assert(ovc_file_test_message_contains(factory_error, "must be a string"));
    ovc_file_error_destroy(factory_error);
    assert(handle.state == NULL);

    memset(&name, 0, sizeof(name));
    name.tag = OvStoragePlugin_ConfigValueTag_String;
    name.string_value = ovc_file_owned_string("Kit");
    memset(&version, 0, sizeof(version));
    version.tag = OvStoragePlugin_ConfigValueTag_String;
    version.string_value = ovc_file_owned_string("/data");
    create = ovc_file_test_create_backend_request_with_config(
        "ovstorage_product_name", &name, "root", &version);
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    factory_status = ovc_file_create_backend(NULL,
                                             &create,
                                             &handle,
                                             &factory_error);
    assert(factory_status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(factory_error != NULL);
    assert(factory_error->code == OvStoragePlugin_ErrorCode_InvalidArgument);
    assert(ovc_file_test_message_contains(factory_error, "no Layer config"));
    ovc_file_error_destroy(factory_error);
    assert(handle.state == NULL);
}

static void ovc_file_test_await_layer_destroy(long expected)
{
    ovc_mutex mutex;
    ovc_cond condition;
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(30000000000);
    assert(ovc_mutex_init(&mutex) == 0);
    assert(ovc_cond_init(&condition) == 0);
    assert(ovc_mutex_lock(&mutex) == 0);
    while (ovc_file_test_counter_load(&g_ovc_file_layer_test_destroy_count) != expected) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&condition, &mutex, UINT64_C(200000));
    }
    assert(ovc_mutex_unlock(&mutex) == 0);
    assert(ovc_cond_destroy(&condition) == 0);
    assert(ovc_mutex_destroy(&mutex) == 0);
}

static void ovc_file_test_watch_outlives_layer(const char *root_url)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *factory_error;
    OvStoragePlugin_FfiStatus factory_status;
    ovstorage_cancel_token_t *token;
    OvStoragePlugin_CancelTokenFFI cancel;
    OvStoragePlugin_BackendChangeStream *stream;
    ovc_file_test_watch_next call;
    ovc_thread thread;
    long destroyed_before;
    unsigned int dropped_before;
    char *connection_id;

    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    factory_status = ovc_file_create_backend(NULL,
                                             &create,
                                             &handle,
                                             &factory_error);
    assert(factory_status == OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
    connection_id = ovc_file_test_connection_id(&handle, root_url);
    /* Seeding the connection ran an async task that took its own reference;
     * the assertions below only mean what they say once the layer is back
     * to the Layer handle alone. */
    ovc_file_test_await_sole_layer_reference(&handle);

    token = ovstorage_create_cancel_token();
    assert(token != NULL);
    cancel = ovc_cancel_token_mint(token);
    stream = ovc_file_test_watch_open(&handle,
                                      root_url,
                                      UINT64_C(30000),
                                      &cancel);
    cancel.drop(cancel.state);

    /* The host relinquishes its Layer reference with the stream still
     * live.  The watcher's reference must hold the layer up. */
    destroyed_before =
        ovc_file_test_counter_load(&g_ovc_file_layer_test_destroy_count);
    dropped_before = g_ovc_file_watch_test_drop_count;
    handle.vtable->drop(handle.state);
    assert(ovc_file_test_counter_load(
               &g_ovc_file_layer_test_destroy_count) == destroyed_before);

    /* The stream still drives after the Layer handle is gone. */
    ovc_file_test_watch_next_start(&call, stream, &thread);
    ovstorage_request_cancellation(token);
    assert(ovc_thread_join(&thread) == 0);
    assert(call.step == OvStoragePlugin_StreamStep_Ended);

    ovc_file_test_watch_drop_once(stream);
    assert(g_ovc_file_watch_test_drop_count == dropped_before + 1);
    ovc_file_test_await_layer_destroy(destroyed_before + 1);
    ovstorage_destroy_cancel_token(token);
    free(connection_id);
}

static void ovc_file_test_create_directory(
    OvStoragePlugin_LayerHandle *handle,
    const char *address)
{
    OvStoragePlugin_CreateDirectoryRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_BackendItemInfo *result;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->create_directory(handle->state,
                                     &request,
                                     NULL,
                                     ovc_file_test_complete,
                                     &completion);
    ovc_file_test_expect_success("create_directory", &completion);
    result = (OvStoragePlugin_BackendItemInfo *)completion.result;
    assert(result != NULL);
    assert(result->kind == OvStoragePlugin_ObjectKindV1_Directory);
    ovc_file_backend_item_info_clear(result);
    ovc_abi_free(result);
}

static void ovc_file_test_delete_directory(
    OvStoragePlugin_LayerHandle *handle,
    const char *address)
{
    OvStoragePlugin_DeleteDirectoryRequest request;
    ovc_file_test_completion completion;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->delete_directory(handle->state,
                                     &request,
                                     NULL,
                                     ovc_file_test_complete,
                                     &completion);
    ovc_file_test_expect_success("delete_directory", &completion);
    assert(completion.result == NULL);
}

static void ovc_file_test_watch_directory_child(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    static const uint8_t payload[] = "watched child";
    OvStoragePlugin_BackendChangeStream *stream;
    ovc_file_test_watch_next call;
    ovc_thread thread;
    char *created_address;
    char *deleted_address;
    char *old_address;
    char *new_address;
    char *child_address;
    char *descendant_address;
    char *signal_address;
    bool saw_deleted;
    bool saw_created;

    created_address = ovc_file_join_address(root_url,
                                            "watch-directory-created",
                                            true);
    signal_address = ovc_file_join_address(root_url,
                                           "watch-directory-signal.txt",
                                           false);
    stream = ovc_file_test_watch_open(handle, root_url, 0, NULL);
    ovc_file_test_watch_next_start(&call, stream, &thread);
    ovc_file_test_create_directory(handle, created_address);
    ovc_file_test_write(handle, signal_address, payload, sizeof(payload) - 1);
    assert(ovc_thread_join(&thread) == 0);
    assert(call.step == OvStoragePlugin_StreamStep_Yielded);
    assert(call.event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(call.event.object.kind == OvStoragePlugin_ChangeKind_Created);
    assert(call.event.object.address.len == strlen(created_address));
    assert(memcmp(call.event.object.address.ptr,
                  created_address,
                  strlen(created_address)) == 0);
    assert(!call.event.object.size.present);
    ovc_file_test_watch_event_clear(&call.event);
    ovc_file_test_watch_drop_once(stream);
    ovc_file_test_delete_directory(handle, created_address);
    ovc_file_test_delete(handle, signal_address);

    deleted_address = ovc_file_join_address(root_url,
                                            "watch-directory-deleted",
                                            true);
    ovc_file_test_create_directory(handle, deleted_address);
    stream = ovc_file_test_watch_open(handle, root_url, 0, NULL);
    ovc_file_test_watch_next_start(&call, stream, &thread);
    ovc_file_test_delete_directory(handle, deleted_address);
    assert(ovc_thread_join(&thread) == 0);
    assert(call.step == OvStoragePlugin_StreamStep_Yielded);
    assert(call.event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(call.event.object.kind == OvStoragePlugin_ChangeKind_Deleted);
    assert(call.event.object.address.len == strlen(deleted_address));
    assert(memcmp(call.event.object.address.ptr,
                  deleted_address,
                  strlen(deleted_address)) == 0);
    assert(!call.event.object.etag.present);
    assert(!call.event.object.size.present);
    assert(!call.event.object.mtime_unix_ms.present);
    ovc_file_test_watch_event_clear(&call.event);
    ovc_file_test_watch_drop_once(stream);

    old_address = ovc_file_join_address(root_url,
                                        "watch-directory-old",
                                        true);
    new_address = ovc_file_join_address(root_url,
                                        "watch-directory-new",
                                        true);
    ovc_file_test_create_directory(handle, old_address);
    stream = ovc_file_test_watch_open(handle, root_url, 0, NULL);
    ovc_file_test_watch_next_start(&call, stream, &thread);
    ovc_file_test_rename(handle, old_address, new_address);
    assert(ovc_thread_join(&thread) == 0);
    saw_deleted = false;
    saw_created = false;
    assert(call.step == OvStoragePlugin_StreamStep_Yielded);
    assert(call.event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    if (call.event.object.kind == OvStoragePlugin_ChangeKind_Deleted) {
        assert(call.event.object.address.len == strlen(old_address));
        assert(memcmp(call.event.object.address.ptr,
                      old_address,
                      strlen(old_address)) == 0);
        saw_deleted = true;
    } else {
        assert(call.event.object.kind == OvStoragePlugin_ChangeKind_Created);
        assert(call.event.object.address.len == strlen(new_address));
        assert(memcmp(call.event.object.address.ptr,
                      new_address,
                      strlen(new_address)) == 0);
        saw_created = true;
    }
    ovc_file_test_watch_event_clear(&call.event);
    memset(&call.event, 0, sizeof(call.event));
    memset(&call.error, 0, sizeof(call.error));
    assert(stream->next_fn(stream->state, &call.event, &call.error) ==
           OvStoragePlugin_StreamStep_Yielded);
    assert(call.event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    if (call.event.object.kind == OvStoragePlugin_ChangeKind_Deleted) {
        assert(!saw_deleted);
        assert(call.event.object.address.len == strlen(old_address));
        assert(memcmp(call.event.object.address.ptr,
                      old_address,
                      strlen(old_address)) == 0);
        saw_deleted = true;
    } else {
        assert(call.event.object.kind == OvStoragePlugin_ChangeKind_Created);
        assert(!saw_created);
        assert(call.event.object.address.len == strlen(new_address));
        assert(memcmp(call.event.object.address.ptr,
                      new_address,
                      strlen(new_address)) == 0);
        saw_created = true;
    }
    assert(saw_deleted);
    assert(saw_created);
    ovc_file_test_watch_event_clear(&call.event);
    ovc_file_test_watch_drop_once(stream);
    ovc_file_test_delete_directory(handle, new_address);

    child_address = ovc_file_join_address(root_url,
                                          "watch-directory-child",
                                          true);
    descendant_address = ovc_file_join_address(child_address,
                                               "descendant.txt",
                                               false);
    /* The child is in the opening snapshot. Its descendant write changes
     * the directory mtime, but the sorted signal event must arrive first:
     * a directory Modified roll-up would otherwise precede it. */
    ovc_file_test_create_directory(handle, child_address);
    stream = ovc_file_test_watch_open(handle, root_url, 0, NULL);
    ovc_file_test_watch_next_start(&call, stream, &thread);
    ovc_file_test_write(handle,
                        descendant_address,
                        payload,
                        sizeof(payload) - 1);
    ovc_file_test_write(handle, signal_address, payload, sizeof(payload) - 1);
    assert(ovc_thread_join(&thread) == 0);
    assert(call.step == OvStoragePlugin_StreamStep_Yielded);
    assert(call.event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(call.event.object.kind == OvStoragePlugin_ChangeKind_Created);
    assert(call.event.object.address.len == strlen(signal_address));
    assert(memcmp(call.event.object.address.ptr,
                  signal_address,
                  strlen(signal_address)) == 0);
    assert(call.event.object.address.len != strlen(descendant_address));
    ovc_file_test_watch_event_clear(&call.event);
    ovc_file_test_watch_drop_once(stream);
    ovc_file_test_delete(handle, descendant_address);
    ovc_file_test_delete_directory(handle, child_address);
    ovc_file_test_delete(handle, signal_address);

    free(created_address);
    free(deleted_address);
    free(old_address);
    free(new_address);
    free(child_address);
    free(descendant_address);
    free(signal_address);
}

/* Completed once by the next settle that finds a scan in flight. */
static ovc_completion_latch *g_ovc_file_test_settle_observed;

/* Called with the hub locked: wait until no scan of the member's group is in
 * flight, and return that group. When g_ovc_file_test_settle_observed is set
 * and a scan is in flight, complete it before waiting, so a test can release
 * a blocked scan only after a tick has observed it. */
static ovc_file_watch_group *ovc_file_test_watch_settle_locked(
    ovc_file_watch_member *member,
    uint64_t deadline)
{
    ovc_file_watch_hub *hub = &member->layer->watch_hub;
    ovc_file_watch_group *group = member->group;
    if (group == NULL && member->error != NULL) {
        fprintf(stderr, "file watch member ended with error %d: %.*s\n",
                (int)member->error->code, (int)member->error->message_len,
                member->error->message_ptr);
    }
    assert(group != NULL);
    if (group->scan_in_flight && g_ovc_file_test_settle_observed != NULL) {
        assert(ovc_completion_latch_complete(
                   g_ovc_file_test_settle_observed) == 0);
        g_ovc_file_test_settle_observed = NULL;
    }
    while (group->scan_in_flight) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&hub->changed, &hub->mutex,
                                   UINT64_C(100000000));
    }
    assert(member->group == group);
    return group;
}

/* Called with the hub locked: settle, then wait until nothing the test did
 * earlier can still start a scan of the member's group: no wake pending or
 * scheduled, and (native mode) no kernel event the scheduler has not read
 * yet. inotify queues an event inside the syscall that caused it, so a
 * filesystem operation that returned before this call is covered. Returns
 * the group. */
static ovc_file_watch_group *ovc_file_test_watch_quiesce_locked(
    ovc_file_watch_member *member,
    uint64_t deadline)
{
    ovc_file_watch_hub *hub = &member->layer->watch_hub;
    ovc_file_watch_group *group;
    /* The settle step first, for its handshake with a held scan. */
    group = ovc_file_test_watch_settle_locked(member, deadline);
    assert(ovc_file_watch_group_quiesce_locked(hub, group, deadline));
    assert(member->group == group);
    return group;
}

static void ovc_file_test_watch_quiesce(ovc_file_watch_member *member)
{
    ovc_file_watch_hub *hub = &member->layer->watch_hub;
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    (void)ovc_file_test_watch_quiesce_locked(
        member, ovc_monotonic_ns() + UINT64_C(10000000000));
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
}

/* A long cadence plus explicit deadlines makes scan-count and baseline
 * assertions independent of machine speed. Production scheduler/pool paths
 * still perform every tick.
 *
 * A scan of the group may already be in flight on entry: the scheduler
 * starts one whenever the group falls due, and a scanner thread can still be
 * finishing a scan an earlier step started. The tick lets that scan settle
 * first (and, in native mode, lets any wake-up already queued run its scan),
 * then forces one scan that begins after entry, so the caller's writes are
 * always observed. */
static void ovc_file_test_watch_tick(ovc_file_watch_member *member)
{
    ovc_file_watch_hub *hub = &member->layer->watch_hub;
    ovc_file_watch_group *group;
    uint64_t serial;
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    group = ovc_file_test_watch_quiesce_locked(member, deadline);
    serial = group->scan_serial;
    group->next_due_ns = 0;
    ovc_file_watch_hub_wake(hub);
    while (group->scan_serial == serial || group->scan_in_flight) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&hub->changed, &hub->mutex,
                                   UINT64_C(100000000));
    }
    group->next_due_ns = UINT64_MAX;
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
}

static void ovc_file_test_watch_expect_created(
    OvStoragePlugin_BackendChangeStream *stream, const char *address)
{
    OvStoragePlugin_BackendChangeEvent event;
    OvStoragePlugin_Error error;
    memset(&event, 0, sizeof(event));
    memset(&error, 0, sizeof(error));
    assert(stream->next_fn(stream->state, &event, &error) ==
           OvStoragePlugin_StreamStep_Yielded);
    assert(event.tag == OvStoragePlugin_BackendChangeEventTag_Object);
    assert(event.object.kind == OvStoragePlugin_ChangeKind_Created);
    assert(event.object.address.len == strlen(address));
    assert(memcmp(event.object.address.ptr, address, strlen(address)) == 0);
    ovstorage_plugin_backend_change_event_free(&event);
}

static void ovc_file_test_watch_shared_baselines(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    static const uint8_t payload[] = "shared";
    OvStoragePlugin_BackendChangeStream *first;
    OvStoragePlugin_BackendChangeStream *late;
    OvStoragePlugin_BackendChangeStream *fast;
    ovc_file_watch_member *one;
    ovc_file_watch_member *two;
    ovc_file_watch_member *recursive;
    ovc_file_watch_hub *hub = &((ovc_file_layer *)handle->state)->watch_hub;
    OvStoragePlugin_WatchDirectoryOptions options;
    OvStoragePlugin_Error *error = NULL;
    OvStoragePlugin_Error *path_error = NULL;
    ovc_completion_latch release;
    char *root_path;
    size_t before;
    char *old_address = ovc_file_join_address(root_url, "hub-before.txt", false);
    char *new_address = ovc_file_join_address(root_url, "hub-new.txt", false);

    ovc_file_test_await_sole_layer_reference(handle);
    first = ovc_file_test_watch_open(handle, root_url, 30000, NULL);
    one = (ovc_file_watch_member *)first->state;
    ovc_file_test_write(handle, old_address, payload, sizeof(payload) - 1);
    /* A join wakes a native group, and the scan it triggers would hand the
     * new member the shared snapshot; hold the group's scans across the
     * join so the private baseline is observable. */
    root_path = ovc_file_url_to_path(root_url, &path_error);
    assert(root_path != NULL && path_error == NULL);
    while (strlen(root_path) > 1 &&
           ovc_path_is_separator(root_path[strlen(root_path) - 1])) {
        root_path[strlen(root_path) - 1] = '\0';
    }
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_block_scans(root_path, &release);
    late = ovc_file_test_watch_open(handle, root_url, 30000, NULL);
    two = (ovc_file_watch_member *)late->state;
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(one->group == two->group);
    assert(one->last != two->last);
    assert(hub->scheduler_started);
    assert(hub->scanner_count == ovc_file_watch_scan_thread_count());
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    assert(ovc_completion_latch_complete(&release) == 0);
    ovc_file_watch_test_block_scans(NULL, NULL);
    ovc_file_test_write(handle, new_address, payload, sizeof(payload) - 1);
    /* Native wake-ups from the writes above may still be scanning; the
     * shared-scan count below is about the tick alone. The quiesce also
     * outlasts the scan the latch released, so the latch is destroyed only
     * once no scanner can still be inside its wait. */
    ovc_file_test_watch_quiesce(one);
    assert(ovc_completion_latch_destroy(&release) == 0);
    free(root_path);
#if defined(__linux__)
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(one->group->source == (hub->native_fd >= 0
                                      ? OVC_FILE_WATCH_SOURCE_NATIVE
                                      : OVC_FILE_WATCH_SOURCE_POLLING));
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
#endif
    before = ovc_file_watch_scan_count();
    ovc_file_test_watch_tick(one);
    assert(ovc_file_watch_scan_count() == before + 1);
    ovc_file_test_watch_expect_created(first, old_address);
    ovc_file_test_watch_expect_created(first, new_address);
    ovc_file_test_watch_expect_created(late, new_address);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(two->pending.next == two->pending.len);
    assert(one->last == two->last && one->last == one->group->latest);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_watch_tick(one);
    assert(ovc_file_watch_scan_count() == before + 2);

    /* Cadence follows the fastest live member and rises again on removal. */
    fast = ovc_file_test_watch_open(handle, root_url, 0, NULL);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(one->group == ((ovc_file_watch_member *)fast->state)->group);
    assert(one->group->interval_ms == OVC_FILE_MIN_WATCH_POLL_MS);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_watch_drop_once(fast);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(one->group->interval_ms == 30000);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);

    memset(&options, 0, sizeof(options));
    options.struct_size = sizeof(options);
    options.recursive = true;
    options.poll_interval_ms = 30000;
    recursive = ovc_file_watch_member_create((ovc_file_layer *)handle->state,
                                             root_url, &options, NULL, NULL,
                                             &error);
    assert(recursive != NULL && error == NULL);
    ovc_file_watch_member_activate(recursive);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(recursive->group != one->group);
    assert(strcmp(recursive->group->path, one->group->path) == 0);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_watch_drop(recursive);
    ovc_file_test_watch_drop_once(first);
    ovc_file_test_watch_drop_once(late);
    ovc_file_test_await_sole_layer_reference(handle);
    ovc_file_test_delete(handle, old_address);
    ovc_file_test_delete(handle, new_address);
    free(old_address);
    free(new_address);
}

typedef struct ovc_file_test_push_sink {
    ovc_mutex mutex;
    ovc_cond changed;
    ovc_file_layer *layer;
    bool completed;
    bool in_event;
    size_t events;
    size_t terminals;
    uint32_t step;
    OvStoragePlugin_Error *error;
    ovstorage_cancel_token_t *cancel_in_complete;
    const char *remove_in_complete;
    ovc_completion_latch *error_delivery_release;
    ovc_completion_latch *event_entered;
    ovc_completion_latch *event_release;
} ovc_file_test_push_sink;

static void ovc_file_test_push_event(void *context,
                                     OvStoragePlugin_BackendChangeEvent event)
{
    ovc_file_test_push_sink *sink = (ovc_file_test_push_sink *)context;
    size_t index;
    bool scanner = false;
    assert(ovc_mutex_lock(&sink->mutex) == 0);
    assert(sink->completed && !sink->in_event && sink->terminals == 0);
    for (index = 0; index < sink->layer->watch_hub.scanner_count; ++index) {
        scanner = scanner || ovc_file_watch_thread_is_self(
            &sink->layer->watch_hub.scanners[index]);
    }
    assert(scanner);
    /* Scanner threads are started by this copy and run marked. */
    assert(ovstorage_is_runtime_thread());
    sink->in_event = true;
    assert(ovc_mutex_unlock(&sink->mutex) == 0);
    if (sink->event_entered != NULL) {
        assert(ovc_completion_latch_complete(sink->event_entered) == 0);
        assert(ovc_completion_latch_wait(sink->event_release) == 0);
    }
    ovstorage_plugin_backend_change_event_free(&event);
    assert(ovc_mutex_lock(&sink->mutex) == 0);
    ++sink->events;
    sink->in_event = false;
    assert(ovc_cond_broadcast(&sink->changed) == 0);
    assert(ovc_mutex_unlock(&sink->mutex) == 0);
}

static void ovc_file_test_push_terminal(void *context,
                                        uint32_t step,
                                        OvStoragePlugin_Error *error)
{
    ovc_file_test_push_sink *sink = (ovc_file_test_push_sink *)context;
    assert(ovc_mutex_lock(&sink->mutex) == 0);
    assert(sink->completed && !sink->in_event && sink->terminals == 0);
    ++sink->terminals;
    sink->step = step;
    sink->error = error;
    assert(ovc_cond_broadcast(&sink->changed) == 0);
    assert(ovc_mutex_unlock(&sink->mutex) == 0);
}

static void ovc_file_test_push_complete(OvStoragePlugin_FfiStatus status,
                                        void *result,
                                        OvStoragePlugin_Error *error,
                                        void *context)
{
    ovc_file_test_push_sink *sink = (ovc_file_test_push_sink *)context;
    assert(status == OvStoragePlugin_FFI_STATUS_OK && result == NULL && error == NULL);
    if (sink->cancel_in_complete != NULL && sink->error_delivery_release == NULL) {
        ovstorage_request_cancellation(sink->cancel_in_complete);
    }
    if (sink->remove_in_complete != NULL) {
        ovc_file_watch_hub *hub = &sink->layer->watch_hub;
        ovc_file_watch_group *group;
        ovc_file_watch_member *member = NULL;
        ovc_file_watch_state expected = sink->error_delivery_release == NULL
            ? OVC_FILE_WATCH_TERMINATED : OVC_FILE_WATCH_DELIVERING;
        uint64_t deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
        assert(ovc_mutex_lock(&hub->mutex) == 0);
        for (group = hub->groups; group != NULL; group = group->next) {
            for (member = group->members; member != NULL; member = member->next) {
                if (member->push && member->sink.context == sink) {
                    break;
                }
            }
            if (member != NULL) {
                break;
            }
        }
        assert(member != NULL && !member->ready);
        member->test_error_delivery_release = sink->error_delivery_release;
        assert(ovc_file_native_rmdir(sink->remove_in_complete) == 0);
        group->next_due_ns = 0;
        ovc_file_watch_hub_wake(hub);
        while (member->state != expected) {
            assert(ovc_monotonic_ns() < deadline);
            (void)ovc_cond_timedwait_ns(&member->changed, &hub->mutex,
                                       UINT64_C(100000000));
        }
        if (sink->error_delivery_release == NULL) {
            assert(member->error != NULL);
            assert(member->error->code == OvStoragePlugin_ErrorCode_NotFound);
        }
        assert(ovc_mutex_unlock(&hub->mutex) == 0);
        if (sink->error_delivery_release != NULL) {
            assert(sink->cancel_in_complete != NULL);
            ovstorage_request_cancellation(sink->cancel_in_complete);
        }
    }
    assert(ovc_mutex_lock(&sink->mutex) == 0);
    assert(!sink->completed && sink->events == 0 && sink->terminals == 0);
    sink->completed = true;
    assert(ovc_mutex_unlock(&sink->mutex) == 0);
}

static void ovc_file_test_push_init(ovc_file_test_push_sink *sink,
                                    OvStoragePlugin_LayerHandle *handle)
{
    memset(sink, 0, sizeof(*sink));
    sink->layer = (ovc_file_layer *)handle->state;
    assert(ovc_mutex_init(&sink->mutex) == 0);
    assert(ovc_cond_init(&sink->changed) == 0);
}

static void ovc_file_test_push_open(OvStoragePlugin_LayerHandle *handle,
                                    const char *url,
                                    ovstorage_cancel_token_t *token,
                                    ovc_file_test_push_sink *sink)
{
    OvStoragePlugin_WatchDirectoryRequest request;
    OvStoragePlugin_ChangeSink callbacks;
    OvStoragePlugin_CancelTokenFFI cancel = ovc_cancel_token_mint(token);
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.prefix = ovc_file_owned_string(url);
    request.options.struct_size = sizeof(request.options);
    request.options.poll_interval_ms = 30000;
    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.struct_size = sizeof(callbacks);
    callbacks.context = sink;
    callbacks.on_event = ovc_file_test_push_event;
    callbacks.on_terminal = ovc_file_test_push_terminal;
    handle->vtable->watch_directory_push(handle, &request, &cancel,
                                          &callbacks, ovc_file_test_push_complete,
                                          sink);
    cancel.drop(cancel.state);
}

static void ovc_file_test_push_wait(ovc_file_test_push_sink *sink,
                                    size_t events, size_t terminals)
{
    uint64_t deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
    assert(ovc_mutex_lock(&sink->mutex) == 0);
    while (sink->events < events || sink->terminals < terminals) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&sink->changed, &sink->mutex,
                                   UINT64_C(100000000));
    }
    assert(ovc_mutex_unlock(&sink->mutex) == 0);
}

static void ovc_file_test_push_clear(ovc_file_test_push_sink *sink)
{
    assert(sink->terminals == 1);
    ovc_file_error_destroy(sink->error);
    assert(ovc_cond_destroy(&sink->changed) == 0);
    assert(ovc_mutex_destroy(&sink->mutex) == 0);
}

static void ovc_file_test_watch_schedule_all(ovc_file_layer *layer)
{
    ovc_file_watch_group *group;
    ovc_file_watch_hub *hub = &layer->watch_hub;
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    for (group = hub->groups; group != NULL; group = group->next) {
        group->next_due_ns = 0;
    }
    ovc_file_watch_hub_wake(hub);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
}

/* Open a pull and a push watch on `url` and require each to be refused with
 * `code` and, when `needle` is not NULL, a message containing it. */
static void ovc_file_test_watch_open_error(
    OvStoragePlugin_LayerHandle *handle, const char *url,
    const OvStoragePlugin_CancelTokenFFI *cancel, OvStoragePlugin_ErrorCode code,
    const char *needle)
{
    size_t mode;
    for (mode = 0; mode < 2; ++mode) {
        OvStoragePlugin_WatchDirectoryRequest request;
        ovc_file_test_completion completion;
        ovc_file_test_push_sink sink;
        OvStoragePlugin_ChangeSink callbacks;
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.prefix = ovc_file_owned_string(url);
        request.options.struct_size = sizeof(request.options);
        ovc_file_test_completion_init(&completion);
        ovc_file_test_push_init(&sink, handle);
        memset(&callbacks, 0, sizeof(callbacks));
        callbacks.struct_size = sizeof(callbacks);
        callbacks.context = &sink;
        callbacks.on_event = ovc_file_test_push_event;
        callbacks.on_terminal = ovc_file_test_push_terminal;
        if (mode == 0) {
            handle->vtable->watch_directory(handle->state, &request, cancel,
                                            ovc_file_test_complete, &completion);
        } else {
            handle->vtable->watch_directory_push(handle, &request, cancel,
                                                 &callbacks, ovc_file_test_complete,
                                                 &completion);
        }
        ovc_file_test_completion_wait(&completion);
        assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
        assert(completion.result == NULL && completion.error != NULL);
        assert(completion.error->code == (uint32_t)code);
        assert(needle == NULL ||
               ovc_file_test_message_contains(completion.error, needle));
        ovc_file_error_destroy(completion.error);
        assert(sink.events == 0 && sink.terminals == 0);
        assert(ovc_cond_destroy(&sink.changed) == 0);
        assert(ovc_mutex_destroy(&sink.mutex) == 0);
    }
}

static void ovc_file_test_watch_pending_before_error(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    static const uint8_t payload[] = "queued";
    char *directory = ovc_file_join_address(root_url, "hub-pending", true);
    char *first = ovc_file_join_address(directory, "first.txt", false);
    char *second = ovc_file_join_address(directory, "second.txt", false);
    OvStoragePlugin_BackendChangeStream *stream;
    ovc_file_watch_member *member;
    ovc_file_watch_hub *hub = &((ovc_file_layer *)handle->state)->watch_hub;
    OvStoragePlugin_BackendChangeEvent event;
    OvStoragePlugin_Error error;
    OvStoragePlugin_Error *path_error = NULL;
    ovc_completion_latch release;
    char *path;
    uint64_t deadline;

    ovc_file_test_create_directory(handle, directory);
    stream = ovc_file_test_watch_open(handle, directory, 30000, NULL);
    member = (ovc_file_watch_member *)stream->state;
    ovc_file_test_write(handle, first, payload, sizeof(payload) - 1);
    ovc_file_test_watch_tick(member);
    ovc_file_test_write(handle, second, payload, sizeof(payload) - 1);
    ovc_file_test_watch_tick(member);
    /* The three deletes must be seen by one scan, so that the queued Created
     * events meet the NotFound terminal with nothing in between. A native
     * wake-up from the first delete would otherwise scan at once; hold any
     * scan of the directory until all three have happened. */
    path = ovc_file_url_to_path(directory, &path_error);
    assert(path != NULL && path_error == NULL);
    while (strlen(path) > 1 && ovc_path_is_separator(path[strlen(path) - 1])) {
        path[strlen(path) - 1] = '\0';
    }
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_watch_test_block_scans(path, &release);
    ovc_file_test_delete(handle, first);
    ovc_file_test_delete(handle, second);
    ovc_file_test_delete_directory(handle, directory);
    ovc_file_test_watch_schedule_all((ovc_file_layer *)handle->state);
    assert(ovc_completion_latch_complete(&release) == 0);
    deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    while (member->error == NULL) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&member->changed, &hub->mutex,
                                   UINT64_C(100000000));
    }
    assert(member->state == OVC_FILE_WATCH_TERMINATED);
    assert(member->pending.len - member->pending.next == 2);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_watch_test_block_scans(NULL, NULL);
    assert(ovc_completion_latch_destroy(&release) == 0);
    free(path);
    ovc_file_test_watch_expect_created(stream, first);
    ovc_file_test_watch_expect_created(stream, second);
    memset(&event, 0, sizeof(event));
    memset(&error, 0, sizeof(error));
    assert(stream->next_fn(stream->state, &event, &error) ==
           OvStoragePlugin_StreamStep_Failed);
    assert(error.code == OvStoragePlugin_ErrorCode_NotFound);
    ovc_pval_error_clear(&error);
    assert(stream->next_fn(stream->state, &event, &error) ==
           OvStoragePlugin_StreamStep_Ended);
    ovc_file_test_watch_drop_once(stream);
    ovc_file_test_await_sole_layer_reference(handle);
    free(first);
    free(second);
    free(directory);
}

typedef struct ovc_file_test_release_handshake {
    ovc_completion_latch observed;
    ovc_completion_latch release;
} ovc_file_test_release_handshake;

/* Releases the blocked scan only once a tick has observed it in flight. */
static void ovc_file_test_release_when_observed(void *argument)
{
    ovc_file_test_release_handshake *handshake =
        (ovc_file_test_release_handshake *)argument;
    assert(ovc_completion_latch_wait(&handshake->observed) == 0);
    assert(ovc_completion_latch_complete(&handshake->release) == 0);
}

/* A tick entered while a scan of the group is in flight waits for that scan,
 * then forces its own, and the caller's write is observed.  The scan stays
 * blocked until the tick reports that it saw it in flight, so the overlap
 * does not depend on timing; the serial and count checks require the tick's
 * own scan, not only the released one. */
static void ovc_file_test_watch_tick_during_scan(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    static const uint8_t payload[] = "in flight";
    ovc_file_watch_hub *hub = &((ovc_file_layer *)handle->state)->watch_hub;
    char *directory = ovc_file_join_address(root_url, "hub-in-flight", true);
    char *address = ovc_file_join_address(directory, "new.txt", false);
    OvStoragePlugin_BackendChangeStream *stream;
    ovc_file_watch_member *member;
    ovc_file_test_release_handshake handshake;
    ovc_thread releaser;
    OvStoragePlugin_Error *error = NULL;
    char *path;
    size_t count;
    uint64_t blocked_serial;
    uint64_t deadline;

    ovc_file_test_create_directory(handle, directory);
    stream = ovc_file_test_watch_open(handle, directory, 30000, NULL);
    member = (ovc_file_watch_member *)stream->state;
    /* The scans that arm a new group's native source must be over before
     * the count below, so the blocked scan is the one this test forces. */
    ovc_file_test_watch_quiesce(member);
    path = ovc_file_url_to_path(directory, &error);
    assert(path != NULL && error == NULL);
    while (strlen(path) > 1 && ovc_path_is_separator(path[strlen(path) - 1])) {
        path[strlen(path) - 1] = '\0';
    }
    assert(ovc_completion_latch_init(&handshake.observed) == 0);
    assert(ovc_completion_latch_init(&handshake.release) == 0);
    ovc_file_watch_test_block_scans(path, &handshake.release);
    count = ovc_file_watch_scan_count();
    deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    member->group->next_due_ns = 0;
    ovc_file_watch_hub_wake(hub);
    while (ovc_file_watch_scan_count() == count) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&hub->changed, &hub->mutex,
                                   UINT64_C(1000000));
    }
    assert(member->group->scan_in_flight);
    blocked_serial = member->group->scan_serial;
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_write(handle, address, payload, sizeof(payload) - 1);
#if defined(__linux__)
    /* With the native source armed, the write's notifications wake the
     * blocked group. Let the scheduler consume them all into the one pending
     * wake-up before the tick, so exactly one coalesced scan follows the
     * blocked one; events read in two batches would otherwise run two. */
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    if (member->group->source == OVC_FILE_WATCH_SOURCE_NATIVE) {
        for (;;) {
            struct pollfd pending;
            pending.fd = hub->native_fd;
            pending.events = POLLIN;
            pending.revents = 0;
            if (member->group->wake_pending && poll(&pending, 1, 0) == 0) {
                break;
            }
            assert(ovc_monotonic_ns() < deadline);
            (void)ovc_cond_timedwait_ns(&hub->changed, &hub->mutex,
                                       UINT64_C(1000000));
        }
    }
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
#endif
    g_ovc_file_test_settle_observed = &handshake.observed;
    assert(ovc_thread_create(&releaser, ovc_file_test_release_when_observed,
                             &handshake) == 0);
    ovc_file_test_watch_tick(member);
    assert(ovc_thread_join(&releaser) == 0);
    assert(g_ovc_file_test_settle_observed == NULL);
    ovc_file_watch_test_block_scans(NULL, NULL);
    assert(ovc_completion_latch_destroy(&handshake.release) == 0);
    assert(ovc_completion_latch_destroy(&handshake.observed) == 0);
    /* The blocked scan plus exactly one the tick forced, and the member took
     * part in the forced one. With the native source armed the write above
     * also woke the group during the blocked scan, and that coalesced
     * wake-up ran exactly one scan before the tick forced its own. */
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    {
        size_t woken =
            member->group->source == OVC_FILE_WATCH_SOURCE_NATIVE ? 1 : 0;
        assert(ovc_file_watch_scan_count() == count + 2 + woken);
        assert(member->group->scan_serial == blocked_serial + 1 + woken);
    }
    assert(member->scan_serial == member->group->scan_serial);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_watch_expect_created(stream, address);
    ovc_file_test_watch_drop_once(stream);
    ovc_file_test_await_sole_layer_reference(handle);
    ovc_file_test_delete(handle, address);
    ovc_file_test_delete_directory(handle, directory);
    free(path);
    free(address);
    free(directory);
}

static void ovc_file_test_watch_pull_backlog(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    static const uint8_t payload[] = "queued";
    char *directory = ovc_file_join_address(root_url, "hub-backlog", true);
    char *addresses[OVC_FILE_WATCH_PENDING_ENTRIES / 2];
    char *boundary = ovc_file_join_address(directory, "boundary", false);
    char *overflow = ovc_file_join_address(directory, "overflow", false);
    char *gap = ovc_file_join_address(directory, "gap", false);
    char *live = ovc_file_join_address(directory, "live", false);
    OvStoragePlugin_BackendChangeStream *stream;
    ovc_file_watch_member *member;
    ovc_file_watch_hub *hub = &((ovc_file_layer *)handle->state)->watch_hub;
    OvStoragePlugin_BackendChangeEvent event;
    OvStoragePlugin_Error error;
    int64_t since;
    size_t index;

    ovc_file_test_create_directory(handle, directory);
    stream = ovc_file_test_watch_open(handle, directory, 30000, NULL);
    member = (ovc_file_watch_member *)stream->state;
    for (index = 0; index < OVC_FILE_WATCH_PENDING_ENTRIES / 2; ++index) {
        char name[32];
        (void)snprintf(name, sizeof(name), "item-%04u", (unsigned int)index);
        addresses[index] = ovc_file_join_address(directory, name, false);
        ovc_file_test_write(handle, addresses[index], payload, sizeof(payload) - 1);
    }
    ovc_file_test_watch_tick(member);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(member->pending.len == OVC_FILE_WATCH_PENDING_ENTRIES / 2);
    since = member->pending.items[1].at_unix_ms;
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_watch_expect_created(stream, addresses[0]);
    for (index = 0; index < OVC_FILE_WATCH_PENDING_ENTRIES / 2; ++index) {
        ovc_file_test_delete(handle, addresses[index]);
        free(addresses[index]);
    }
    ovc_file_test_watch_tick(member);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    /* Consumed entries are compacted, so capacity bounds live storage even
     * when the consumer drains only part of each scan's changes. */
    assert(member->pending.next == 0);
    assert(member->pending.len == OVC_FILE_WATCH_PENDING_ENTRIES - 1);
    assert(member->pending.capacity <= OVC_FILE_WATCH_PENDING_ENTRIES);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_write(handle, boundary, payload, sizeof(payload) - 1);
    ovc_file_test_watch_tick(member);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(member->pending.len == OVC_FILE_WATCH_PENDING_ENTRIES);
    assert(!member->lapsed_pending);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_write(handle, overflow, payload, sizeof(payload) - 1);
    ovc_file_test_watch_tick(member);
    ovc_file_test_write(handle, gap, payload, sizeof(payload) - 1);
    ovc_file_test_watch_tick(member);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(member->lapsed_pending);
    assert(member->pending.len == 0 && member->pending.capacity == 0);
    assert(member->lapsed_since_unix_ms == since);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    memset(&event, 0, sizeof(event));
    memset(&error, 0, sizeof(error));
    assert(stream->next_fn(stream->state, &event, &error) ==
           OvStoragePlugin_StreamStep_Yielded);
    assert(event.tag == OvStoragePlugin_BackendChangeEventTag_Lapsed);
    assert(event.lapsed.since_unix_ms.present);
    assert(event.lapsed.since_unix_ms.value == since);
    ovstorage_plugin_backend_change_event_free(&event);
    ovc_file_test_write(handle, live, payload, sizeof(payload) - 1);
    ovc_file_test_watch_tick(member);
    ovc_file_test_watch_expect_created(stream, live);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(member->pending.next == member->pending.len);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_watch_drop_once(stream);
    ovc_file_test_await_sole_layer_reference(handle);
    ovc_file_test_delete(handle, boundary);
    ovc_file_test_delete(handle, overflow);
    ovc_file_test_delete(handle, gap);
    ovc_file_test_delete(handle, live);
    ovc_file_test_delete_directory(handle, directory);
    free(boundary);
    free(overflow);
    free(gap);
    free(live);
    free(directory);
}

static void ovc_file_test_watch_start_retry(const char *root_url)
{
    size_t failure;
    /* Fail each scanner creation and the scheduler creation, then retry a
     * watch on the same Layer and require real event delivery. */
    for (failure = 1; failure <= ovc_file_watch_scan_thread_count() + 1; ++failure) {
        static const uint8_t payload[] = "retry";
        OvStoragePlugin_CreateBackendRequest create = ovc_file_test_create_backend_request();
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *error = NULL;
        OvStoragePlugin_WatchDirectoryOptions options;
        OvStoragePlugin_BackendChangeStream *stream;
        ovc_file_watch_hub *hub;
        char *connection_id;
        char *address = ovc_file_join_address(root_url, "hub-retry.txt", false);
        assert(ovc_file_create_backend(NULL, &create, &handle, &error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(error == NULL);
        connection_id = ovc_file_test_connection_id(&handle, root_url);
        hub = &((ovc_file_layer *)handle.state)->watch_hub;
        memset(&options, 0, sizeof(options));
        options.struct_size = sizeof(options);
        options.poll_interval_ms = 30000;
        assert(ovc_mutex_lock(&hub->mutex) == 0);
        hub->test_fail_thread = failure;
        assert(ovc_mutex_unlock(&hub->mutex) == 0);
        assert(ovc_file_watch_member_create((ovc_file_layer *)handle.state,
                                             root_url, &options, NULL, NULL,
                                             &error) == NULL);
        assert(error != NULL);
        ovc_file_error_destroy(error);
        assert(ovc_mutex_lock(&hub->mutex) == 0);
        assert(!hub->starting && !hub->shutdown && !hub->scheduler_started);
        assert(hub->live_threads == 0 && hub->scanner_count == 0);
        assert(hub->scanners == NULL);
        hub->test_fail_thread = 0;
        assert(ovc_mutex_unlock(&hub->mutex) == 0);
        stream = ovc_file_test_watch_open(&handle, root_url, 30000, NULL);
        ovc_file_test_write(&handle, address, payload, sizeof(payload) - 1);
        ovc_file_test_watch_tick((ovc_file_watch_member *)stream->state);
        ovc_file_test_watch_expect_created(stream, address);
        ovc_file_test_watch_drop_once(stream);
        ovc_file_test_delete(&handle, address);
        ovc_file_test_await_sole_layer_reference(&handle);
        handle.vtable->drop(handle.state);
        free(connection_id);
        free(address);
    }
}

static void ovc_file_test_watch_missing_members(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    char *directory = ovc_file_join_address(root_url, "hub-removed", true);
    OvStoragePlugin_BackendChangeStream *pull[2];
    ovc_file_test_push_sink push[2];
    ovstorage_cancel_token_t *token[2];
    OvStoragePlugin_Error errors[2];
    OvStoragePlugin_BackendChangeEvent event;
    ovstorage_cancel_token_t *canceled;
    OvStoragePlugin_CancelTokenFFI cancel;
    static const uint8_t payload[] = "not a directory";
    char *file = ovc_file_join_address(root_url, "hub-not-directory.txt", false);
    size_t index;
    ovc_file_test_create_directory(handle, directory);
    for (index = 0; index < 2; ++index) {
        pull[index] = ovc_file_test_watch_open(handle, directory, 30000, NULL);
        token[index] = ovstorage_create_cancel_token();
        assert(token[index] != NULL);
        ovc_file_test_push_init(&push[index], handle);
        ovc_file_test_push_open(handle, directory, token[index], &push[index]);
    }
    ovc_file_test_delete_directory(handle, directory);
    ovc_file_test_watch_schedule_all((ovc_file_layer *)handle->state);
    memset(errors, 0, sizeof(errors));
    for (index = 0; index < 2; ++index) {
        memset(&event, 0, sizeof(event));
        assert(pull[index]->next_fn(pull[index]->state, &event, &errors[index]) ==
               OvStoragePlugin_StreamStep_Failed);
        assert(errors[index].code == OvStoragePlugin_ErrorCode_NotFound);
        ovc_file_test_push_wait(&push[index], 0, 1);
        assert(push[index].step == OvStoragePlugin_StreamStep_Failed);
        assert(push[index].error->code == OvStoragePlugin_ErrorCode_NotFound);
    }
    assert(errors[0].message_ptr != errors[1].message_ptr);
    assert(push[0].error != push[1].error);
    assert(push[0].error->message_ptr != push[1].error->message_ptr);
    for (index = 0; index < 2; ++index) {
        ovc_pval_error_clear(&errors[index]);
        assert(pull[index]->next_fn(pull[index]->state, &event, &errors[index]) ==
               OvStoragePlugin_StreamStep_Ended);
        ovc_file_test_watch_drop_once(pull[index]);
        ovstorage_request_cancellation(token[index]);
        ovstorage_destroy_cancel_token(token[index]);
        ovc_file_test_push_clear(&push[index]);
    }
    ovc_file_test_watch_open_error(handle, directory, NULL,
                                   OvStoragePlugin_ErrorCode_NotFound, NULL);
    ovc_file_test_write(handle, file, payload, sizeof(payload) - 1);
    ovc_file_test_watch_open_error(handle, file, NULL,
                                   OvStoragePlugin_ErrorCode_InvalidArgument,
                                   NULL);
    ovc_file_test_delete(handle, file);
    free(file);
    canceled = ovstorage_create_cancel_token();
    assert(canceled != NULL);
    ovstorage_request_cancellation(canceled);
    cancel = ovc_cancel_token_mint(canceled);
    ovc_file_test_watch_open_error(handle, root_url, &cancel,
                                   OvStoragePlugin_ErrorCode_Cancelled, NULL);
    cancel.drop(cancel.state);
    ovstorage_destroy_cancel_token(canceled);
    free(directory);
    ovc_file_test_await_sole_layer_reference(handle);
}

static void ovc_file_test_watch_scan_isolation(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    static const uint8_t payload[] = "isolation";
    ovc_file_layer *layer = (ovc_file_layer *)handle->state;
    ovc_file_watch_hub *hub = &layer->watch_hub;
    ovc_file_watch_group *group;
    char *directory = ovc_file_join_address(root_url, "hub-blocked", true);
    char *address = ovc_file_join_address(directory, "new.txt", false);
    char *other_address = ovc_file_join_address(root_url, "hub-other.txt", false);
    char *path;
    OvStoragePlugin_Error *error = NULL;
    ovstorage_cancel_token_t *tokens[2];
    ovc_file_test_push_sink sinks[2];
    OvStoragePlugin_BackendChangeStream *other;
    ovc_file_watch_member *late;
    OvStoragePlugin_BackendChangeStream *late_stream;
    ovc_completion_latch release;
    uint64_t deadline;
    size_t count;
    size_t index;

    /* One scanner cannot demonstrate cross-group progress while blocked. */
    if (ovc_file_watch_scan_thread_count() < 2) {
        return;
    }
    ovc_file_test_create_directory(handle, directory);
    for (index = 0; index < 2; ++index) {
        tokens[index] = ovstorage_create_cancel_token();
        assert(tokens[index] != NULL);
        ovc_file_test_push_init(&sinks[index], handle);
        ovc_file_test_push_open(handle, directory, tokens[index], &sinks[index]);
    }
    path = ovc_file_url_to_path(directory, &error);
    assert(path != NULL && error == NULL);
    while (strlen(path) > 1 && ovc_path_is_separator(path[strlen(path) - 1])) {
        path[strlen(path) - 1] = '\0';
    }
    assert(ovc_completion_latch_init(&release) == 0);
    deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    /* The scans the two opens started must be over before the hold, and the
     * hub stays locked from here to the forced scan, so the scan counted
     * below is the one this test forces. A scan still in flight would not
     * be held, and its finish would push the group's due time back past
     * the forced one, so no scan would start for the wait below. */
    group = ovc_file_watch_group_find_locked(hub, path, false);
    assert(group != NULL);
    assert(ovc_file_watch_group_quiesce_locked(hub, group, deadline));
    ovc_file_watch_test_block_scans(path, &release);
    count = ovc_file_watch_scan_count();
    for (group = hub->groups; group != NULL; group = group->next) {
        group->next_due_ns = 0;
    }
    ovc_file_watch_hub_wake(hub);
    while (ovc_file_watch_scan_count() == count) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&hub->changed, &hub->mutex,
                                   UINT64_C(1000000));
    }
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_write(handle, address, payload, sizeof(payload) - 1);
    /* A join during the blocked scan takes its own baseline and skips that
     * scan, even though the already joined sibling sees its Created event. */
    late_stream = ovc_file_test_watch_open(handle, directory, 30000, NULL);
    late = (ovc_file_watch_member *)late_stream->state;
    other = ovc_file_test_watch_open(handle, root_url, 30000, NULL);
    ovc_file_test_write(handle, other_address, payload, sizeof(payload) - 1);
    ovc_file_test_watch_tick((ovc_file_watch_member *)other->state);
    ovc_file_test_watch_expect_created(other, other_address);
    ovstorage_request_cancellation(tokens[0]);
    ovc_file_test_push_wait(&sinks[0], 0, 1);
    assert(sinks[0].step == OvStoragePlugin_StreamStep_Ended);
    assert(ovc_mutex_lock(&sinks[1].mutex) == 0);
    assert(sinks[1].terminals == 0 && sinks[1].events == 0);
    assert(ovc_mutex_unlock(&sinks[1].mutex) == 0);
    assert(ovc_completion_latch_complete(&release) == 0);
    ovc_file_test_push_wait(&sinks[1], 1, 0);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    while (late->group->scan_in_flight) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&hub->changed, &hub->mutex,
                                   UINT64_C(1000000));
    }
    assert(late->pending.len == 0);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_watch_test_block_scans(NULL, NULL);
    assert(ovc_completion_latch_destroy(&release) == 0);
    ovc_file_test_watch_tick(late);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    assert(late->pending.len == 0);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovstorage_request_cancellation(tokens[1]);
    ovc_file_test_push_wait(&sinks[1], 1, 1);
    ovc_file_test_watch_drop_once(other);
    ovc_file_test_watch_drop_once(late_stream);
    for (index = 0; index < 2; ++index) {
        ovc_file_test_push_clear(&sinks[index]);
        ovstorage_destroy_cancel_token(tokens[index]);
    }
    ovc_file_test_await_sole_layer_reference(handle);
    ovc_file_test_delete(handle, address);
    ovc_file_test_delete(handle, other_address);
    ovc_file_test_delete_directory(handle, directory);
    free(directory);
    free(address);
    free(other_address);
    free(path);
}

static void ovc_file_test_watch_push_lifetime(const char *root_url)
{
    static const uint8_t payload[] = "delivery";
    OvStoragePlugin_CreateBackendRequest create = ovc_file_test_create_backend_request();
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *error = NULL;
    ovstorage_cancel_token_t *token;
    ovc_file_test_push_sink sink;
    ovc_completion_latch entered;
    ovc_completion_latch release;
    char *connection_id;
    char *address = ovc_file_join_address(root_url, "hub-delivering.txt", false);
    char *path;
    long destroyed;
    assert(ovc_file_create_backend(NULL, &create, &handle, &error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(error == NULL);
    connection_id = ovc_file_test_connection_id(&handle, root_url);
    token = ovstorage_create_cancel_token();
    assert(token != NULL);
    ovc_file_test_push_init(&sink, &handle);
    sink.cancel_in_complete = token;
    ovc_file_test_push_open(&handle, root_url, token, &sink);
    ovc_file_test_push_wait(&sink, 0, 1);
    assert(sink.step == OvStoragePlugin_StreamStep_Ended);
    ovc_file_test_push_clear(&sink);
    ovstorage_destroy_cancel_token(token);
    ovc_file_test_await_sole_layer_reference(&handle);

    token = ovstorage_create_cancel_token();
    assert(token != NULL);
    assert(ovc_completion_latch_init(&entered) == 0);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_test_push_init(&sink, &handle);
    sink.event_entered = &entered;
    sink.event_release = &release;
    ovc_file_test_push_open(&handle, root_url, token, &sink);
    ovc_file_test_write(&handle, address, payload, sizeof(payload) - 1);
    ovc_file_test_watch_schedule_all((ovc_file_layer *)handle.state);
    assert(ovc_completion_latch_wait(&entered) == 0);
    ovstorage_request_cancellation(token);
    assert(ovc_mutex_lock(&sink.mutex) == 0);
    assert(sink.in_event && sink.terminals == 0);
    assert(ovc_mutex_unlock(&sink.mutex) == 0);
    destroyed = ovc_file_test_counter_load(&g_ovc_file_layer_test_destroy_count);
    handle.vtable->drop(handle.state);
    assert(ovc_file_test_counter_load(&g_ovc_file_layer_test_destroy_count) == destroyed);
    assert(ovc_completion_latch_complete(&release) == 0);
    ovc_file_test_push_wait(&sink, 1, 1);
    assert(sink.step == OvStoragePlugin_StreamStep_Ended);
    ovc_file_test_await_layer_destroy(destroyed + 1);
    ovc_file_test_push_clear(&sink);
    assert(ovc_completion_latch_destroy(&entered) == 0);
    assert(ovc_completion_latch_destroy(&release) == 0);
    ovstorage_destroy_cancel_token(token);
    path = ovc_file_url_to_path(address, &error);
    assert(path != NULL && error == NULL);
    assert(ovc_file_native_unlink(path) == 0);
    free(path);
    free(address);
    free(connection_id);
}

static void ovc_file_test_watch_error_before_ready(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    char *directory = ovc_file_join_address(root_url, "hub-opening", true);
    OvStoragePlugin_Error *error = NULL;
    ovstorage_cancel_token_t *token = ovstorage_create_cancel_token();
    ovc_file_test_push_sink sink;
    char *path;
    assert(token != NULL);
    ovc_file_test_create_directory(handle, directory);
    path = ovc_file_url_to_path(directory, &error);
    assert(path != NULL && error == NULL);
    ovc_file_test_push_init(&sink, handle);
    sink.remove_in_complete = path;
    ovc_file_test_push_open(handle, directory, token, &sink);
    ovc_file_test_push_wait(&sink, 0, 1);
    assert(sink.step == OvStoragePlugin_StreamStep_Failed);
    assert(sink.error->code == OvStoragePlugin_ErrorCode_NotFound);
    ovc_file_test_push_clear(&sink);
    ovstorage_destroy_cancel_token(token);
    ovc_file_test_await_sole_layer_reference(handle);
    free(path);
    free(directory);
}

static void ovc_file_test_watch_cancel_during_open_error(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    char *directory = ovc_file_join_address(root_url, "hub-opening-cancel", true);
    OvStoragePlugin_Error *error = NULL;
    ovstorage_cancel_token_t *token = ovstorage_create_cancel_token();
    ovc_file_test_push_sink sink;
    ovc_completion_latch release;
    char *path;
    assert(token != NULL);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_test_create_directory(handle, directory);
    path = ovc_file_url_to_path(directory, &error);
    assert(path != NULL && error == NULL);
    ovc_file_test_push_init(&sink, handle);
    sink.remove_in_complete = path;
    sink.cancel_in_complete = token;
    sink.error_delivery_release = &release;
    ovc_file_test_push_open(handle, directory, token, &sink);
    /* Activation leaves terminal delivery to the scanner holding the member. */
    assert(ovc_mutex_lock(&sink.mutex) == 0);
    assert(sink.completed && sink.events == 0 && sink.terminals == 0);
    assert(ovc_mutex_unlock(&sink.mutex) == 0);
    assert(ovc_completion_latch_complete(&release) == 0);
    ovc_file_test_push_wait(&sink, 0, 1);
    ovc_file_test_await_sole_layer_reference(handle);
    assert(sink.events == 0 && sink.terminals == 1);
    assert(sink.step == OvStoragePlugin_StreamStep_Ended && sink.error == NULL);
    ovc_file_test_push_clear(&sink);
    assert(ovc_completion_latch_destroy(&release) == 0);
    ovstorage_destroy_cancel_token(token);
    free(path);
    free(directory);
}

static void ovc_file_test_watch_join_during_error_delivery(
    OvStoragePlugin_LayerHandle *handle, const char *root_url)
{
    static const uint8_t payload[] = "late member";
    char *directory = ovc_file_join_address(root_url, "hub-error-join", true);
    char *address = ovc_file_join_address(directory, "created.txt", false);
    OvStoragePlugin_Error *error = NULL;
    ovstorage_cancel_token_t *first_token = ovstorage_create_cancel_token();
    ovstorage_cancel_token_t *late_token = ovstorage_create_cancel_token();
    ovc_file_watch_hub *hub = &((ovc_file_layer *)handle->state)->watch_hub;
    ovc_file_watch_group *group;
    ovc_file_watch_member *member;
    ovc_file_watch_member *late_member;
    ovc_file_test_push_sink first;
    ovc_file_test_push_sink late;
    ovc_completion_latch release;
    uint64_t deadline;
    char *path;

    assert(first_token != NULL && late_token != NULL);
    assert(ovc_completion_latch_init(&release) == 0);
    ovc_file_test_await_sole_layer_reference(handle);
    ovc_file_test_create_directory(handle, directory);
    path = ovc_file_url_to_path(directory, &error);
    assert(path != NULL && error == NULL);
    ovc_file_test_push_init(&first, handle);
    ovc_file_test_push_init(&late, handle);
    ovc_file_test_push_open(handle, directory, first_token, &first);

    /* Pause the failed scan after selecting its original member, then admit
     * another member with a baseline from the recreated directory. */
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    group = hub->groups;
    assert(group != NULL && group->next == NULL);
    member = group->members;
    assert(member != NULL && member->sink.context == &first);
    member->test_error_delivery_release = &release;
    assert(ovc_file_native_rmdir(path) == 0);
    group->next_due_ns = 0;
    ovc_file_watch_hub_wake(hub);
    deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
    while (member->state != OVC_FILE_WATCH_DELIVERING) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&member->changed, &hub->mutex,
                                   UINT64_C(100000000));
    }
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    ovc_file_test_create_directory(handle, directory);
    ovc_file_test_push_open(handle, directory, late_token, &late);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    late_member = group->members;
    assert(late_member != member && late_member->sink.context == &late);
    assert(late_member->scan_serial == group->scan_serial);
    ovc_file_watch_member_retain(late_member);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    assert(ovc_completion_latch_complete(&release) == 0);

    ovc_file_test_push_wait(&first, 0, 1);
    assert(first.step == OvStoragePlugin_StreamStep_Failed);
    assert(first.error != NULL && first.error->code == OvStoragePlugin_ErrorCode_NotFound);
    assert(ovc_mutex_lock(&hub->mutex) == 0);
    deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
    /* The join woke a native group, so a follow-up scan may be delivering
     * an empty diff to the late member right now; wait for the scan and
     * that delivery, then require the member untouched by the error. */
    while (group->scan_in_flight ||
           late_member->state == OVC_FILE_WATCH_DELIVERING) {
        assert(ovc_monotonic_ns() < deadline);
        (void)ovc_cond_timedwait_ns(&hub->changed, &hub->mutex,
                                   UINT64_C(100000000));
    }
    assert(late_member->state == OVC_FILE_WATCH_ACTIVE);
    assert(late_member->group == group && late_member->error == NULL);
    assert(ovc_mutex_unlock(&hub->mutex) == 0);
    assert(ovc_mutex_lock(&late.mutex) == 0);
    assert(late.completed && late.events == 0 && late.terminals == 0);
    assert(ovc_mutex_unlock(&late.mutex) == 0);

    ovc_file_test_write(handle, address, payload, sizeof(payload) - 1);
    ovc_file_test_watch_tick(late_member);
    ovc_file_test_push_wait(&late, 1, 0);
    ovstorage_request_cancellation(late_token);
    ovc_file_test_push_wait(&late, 1, 1);
    assert(late.events == 1 && late.step == OvStoragePlugin_StreamStep_Ended);
    assert(late.error == NULL);
    ovc_file_watch_member_release(late_member);
    ovc_file_test_await_sole_layer_reference(handle);
    ovc_file_test_push_clear(&first);
    ovc_file_test_push_clear(&late);
    assert(ovc_completion_latch_destroy(&release) == 0);
    ovstorage_destroy_cancel_token(first_token);
    ovstorage_destroy_cancel_token(late_token);
    ovc_file_test_delete(handle, address);
    ovc_file_test_delete_directory(handle, directory);
    free(path);
    free(address);
    free(directory);
}

/* Drive delete_directory and require it was refused with `expected`.  The
 * code is asserted, not merely the failure: a removal refused because the
 * directory holds something must not reach the caller as a retryable
 * condition, which would have it spin for the lifetime of whatever holds
 * the directory. */
static void ovc_file_test_delete_directory_refused(
    OvStoragePlugin_LayerHandle *handle,
    const char *address,
    OvStoragePlugin_ErrorCode expected)
{
    OvStoragePlugin_DeleteDirectoryRequest request;
    ovc_file_test_completion completion;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->delete_directory(handle->state,
                                     &request,
                                     NULL,
                                     ovc_file_test_complete,
                                     &completion);
    ovc_file_test_completion_wait(&completion);
    if (completion.status != OvStoragePlugin_FFI_STATUS_ERR ||
        completion.error == NULL || completion.error->code != (uint32_t)expected) {
        (void)fprintf(stderr,
                      "delete_directory of %s: status=%d code=%d "
                      "(expected refusal with code=%d)\n",
                      address,
                      (int)completion.status,
                      completion.error == NULL
                          ? -1
                          : (int)completion.error->code,
                      (int)expected);
        (void)fflush(stderr);
    }
    assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion.error != NULL);
    assert(completion.error->code == (uint32_t)expected);
    assert(completion.result == NULL);
    ovc_file_error_destroy(completion.error);
}

/* Final path component, past the last separator of either flavour. */
static const char *ovc_file_test_basename(const char *path)
{
    const char *slash;
    const char *backslash;
    const char *last;

    slash = strrchr(path, '/');
    backslash = strrchr(path, '\\');
    last = slash;
    if (backslash != NULL && (last == NULL || backslash > last)) {
        last = backslash;
    }
    return last == NULL ? path : last + 1;
}

/* Like ovc_file_test_delete_directory_refused, and the refusal's message
 * must also contain `needle`, so a refusal reached for the wrong reason
 * cannot pass on its code alone. */
static void ovc_file_test_delete_directory_refused_naming(
    OvStoragePlugin_LayerHandle *handle,
    const char *address,
    OvStoragePlugin_ErrorCode expected,
    const char *needle)
{
    OvStoragePlugin_DeleteDirectoryRequest request;
    ovc_file_test_completion completion;
    char *message;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->delete_directory(handle->state,
                                     &request,
                                     NULL,
                                     ovc_file_test_complete,
                                     &completion);
    ovc_file_test_completion_wait(&completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion.error != NULL);
    assert(completion.error->code == (uint32_t)expected);
    message = (char *)ovc_file_allocate(completion.error->message_len + 1);
    memcpy(message, completion.error->message_ptr,
           completion.error->message_len);
    message[completion.error->message_len] = '\0';
    if (strstr(message, needle) == NULL) {
        (void)fprintf(stderr,
                      "delete_directory of %s refused with `%s`, "
                      "expected a message naming `%s`\n",
                      address, message, needle);
        (void)fflush(stderr);
    }
    assert(strstr(message, needle) != NULL);
    free(message);
    ovc_file_error_destroy(completion.error);
}

/* Drive a write whose options carry `pairs` user-metadata entries (the map
 * is present even when `pairs` is zero) and, when `message` is non-NULL, a
 * version message.  `expected` is the refusal code, or one of these
 * sentinels: the write must succeed, or it must fail with any code except
 * Unsupported (an address whose own resolution error wins over the
 * user-metadata refusal). */
#define OVC_FILE_TEST_EXPECT_SUCCESS (-1)
#define OVC_FILE_TEST_ANY_ERROR_BUT_UNSUPPORTED (-2)

static void ovc_file_test_write_with_options(
    OvStoragePlugin_LayerHandle *handle,
    const char *address,
    size_t pairs,
    const char *message,
    int expected)
{
    static const uint8_t payload[] = "metadata option probe";
    OvStoragePlugin_WriteRequest request;
    ovc_file_test_completion completion;
    size_t index;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.body.tag = OvStoragePlugin_BodyTag_Bytes;
    request.body.bytes.ptr = (uint8_t *)
        ovc_file_abi_allocate(sizeof(payload) - 1);
    request.body.bytes.len = sizeof(payload) - 1;
    memcpy(request.body.bytes.ptr, payload, sizeof(payload) - 1);
    request.options.struct_size = sizeof(request.options);
    request.options.if_dest.tag = OvStoragePlugin_IfDestExistsTag_Overwrite;
    request.options.user_metadata.present = true;
    request.options.user_metadata.value.ptr =
        (OvStoragePlugin_KeyValuePair *)ovc_file_abi_callocate(
            pairs == 0 ? 1 : pairs,
            sizeof(*request.options.user_metadata.value.ptr));
    request.options.user_metadata.value.len = pairs;
    for (index = 0; index < pairs; ++index) {
        request.options.user_metadata.value.ptr[index].key =
            ovc_file_owned_string("purpose");
        request.options.user_metadata.value.ptr[index].value =
            ovc_file_owned_string("refused");
    }
    if (message != NULL) {
        request.options.message.present = true;
        request.options.message.value = ovc_file_owned_string(message);
    }
    ovc_file_test_completion_init(&completion);
    handle->vtable->write(handle->state,
                          &request,
                          NULL,
                          ovc_file_test_complete,
                          &completion);
    if (expected == OVC_FILE_TEST_EXPECT_SUCCESS) {
        OvStoragePlugin_WriteResult *result;

        ovc_file_test_expect_success("write with options", &completion);
        result = (OvStoragePlugin_WriteResult *)completion.result;
        assert(result != NULL);
        assert(result->info.size.present);
        assert(result->info.size.value == sizeof(payload) - 1);
        assert(result->info.user_metadata.present);
        assert(result->info.user_metadata.value.len == 0);
        ovc_file_object_info_clear(&result->info);
        ovc_abi_free(result);
        return;
    }
    ovc_file_test_completion_wait(&completion);
    if (completion.status != OvStoragePlugin_FFI_STATUS_ERR ||
        completion.error == NULL ||
        (expected == OVC_FILE_TEST_ANY_ERROR_BUT_UNSUPPORTED
             ? completion.error->code == OvStoragePlugin_ErrorCode_Unsupported
             : completion.error->code != (uint32_t)expected)) {
        (void)fprintf(stderr,
                      "write of %s: status=%d code=%d (expected code=%d)\n",
                      address,
                      (int)completion.status,
                      completion.error == NULL
                          ? -1
                          : (int)completion.error->code,
                      expected);
        (void)fflush(stderr);
    }
    assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion.error != NULL);
    if (expected == OVC_FILE_TEST_ANY_ERROR_BUT_UNSUPPORTED) {
        assert(completion.error->code != OvStoragePlugin_ErrorCode_Unsupported);
    } else {
        assert(completion.error->code == (uint32_t)expected);
    }
    assert(completion.result == NULL);
    ovc_file_error_destroy(completion.error);
}

/* The backend declares, in both descriptor spellings and in its
 * capabilities, that it stores no user metadata. */
static void ovc_file_test_no_user_metadata_declared(void)
{
    OvStoragePlugin_LayerKindDescriptor descriptor;
    OvStoragePlugin_Capabilities capabilities;

    ovc_file_descriptor_fill(&descriptor);
    assert(!descriptor.supports_user_metadata);
    ovc_file_descriptor_clear(&descriptor);
    assert(!g_ovc_file_builtin_descriptor.supports_user_metadata);

    capabilities = ovc_file_capabilities();
    assert(!capabilities.supports_native_metadata_patch);
    assert(!capabilities.watch_directory_kinds.metadata_changed);
    assert(capabilities.watch_directory_kinds.modified);
}

/* A write carrying a non-empty user-metadata map is refused with
 * Unsupported before the backend touches the filesystem: no object, no temp
 * sibling, no parent directory.  The refusal follows address resolution, so
 * an address outside the connection root reports its own error first, as
 * the Rust host does. */
static void ovc_file_test_write_user_metadata_refused(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url,
    const char *outside_address)
{
    char *directory_address;
    char *directory_path;
    char *address;
    char *path;
    OvStoragePlugin_Error *path_error;
    ovc_file_stat info;

    directory_address = ovc_file_join_address(root_url, "refused-meta", true);
    address = ovc_file_join_address(directory_address, "refused.txt", false);
    path_error = NULL;
    directory_path = ovc_file_url_to_path(directory_address, &path_error);
    assert(path_error == NULL);
    path = ovc_file_url_to_path(address, &path_error);
    assert(path_error == NULL);
    errno = 0;
    assert(ovc_file_native_stat_path(directory_path, &info) != 0);
    assert(errno == ENOENT);

    ovc_file_test_write_with_options(
        handle,
        address,
        1,
        NULL,
        (int)OvStoragePlugin_ErrorCode_Unsupported);

    errno = 0;
    assert(ovc_file_native_stat_path(path, &info) != 0);
    assert(errno == ENOENT);
    errno = 0;
    assert(ovc_file_native_stat_path(directory_path, &info) != 0);
    assert(errno == ENOENT);

    ovc_file_test_write_with_options(
        handle,
        outside_address,
        1,
        NULL,
        OVC_FILE_TEST_ANY_ERROR_BUT_UNSUPPORTED);
    free(path);
    free(directory_path);
    free(address);
    free(directory_address);
}

/* A present-but-empty map asks for nothing and is accepted; stat then
 * reports the same empty map. */
static void ovc_file_test_write_empty_user_metadata(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    char *address;
    OvStoragePlugin_StatRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_ObjectInfo *result;

    address = ovc_file_join_address(root_url, "empty-meta.txt", false);
    ovc_file_test_write_with_options(
        handle, address, 0, NULL, OVC_FILE_TEST_EXPECT_SUCCESS);

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    request.options.fields = OvStoragePlugin_InfoFields_USER_METADATA_BITS;
    ovc_file_test_completion_init(&completion);
    handle->vtable->stat(handle->state,
                         &request,
                         NULL,
                         ovc_file_test_complete,
                         &completion);
    ovc_file_test_expect_success("stat empty-metadata object", &completion);
    result = (OvStoragePlugin_ObjectInfo *)completion.result;
    assert(result != NULL);
    assert(result->user_metadata.present);
    assert(result->user_metadata.value.len == 0);
    ovc_file_object_info_clear(result);
    ovc_abi_free(result);

    ovc_file_test_delete(handle, address);
    free(address);
}

/* A write carrying only a version message succeeds: the message is dropped
 * because the backend has no annotation slot for it. */
static void ovc_file_test_write_message_only(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    char *address;

    address = ovc_file_join_address(root_url, "message-only.txt", false);
    ovc_file_test_write_with_options(handle,
                                     address,
                                     0,
                                     "annotation the backend drops",
                                     OVC_FILE_TEST_EXPECT_SUCCESS);
    ovc_file_test_delete(handle, address);
    free(address);
}

/* update_metadata answers Unsupported for any address this backend serves,
 * whether or not the object exists; an address outside the connection root
 * reports its own resolution error first, as the Rust host does. */
static void ovc_file_test_update_metadata_unsupported_at(
    OvStoragePlugin_LayerHandle *handle,
    const char *address,
    bool expect_unsupported)
{
    OvStoragePlugin_UpdateMetadataRequest request;
    ovc_file_test_completion completion;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    request.options.user_metadata_set.ptr =
        (OvStoragePlugin_KeyValuePair *)ovc_file_abi_callocate(
            1, sizeof(*request.options.user_metadata_set.ptr));
    request.options.user_metadata_set.len = 1;
    request.options.user_metadata_set.ptr[0].key =
        ovc_file_owned_string("purpose");
    request.options.user_metadata_set.ptr[0].value =
        ovc_file_owned_string("unsupported");
    request.options.user_metadata_remove.ptr =
        (OvStoragePlugin_Str *)ovc_file_abi_allocate(
            sizeof(*request.options.user_metadata_remove.ptr));
    request.options.user_metadata_remove.len = 0;
    ovc_file_test_completion_init(&completion);
    handle->vtable->update_metadata(handle->state,
                                    &request,
                                    NULL,
                                    ovc_file_test_complete,
                                    &completion);
    ovc_file_test_completion_wait(&completion);
    assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion.error != NULL);
    if (expect_unsupported) {
        assert(completion.error->code == OvStoragePlugin_ErrorCode_Unsupported);
    } else {
        assert(completion.error->code != OvStoragePlugin_ErrorCode_Unsupported);
    }
    assert(completion.result == NULL);
    ovc_file_error_destroy(completion.error);
}

static void ovc_file_test_update_metadata_unsupported(
    OvStoragePlugin_LayerHandle *handle,
    const char *present_address,
    const char *root_url,
    const char *outside_address)
{
    char *missing_address;

    missing_address = ovc_file_join_address(root_url, "ghost.bin", false);
    ovc_file_test_update_metadata_unsupported_at(handle, present_address, true);
    ovc_file_test_update_metadata_unsupported_at(handle, missing_address, true);
    ovc_file_test_update_metadata_unsupported_at(handle, outside_address, false);
    free(missing_address);
}

/* A `.ovstorage-meta` directory found on disk is ordinary content: list
 * reports it like any other child, and delete_directory of its parent is
 * DirectoryNotEmpty until it is removed. */
static void ovc_file_test_metadata_directory_is_ordinary(
    OvStoragePlugin_LayerHandle *handle,
    const char *root_url)
{
    char *directory_address;
    char *directory_path;
    char *metadata_directory;
    OvStoragePlugin_Error *path_error;
    OvStoragePlugin_ListEntryStream *stream;
    ovc_file_item_vector page;
    const OvStoragePlugin_Str *listed;
    static const char suffix[] = ".ovstorage-meta/";

    directory_address = ovc_file_join_address(root_url, "meta-holder", true);
    ovc_file_test_create_directory(handle, directory_address);
    path_error = NULL;
    directory_path = ovc_file_url_to_path(directory_address, &path_error);
    assert(path_error == NULL);
    metadata_directory = ovc_path_join(directory_path, ".ovstorage-meta");
    assert(metadata_directory != NULL);
    assert(ovc_file_native_mkdir(metadata_directory) == 0);

    memset(&page, 0, sizeof(page));
    stream = ovc_file_test_list_open(handle, directory_address, 0, NULL);
    ovc_file_test_drain_list(stream, &page);
    assert(page.len == 1);
    assert(page.items[0].kind == OvStoragePlugin_ObjectKindV1_Directory);
    listed = &page.items[0].address;
    assert(listed->len >= sizeof(suffix) - 1);
    assert(memcmp(listed->ptr + listed->len - (sizeof(suffix) - 1),
                  suffix,
                  sizeof(suffix) - 1) == 0);
    ovc_file_item_vector_clear(&page);

    ovc_file_test_delete_directory_refused(
        handle,
        directory_address,
        OvStoragePlugin_ErrorCode_DirectoryNotEmpty);

    assert(ovc_file_native_rmdir(metadata_directory) == 0);
    ovc_file_test_delete_directory(handle, directory_address);
    free(metadata_directory);
    free(directory_path);
    free(directory_address);
}

static void ovc_file_test_materialize(
    OvStoragePlugin_LayerHandle *handle,
    const char *address,
    const uint8_t *expected,
    size_t expected_length)
{
    OvStoragePlugin_ReadRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_LocalDelegate *result;
    char *path;
    ovc_file file;
    uint8_t *bytes;
    ovc_ssize_t count;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->materialize(handle->state,
                                &request,
                                NULL,
                                ovc_file_test_complete,
                                &completion);
    ovc_file_test_expect_success("materialize", &completion);
    result = (OvStoragePlugin_LocalDelegate *)completion.result;
    assert(result != NULL);
    path = ovc_file_string_from_slice(&result->path);
    assert(path != NULL);
    file = ovc_file_native_open_read(path);
    assert(file != OVC_INVALID_FILE);
    bytes = (uint8_t *)ovc_file_allocate(expected_length);
    count = ovc_pread(file, bytes, expected_length, 0);
    assert(count == (ovc_ssize_t)expected_length);
    assert(memcmp(bytes, expected, expected_length) == 0);
    assert(ovc_file_native_close(file) == 0);
    free(bytes);
    free(path);
    ovc_file_str_clear(&result->path);
    ovc_file_object_info_clear(&result->info);
    ovc_abi_free(result);
}

static void ovc_file_test_versions(OvStoragePlugin_LayerHandle *handle,
                                   const char *address)
{
    OvStoragePlugin_ListVersionsRequest list_request;
    OvStoragePlugin_ReadRequest latest_request;
    ovc_file_test_completion completion;
    OvStoragePlugin_ListEntryStream *stream;
    ovc_file_item_vector page;
    OvStoragePlugin_ObjectInfo *latest;

    memset(&list_request, 0, sizeof(list_request));
    list_request.struct_size = sizeof(list_request);
    list_request.address = ovc_file_owned_string(address);
    list_request.options.struct_size = sizeof(list_request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->list_versions(handle->state,
                                  &list_request,
                                  NULL,
                                  ovc_file_test_complete,
                                  &completion);
    ovc_file_test_expect_success("versions", &completion);
    stream = (OvStoragePlugin_ListEntryStream *)completion.result;
    assert(stream != NULL);
    memset(&page, 0, sizeof(page));
    ovc_file_test_drain_list(stream, &page);
    assert(page.len == 1);
    assert(!page.items[0].version.present);
    assert(!page.items[0].versioned_address.present);
    ovc_file_item_vector_clear(&page);

    memset(&latest_request, 0, sizeof(latest_request));
    latest_request.struct_size = sizeof(latest_request);
    latest_request.address = ovc_file_owned_string(address);
    latest_request.options.struct_size = sizeof(latest_request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->get_latest_version(handle->state,
                                       &latest_request,
                                       NULL,
                                       ovc_file_test_complete,
                                       &completion);
    ovc_file_test_expect_success("versions", &completion);
    latest = (OvStoragePlugin_ObjectInfo *)completion.result;
    assert(latest != NULL);
    assert(!latest->version.present);
    assert(!latest->versioned_address.present);
    ovc_file_object_info_clear(latest);
    ovc_abi_free(latest);
}

static OvStoragePlugin_AccessDecision *ovc_file_test_check_access_call(
    OvStoragePlugin_LayerHandle *handle,
    const char *address,
    OvStoragePlugin_AccessOps operations)
{
    OvStoragePlugin_CheckAccessRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_AccessDecision *decision;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.operations = operations;
    ovc_file_test_completion_init(&completion);
    handle->vtable->check_access(handle->state,
                                 &request,
                                 NULL,
                                 ovc_file_test_complete,
                                 &completion);
    ovc_file_test_expect_success("check_access_call", &completion);
    decision = (OvStoragePlugin_AccessDecision *)completion.result;
    assert(decision != NULL);
    return decision;
}

static void ovc_file_test_check_access(
    OvStoragePlugin_LayerHandle *handle,
    const char *address)
{
    OvStoragePlugin_AccessOps operations;
    OvStoragePlugin_AccessDecision *decision;

    memset(&operations, 0, sizeof(operations));
    operations.read = true;
    decision = ovc_file_test_check_access_call(handle, address, operations);
    assert(decision->allowed);
    assert(!decision->denied_ops.read);
    if (decision->reason.present) {
        ovc_file_str_clear(&decision->reason.value);
    }
    ovc_abi_free(decision);
}

static void ovc_file_test_stat_permissions(
    OvStoragePlugin_LayerHandle *handle,
    const char *address,
    uint32_t expected_bits)
{
    OvStoragePlugin_StatRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_ObjectInfo *result;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(&completion);
    handle->vtable->stat(handle->state,
                         &request,
                         NULL,
                         ovc_file_test_complete,
                         &completion);
    ovc_file_test_expect_success("stat_permissions", &completion);
    result = (OvStoragePlugin_ObjectInfo *)completion.result;
    assert(result != NULL);
    /* The file backend versions nothing, so no answer carries a pin. */
    assert(!result->versioned_address.present);
    assert(result->effective_permissions.present);
    assert(result->effective_permissions.value.bits == expected_bits);
    ovc_file_object_info_clear(result);
    ovc_abi_free(result);
}

#if !defined(_WIN32)
/* Reference access model (mod.rs check_access): the TARGET's readonly bit
 * denies write and update_metadata, delete is denied when target OR parent
 * is readonly, and effective_permissions reports READ for a readonly entry
 * and the full set otherwise. */
static void ovc_file_test_readonly_access(
    OvStoragePlugin_LayerHandle *handle,
    const char *address,
    const char *path)
{
    OvStoragePlugin_AccessOps operations;
    OvStoragePlugin_AccessDecision *decision;

    memset(&operations, 0, sizeof(operations));
    operations.read = true;
    operations.write = true;
    operations.delete_ = true;
    operations.update_metadata = true;

    assert(chmod(path, (mode_t)0444) == 0);
    decision = ovc_file_test_check_access_call(handle, address, operations);
    assert(!decision->allowed);
    assert(!decision->denied_ops.read);
    assert(decision->denied_ops.write);
    assert(decision->denied_ops.delete_);
    assert(decision->denied_ops.update_metadata);
    assert(decision->reason.present);
    ovc_file_str_clear(&decision->reason.value);
    ovc_abi_free(decision);
    ovc_file_test_stat_permissions(handle,
                                   address,
                                   OVC_FILE_PERMISSION_READ);

    {
        OvStoragePlugin_WriteRequest request;
        ovc_file_test_completion completion;
        OvStoragePlugin_WriteResult *result;
        struct stat preserved;

        /* Overwriting a read-only destination preserves its mode, so the
         * write result must advertise the preserved READ-only permissions
         * (the backend re-stats the published destination, as the reference
         * does), not the staging temp's writable mode. */
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.address = ovc_file_owned_string(address);
        request.body.tag = OvStoragePlugin_BodyTag_Bytes;
        request.body.bytes.ptr = (uint8_t *)ovc_file_abi_allocate(1);
        request.body.bytes.ptr[0] = 'r';
        request.body.bytes.len = 1;
        request.options.struct_size = sizeof(request.options);
        request.options.if_dest.tag =
            OvStoragePlugin_IfDestExistsTag_Overwrite;
        ovc_file_test_completion_init(&completion);
        handle->vtable->write(handle->state,
                              &request,
                              NULL,
                              ovc_file_test_complete,
                              &completion);
        ovc_file_test_expect_success("readonly_access", &completion);
        result = (OvStoragePlugin_WriteResult *)completion.result;
        assert(result != NULL);
        assert(!result->info.versioned_address.present);
        assert(result->info.effective_permissions.present);
        assert(result->info.effective_permissions.value.bits ==
               OVC_FILE_PERMISSION_READ);
        ovc_file_object_info_clear(&result->info);
        ovc_abi_free(result);
        assert(fstatat(AT_FDCWD, path, &preserved, 0) == 0);
        assert((preserved.st_mode & (mode_t)0777) == (mode_t)0444);
    }

    assert(chmod(path, (mode_t)0644) == 0);
    decision = ovc_file_test_check_access_call(handle, address, operations);
    assert(decision->allowed);
    assert(!decision->denied_ops.write);
    assert(!decision->denied_ops.delete_);
    assert(!decision->denied_ops.update_metadata);
    assert(!decision->reason.present);
    ovc_abi_free(decision);
    ovc_file_test_stat_permissions(handle,
                                   address,
                                   OVC_FILE_PERMISSION_ALL);
}
#endif

#if defined(_WIN32)
static FILE *ovc_file_test_fopen(const char *path, const char *mode)
{
    FILE *file = NULL;
    /* Non-inheritable ("N"); the suite opens "rb" and "wb". */
    if ((mode[0] == 'r' ? fopen_s(&file, path, "rbN")
                        : fopen_s(&file, path, "wbN")) != 0) {
        return NULL;
    }
    return file;
}
#endif

/* ------------------------------------------------------------------------- */
/* Unscoped Layer: the synthetic `file:///` root.  These mirror the Rust
 * host's `*file_scheme_root*` tests so the two hosts answer alike.  The
 * unscoped paths are platform-neutral; on POSIX the test turns them on with
 * `synthetic_scheme_root` and a fixed drive mask, and on Windows they run
 * with the platform default and the machine's real drives. */

/* Wait for a refused op and require its code and, when given, a message
 * fragment. */
static void ovc_file_test_expect_error(const char *what,
                                       ovc_file_test_completion *completion,
                                       OvStoragePlugin_ErrorCode expected,
                                       const char *needle)
{
    ovc_file_test_completion_wait(completion);
    if (completion->status != OvStoragePlugin_FFI_STATUS_ERR ||
        completion->error == NULL || completion->error->code != (uint32_t)expected ||
        (needle != NULL &&
         !ovc_file_test_message_contains(completion->error, needle))) {
        (void)fprintf(stderr,
                      "%s: status=%d code=%d message=%.*s "
                      "(expected refusal with code=%d containing '%s')\n",
                      what,
                      (int)completion->status,
                      completion->error == NULL
                          ? -1
                          : (int)completion->error->code,
                      completion->error == NULL
                          ? 0
                          : (int)completion->error->message_len,
                      completion->error == NULL
                          ? ""
                          : (const char *)completion->error->message_ptr,
                      (int)expected,
                      needle == NULL ? "" : needle);
        (void)fflush(stderr);
    }
    assert(completion->status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(completion->error != NULL);
    assert(completion->error->code == (uint32_t)expected);
    assert(needle == NULL ||
           ovc_file_test_message_contains(completion->error, needle));
    assert(completion->result == NULL);
    ovc_file_error_destroy(completion->error);
}

static void ovc_file_test_stat_call(OvStoragePlugin_LayerHandle *handle,
                                    const char *address,
                                    ovc_file_test_completion *completion)
{
    OvStoragePlugin_StatRequest request;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.address = ovc_file_owned_string(address);
    request.options.struct_size = sizeof(request.options);
    ovc_file_test_completion_init(completion);
    handle->vtable->stat(handle->state,
                         &request,
                         NULL,
                         ovc_file_test_complete,
                         completion);
}

static void ovc_file_test_root_info_call(OvStoragePlugin_LayerHandle *handle,
                                         const char *url,
                                         ovc_file_test_completion *completion)
{
    OvStoragePlugin_RootInfoForRequest request;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.url = ovc_file_owned_string(url);
    ovc_file_test_completion_init(completion);
    handle->vtable->root_info_for(handle->state,
                                  &request,
                                  NULL,
                                  ovc_file_test_complete,
                                  completion);
}

static void ovc_file_test_list_call(OvStoragePlugin_LayerHandle *handle,
                                    const char *prefix,
                                    bool recursive,
                                    ovc_file_test_completion *completion)
{
    OvStoragePlugin_ListRequest request;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    request.prefix = ovc_file_owned_string(prefix);
    request.options.struct_size = sizeof(request.options);
    request.options.recursive = recursive;
    ovc_file_test_completion_init(completion);
    handle->vtable->list_stream(handle->state,
                                &request,
                                NULL,
                                ovc_file_test_complete,
                                completion);
}

static OvStoragePlugin_ListAddressRootsResult *ovc_file_test_address_roots(
    OvStoragePlugin_LayerHandle *handle)
{
    OvStoragePlugin_ListAddressRootsRequest request;
    ovc_file_test_completion completion;
    OvStoragePlugin_ListAddressRootsResult *result;

    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    ovc_file_test_completion_init(&completion);
    handle->vtable->list_address_roots(handle->state,
                                       &request,
                                       NULL,
                                       ovc_file_test_complete,
                                       &completion);
    ovc_file_test_expect_success("list_address_roots", &completion);
    result = (OvStoragePlugin_ListAddressRootsResult *)completion.result;
    assert(result != NULL);
    assert(result->updates == NULL);
    return result;
}

static void ovc_file_test_address_roots_free(
    OvStoragePlugin_ListAddressRootsResult *result)
{
    size_t index;

    for (index = 0; index < result->snapshot.roots.len; ++index) {
        ovc_file_root_info_clear(&result->snapshot.roots.ptr[index]);
    }
    ovc_abi_free(result->snapshot.roots.ptr);
    ovc_abi_free(result);
}

/* The root an unscoped Layer publishes and answers root_info_for with. */
static void ovc_file_test_assert_scheme_root(const OvStoragePlugin_RootInfo *info)
{
    assert(ovc_file_slice_equals(&info->root, OVC_FILE_SCHEME_ROOT));
    assert(ovc_file_slice_equals(&info->layer_kind, OVC_FILE_KIND));
    assert(info->case_insensitive == OVC_FILE_CASE_INSENSITIVE_DEFAULT);
    /* The synthetic root's reads go to the file on disk, in place. */
    assert(info->flags == OvStoragePlugin_RootInfo_READS_IN_PLACE);
    assert(!info->connection_id.present);
    assert(!info->owning_target.present);
    assert(info->source.tag == OvStoragePlugin_RouteSourceTag_Static);
    assert(info->source.layer == OvStoragePlugin_ConfigLayer_Programmatic);
    assert(info->visible);
    /* The root advertises the backend's recursive listing, which its drive
     * descendants support; only the synthetic container refuses it. */
    assert(info->capabilities.supports_recursive_list);
}

static void ovc_file_test_expect_scheme_root_for(
    OvStoragePlugin_LayerHandle *handle,
    const char *url)
{
    ovc_file_test_completion completion;
    OvStoragePlugin_RootInfo *info;

    ovc_file_test_root_info_call(handle, url, &completion);
    ovc_file_test_expect_success("root_info_for (unscoped)", &completion);
    info = (OvStoragePlugin_RootInfo *)completion.result;
    assert(info != NULL);
    ovc_file_test_assert_scheme_root(info);
    ovc_file_root_info_clear(info);
    ovc_abi_free(info);
}

/* A synthetic directory: address and kind, and no native metadata. */
static void ovc_file_test_assert_synthetic_directory(
    const OvStoragePlugin_ObjectInfo *info,
    const char *address)
{
    assert(ovc_file_slice_equals(&info->address, address));
    assert(info->kind == OvStoragePlugin_ObjectKindV1_Directory);
    assert(!info->etag.present);
    assert(!info->size.present);
    assert(!info->mtime_unix_ms.present);
    assert(!info->version.present);
    assert(info->checksums.len == 0);
}

/* The drive-root addresses the synthetic root lists for `mask`. */
static size_t ovc_file_test_expected_drives(uint32_t mask,
                                            char addresses[26][16])
{
    size_t count;
    unsigned int index;

    count = 0;
    for (index = 0; index < 26U; ++index) {
        if ((mask & (UINT32_C(1) << index)) != 0) {
            (void)snprintf(addresses[count],
                           16,
                           "file:///%c:/",
                           (char)('A' + index));
            ++count;
        }
    }
    return count;
}

static void ovc_file_test_unscoped_scheme_root(const char *root_url)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *factory_error;
    OvStoragePlugin_ListAddressRootsResult *roots;
    OvStoragePlugin_ListEntryStream *stream;
    ovc_file_test_completion completion;
    ovc_file_item_vector listed;
    OvStoragePlugin_ObjectInfo *info;
    char expected[26][16];
    size_t expected_count;
    uint32_t mask;
    size_t index;
    char *child_address;
    char *child_path;
    OvStoragePlugin_Error *path_error;
    static const uint8_t payload[] = "unscoped";

    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    assert(ovc_file_create_backend(NULL, &create, &handle, &factory_error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
#if defined(_WIN32)
    assert(((ovc_file_layer *)handle.state)->synthetic_scheme_root);
#else
    assert(!((ovc_file_layer *)handle.state)->synthetic_scheme_root);
    ((ovc_file_layer *)handle.state)->synthetic_scheme_root = true;
    /* C:, D:, and Z:, out of order in no sense but bit order. */
    g_ovc_file_test_drive_mask =
        (UINT32_C(1) << 2) | (UINT32_C(1) << 3) | (UINT32_C(1) << 25);
#endif
    assert(ovc_file_logical_drive_mask(&mask) == 0);
    expected_count = ovc_file_test_expected_drives(mask, expected);
    assert(expected_count != 0);

    /* unscoped_file_scheme_root_lists_available_drive_roots: one published
     * root, the synthetic `file:///`. */
    roots = ovc_file_test_address_roots(&handle);
    assert(roots->snapshot.roots.len == 1);
    ovc_file_test_assert_scheme_root(&roots->snapshot.roots.ptr[0]);
    ovc_file_test_address_roots_free(roots);

    /* Listing it yields one uppercase `file:///X:/` directory per drive, in
     * drive-letter order. */
    memset(&listed, 0, sizeof(listed));
    stream = ovc_file_test_list_open(&handle, OVC_FILE_SCHEME_ROOT, 0, NULL);
    ovc_file_test_drain_list(stream, &listed);
    assert(listed.len == expected_count);
    for (index = 0; index < listed.len; ++index) {
        ovc_file_test_assert_synthetic_directory(&listed.items[index],
                                                 expected[index]);
    }
    ovc_file_item_vector_clear(&listed);

    /* Every spelling of the scheme root lists the same drives. */
    memset(&listed, 0, sizeof(listed));
    stream = ovc_file_test_list_open(&handle, "file:/", 0, NULL);
    ovc_file_test_drain_list(stream, &listed);
    assert(listed.len == expected_count);
    ovc_file_item_vector_clear(&listed);

    /* unscoped_file_scheme_root_streams_available_drive_roots_without_
     * pagination: a cancel after open ends the stream with Cancelled. */
    {
        ovstorage_cancel_token_t *token;
        OvStoragePlugin_CancelTokenFFI cancel;
        OvStoragePlugin_ObjectInfo item;
        OvStoragePlugin_Error error;

        token = ovstorage_create_cancel_token();
        assert(token != NULL);
        cancel = ovc_cancel_token_mint(token);
        stream = ovc_file_test_list_open(&handle,
                                         OVC_FILE_SCHEME_ROOT,
                                         0,
                                         &cancel);
        cancel.drop(cancel.state);
        ovstorage_request_cancellation(token);
        memset(&item, 0, sizeof(item));
        memset(&error, 0, sizeof(error));
        assert(stream->next_fn(stream->state, &item, &error) ==
               OvStoragePlugin_StreamStep_Failed);
        assert(error.code == OvStoragePlugin_ErrorCode_Cancelled);
        ovc_pval_error_clear(&error);
        assert(stream->next_fn(stream->state, &item, &error) ==
               OvStoragePlugin_StreamStep_Ended);
        stream->drop_fn(stream->state);
        ovc_abi_free(stream);
        ovstorage_destroy_cancel_token(token);
    }

    /* unscoped_file_scheme_root_rejects_recursive_lists. */
    ovc_file_test_list_call(&handle, OVC_FILE_SCHEME_ROOT, true, &completion);
    ovc_file_test_expect_error(
        "recursive list of the synthetic root",
        &completion,
        OvStoragePlugin_ErrorCode_Unsupported,
        "recursive listing is not supported for the synthetic file root");

    /* stat of the synthetic root answers a directory with no metadata, at
     * the canonical spelling whichever one the caller used. */
    ovc_file_test_stat_call(&handle, OVC_FILE_SCHEME_ROOT, &completion);
    ovc_file_test_expect_success("stat synthetic root", &completion);
    info = (OvStoragePlugin_ObjectInfo *)completion.result;
    ovc_file_test_assert_synthetic_directory(info, OVC_FILE_SCHEME_ROOT);
    ovc_file_object_info_clear(info);
    ovc_abi_free(info);
    {
        static const char *const spellings[] = {
            "FILE://localhost/", "file:", "file://", "file:///.",
        };

        for (index = 0; index < sizeof(spellings) / sizeof(spellings[0]);
             ++index) {
            ovc_file_test_stat_call(&handle, spellings[index], &completion);
            ovc_file_test_expect_success("stat synthetic root", &completion);
            info = (OvStoragePlugin_ObjectInfo *)completion.result;
            ovc_file_test_assert_synthetic_directory(info,
                                                     OVC_FILE_SCHEME_ROOT);
            ovc_file_object_info_clear(info);
            ovc_abi_free(info);
            ovc_file_test_expect_scheme_root_for(&handle, spellings[index]);
        }
    }

    /* The scheme root, a drive root, and any path below one all answer the
     * synthetic root. */
    ovc_file_test_expect_scheme_root_for(&handle, OVC_FILE_SCHEME_ROOT);
    ovc_file_test_expect_scheme_root_for(&handle, expected[0]);
    child_address = ovc_file_join_address(root_url, "unscoped.txt", false);
    ovc_file_test_expect_scheme_root_for(&handle, child_address);

    /* An address that names no valid path is refused before the synthetic
     * root claims it. */
    ovc_file_test_root_info_call(&handle, "file://server/share/", &completion);
    ovc_file_test_expect_error("root_info_for a UNC address",
                               &completion,
                               OvStoragePlugin_ErrorCode_InvalidArgument,
                               NULL);

    /* Data operations route unscoped. */
    ovc_file_test_write(&handle, child_address, payload, sizeof(payload) - 1);
    ovc_file_test_stat(&handle, child_address, sizeof(payload) - 1);
    ovc_file_test_read(&handle, child_address, payload, sizeof(payload) - 1);
#if defined(_WIN32)
    /* file_scheme_root_lowercase_drive_*: a lowercase drive spelling reaches
     * the same file, answers with the caller's spelling, and belongs to the
     * synthetic root. */
    {
        char *lowercase;
        char lowercase_drive[16];

        assert(strlen(child_address) > 10 && child_address[9] == ':');
        lowercase = ovc_file_string_duplicate(child_address);
        assert(lowercase[8] >= 'A' && lowercase[8] <= 'Z');
        lowercase[8] = (char)(lowercase[8] - 'A' + 'a');
        ovc_file_test_stat_call(&handle, lowercase, &completion);
        ovc_file_test_expect_success("stat lowercase drive", &completion);
        info = (OvStoragePlugin_ObjectInfo *)completion.result;
        assert(ovc_file_slice_equals(&info->address, lowercase));
        assert(info->size.present &&
               info->size.value == sizeof(payload) - 1);
        ovc_file_object_info_clear(info);
        ovc_abi_free(info);
        ovc_file_test_expect_scheme_root_for(&handle, lowercase);

        (void)snprintf(lowercase_drive,
                       sizeof(lowercase_drive),
                       "file:///%c:/",
                       lowercase[8]);
        ovc_file_test_expect_scheme_root_for(&handle, lowercase_drive);
        ovc_file_test_stat_call(&handle, lowercase_drive, &completion);
        ovc_file_test_expect_success("stat lowercase drive root", &completion);
        info = (OvStoragePlugin_ObjectInfo *)completion.result;
        assert(ovc_file_slice_equals(&info->address, lowercase_drive));
        assert(info->kind == OvStoragePlugin_ObjectKindV1_Directory);
        ovc_file_object_info_clear(info);
        ovc_abi_free(info);
        free(lowercase);
    }
#endif
    path_error = NULL;
    child_path = ovc_file_url_to_path(child_address, &path_error);
    assert(path_error == NULL);
    assert(ovc_file_native_unlink(child_path) == 0);
    free(child_path);
    free(child_address);

    /* file_scheme_root_is_refused_by_a_narrower_root: once the Layer has a
     * narrower connection, the synthetic root is gone. */
    {
        char *connection_id;

        connection_id = ovc_file_test_connection_id(&handle, root_url);
        roots = ovc_file_test_address_roots(&handle);
        assert(roots->snapshot.roots.len == 1);
        assert(ovc_file_slice_equals(&roots->snapshot.roots.ptr[0].root,
                                     root_url));
        assert(roots->snapshot.roots.ptr[0].connection_id.present);
        ovc_file_test_address_roots_free(roots);
        ovc_file_test_list_call(&handle, OVC_FILE_SCHEME_ROOT, false,
                                &completion);
#if defined(_WIN32)
        ovc_file_test_expect_error("list file:/// with a connection",
                                   &completion,
                                   OvStoragePlugin_ErrorCode_InvalidArgument,
                                   "URL is not a valid file path");
#else
        /* On POSIX `file:///` is the native `/`, outside the connection. */
        ovc_file_test_expect_error("list file:/// with a connection",
                                   &completion,
                                   OvStoragePlugin_ErrorCode_NoRoute,
                                   NULL);
#endif
        free(connection_id);
    }

    handle.vtable->drop(handle.state);
}

/* A POSIX Layer with no connections routes nothing: no published root, and
 * every address answers NoRoute. */
#if !defined(_WIN32)
static void ovc_file_test_posix_unconnected_routes_nothing(
    const char *root_url)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *factory_error;
    OvStoragePlugin_ListAddressRootsResult *roots;
    ovc_file_test_completion completion;

    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    assert(ovc_file_create_backend(NULL, &create, &handle, &factory_error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
    roots = ovc_file_test_address_roots(&handle);
    assert(roots->snapshot.roots.len == 0);
    ovc_file_test_address_roots_free(roots);
    ovc_file_test_stat_call(&handle, OVC_FILE_SCHEME_ROOT, &completion);
    ovc_file_test_expect_error("stat file:/// unconnected",
                               &completion,
                               OvStoragePlugin_ErrorCode_NoRoute,
                               NULL);
    ovc_file_test_list_call(&handle, root_url, false, &completion);
    ovc_file_test_expect_error("list unconnected",
                               &completion,
                               OvStoragePlugin_ErrorCode_NoRoute,
                               NULL);
    ovc_file_test_root_info_call(&handle, root_url, &completion);
    ovc_file_test_expect_error("root_info_for unconnected",
                               &completion,
                               OvStoragePlugin_ErrorCode_NoRoute,
                               NULL);
    handle.vtable->drop(handle.state);
}
#endif

/* The three spellings of the file scheme root, as a connection root and as
 * an address. */
static const char *const ovc_file_test_scheme_root_spellings[] = {
    "file:", "file:/", "file:///",
};
#define OVC_FILE_TEST_SCHEME_ROOT_SPELLINGS                                   \
    (sizeof(ovc_file_test_scheme_root_spellings) /                            \
     sizeof(ovc_file_test_scheme_root_spellings[0]))

typedef struct ovc_file_test_root_info_cached_probe {
    OvStoragePlugin_LayerHandle *handle;
    const char *child_address;
    ovc_completion_latch completed;
    bool ready[2];
    OvStoragePlugin_RootInfo *results[2];
    OvStoragePlugin_Error *errors[2];
} ovc_file_test_root_info_cached_probe;

static void ovc_file_test_root_info_cached_probe_run(void *argument)
{
    ovc_file_test_root_info_cached_probe *probe;
    const char *addresses[2];
    size_t index;

    probe = (ovc_file_test_root_info_cached_probe *)argument;
    addresses[0] = OVC_FILE_SCHEME_ROOT;
    addresses[1] = probe->child_address;
    for (index = 0; index < 2; ++index) {
        OvStoragePlugin_RootInfoForRequest request;

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.url.ptr = (char *)addresses[index];
        request.url.len = strlen(addresses[index]);
        probe->ready[index] = probe->handle->vtable->root_info_for_cached(
            probe->handle->state, &request,
            &probe->results[index], &probe->errors[index]);
    }
    assert(ovc_completion_latch_complete(&probe->completed) == 0);
}

static void ovc_file_test_root_info_cached_does_not_wait(const char *root_url)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *factory_error;
    ovc_file_layer *layer;
    char *child_address;
    char *connection_id;
    size_t pass;

    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    assert(ovc_file_create_backend(NULL, &create, &handle, &factory_error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
    layer = (ovc_file_layer *)handle.state;
    layer->synthetic_scheme_root = true;
    child_address = ovc_path_join(root_url, "sync-probe.usd");
    assert(child_address != NULL);
    connection_id = NULL;
    for (pass = 0; pass < 2; ++pass) {
        ovc_file_test_root_info_cached_probe probe;
        ovc_thread thread;
        uint64_t deadline;
        bool completed_while_locked;
        size_t index;

        if (pass != 0) {
            connection_id = ovc_file_test_connection_id(&handle,
                                                       OVC_FILE_SCHEME_ROOT);
        }
        memset(&probe, 0, sizeof(probe));
        memset(&thread, 0, sizeof(thread));
        probe.handle = &handle;
        probe.child_address = child_address;
        assert(ovc_completion_latch_init(&probe.completed) == 0);
        ovc_file_layer_lock(layer);
        assert(ovc_thread_create(&thread,
                                 ovc_file_test_root_info_cached_probe_run,
                                 &probe) == 0);
        deadline = ovc_monotonic_ns() + UINT64_C(10000000000);
        assert(ovc_mutex_lock(&probe.completed.mutex) == 0);
        while (!probe.completed.completed && ovc_monotonic_ns() < deadline) {
            (void)ovc_cond_timedwait_ns(&probe.completed.condition,
                                       &probe.completed.mutex,
                                       UINT64_C(10000000));
        }
        completed_while_locked = probe.completed.completed != 0;
        assert(ovc_mutex_unlock(&probe.completed.mutex) == 0);
        (void)ovc_file_layer_unlock(layer);
        assert(ovc_thread_join(&thread) == 0);
        assert(completed_while_locked);
        for (index = 0; index < 2; ++index) {
            assert(!probe.ready[index]);
            assert(probe.results[index] == NULL);
            assert(probe.errors[index] == NULL);
        }
        memset(probe.ready, 0, sizeof(probe.ready));
        ovc_file_test_root_info_cached_probe_run(&probe);
        for (index = 0; index < 2; ++index) {
            assert(probe.ready[index]);
            assert(probe.errors[index] == NULL);
            assert(probe.results[index] != NULL);
            assert(ovc_file_slice_equals(&probe.results[index]->root,
                                         OVC_FILE_SCHEME_ROOT));
            assert(probe.results[index]->connection_id.present == (pass != 0));
            ovc_file_root_info_clear(probe.results[index]);
            ovc_abi_free(probe.results[index]);
        }
        assert(ovc_completion_latch_destroy(&probe.completed) == 0);
    }
    free(connection_id);
    free(child_address);
    handle.vtable->drop(handle.state);
}

/* The synthetic root as a connection owns it: the scheme-root scope, carrying
 * that connection's id and the Layer instance name. */
static void ovc_file_test_expect_connection_scheme_root_for(
    OvStoragePlugin_LayerHandle *handle,
    const char *url,
    const char *connection_id)
{
    ovc_file_test_completion completion;
    OvStoragePlugin_RootInfo *info;

    ovc_file_test_root_info_call(handle, url, &completion);
    ovc_file_test_expect_success("root_info_for (file:/// connection)",
                                 &completion);
    info = (OvStoragePlugin_RootInfo *)completion.result;
    assert(info != NULL);
    assert(ovc_file_slice_equals(&info->root, OVC_FILE_SCHEME_ROOT));
    assert(ovc_file_slice_equals(&info->layer_kind, OVC_FILE_KIND));
    assert(info->connection_id.present);
    assert(ovc_file_slice_equals(&info->connection_id.value.id,
                                 connection_id));
    assert(info->owning_target.present);
    assert(ovc_file_slice_equals(&info->owning_target.value, "files"));
    assert(info->source.tag ==
           OvStoragePlugin_RouteSourceTag_ConnectionContributed);
    assert(info->capabilities.supports_recursive_list);
    ovc_file_root_info_clear(info);
    ovc_abi_free(info);
}

#if defined(_WIN32)
/* read, write, delete, create_directory and watch_directory at the scheme
 * root need a native path it does not name: each is refused with the Rust
 * host's code and message, in every spelling. */
static void ovc_file_test_scheme_root_refuses_native_operations(
    OvStoragePlugin_LayerHandle *handle)
{
    size_t index;

    for (index = 0; index < OVC_FILE_TEST_SCHEME_ROOT_SPELLINGS; ++index) {
        const char *address;
        ovc_file_test_completion completion;

        address = ovc_file_test_scheme_root_spellings[index];
        {
            OvStoragePlugin_ReadRequest request;

            memset(&request, 0, sizeof(request));
            request.struct_size = sizeof(request);
            request.address = ovc_file_owned_string(address);
            request.options.struct_size = sizeof(request.options);
            ovc_file_test_completion_init(&completion);
            handle->vtable->read(handle->state, &request, NULL,
                                 ovc_file_test_complete, &completion);
            ovc_file_test_expect_error("read the scheme root", &completion,
                                       OvStoragePlugin_ErrorCode_InvalidArgument,
                                       "URL is not a valid file path");
        }
        {
            OvStoragePlugin_WriteRequest request;

            memset(&request, 0, sizeof(request));
            request.struct_size = sizeof(request);
            request.address = ovc_file_owned_string(address);
            request.body.tag = OvStoragePlugin_BodyTag_Bytes;
            request.body.bytes.ptr = (uint8_t *)ovc_file_abi_allocate(1);
            request.body.bytes.ptr[0] = 'x';
            request.body.bytes.len = 1;
            request.options.struct_size = sizeof(request.options);
            request.options.if_dest.tag =
                OvStoragePlugin_IfDestExistsTag_Overwrite;
            ovc_file_test_completion_init(&completion);
            handle->vtable->write(handle->state, &request, NULL,
                                  ovc_file_test_complete, &completion);
            ovc_file_test_expect_error("write the scheme root", &completion,
                                       OvStoragePlugin_ErrorCode_InvalidArgument,
                                       "URL is not a valid file path");
        }
        {
            OvStoragePlugin_DeleteRequest request;

            memset(&request, 0, sizeof(request));
            request.struct_size = sizeof(request);
            request.address = ovc_file_owned_string(address);
            request.options.struct_size = sizeof(request.options);
            ovc_file_test_completion_init(&completion);
            handle->vtable->delete_(handle->state, &request, NULL,
                                    ovc_file_test_complete, &completion);
            ovc_file_test_expect_error("delete the scheme root", &completion,
                                       OvStoragePlugin_ErrorCode_InvalidArgument,
                                       "URL is not a valid file path");
        }
        {
            OvStoragePlugin_CreateDirectoryRequest request;

            memset(&request, 0, sizeof(request));
            request.struct_size = sizeof(request);
            request.address = ovc_file_owned_string(address);
            request.options.struct_size = sizeof(request.options);
            ovc_file_test_completion_init(&completion);
            handle->vtable->create_directory(handle->state, &request, NULL,
                                             ovc_file_test_complete,
                                             &completion);
            ovc_file_test_expect_error("create_directory the scheme root",
                                       &completion,
                                       OvStoragePlugin_ErrorCode_InvalidArgument,
                                       "URL is not a valid file path");
        }
        ovc_file_test_watch_open_error(handle, address, NULL,
                                       OvStoragePlugin_ErrorCode_InvalidArgument,
                                       "URL is not a valid file path");
    }
}
#endif

/* configured_file_scheme_root_serves_drive_listing_for_every_spelling: a
 * connection whose root is any spelling of `file:///` answers as the
 * connection-less Layer does at the scheme root -- the drive listing, the
 * synthetic directory, and the scheme-root scope, owned by the connection.
 * Paths under a drive resolve through it, a narrower connection keeps its own
 * scope, and on Windows operations that need a native path at the root
 * itself are refused.  On POSIX the test turns the synthetic root on with
 * `synthetic_scheme_root` and a fixed drive mask, as the unscoped test
 * does. */
static void ovc_file_test_configured_scheme_root(const char *root_url)
{
    size_t spelling;

    for (spelling = 0; spelling < OVC_FILE_TEST_SCHEME_ROOT_SPELLINGS;
         ++spelling) {
        OvStoragePlugin_CreateBackendRequest create;
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *factory_error;
        OvStoragePlugin_LayerConnectionRequest request;
        OvStoragePlugin_Connection *connection;
        OvStoragePlugin_ListAddressRootsResult *roots;
        OvStoragePlugin_ListEntryStream *stream;
        OvStoragePlugin_ObjectInfo *info;
        ovc_file_test_completion completion;
        ovc_file_item_vector listed;
        char expected[26][16];
        size_t expected_count;
        uint32_t mask;
        size_t index;
        char *connection_id;
        char *narrower_id;
        char *child_address;
        char *child_path;
        OvStoragePlugin_Error *path_error;
        static const uint8_t payload[] = "configured";

        create = ovc_file_test_create_backend_request();
        memset(&handle, 0, sizeof(handle));
        factory_error = NULL;
        assert(ovc_file_create_backend(NULL, &create, &handle,
                                       &factory_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(factory_error == NULL);
#if !defined(_WIN32)
        ((ovc_file_layer *)handle.state)->synthetic_scheme_root = true;
        g_ovc_file_test_drive_mask =
            (UINT32_C(1) << 2) | (UINT32_C(1) << 3) | (UINT32_C(1) << 25);
#endif
        assert(ovc_file_logical_drive_mask(&mask) == 0);
        expected_count = ovc_file_test_expected_drives(mask, expected);
        assert(expected_count != 0);

        /* Every spelling is accepted and published as `file:///`. */
        request = ovc_file_test_add_request(
            ovc_file_test_scheme_root_spellings[spelling]);
        ovc_file_test_completion_init(&completion);
        handle.vtable->add_connection(handle.state, &request, NULL,
                                      ovc_file_test_complete, &completion);
        ovc_file_test_expect_success("add_connection file:///", &completion);
        connection = (OvStoragePlugin_Connection *)completion.result;
        assert(connection != NULL);
        assert(connection->current_addresses.len == 1);
        assert(ovc_file_slice_equals(&connection->current_addresses.ptr[0],
                                     OVC_FILE_SCHEME_ROOT));
        connection_id = ovc_file_string_from_slice(&connection->id.id);
        assert(connection_id != NULL);
        ovc_file_connection_ffi_clear(connection);
        ovc_abi_free(connection);

        roots = ovc_file_test_address_roots(&handle);
        assert(roots->snapshot.roots.len == 1);
        assert(ovc_file_slice_equals(&roots->snapshot.roots.ptr[0].root,
                                     OVC_FILE_SCHEME_ROOT));
        assert(roots->snapshot.roots.ptr[0].connection_id.present);
        assert(ovc_file_slice_equals(
            &roots->snapshot.roots.ptr[0].connection_id.value.id,
            connection_id));
        ovc_file_test_address_roots_free(roots);

        /* Every spelling of the address lists the drives, stats as the
         * synthetic directory, and answers the connection's root. */
        for (index = 0; index < OVC_FILE_TEST_SCHEME_ROOT_SPELLINGS; ++index) {
            const char *address;
            size_t item;

            address = ovc_file_test_scheme_root_spellings[index];
            memset(&listed, 0, sizeof(listed));
            stream = ovc_file_test_list_open(&handle, address, 0, NULL);
            ovc_file_test_drain_list(stream, &listed);
            assert(listed.len == expected_count);
            for (item = 0; item < listed.len; ++item) {
                ovc_file_test_assert_synthetic_directory(&listed.items[item],
                                                         expected[item]);
            }
            ovc_file_item_vector_clear(&listed);

            ovc_file_test_stat_call(&handle, address, &completion);
            ovc_file_test_expect_success("stat file:/// connection root",
                                         &completion);
            info = (OvStoragePlugin_ObjectInfo *)completion.result;
            ovc_file_test_assert_synthetic_directory(info,
                                                     OVC_FILE_SCHEME_ROOT);
            ovc_file_object_info_clear(info);
            ovc_abi_free(info);

            ovc_file_test_expect_connection_scheme_root_for(&handle, address,
                                                            connection_id);

            ovc_file_test_list_call(&handle, address, true, &completion);
            ovc_file_test_expect_error(
                "recursive list of the synthetic root",
                &completion,
                OvStoragePlugin_ErrorCode_Unsupported,
                "recursive listing is not supported for the synthetic file "
                "root");
        }

        /* A drive root and a path below one resolve through the
         * connection. */
        ovc_file_test_expect_connection_scheme_root_for(&handle, expected[0],
                                                        connection_id);
        child_address = ovc_file_join_address(root_url, "configured.txt",
                                              false);
        ovc_file_test_expect_connection_scheme_root_for(&handle,
                                                        child_address,
                                                        connection_id);
        ovc_file_test_write(&handle, child_address, payload,
                            sizeof(payload) - 1);
        ovc_file_test_stat(&handle, child_address, sizeof(payload) - 1);
        ovc_file_test_read(&handle, child_address, payload,
                           sizeof(payload) - 1);

        /* configured_file_scheme_root_yields_to_a_narrower_root. */
        narrower_id = ovc_file_test_connection_id(&handle, root_url);
        ovc_file_test_root_info_call(&handle, child_address, &completion);
        ovc_file_test_expect_success("root_info_for under a narrower root",
                                     &completion);
        {
            OvStoragePlugin_RootInfo *root;

            root = (OvStoragePlugin_RootInfo *)completion.result;
            assert(ovc_file_slice_equals(&root->root, root_url));
            assert(root->connection_id.present);
            assert(ovc_file_slice_equals(&root->connection_id.value.id,
                                         narrower_id));
            ovc_file_root_info_clear(root);
            ovc_abi_free(root);
        }
        ovc_file_test_expect_connection_scheme_root_for(
            &handle, OVC_FILE_SCHEME_ROOT, connection_id);
        ovc_file_test_expect_connection_scheme_root_for(&handle, expected[0],
                                                        connection_id);
        free(narrower_id);

#if defined(_WIN32)
        ovc_file_test_scheme_root_refuses_native_operations(&handle);
#endif

        path_error = NULL;
        child_path = ovc_file_url_to_path(child_address, &path_error);
        assert(path_error == NULL);
        assert(ovc_file_native_unlink(child_path) == 0);
        free(child_path);
        free(child_address);
        free(connection_id);
        handle.vtable->drop(handle.state);
    }

#if defined(_WIN32)
    /* unscoped_file_scheme_root_refuses_native_operations. */
    {
        OvStoragePlugin_CreateBackendRequest create;
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *factory_error;

        create = ovc_file_test_create_backend_request();
        memset(&handle, 0, sizeof(handle));
        factory_error = NULL;
        assert(ovc_file_create_backend(NULL, &create, &handle,
                                       &factory_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(factory_error == NULL);
        ovc_file_test_scheme_root_refuses_native_operations(&handle);
        handle.vtable->drop(handle.state);
    }
#endif
}

#if !defined(_WIN32)
static void ovc_file_test_posix_root_info_canonical_error(const char *root_url)
{
    char *loop_url;
    char *address;
    char *loop_path;
    OvStoragePlugin_Error *path_error;
    size_t pass;

    loop_url = ovc_path_join(root_url, "root-info-loop");
    assert(loop_url != NULL);
    address = ovc_path_join(loop_url, "child.usd");
    assert(address != NULL);
    path_error = NULL;
    loop_path = ovc_file_url_to_path(loop_url, &path_error);
    assert(path_error == NULL && loop_path != NULL);
    assert(symlink("root-info-loop", loop_path) == 0);
    /* Pass 0 confines the native root, so its jail resolves the address and
     * reports the loop. Pass 1 leaves it unconfined and pass 2 serves the
     * route-only root: neither resolves anything, and both lookups answer. */
    for (pass = 0; pass < 3; ++pass) {
        OvStoragePlugin_CreateBackendRequest create;
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *factory_error;
        OvStoragePlugin_RootInfoForRequest request;
        OvStoragePlugin_RootInfo *info;
        OvStoragePlugin_Error *error;
        ovc_file_test_completion completion;
        char *connection_id;
        bool ready;

        create = ovc_file_test_create_backend_request();
        memset(&handle, 0, sizeof(handle));
        factory_error = NULL;
        assert(ovc_file_create_backend(NULL, &create, &handle, &factory_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(factory_error == NULL);
        ((ovc_file_layer *)handle.state)->synthetic_scheme_root = pass == 2;
        connection_id = pass == 0
            ? ovc_file_test_confined_connection_id(&handle,
                                                   OVC_FILE_SCHEME_ROOT)
            : ovc_file_test_connection_id(&handle, OVC_FILE_SCHEME_ROOT);
        ovc_file_test_root_info_call(&handle, address, &completion);
        if (pass == 0) {
            ovc_file_test_expect_error("root_info_for a native-root symlink loop",
                                       &completion,
                                       OvStoragePlugin_ErrorCode_InvalidArgument,
                                       "resolve file path");
        } else {
            ovc_file_test_expect_success("root_info_for an unjailed symlink loop",
                                         &completion);
            info = (OvStoragePlugin_RootInfo *)completion.result;
            assert(ovc_file_slice_equals(&info->root, OVC_FILE_SCHEME_ROOT));
            ovc_file_root_info_clear(info);
            ovc_abi_free(info);
        }
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.url.ptr = address;
        request.url.len = strlen(address);
        info = NULL;
        error = NULL;
        /* The jailed route declines without reporting an error. The async
         * path above performs canonical validation and reports the loop. */
        ready = handle.vtable->root_info_for_cached(handle.state, &request,
                                                  &info, &error);
        if (pass == 0) {
            assert(!ready && info == NULL && error == NULL);
        } else {
            assert(ready);
            assert(error == NULL);
            assert(info != NULL);
            assert(ovc_file_slice_equals(&info->root, OVC_FILE_SCHEME_ROOT));
            ovc_file_root_info_clear(info);
            ovc_abi_free(info);
        }
        free(connection_id);
        handle.vtable->drop(handle.state);
    }
    assert(unlink(loop_path) == 0);
    free(loop_path);
    free(address);
    free(loop_url);
}

/* The path of `name` under `root_url`, and its address in `out_url`. */
static char *ovc_file_test_child_path(const char *root_url,
                                      const char *name,
                                      char **out_url)
{
    OvStoragePlugin_Error *path_error = NULL;
    char *path;

    *out_url = ovc_path_join(root_url, name);
    assert(*out_url != NULL);
    path = ovc_file_url_to_path(*out_url, &path_error);
    assert(path_error == NULL && path != NULL);
    return path;
}

/*
 * Two roots whose spellings a case fold makes equal both match an address.
 * The `confine_to_root` one serves it, whichever was added first, as in the
 * Rust backend: the address is then spelled that root's way and its jail
 * holds. Served by the other root, the path would be spelled that root's way
 * and the jail would refuse a file that lies inside it.
 */
static void ovc_file_test_posix_equal_roots_prefer_the_confined(
    const char *root_url)
{
    char *urls[2];
    char *paths[2];
    char *file_path;
    char *address;
    FILE *file;
    size_t order;

    paths[0] = ovc_file_test_child_path(root_url, "Fold", &urls[0]);
    paths[1] = ovc_file_test_child_path(root_url, "fold", &urls[1]);
    assert(mkdir(paths[0], 0700) == 0);
    if (mkdir(paths[1], 0700) != 0) {
        /* The file system folds case itself: the two are one directory. */
        assert(errno == EEXIST);
        assert(rmdir(paths[0]) == 0);
        free(paths[0]);
        free(paths[1]);
        free(urls[0]);
        free(urls[1]);
        return;
    }
    file_path = ovc_path_join(paths[1], "scene.usd");
    address = ovc_path_join(urls[1], "scene.usd");
    assert(file_path != NULL && address != NULL);
    file = fopen(file_path, "wb");
    assert(file != NULL && fclose(file) == 0);

    for (order = 0; order < 2; ++order) {
        OvStoragePlugin_CreateBackendRequest create;
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *factory_error = NULL;
        OvStoragePlugin_RootInfo *info;
        ovc_file_test_completion completion;
        char *first_id;
        char *second_id;

        create = ovc_file_test_create_backend_request();
        memset(&handle, 0, sizeof(handle));
        assert(ovc_file_create_backend(NULL, &create, &handle, &factory_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(factory_error == NULL);
        first_id = ovc_file_test_folding_connection_id(
            &handle, urls[order == 0 ? 0 : 1], order != 0);
        second_id = ovc_file_test_folding_connection_id(
            &handle, urls[order == 0 ? 1 : 0], order == 0);
        ovc_file_test_root_info_call(&handle, address, &completion);
        ovc_file_test_expect_success(
            "root_info_for under two roots a case fold makes equal",
            &completion);
        info = (OvStoragePlugin_RootInfo *)completion.result;
        assert(info->root.len == strlen(urls[1]) + 1 &&
               memcmp(info->root.ptr, urls[1], strlen(urls[1])) == 0);
        ovc_file_root_info_clear(info);
        ovc_abi_free(completion.result);
        free(first_id);
        free(second_id);
        handle.vtable->drop(handle.state);
    }

    {
        /* One root URL published twice, unconfined first: the jail of the
         * second holds, and the root is the first connection's. */
        OvStoragePlugin_CreateBackendRequest create;
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *factory_error = NULL;
        OvStoragePlugin_RootInfo *info;
        ovc_file_test_completion completion;
        char *link_path = ovc_path_join(paths[1], "out");
        char *link_address = ovc_path_join(urls[1], "out/scene.usd");
        char *first_id;
        char *second_id;

        create = ovc_file_test_create_backend_request();
        memset(&handle, 0, sizeof(handle));
        assert(ovc_file_create_backend(NULL, &create, &handle, &factory_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(factory_error == NULL);
        first_id = ovc_file_test_connection_id_for(
            &handle, ovc_file_test_add_request(urls[1]));
        second_id = ovc_file_test_confined_connection_id(&handle, urls[1]);
        assert(strcmp(first_id, second_id) != 0);
        ovc_file_test_root_info_call(&handle, address, &completion);
        ovc_file_test_expect_success(
            "root_info_for under one root URL published twice", &completion);
        info = (OvStoragePlugin_RootInfo *)completion.result;
        assert(info->connection_id.present &&
               ovc_file_slice_equals(&info->connection_id.value.id, first_id));
        assert(info->source.tag ==
               OvStoragePlugin_RouteSourceTag_ConnectionContributed);
        assert(info->source.connection_id.present &&
               ovc_file_slice_equals(&info->source.connection_id.value.id,
                                     first_id));
        ovc_file_root_info_clear(info);
        ovc_abi_free(completion.result);
        assert(symlink(paths[0], link_path) == 0);
        ovc_file_test_root_info_call(&handle, link_address, &completion);
        ovc_file_test_expect_error(
            "root_info_for through a link out of a root published twice",
            &completion, OvStoragePlugin_ErrorCode_PermissionDenied,
            "resolves outside the configured root");
        assert(unlink(link_path) == 0);
        free(link_address);
        free(link_path);
        free(first_id);
        free(second_id);
        handle.vtable->drop(handle.state);
    }

    assert(unlink(file_path) == 0);
    free(file_path);
    free(address);
    for (order = 2; order-- > 0;) {
        assert(rmdir(paths[order]) == 0);
        free(paths[order]);
        free(urls[order]);
    }
}

/* What the replacement hooks of the test below act on. */
static const char *g_ovc_file_test_swap_from;
static const char *g_ovc_file_test_swap_aside;
static const char *g_ovc_file_test_swap_target;

/* Move the directory aside and leave a link to the target in its place. */
static void ovc_file_test_swap_for_link(const char *canonical)
{
    (void)canonical;
    assert(rename(g_ovc_file_test_swap_from, g_ovc_file_test_swap_aside) == 0);
    assert(symlink(g_ovc_file_test_swap_target,
                   g_ovc_file_test_swap_from) == 0);
}

/* Put a link to the target in the place of the directory's entry `name`. */
static void ovc_file_test_swap_entry_for_link(const char *name)
{
    char *entry = ovc_path_join(g_ovc_file_test_swap_from, name);

    assert(unlink(entry) == 0);
    assert(symlink(g_ovc_file_test_swap_target, entry) == 0);
    free(entry);
}

/* Move the directory aside and leave a directory in its place whose entry
 * `name` is a link to the target. */
static void ovc_file_test_swap_for_directory(const char *name)
{
    char *entry = ovc_path_join(g_ovc_file_test_swap_from, name);

    assert(rename(g_ovc_file_test_swap_from, g_ovc_file_test_swap_aside) == 0);
    assert(mkdir(g_ovc_file_test_swap_from, 0700) == 0);
    assert(symlink(g_ovc_file_test_swap_target, entry) == 0);
    free(entry);
}

/* A scan under a jail while the tree changes under it. A directory whose
 * name is replaced by a link out of the jail, after its path was resolved,
 * is not listed: the scan opens it by a lookup that follows no link. A link whose directory is replaced after it was opened is
 * described by what the jail holds its target to, not by what the opened
 * directory's link led to. A file that is replaced by a link out of the
 * jail once it was seen to be a file is described as the file it was. */
static void ovc_file_test_posix_watch_scan_survives_replacement(
    const char *root_url)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *error = NULL;
    ovc_file_watch_snapshot snapshot;
    ovc_file_layer *layer;
    char *jail_url;
    char *out_url;
    char *jail_path = ovc_file_test_child_path(root_url, "racejail",
                                               &jail_url);
    char *out_path = ovc_file_test_child_path(root_url, "raceout", &out_url);
    char *directory = ovc_path_join(jail_path, "d");
    char *aside = ovc_path_join(jail_path, "d.aside");
    char *kept = ovc_path_join(directory, "kept");
    char *link = ovc_path_join(directory, "l");
    char *safe = ovc_path_join(jail_path, "safe");
    char *secret = ovc_path_join(out_path, "secret");
    char *canonical_jail;
    char *canonical_directory;
    char *root_id;
    FILE *file;
    size_t index;
    size_t links = 0;
    int descriptor;

    assert(mkdir(jail_path, 0700) == 0 && mkdir(out_path, 0700) == 0);
    assert(mkdir(directory, 0700) == 0);
    file = fopen(kept, "wb");
    assert(file != NULL && fclose(file) == 0);
    file = fopen(safe, "wb");
    assert(file != NULL && fputs("i", file) >= 0 && fclose(file) == 0);
    file = fopen(secret, "wb");
    assert(file != NULL && fputs("secret", file) >= 0 && fclose(file) == 0);
    canonical_jail = realpath(jail_path, NULL);
    canonical_directory = realpath(directory, NULL);
    assert(canonical_jail != NULL && canonical_directory != NULL);

    /* The root that serves the addresses does not confine: the jail is the
     * one the scan is handed, as a watch keeps the jail it was opened
     * under. */
    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    assert(ovc_file_create_backend(NULL, &create, &handle, &error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(error == NULL);
    layer = (ovc_file_layer *)handle.state;
    root_id = ovc_file_test_connection_id_for(
        &handle, ovc_file_test_add_request(root_url));

    assert(ovc_file_watch_snapshot_scan(layer, directory, NULL,
                                        canonical_jail, false, NULL,
                                        &snapshot, NULL) == NULL);
    assert(snapshot.len == 1);
    ovc_file_watch_snapshot_clear(&snapshot);

    /* The directory's name becomes a link out of the jail once its path is
     * resolved. */
    g_ovc_file_test_swap_from = directory;
    g_ovc_file_test_swap_aside = aside;
    g_ovc_file_test_swap_target = out_path;
    g_ovc_file_watch_test_resolved = ovc_file_test_swap_for_link;
    error = ovc_file_watch_snapshot_scan(layer, directory, NULL,
                                         canonical_jail, false, NULL,
                                         &snapshot, NULL);
    assert(g_ovc_file_watch_test_resolved == NULL);
    assert(error != NULL &&
           error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
    ovc_file_error_destroy(error);
    error = NULL;
    /* The path as it was resolved now leads out; the lookup does not
     * follow it. */
    descriptor = open(canonical_directory, O_RDONLY | O_DIRECTORY);
    assert(descriptor >= 0 && close(descriptor) == 0);
    descriptor = -1;
    assert(ovc_file_jail_lookup(canonical_directory, NULL, &descriptor) !=
           0);
    assert(ovc_file_jail_lookup_replaced(errno) && descriptor < 0);
    assert(unlink(directory) == 0 && rename(aside, directory) == 0);

    /* The directory holds a link out of the jail and is replaced, once it
     * is open, by one whose link of that name stays inside. */
    assert(symlink(secret, link) == 0);
    g_ovc_file_test_swap_target = safe;
    g_ovc_file_watch_test_link = ovc_file_test_swap_for_directory;
    error = ovc_file_watch_snapshot_scan(layer, directory, NULL,
                                         canonical_jail, false, NULL,
                                         &snapshot, NULL);
    assert(g_ovc_file_watch_test_link == NULL);
    assert(error == NULL && snapshot.len == 2);
    for (index = 0; index < snapshot.len; ++index) {
        const char *address = snapshot.items[index].address;
        size_t length = strlen(address);

        if (length >= 2 && strcmp(address + length - 2, "/l") == 0) {
            ++links;
            assert(snapshot.items[index].info.size == 1);
        }
    }
    assert(links == 1);
    ovc_file_watch_snapshot_clear(&snapshot);
    assert(unlink(link) == 0 && rmdir(directory) == 0);
    assert(rename(aside, directory) == 0 && unlink(link) == 0);

    /* The directory's one file becomes a link out of the jail after the
     * scan saw that it is a file. */
    g_ovc_file_test_swap_target = secret;
    g_ovc_file_watch_test_entry = ovc_file_test_swap_entry_for_link;
    error = ovc_file_watch_snapshot_scan(layer, directory, NULL,
                                         canonical_jail, false, NULL,
                                         &snapshot, NULL);
    assert(g_ovc_file_watch_test_entry == NULL);
    assert(error == NULL && snapshot.len == 1);
    assert(snapshot.items[0].info.is_regular &&
           snapshot.items[0].info.size == 0);
    ovc_file_watch_snapshot_clear(&snapshot);
    /* The link is what the next scan finds, and refuses. */
    error = ovc_file_watch_snapshot_scan(layer, directory, NULL,
                                         canonical_jail, false, NULL,
                                         &snapshot, NULL);
    assert(error != NULL &&
           error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
    ovc_file_error_destroy(error);
    error = NULL;

    free(root_id);
    handle.vtable->drop(handle.state);
    assert(unlink(kept) == 0 && rmdir(directory) == 0);
    assert(unlink(safe) == 0 && unlink(secret) == 0);
    assert(rmdir(out_path) == 0 && rmdir(jail_path) == 0);
    free(canonical_directory);
    free(canonical_jail);
    free(secret);
    free(safe);
    free(link);
    free(kept);
    free(aside);
    free(directory);
    free(out_url);
    free(jail_url);
    free(out_path);
    free(jail_path);
}

/* A scan under a jail whose own directory lies two names below one that
 * others can rename in: a root nested in a wider root, or below the watched
 * directory. A name above the jail is replaced by a link, after the scanned
 * path was resolved, that leads to a tree outside holding a directory of
 * the jail's name. The lookup follows no link at any name of the resolved
 * path, the jail's own included, so that directory is not listed. */
static void ovc_file_test_posix_watch_scan_follows_no_link_above_its_jail(
    const char *root_url)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *error = NULL;
    ovc_file_watch_snapshot snapshot;
    ovc_file_layer *layer;
    char *outer_url;
    char *out_url;
    char *outer = ovc_file_test_child_path(root_url, "nestouter", &outer_url);
    char *out_path = ovc_file_test_child_path(root_url, "nestout", &out_url);
    char *sub = ovc_path_join(outer, "sub");
    char *aside = ovc_path_join(outer, "sub.aside");
    char *inner = ovc_path_join(sub, "inner");
    char *directory = ovc_path_join(inner, "d");
    char *kept = ovc_path_join(directory, "kept");
    char *out_inner = ovc_path_join(out_path, "inner");
    char *out_directory = ovc_path_join(out_inner, "d");
    char *secret = ovc_path_join(out_directory, "secret");
    char *canonical_jail;
    char *root_id;
    FILE *file;

    assert(mkdir(outer, 0700) == 0 && mkdir(sub, 0700) == 0);
    assert(mkdir(inner, 0700) == 0 && mkdir(directory, 0700) == 0);
    assert(mkdir(out_path, 0700) == 0 && mkdir(out_inner, 0700) == 0);
    assert(mkdir(out_directory, 0700) == 0);
    file = fopen(kept, "wb");
    assert(file != NULL && fclose(file) == 0);
    file = fopen(secret, "wb");
    assert(file != NULL && fputs("secret", file) >= 0 && fclose(file) == 0);
    canonical_jail = realpath(inner, NULL);
    assert(canonical_jail != NULL);

    /* The root that serves the addresses does not confine: the jail is the
     * one the scan is handed. */
    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    assert(ovc_file_create_backend(NULL, &create, &handle, &error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(error == NULL);
    layer = (ovc_file_layer *)handle.state;
    root_id = ovc_file_test_connection_id_for(
        &handle, ovc_file_test_add_request(root_url));

    assert(ovc_file_watch_snapshot_scan(layer, directory, NULL,
                                        canonical_jail, false, NULL,
                                        &snapshot, NULL) == NULL);
    assert(snapshot.len == 1 && snapshot.items[0].info.size == 0);
    ovc_file_watch_snapshot_clear(&snapshot);

    g_ovc_file_test_swap_from = sub;
    g_ovc_file_test_swap_aside = aside;
    g_ovc_file_test_swap_target = out_path;
    g_ovc_file_watch_test_resolved = ovc_file_test_swap_for_link;
    error = ovc_file_watch_snapshot_scan(layer, directory, NULL,
                                         canonical_jail, false, NULL,
                                         &snapshot, NULL);
    assert(g_ovc_file_watch_test_resolved == NULL);
    assert(error != NULL &&
           error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
    ovc_file_error_destroy(error);
    error = NULL;
    assert(unlink(sub) == 0 && rename(aside, sub) == 0);

    free(root_id);
    handle.vtable->drop(handle.state);
    assert(unlink(kept) == 0 && rmdir(directory) == 0);
    assert(rmdir(inner) == 0 && rmdir(sub) == 0 && rmdir(outer) == 0);
    assert(unlink(secret) == 0 && rmdir(out_directory) == 0);
    assert(rmdir(out_inner) == 0 && rmdir(out_path) == 0);
    free(canonical_jail);
    free(secret);
    free(out_directory);
    free(out_inner);
    free(kept);
    free(directory);
    free(inner);
    free(aside);
    free(sub);
    free(out_url);
    free(outer_url);
    free(out_path);
    free(outer);
}

/* A recursive watch whose address spells its directory otherwise than the
 * root that serves it: a root that folds case and does not confine. A
 * `confine_to_root` root below, which matches only the spelling the watch
 * wrote, refuses a stat of an entry under that spelling, and the watch
 * reports its events under that spelling too. So the descent looks for the
 * jails of both spellings, and watches that wrote the directory differently
 * do not share a scan. */
static void ovc_file_test_posix_watch_descent_holds_to_the_written_spelling(
    const char *root_url)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *error = NULL;
    ovc_file_watch_snapshot snapshot;
    ovc_file_watch_group group;
    ovc_file_watch_member member;
    ovc_file_layer *layer;
    char *parent_url;
    char *written_url;
    char *out_url;
    char *parent_path = ovc_file_test_child_path(root_url, "wparent",
                                                 &parent_url);
    char *written_path = ovc_file_test_child_path(root_url, "WPARENT",
                                                  &written_url);
    char *out_path = ovc_file_test_child_path(root_url, "wout", &out_url);
    char *private_path = ovc_path_join(parent_path, "private");
    char *private_url = ovc_path_join(written_url, "private");
    char *link = ovc_path_join(private_path, "link");
    char *secret = ovc_path_join(out_path, "secret");
    char *written_link = ovc_path_join(written_url, "private/link");
    char *served_link = ovc_path_join(parent_url, "private/link");
    char *resolved;
    char *jail;
    char *parent_id;
    char *private_id;
    FILE *file;

    assert(mkdir(parent_path, 0700) == 0 && mkdir(private_path, 0700) == 0);
    assert(mkdir(out_path, 0700) == 0);
    /* On a file system that folds case the two spellings name one entry
     * already; elsewhere a link stands in for the second spelling. The case
     * is built on the link. */
    if (symlink(parent_path, written_path) != 0) {
        assert(errno == EEXIST);
        assert(rmdir(out_path) == 0 && rmdir(private_path) == 0);
        assert(rmdir(parent_path) == 0);
        goto done;
    }
    file = fopen(secret, "wb");
    assert(file != NULL && fclose(file) == 0);
    assert(symlink(secret, link) == 0);

    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    assert(ovc_file_create_backend(NULL, &create, &handle, &error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(error == NULL);
    layer = (ovc_file_layer *)handle.state;
    parent_id = ovc_file_test_folding_connection_id(&handle, parent_url,
                                                    false);
    private_id = ovc_file_test_confined_connection_id(&handle, private_url);

    /* The watch's address is served by the folding root, under that root's
     * spelling and no jail. */
    jail = NULL;
    resolved = ovc_file_resolve_path_impl(layer, written_url, NULL, &error,
                                          NULL, &jail);
    assert(resolved != NULL && error == NULL && jail == NULL);
    assert(strcmp(resolved, parent_path) == 0);
    free(resolved);
    /* The link is refused under the spelling the watch wrote and followed
     * under the folding root's own. */
    resolved = ovc_file_resolve_path(layer, written_link, NULL, &error);
    assert(resolved == NULL && error != NULL &&
           error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
    ovc_file_error_destroy(error);
    error = NULL;
    resolved = ovc_file_resolve_path(layer, served_link, NULL, &error);
    assert(resolved != NULL && error == NULL);
    free(resolved);

    error = ovc_file_watch_snapshot_scan(layer, parent_path, written_path,
                                         NULL, true, NULL, &snapshot, NULL);
    assert(error != NULL &&
           error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
    ovc_file_error_destroy(error);
    error = NULL;
    assert(ovc_file_watch_snapshot_scan(layer, parent_path, NULL, NULL, true,
                                        NULL, &snapshot, NULL) == NULL);
    ovc_file_watch_snapshot_clear(&snapshot);
    assert(unlink(link) == 0);
    assert(ovc_file_watch_snapshot_scan(layer, parent_path, written_path,
                                        NULL, true, NULL, &snapshot,
                                        NULL) == NULL);
    assert(snapshot.len != 0);
    ovc_file_watch_snapshot_clear(&snapshot);
    /* An entry whose written spelling cannot be built fails the scan: it
     * does not go on under the other spelling alone, and nothing of the
     * scan so far is kept. */
    g_ovc_file_watch_test_fail_written_join = true;
    error = ovc_file_watch_snapshot_scan(layer, parent_path, written_path,
                                         NULL, true, NULL, &snapshot, NULL);
    assert(!g_ovc_file_watch_test_fail_written_join);
    assert(error != NULL &&
           error->code == OvStoragePlugin_ErrorCode_Transient);
    assert(snapshot.len == 0);
    ovc_file_error_destroy(error);
    error = NULL;

    memset(&group, 0, sizeof(group));
    memset(&member, 0, sizeof(member));
    group.path = parent_path;
    group.written_path = written_path;
    group.recursive = true;
    member.path = parent_path;
    member.written_path = written_path;
    member.recursive = true;
    assert(ovc_file_watch_group_serves(&group, &member));
    member.written_path = parent_path;
    assert(!ovc_file_watch_group_serves(&group, &member));

    free(private_id);
    free(parent_id);
    handle.vtable->drop(handle.state);
    assert(unlink(secret) == 0 && unlink(written_path) == 0);
    assert(rmdir(out_path) == 0 && rmdir(private_path) == 0);
    assert(rmdir(parent_path) == 0);
done:
    free(served_link);
    free(written_link);
    free(secret);
    free(link);
    free(private_url);
    free(private_path);
    free(out_url);
    free(written_url);
    free(parent_url);
    free(out_path);
    free(written_path);
    free(parent_path);
}

/* A watch scan under a jail. The jail a watch keeps is the one its address
 * resolved under, handed back by that resolve. An entry is described from
 * the path the scan listed, so that path and the directory listed are what
 * the jail checks: an address may resolve to another entry, under a
 * narrower root that folds case. Two jails neither of which encloses the
 * other refuse the scan. */
static void ovc_file_test_posix_watch_scan_holds_to_its_jail(
    const char *root_url)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *error = NULL;
    ovc_file_watch_snapshot snapshot;
    ovc_file_layer *layer;
    char *jail_url;
    char *out_url;
    char *jail_path = ovc_file_test_child_path(root_url, "scanjail", &jail_url);
    char *out_path = ovc_file_test_child_path(root_url, "scanout", &out_url);
    char *upper = ovc_path_join(jail_path, "Sub");
    char *lower = ovc_path_join(jail_path, "sub");
    char *upper_url = ovc_path_join(jail_url, "Sub");
    char *lower_url = ovc_path_join(jail_url, "sub");
    char *inside = ovc_path_join(jail_path, "inside");
    char *kept = ovc_path_join(inside, "kept");
    char *secret = ovc_path_join(out_path, "secret");
    char *link = ovc_path_join(upper, "entry");
    char *plain = ovc_path_join(lower, "entry");
    char *address = ovc_path_join(jail_url, "sub/entry");
    char *out_address = ovc_path_join(out_url, "secret");
    char *canonical_jail;
    char *canonical_out;
    char *canonical_upper;
    char *resolved;
    char *jail;
    char *jail_id;
    char *out_id;
    char *upper_id;
    char *root_id;
    char *root_path;
    char *lower_id = NULL;
    FILE *file;
    bool folds;

    assert(mkdir(jail_path, 0700) == 0 && mkdir(out_path, 0700) == 0);
    assert(mkdir(upper, 0700) == 0);
    /* Where the file system folds case itself the two are one directory,
     * and no address can be spelled as another entry. */
    folds = mkdir(lower, 0700) != 0;
    assert(!folds || errno == EEXIST);
    file = fopen(secret, "wb");
    assert(file != NULL && fclose(file) == 0);
    canonical_jail = realpath(jail_path, NULL);
    canonical_out = realpath(out_path, NULL);
    canonical_upper = realpath(upper, NULL);
    assert(canonical_jail != NULL && canonical_out != NULL &&
           canonical_upper != NULL);

    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    assert(ovc_file_create_backend(NULL, &create, &handle, &error) ==
           OvStoragePlugin_FFI_STATUS_OK);
    assert(error == NULL);
    layer = (ovc_file_layer *)handle.state;
    jail_id = ovc_file_test_confined_connection_id(&handle, jail_url);
    out_id = ovc_file_test_connection_id_for(
        &handle, ovc_file_test_add_request(out_url));
    root_id = ovc_file_test_connection_id_for(
        &handle, ovc_file_test_add_request(root_url));
    root_path = ovc_file_url_to_path(root_url, &error);
    assert(root_path != NULL && error == NULL);

    if (!folds) {
        file = fopen(plain, "wb");
        assert(file != NULL && fclose(file) == 0);
        assert(symlink(secret, link) == 0);
        lower_id = ovc_file_test_folding_connection_id(&handle, lower_url,
                                                       false);
        /* The narrower root spells `Sub/entry` as `sub/entry`, a file inside
         * the jail, while the scan describes the link beside it. */
        error = ovc_file_watch_snapshot_scan(layer, upper, NULL, canonical_jail,
                                             false, NULL, &snapshot, NULL);
        assert(error != NULL &&
               error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
        ovc_file_error_destroy(error);
        error = NULL;
        /* A scan that starts above the jail, under a root that does not
         * confine, takes the jail up where it descends into it. */
        error = ovc_file_watch_snapshot_scan(layer, root_path, NULL, NULL, true,
                                             NULL, &snapshot, NULL);
        assert(error != NULL &&
               error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
        ovc_file_error_destroy(error);
        error = NULL;
        assert(unlink(link) == 0);
        assert(ovc_file_watch_snapshot_scan(layer, root_path, NULL, NULL, true,
                                            NULL, &snapshot, NULL) == NULL);
        ovc_file_watch_snapshot_clear(&snapshot);
        /* The resolve hands back the jail it held the path to, also when a
         * narrower root that does not confine serves the address. */
        jail = NULL;
        resolved = ovc_file_resolve_path_impl(layer, address, NULL, &error,
                                              NULL, &jail);
        assert(resolved != NULL && error == NULL);
        assert(jail != NULL && strcmp(jail, canonical_jail) == 0);
        free(resolved);
        free(jail);
        assert(unlink(plain) == 0);
        /* The scanned directory is itself a link, which the narrower root
         * spells as the directory beside it. Led inside the jail it is
         * listed; redirected out of it, the ordinary files it then lists
         * are not described. */
        assert(rmdir(upper) == 0 && mkdir(inside, 0700) == 0);
        file = fopen(kept, "wb");
        assert(file != NULL && fclose(file) == 0);
        assert(symlink(inside, upper) == 0);
        error = ovc_file_watch_snapshot_scan(layer, upper, NULL, canonical_jail,
                                             false, NULL, &snapshot, NULL);
        assert(error == NULL && snapshot.len == 1);
        ovc_file_watch_snapshot_clear(&snapshot);
        assert(unlink(upper) == 0 && symlink(out_path, upper) == 0);
        error = ovc_file_watch_snapshot_scan(layer, upper, NULL, canonical_jail,
                                             false, NULL, &snapshot, NULL);
        assert(error != NULL &&
               error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
        ovc_file_error_destroy(error);
        error = NULL;
        assert(unlink(upper) == 0 && mkdir(upper, 0700) == 0);
        assert(unlink(kept) == 0 && rmdir(inside) == 0);
    }
    jail = NULL;
    resolved = ovc_file_resolve_path_impl(layer, jail_url, NULL, &error, NULL,
                                          &jail);
    assert(resolved != NULL && error == NULL);
    assert(jail != NULL && strcmp(jail, canonical_jail) == 0);
    free(resolved);
    free(jail);
    jail = canonical_out;
    resolved = ovc_file_resolve_path_impl(layer, out_address, NULL, &error,
                                          NULL, &jail);
    assert(resolved != NULL && error == NULL && jail == NULL);
    free(resolved);

    /* A watch keeps its jail while the connections change. The jail it was
     * opened under and the one that encloses its path now are held to
     * together when one is inside the other, and refuse the scan when
     * neither is, whichever is the longer. */
    assert(ovc_file_watch_snapshot_scan(layer, jail_path, NULL, canonical_jail,
                                        false, NULL, &snapshot, NULL) == NULL);
    ovc_file_watch_snapshot_clear(&snapshot);
    error = ovc_file_watch_snapshot_scan(layer, jail_path, NULL, canonical_out,
                                         false, NULL, &snapshot, NULL);
    assert(error != NULL &&
           error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
    ovc_file_error_destroy(error);
    {
        const char *narrower = NULL;

        assert(ovc_file_narrower_jail(NULL, NULL, &narrower) &&
               narrower == NULL);
        assert(ovc_file_narrower_jail(canonical_jail, NULL, &narrower) &&
               narrower == canonical_jail);
        assert(ovc_file_narrower_jail(canonical_upper, canonical_jail,
                                      &narrower) &&
               narrower == canonical_upper);
        assert(ovc_file_narrower_jail(canonical_jail, canonical_upper,
                                      &narrower) &&
               narrower == canonical_upper);
        assert(!ovc_file_narrower_jail(canonical_jail, canonical_out,
                                       &narrower) &&
               narrower == NULL);
    }

    /* The innermost of the jails around a path is the one inside all the
     * others. Two roots that fold case both enclose the one spelling while
     * they are two directories: neither is inside the other, so there is
     * no innermost and the scan is refused. */
    upper_id = ovc_file_test_folding_connection_id(&handle, upper_url, true);
    jail = NULL;
    assert(ovc_file_innermost_jail(layer, upper, upper, &jail));
    assert(jail != NULL && strcmp(jail, canonical_upper) == 0);
    free(jail);
    if (!folds) {
        char *other_id = ovc_file_test_folding_connection_id(&handle,
                                                             lower_url, true);

        jail = canonical_out;
        assert(!ovc_file_innermost_jail(layer, upper, upper, &jail) &&
               jail == NULL);
        error = ovc_file_watch_snapshot_scan(layer, upper, NULL, NULL, false,
                                             NULL, &snapshot, NULL);
        assert(error != NULL &&
               error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
        ovc_file_error_destroy(error);
        free(other_id);
    }

    free(root_path);
    free(root_id);
    free(upper_id);
    free(lower_id);
    free(out_id);
    free(jail_id);
    handle.vtable->drop(handle.state);
    assert(unlink(secret) == 0);
    if (!folds) {
        assert(rmdir(lower) == 0);
    }
    assert(rmdir(upper) == 0);
    assert(rmdir(out_path) == 0 && rmdir(jail_path) == 0);
    free(canonical_upper);
    free(canonical_out);
    free(canonical_jail);
    free(out_address);
    free(address);
    free(plain);
    free(link);
    free(secret);
    free(kept);
    free(inside);
    free(lower_url);
    free(upper_url);
    free(lower);
    free(upper);
    free(out_url);
    free(jail_url);
    free(out_path);
    free(jail_path);
}

/*
 * `confine_to_root` is the realpath jail, off unless a connection asks for
 * it. An unconfined root follows a symlink that leaves it and answers the
 * in-memory root lookup without touching the filesystem. A confined root
 * refuses the same address, and its jail also holds for an address a
 * narrower, unconfined root serves. A value that is not a boolean is refused.
 */
static void ovc_file_test_posix_confine_to_root(const char *root_url)
{
    static const char *const names[] = {"jail", "jail/inner", "outside"};
    char *urls[3];
    char *paths[3];
    char *escape_url;
    char *escape_path;
    char *address;
    size_t index;
    size_t pass;

    for (index = 0; index < 3; ++index) {
        paths[index] = ovc_file_test_child_path(root_url, names[index],
                                                &urls[index]);
        assert(mkdir(paths[index], 0700) == 0);
    }
    escape_path = ovc_file_test_child_path(root_url, "jail/inner/escape",
                                           &escape_url);
    assert(symlink(paths[2], escape_path) == 0);
    address = ovc_path_join(escape_url, "child.usd");
    assert(address != NULL);

    /* Pass 0: `jail` unconfined. Pass 1: `jail` confined. Pass 2: `jail`
     * confined with the narrower `jail/inner` unconfined beside it. */
    for (pass = 0; pass < 3; ++pass) {
        OvStoragePlugin_CreateBackendRequest create;
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *factory_error = NULL;
        OvStoragePlugin_RootInfoForRequest request;
        OvStoragePlugin_RootInfo *info = NULL;
        OvStoragePlugin_Error *error = NULL;
        ovc_file_test_completion completion;
        char *jail_id;
        char *inner_id = NULL;
        bool ready;

        create = ovc_file_test_create_backend_request();
        memset(&handle, 0, sizeof(handle));
        assert(ovc_file_create_backend(NULL, &create, &handle, &factory_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(factory_error == NULL);
        jail_id = pass == 0
            ? ovc_file_test_connection_id(&handle, urls[0])
            : ovc_file_test_confined_connection_id(&handle, urls[0]);
        if (pass == 2) {
            inner_id = ovc_file_test_connection_id(&handle, urls[1]);
        }
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.url.ptr = address;
        request.url.len = strlen(address);
        ready = handle.vtable->root_info_for_cached(handle.state, &request,
                                                  &info, &error);
        ovc_file_test_root_info_call(&handle, address, &completion);
        if (pass == 0) {
            assert(ready && error == NULL && info != NULL);
            assert(info->root.len == strlen(urls[0]) + 1);
            ovc_file_root_info_clear(info);
            ovc_abi_free(info);
            ovc_file_test_expect_success(
                "root_info_for through a link out of an unconfined root",
                &completion);
            ovc_file_root_info_clear(
                (OvStoragePlugin_RootInfo *)completion.result);
            ovc_abi_free(completion.result);
        } else {
            /* The jail has to resolve the link, so the in-memory lookup
             * declines and the async one reports the refusal. */
            assert(!ready && info == NULL && error == NULL);
            ovc_file_test_expect_error(
                pass == 1 ? "root_info_for through a link out of a confined root"
                          : "root_info_for under a narrower root in a jail",
                &completion,
                OvStoragePlugin_ErrorCode_PermissionDenied,
                "resolves outside the configured root");
        }
        {
            /* What a watch scan checks its directories against: the jail,
             * also under the narrower root that does not confine. */
            char *jail = NULL;
            char *expected = pass == 0 ? NULL : realpath(paths[0], NULL);

            assert(ovc_file_innermost_jail((ovc_file_layer *)handle.state,
                                           paths[1], paths[1], &jail));
            assert((jail == NULL) == (expected == NULL));
            assert(jail == NULL || strcmp(jail, expected) == 0);
            free(expected);
            free(jail);
            jail = NULL;
            assert(ovc_file_innermost_jail((ovc_file_layer *)handle.state,
                                           paths[2], paths[2], &jail) &&
                   jail == NULL);
        }
        free(inner_id);
        free(jail_id);
        handle.vtable->drop(handle.state);
    }

    {
        OvStoragePlugin_CreateBackendRequest create;
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *factory_error = NULL;
        OvStoragePlugin_LayerConnectionRequest request;
        ovc_file_test_completion completion;

        create = ovc_file_test_create_backend_request();
        memset(&handle, 0, sizeof(handle));
        assert(ovc_file_create_backend(NULL, &create, &handle, &factory_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(factory_error == NULL);
        request = ovc_file_test_add_confined_request(urls[0]);
        request.connection.config.ptr[1].value.tag =
            OvStoragePlugin_ConfigValueTag_String;
        request.connection.config.ptr[1].value.string_value =
            ovc_file_owned_string("yes");
        ovc_file_test_completion_init(&completion);
        handle.vtable->add_connection(handle.state, &request, NULL,
                                      ovc_file_test_complete, &completion);
        ovc_file_test_expect_error("add_connection with a non-boolean jail",
                                   &completion,
                                   OvStoragePlugin_ErrorCode_InvalidArgument,
                                   "`confine_to_root` must be a boolean");
        handle.vtable->drop(handle.state);
    }

    assert(unlink(escape_path) == 0);
    free(address);
    free(escape_path);
    free(escape_url);
    for (index = 3; index-- > 0;) {
        assert(rmdir(paths[index]) == 0);
        free(paths[index]);
        free(urls[index]);
    }
}

/* On POSIX the scheme root is the native `/`: every spelling of it is one
 * connection root, published as `file:///`, and one address under it. */
static void ovc_file_test_posix_scheme_root_is_native_root(void)
{
    size_t spelling;

    for (spelling = 0; spelling < OVC_FILE_TEST_SCHEME_ROOT_SPELLINGS;
         ++spelling) {
        OvStoragePlugin_CreateBackendRequest create;
        OvStoragePlugin_LayerHandle handle;
        OvStoragePlugin_Error *factory_error;
        OvStoragePlugin_ListAddressRootsResult *roots;
        ovc_file_test_completion completion;
        char *connection_id;
        size_t index;

        create = ovc_file_test_create_backend_request();
        memset(&handle, 0, sizeof(handle));
        factory_error = NULL;
        assert(ovc_file_create_backend(NULL, &create, &handle,
                                       &factory_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(factory_error == NULL);
        connection_id = ovc_file_test_connection_id(
            &handle, ovc_file_test_scheme_root_spellings[spelling]);
        roots = ovc_file_test_address_roots(&handle);
        assert(roots->snapshot.roots.len == 1);
        assert(ovc_file_slice_equals(&roots->snapshot.roots.ptr[0].root,
                                     OVC_FILE_SCHEME_ROOT));
        ovc_file_test_address_roots_free(roots);
        for (index = 0; index < OVC_FILE_TEST_SCHEME_ROOT_SPELLINGS; ++index) {
            OvStoragePlugin_RootInfo *root;
            OvStoragePlugin_ObjectInfo *info;

            ovc_file_test_root_info_call(
                &handle, ovc_file_test_scheme_root_spellings[index],
                &completion);
            ovc_file_test_expect_success("root_info_for the native root",
                                         &completion);
            root = (OvStoragePlugin_RootInfo *)completion.result;
            assert(ovc_file_slice_equals(&root->root, OVC_FILE_SCHEME_ROOT));
            assert(root->connection_id.present);
            assert(ovc_file_slice_equals(&root->connection_id.value.id,
                                         connection_id));
            ovc_file_root_info_clear(root);
            ovc_abi_free(root);

            ovc_file_test_stat_call(
                &handle, ovc_file_test_scheme_root_spellings[index],
                &completion);
            ovc_file_test_expect_success("stat the native root", &completion);
            info = (OvStoragePlugin_ObjectInfo *)completion.result;
            assert(info->kind == OvStoragePlugin_ObjectKindV1_Directory);
            assert(info->mtime_unix_ms.present);
            ovc_file_object_info_clear(info);
            ovc_abi_free(info);
        }
        free(connection_id);
        handle.vtable->drop(handle.state);
    }
}
#endif

static void ovc_file_test_namespace_slots(
    OvStoragePlugin_LayerHandle *handle)
{
    assert(handle->vtable->delete_ != OVSTORAGE_UNSUPPORTED_VTABLE.delete_);
    assert(handle->vtable->copy != OVSTORAGE_UNSUPPORTED_VTABLE.copy);
    assert(handle->vtable->rename != OVSTORAGE_UNSUPPORTED_VTABLE.rename);
    assert(handle->vtable->materialize !=
           OVSTORAGE_UNSUPPORTED_VTABLE.materialize);
    assert(handle->vtable->watch_directory !=
           OVSTORAGE_UNSUPPORTED_VTABLE.watch_directory);
    assert(handle->vtable->write_stream ==
           OVSTORAGE_UNSUPPORTED_VTABLE.write_stream);
}

#if defined(_WIN32)
static void ovc_file_test_win32_stat_primitives(OvStoragePlugin_LayerHandle *handle,
                                                const char *directory,
                                                const char *root_url)
{
    static const DWORD refusals[] = {
        ERROR_SHARING_VIOLATION, ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION
    };
    static const char *const refused_names[] = {
        "absent.bin", "entry.*", "entry.?in", "entry<", "entry>", "entry\""
    };
    char *path = ovc_path_join(directory, "entry.bin");
    char *address = ovc_file_join_address(root_url, "entry.bin", false);
    char *sibling = ovc_file_join_address(root_url, "sibling.bin", false);
    ovc_file_item_vector page = {0};
    ovc_file_watch_snapshot snapshot, hinted;
    ovc_file_test_completion completion;
    wchar_t *wide;
    HANDLE file;
    DWORD written;
    DWORD error;
    DWORD attributes;
    ovc_file_stat expected;
    ovc_file_stat actual;
    FILE_DISPOSITION_INFO disposition;
    size_t i;

    assert(path != NULL);
    wide = ovc_file_utf8_to_wide(path);
    assert(wide != NULL);
    file = ovc_win32_create_file(wide, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL,
                                 ovc_win32_transient_deadline());
    assert(file != INVALID_HANDLE_VALUE);
    assert(WriteFile(file, "abc", 3, &written, NULL) && written == 3);
    assert(CloseHandle(file));
    assert(ovc_file_native_stat_path(path, &expected) == 0);
    assert(expected.is_regular && expected.size == 3);
    ovc_file_test_write(handle, sibling, (const uint8_t *)"s", 1);
    for (i = 0; i < sizeof(refusals) / sizeof(refusals[0]); ++i) {
        ovc_file_test_win32_refuse_attributes("ENTRY.BIN", refusals[i]);
        assert(ovc_file_native_stat_path_raw(path, &actual, &error, false) == -1);
        assert(error == refusals[i] && errno == EACCES);
        assert(ovc_file_native_stat_path_or_link(path, &actual, false) == -1);
        assert(errno == EACCES);
        assert(ovc_file_native_stat_path_ex(path, &actual, NULL) == 0);
        assert(actual.is_regular && !actual.is_directory);
        assert(actual.readonly == expected.readonly);
        assert(actual.size == expected.size);
        assert(actual.mtime_unix_nanos == expected.mtime_unix_nanos);
        assert(ovc_file_native_stat_path(directory, &actual) == 0);
        assert(ovc_file_native_realpath(path) == NULL && errno == EACCES);
        assert(ovc_file_win32_stat_child(INVALID_HANDLE_VALUE, L"entry.bin",
                                         &actual, &attributes, &error) == -1);
        assert(error == refusals[i]);
    }
    ovc_file_test_stat(handle, address, 3);
    ovc_file_test_drain_list(
        ovc_file_test_list_open(handle, root_url, 0, NULL), &page);
    assert(page.len == 2);
    assert(ovc_file_slice_equals(&page.items[0].address, address));
    assert(page.items[0].kind == OvStoragePlugin_ObjectKindV1_File);
    assert(page.items[0].size.present && page.items[0].size.value == expected.size);
    assert(page.items[0].mtime_unix_ms.present &&
           page.items[0].mtime_unix_ms.value == expected.mtime_unix_ms);
    assert(ovc_file_slice_equals(&page.items[1].address, sibling));
    ovc_file_item_vector_clear(&page);
    assert(ovc_file_watch_snapshot_scan(handle->state, directory, NULL, NULL,
                                        false, NULL, &snapshot, NULL) == NULL);
    assert(snapshot.len == 2 && strcmp(snapshot.items[1].address, sibling) == 0);
    assert(strcmp(snapshot.items[0].address, address) == 0);
    assert(snapshot.items[0].has_record && snapshot.items[0].info.is_regular);
    assert(snapshot.items[0].info.size == expected.size);
    assert(snapshot.items[0].info.mtime_unix_nanos == expected.mtime_unix_nanos);
    for (i = 0; i < sizeof(refused_names) / sizeof(refused_names[0]); ++i) {
        char *refused = ovc_path_join(directory, refused_names[i]);

        assert(refused != NULL);
        ovc_file_test_win32_refuse_attributes(refused_names[i],
                                              ERROR_LOCK_VIOLATION);
        assert(ovc_file_native_stat_path_ex(refused, &actual, &error) == -1);
        assert(error == ERROR_LOCK_VIOLATION && errno == EACCES);
        free(refused);
    }
    /* This code also maps to EACCES, but does not permit a record fallback. */
    ovc_file_test_win32_refuse_attributes("entry.bin", ERROR_USER_MAPPED_FILE);
    assert(ovc_file_native_stat_path_ex(path, &actual, &error) == -1);
    assert(error == ERROR_USER_MAPPED_FILE && errno == EACCES);
    /* A port-woken scan reuses the unchanged record even when a fresh stat
     * would fail with this error. */
    assert(ovc_file_watch_snapshot_scan(handle->state, directory, NULL, NULL,
                                        false,
                                        &snapshot, &hinted, NULL) == NULL);
    assert(hinted.len == 2 && strcmp(hinted.items[0].address, address) == 0);
    assert(hinted.items[0].info.size == expected.size);
    ovc_file_watch_snapshot_clear(&hinted);
    ovc_file_watch_snapshot_clear(&snapshot);
    ovc_file_test_win32_refuse_attributes(NULL, 0);
    assert(ovc_file_native_stat_path(path, &actual) == 0);

    /* The name still has a directory record while this handle holds the delete. */
    file = ovc_win32_open_for_delete(wide, 0, 0);
    assert(file != INVALID_HANDLE_VALUE);
    disposition.DeleteFile = TRUE;
    assert(ovc_win32_set_information(file, FileDispositionInfo,
                                     &disposition, (DWORD)sizeof(disposition)));
    assert(ovc_file_native_stat_path_raw(path, &actual, &error, false) == -1);
    assert((error == ERROR_ACCESS_DENIED || error == ERROR_DELETE_PENDING) &&
           errno == EACCES);
    assert(ovc_file_native_stat_path_ex(path, &actual, &error) == -1);
    assert(error == ERROR_FILE_NOT_FOUND && errno == ENOENT);
    ovc_file_test_stat_call(handle, address, &completion);
    ovc_file_test_expect_error("stat delete-pending file", &completion,
                               OvStoragePlugin_ErrorCode_NotFound, NULL);
    ovc_file_test_drain_list(
        ovc_file_test_list_open(handle, root_url, 0, NULL), &page);
    assert(page.len == 1 && ovc_file_slice_equals(&page.items[0].address, sibling));
    ovc_file_item_vector_clear(&page);
    assert(ovc_file_watch_snapshot_scan(handle->state, directory, NULL, NULL,
                                        false, NULL, &snapshot, NULL) == NULL);
    assert(snapshot.len == 1 && strcmp(snapshot.items[0].address, sibling) == 0);
    ovc_file_watch_snapshot_clear(&snapshot);
    assert(CloseHandle(file));
    ovc_file_test_delete(handle, sibling);
    free(sibling);
    free(address);
    free(wide);
    free(path);
}

/* A primitive's stage and Win32 code reach the error built from its errno,
 * after a path long enough to fill ovc_file_error's buffer; the record is
 * read once; and an errno set by ovc_errno_set afterwards is never described
 * by it. */
static void ovc_file_test_win32_failure_detail(void)
{
    ovc_win32_failure failure;
    ovc_win32_failure read_back;
    OvStoragePlugin_Error *error;
    char path[1400];
    size_t index;

    memset(&failure, 0, sizeof(failure));
    failure.stage = OVC_WIN32_STAGE_OPEN_FOR_DELETE;
    failure.error_code = ERROR_SHARING_VIOLATION;
    failure.fallback_code = ERROR_NOT_SUPPORTED;
    failure.attempts = 3;
    failure.deadline_expired = 1;
    memcpy(path, "C:\\held\\", 8);
    for (index = 8; index < sizeof(path) - 1; ++index) {
        path[index] = (char)('a' + index % 26);
    }
    path[sizeof(path) - 1] = '\0';

    ovc_win32_transient_note_failure(ERROR_SHARING_VIOLATION, L"held", 0,
                                     &failure);
    ovc_win32_set_errno(ERROR_SHARING_VIOLATION);
    error = ovc_file_native_error(errno, "delete file", path);
    assert(error->code == OvStoragePlugin_ErrorCode_PermissionDenied);
    assert(error->message_len > 1024);
    {
        static const char expected[] =
            " (open for delete: Win32 error 32; fallback from Win32 error 50;"
            " deadline passed after 3 attempts)";
        size_t expected_len = sizeof(expected) - 1;

        assert(error->message_len > expected_len);
        assert(memcmp(error->message_ptr + error->message_len - expected_len,
                      expected, expected_len) == 0);
    }
    ovc_file_error_destroy(error);
    /* Read once. */
    assert(!ovc_win32_errno_failure(EACCES, &read_back));

    /* A later EACCES of the C source's own is not described by it. */
    ovc_win32_transient_note_failure(ERROR_SHARING_VIOLATION, L"held", 0,
                                     &failure);
    ovc_win32_set_errno(ERROR_SHARING_VIOLATION);
    ovc_errno_set(EACCES);
    assert(!ovc_win32_errno_failure(EACCES, &read_back));
    error = ovc_file_native_error(EACCES, "delete file", "C:\\other");
    assert(memchr(error->message_ptr, '(', error->message_len) == NULL);
    ovc_file_error_destroy(error);

    /* Nor is a Win32 error that is not the primitive's. */
    ovc_win32_transient_note_failure(ERROR_SHARING_VIOLATION, L"held", 0,
                                     &failure);
    ovc_win32_set_errno(ERROR_ACCESS_DENIED);
    assert(!ovc_win32_errno_failure(EACCES, &read_back));
}
#endif

int main(void)
{
    OvStoragePlugin_CreateBackendRequest create;
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_Error *factory_error;
    OvStoragePlugin_FfiStatus factory_status;
#if defined(_WIN32)
    wchar_t directory_wide[MAX_PATH];
#else
    char directory_storage[OVC_TEMP_DIR_PATH_MAX];
#endif
    char *directory;
    char *root_url;
    char *first_address;
    char *second_address;
    char *copied_address;
    char *renamed_address;
    char *parent_directory_address;
    char *child_directory_address;
    char *first_path;
    char *connection_id;
    OvStoragePlugin_Error *path_error;
    static const uint8_t first_payload[] = "pure C file backend";
    static const uint8_t second_payload[] = "pagination";

#if defined(_WIN32)
    ovc_file_test_win32_failure_detail();
#endif
    assert(ovc_file_is_internal_entry(".object.123.45.6.tmp"));
    assert(ovc_file_is_internal_entry(
        ".ovstorage-stage.123.45.6.tmp"));
    assert(!ovc_file_is_internal_entry(".ordinary.a.b.c.tmp"));

    /* `.ovstorage-meta` is ordinary content on this backend: enumeration
     * lists it and URL resolution addresses it like any other name. */
    assert(!ovc_file_is_internal_entry(".ovstorage-meta"));
    assert(!ovc_file_path_is_internal("/root/.ovstorage-meta/x.meta"));

    /* The predicate that may unlink agrees with the Rust host's removal on
     * every row: no leading segment and an uppercase suffix are objects on
     * one host or the other and survive both removals; every clearable name
     * is also hidden. */
    assert(!ovc_file_is_clearable_staging_temp_name(".2024.01.15.tmp"));
    assert(!ovc_file_is_clearable_staging_temp_name(".1.2.3.tmp"));
    assert(!ovc_file_is_clearable_staging_temp_name("..1.2.3.tmp"));
    assert(!ovc_file_is_clearable_staging_temp_name(".report.1.2.3.TMP"));
    assert(!ovc_file_is_clearable_staging_temp_name(".report.1.2.3.Tmp"));
    assert(!ovc_file_is_clearable_staging_temp_name(
        ".ovstorage-stage.1.2.3.TMP"));
    assert(ovc_file_is_clearable_staging_temp_name(".report.1.2.3.tmp"));
    assert(ovc_file_is_clearable_staging_temp_name(
        ".ovstorage-stage.1.2.3.tmp"));
    assert(ovc_file_is_clearable_staging_temp_name(".a.b.1.2.3.tmp"));
    assert(ovc_file_is_clearable_staging_temp_name(".1.2.3.4.tmp"));
    assert(ovc_file_is_clearable_staging_temp_name(
        ".12345.123456789.4242.7.tmp"));
    assert(!ovc_file_is_clearable_staging_temp_name(".report.1.2.tmp"));
    assert(!ovc_file_is_clearable_staging_temp_name(".report..2.3.tmp"));
    assert(!ovc_file_is_clearable_staging_temp_name(".report.1.2.3.txt"));
    assert(!ovc_file_is_clearable_staging_temp_name("report.1.2.3.tmp"));
    /* A non-UTF-8 leading segment is no temp to the Rust host, which serves
     * it as an object; the removal must not call it clearable. */
    assert(!ovc_file_is_clearable_staging_temp_name(".\xFF.1.2.3.tmp"));
    assert(ovc_file_is_clearable_staging_temp_name(".r\xC3\xA9port.1.2.3.tmp"));
    assert(ovc_file_is_internal_entry(".report.1.2.3.tmp"));
    assert(ovc_file_is_internal_entry(".ovstorage-stage.1.2.3.tmp"));

    /* A lock that cannot answer is never a raw error: an NFS flock emulation
     * refusing a read-only descriptor with EBADF reads as unclassifiable,
     * and contention reads as held. */
    assert(ovc_file_lock_unsupported(ENOLCK));
    assert(ovc_file_lock_unsupported(EBADF));
    assert(!ovc_file_lock_unsupported(EACCES));
    assert(ovc_file_lock_is_held(EWOULDBLOCK));
    assert(!ovc_file_lock_is_held(EBADF));

    /* A root spelled with its trailing separator covers the node it names.
     * Comparing against the spelled root refused the very path the connection
     * publishes, which is the routing failure in the C host, and it made the
     * two hosts disagree about which addresses route.  A sibling whose name
     * merely starts with the root's is still outside it. */
    assert(ovc_file_path_has_prefix("/data/root", "/data/root/", false));
    assert(ovc_file_path_has_prefix("/data/root/", "/data/root/", false));
    assert(ovc_file_path_has_prefix("/data/root/a.txt", "/data/root/", false));
    assert(ovc_file_path_has_prefix("/data/root", "/data/root", false));
    assert(ovc_file_path_has_prefix("/data/root/a.txt", "/data/root", false));
    assert(!ovc_file_path_has_prefix("/data/rootx", "/data/root/", false));
    assert(!ovc_file_path_has_prefix("/data/rootx", "/data/root", false));
    assert(!ovc_file_path_has_prefix("/data/roo", "/data/root/", false));
    assert(ovc_file_path_has_prefix("/anything", "/", false));
    assert(ovc_file_path_has_prefix("/data/root/a", "/Data/Root/", true));
    assert(!ovc_file_path_has_prefix("/data/root/a", "/Data/Root/", false));
    assert(!ovc_file_path_has_prefix("/data/rootx/a", "/Data/Root/", true));
    assert(!ovc_file_path_has_prefix("/data/roo", "/Data/Root/", true));
    assert(!ovc_file_path_has_prefix("/data/\xc3\xa9/a", "/data/\xc3\x89/", true));
    assert(ovc_file_canonical_path_has_prefix("/data/root", "/data/root/"));
    assert(ovc_file_canonical_path_has_prefix("/data/root/a", "/data/root/"));
    assert(!ovc_file_canonical_path_has_prefix("/data/rootx", "/data/root/"));
    assert(ovc_file_canonical_path_has_prefix("/anything", "/"));
    assert(ovc_runtime_ensure(2) == 0);
#if defined(_WIN32)
    {
        wchar_t temp_root[MAX_PATH];
        DWORD temp_length;

        temp_length = GetTempPathW(
            (DWORD)(sizeof(temp_root) / sizeof(temp_root[0])), temp_root);
        assert(temp_length != 0 &&
               temp_length < sizeof(temp_root) / sizeof(temp_root[0]));
        assert(GetTempFileNameW(temp_root,
                                L"ovc",
                                0,
                                directory_wide) != 0);
        assert(ovc_win32_delete_file(directory_wide, ovc_win32_transient_deadline_after(
            OVC_EMBEDDED_TEST_HELD_NAME_WAIT_NS)));
        assert(ovc_win32_create_directory(
            directory_wide, NULL, ovc_win32_transient_deadline()));
        directory = ovc_file_wide_name_to_utf8(directory_wide);
        assert(directory != NULL);
    }
#else
    assert(ovc_temp_dir_create("ovstorage-c-file",
                               directory_storage,
                               sizeof(directory_storage)) == 0);
    directory = directory_storage;
#endif
    root_url = ovc_file_path_to_url(directory, true);
    create = ovc_file_test_create_backend_request();
    memset(&handle, 0, sizeof(handle));
    factory_error = NULL;
    factory_status = ovc_file_create_backend(NULL,
                                             &create,
                                             &handle,
                                             &factory_error);
    assert(factory_status == OvStoragePlugin_FFI_STATUS_OK);
    assert(factory_error == NULL);
    assert(handle.state != NULL);
    assert(handle.vtable != NULL);

#if defined(_WIN32)
    /* The file layer is unscoped before a connection is added. */
    ovc_file_test_win32_stat_primitives(&handle, directory, root_url);
#endif
    connection_id = ovc_file_test_connection_id(&handle, root_url);
#if defined(_WIN32)
    /* The same entries now resolve through the connection's root. */
    ovc_file_test_win32_stat_primitives(&handle, directory, root_url);
    /* And through a `confine_to_root` jail, whose canonical check places an
     * entry that refuses its attribute open by its parent. */
    {
        OvStoragePlugin_CreateBackendRequest confined_create =
            ovc_file_test_create_backend_request();
        OvStoragePlugin_LayerHandle confined;
        OvStoragePlugin_Error *confined_error = NULL;
        char *confined_id;

        memset(&confined, 0, sizeof(confined));
        assert(ovc_file_create_backend(NULL, &confined_create, &confined,
                                       &confined_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(confined_error == NULL);
        confined_id = ovc_file_test_confined_connection_id(&confined,
                                                           root_url);
        ovc_file_test_win32_stat_primitives(&confined, directory, root_url);
        free(confined_id);
        confined.vtable->drop(confined.state);
    }
#endif
    ovc_file_test_introspection(&handle, root_url);
    ovc_file_test_empty_list(&handle, root_url);
    /* Every spelling `url` 2.x parses to host None and path `/`, which is
     * the Rust host's is_file_scheme_root test. */
    {
        static const char *const roots[] = {
            "file:",           "file:/",          "file://",
            "file:///",        "file:////",       "file:///.",
            "file:///..",      "file:///./",      "file:/.",
            "file:.",          "file:./",         "file:///%2E",
            "file:///%2e%2E/", "file:\\",        "file:///\\",
            "file://localhost", "file://localhost/", "FILE://LOCALHOST/",
            "file://localhost/.",
        };
        size_t root_index;

        for (root_index = 0; root_index < sizeof(roots) / sizeof(roots[0]);
             ++root_index) {
            assert(ovc_file_is_scheme_root(roots[root_index]));
        }
    }
    /* An ordinary segment a later `..` removes leaves the root. */
    assert(ovc_file_is_scheme_root("file:///folder/.."));
    assert(ovc_file_is_scheme_root("file:///a/b/../.."));
    assert(ovc_file_is_scheme_root("file:///a/%2E%2e"));
    assert(ovc_file_is_scheme_root("file:///../a/.."));
    assert(ovc_file_is_scheme_root("file://localhost/a/.."));
    assert(!ovc_file_is_scheme_root("file:///a/../b"));
    assert(!ovc_file_is_scheme_root("file:///a/b/.."));
    /* An interior empty segment is a segment: `..` removes it, not the
     * segment before it.  Empty segments where the path is still empty are
     * dropped, as `url` 2.x does. */
    assert(!ovc_file_is_scheme_root("file:///folder//.."));
    assert(!ovc_file_is_scheme_root("file:///a//.."));
    assert(!ovc_file_is_scheme_root("file:///a/.//.."));
    assert(!ovc_file_is_scheme_root("file:/a//.."));
    assert(!ovc_file_is_scheme_root("file:a//.."));
    assert(!ovc_file_is_scheme_root("file:////a"));
    assert(!ovc_file_is_scheme_root("file:///a//"));
    assert(ovc_file_is_scheme_root("file:///a//../.."));
    assert(ovc_file_is_scheme_root("file:////a/.."));
    assert(ovc_file_is_scheme_root("file://////.."));
    assert(ovc_file_is_scheme_root("file:///a/..//"));
    assert(ovc_file_is_scheme_root("file:///..//.."));
    assert(ovc_file_is_scheme_root("file:///.//.."));
    assert(ovc_file_is_scheme_root("file://localhost//a/.."));
    assert(ovc_file_is_scheme_root("file:a/.."));
    /* A drive-letter segment survives any later `..`. */
    assert(!ovc_file_is_scheme_root("file:///C:/.."));
    assert(!ovc_file_is_scheme_root("file:///c|/.."));
    assert(!ovc_file_is_scheme_root("file:///a/C:/../.."));
    assert(!ovc_file_is_scheme_root("file:///C:/"));
    assert(!ovc_file_is_scheme_root("file:////server"));
    assert(!ovc_file_is_scheme_root("file:///..x"));
    assert(!ovc_file_is_scheme_root("file:///..."));
    assert(!ovc_file_is_scheme_root("file://server/"));
    assert(!ovc_file_is_scheme_root("file://localhost:80/"));
    assert(!ovc_file_is_scheme_root("http:///"));
    /* A query or a fragment is refused on every file address, the synthetic
     * root included (see ovc_file_url_to_path). */
    assert(!ovc_file_is_scheme_root("file:///?q"));
    assert(!ovc_file_is_scheme_root("file:///#f"));
    ovc_file_test_unscoped_scheme_root(root_url);
    ovc_file_test_configured_scheme_root(root_url);
    ovc_file_test_root_info_cached_does_not_wait(root_url);
#if !defined(_WIN32)
    ovc_file_test_posix_unconnected_routes_nothing(root_url);
    ovc_file_test_posix_scheme_root_is_native_root();
    ovc_file_test_posix_root_info_canonical_error(root_url);
    ovc_file_test_posix_confine_to_root(root_url);
    ovc_file_test_posix_equal_roots_prefer_the_confined(root_url);
    ovc_file_test_posix_watch_scan_holds_to_its_jail(root_url);
    ovc_file_test_posix_watch_descent_holds_to_the_written_spelling(root_url);
    ovc_file_test_posix_watch_scan_survives_replacement(root_url);
    ovc_file_test_posix_watch_scan_follows_no_link_above_its_jail(root_url);
#endif
    /* This one runs first among the watch tests: it owns the Layer handle
     * it watches, so it observes a missing watcher-side layer reference as
     * a failed assertion rather than as the use-after-free the shared
     * handle below would suffer from the same defect. */
    ovc_file_test_create_backend_separates_product_identity();
    ovc_file_test_watch_outlives_layer(root_url);
    ovc_file_test_watch_created(&handle, root_url);
    ovc_file_test_watch_directory_child(&handle, root_url);
    ovc_file_test_watch_cancel(&handle, root_url);
    ovc_file_test_watch_shared_baselines(&handle, root_url);
    ovc_file_test_watch_missing_members(&handle, root_url);
    ovc_file_test_watch_scan_isolation(&handle, root_url);
    ovc_file_test_watch_push_lifetime(root_url);
    ovc_file_test_watch_error_before_ready(&handle, root_url);
    ovc_file_test_watch_cancel_during_open_error(&handle, root_url);
    ovc_file_test_watch_join_during_error_delivery(&handle, root_url);
    ovc_file_test_watch_pending_before_error(&handle, root_url);
    ovc_file_test_watch_pull_backlog(&handle, root_url);
    ovc_file_test_watch_start_retry(root_url);
    assert(g_ovc_file_watch_test_drop_count ==
           (ovc_file_watch_scan_thread_count() < 2 ? 13U : 15U) +
               ovc_file_watch_scan_thread_count() + 3);
    ovc_file_test_watch_tick_during_scan(&handle, root_url);
    first_address = ovc_file_join_address(root_url,
                                          "roundtrip.txt",
                                          false);
    second_address = ovc_file_join_address(root_url,
                                           "second.txt",
                                           false);
    path_error = NULL;
    first_path = ovc_file_url_to_path(first_address, &path_error);
    assert(path_error == NULL);
    ovc_file_test_write(&handle,
                        first_address,
                        first_payload,
                        sizeof(first_payload) - 1);
#if !defined(_WIN32)
    {
        struct stat permissions;

        assert(chmod(first_path, (mode_t)0600) == 0);
        ovc_file_test_write(&handle,
                            first_address,
                            first_payload,
                            sizeof(first_payload) - 1);
        assert(fstatat(AT_FDCWD, first_path, &permissions, 0) == 0);
        assert((permissions.st_mode & (mode_t)0777) == (mode_t)0600);
    }
#endif
    ovc_file_test_write(&handle,
                        second_address,
                        second_payload,
                        sizeof(second_payload) - 1);
    ovc_file_test_stat(&handle,
                       first_address,
                       sizeof(first_payload) - 1);
    ovc_file_test_read(&handle,
                       first_address,
                       first_payload,
                       sizeof(first_payload) - 1);
    ovc_file_test_list(&handle, root_url);
    ovc_file_test_namespace_slots(&handle);

    ovc_file_test_no_user_metadata_declared();
    ovc_file_test_write_empty_user_metadata(&handle, root_url);
    ovc_file_test_write_message_only(&handle, root_url);
    {
        char *outside_directory;
        char *outside_address;

        outside_directory = ovc_path_join(directory, "..");
        assert(outside_directory != NULL);
        outside_address = ovc_file_path_to_url(outside_directory, true);
        assert(outside_address != NULL);
        ovc_file_test_write_user_metadata_refused(&handle,
                                                  root_url,
                                                  outside_address);
        ovc_file_test_update_metadata_unsupported(&handle,
                                                  first_address,
                                                  root_url,
                                                  outside_address);
        free(outside_address);
        free(outside_directory);
    }
    ovc_file_test_metadata_directory_is_ordinary(&handle, root_url);

    {
        char long_name[131];
        char *long_address;

        /* A 130-byte basename sits well inside NAME_MAX but past half of
         * it: write, stat, and delete of a long-named object must succeed
         * with only the object's own name and its fixed-size staging temp
         * touching the directory. */
        memset(long_name, 'n', sizeof(long_name) - 1);
        long_name[sizeof(long_name) - 1] = '\0';
        long_address = ovc_file_join_address(root_url, long_name, false);
        ovc_file_test_write(&handle,
                            long_address,
                            first_payload,
                            sizeof(first_payload) - 1);
        ovc_file_test_stat(&handle,
                           long_address,
                           sizeof(first_payload) - 1);
        ovc_file_test_delete(&handle, long_address);
        free(long_address);
    }

    copied_address = ovc_file_join_address(root_url,
                                           "copied.txt",
                                           false);
    renamed_address = ovc_file_join_address(root_url,
                                            "renamed.txt",
                                            false);
    ovc_file_test_copy(&handle,
                       first_address,
                       copied_address,
                       sizeof(first_payload) - 1);
    ovc_file_test_read(&handle,
                       copied_address,
                       first_payload,
                       sizeof(first_payload) - 1);
    ovc_file_test_rename(&handle, copied_address, renamed_address);
    ovc_file_test_read(&handle,
                       renamed_address,
                       first_payload,
                       sizeof(first_payload) - 1);
    ovc_file_test_materialize(&handle,
                              renamed_address,
                              first_payload,
                              sizeof(first_payload) - 1);
    ovc_file_test_versions(&handle, renamed_address);
    ovc_file_test_check_access(&handle, renamed_address);
#if !defined(_WIN32)
    {
        char *renamed_path;

        path_error = NULL;
        renamed_path = ovc_file_url_to_path(renamed_address, &path_error);
        assert(path_error == NULL);
        ovc_file_test_readonly_access(&handle,
                                      renamed_address,
                                      renamed_path);
        free(renamed_path);
    }
#endif

    parent_directory_address = ovc_file_join_address(root_url,
                                                      "parent",
                                                      true);
    child_directory_address = ovc_file_join_address(
        parent_directory_address, "child", true);
    ovc_file_test_create_directory(&handle, child_directory_address);
    ovc_file_test_delete_directory(&handle, child_directory_address);
    ovc_file_test_delete_directory(&handle, parent_directory_address);

    {
        char *orphan_directory_address;
        char *orphan_directory_path;
        char *orphan_metadata_directory;
        char *orphan_leftover;
        ovc_file orphan_file;
        ovc_file_stat orphan_info;

        /* A `.ovstorage-meta` tree left on disk by another tool is ordinary
         * content: delete_directory neither sweeps it nor looks inside it,
         * so the enclosing directory is DirectoryNotEmpty until the tree is
         * removed out of band. */
        orphan_directory_address = ovc_file_join_address(root_url,
                                                         "orphan",
                                                         true);
        ovc_file_test_create_directory(&handle, orphan_directory_address);
        path_error = NULL;
        orphan_directory_path = ovc_file_url_to_path(
            orphan_directory_address, &path_error);
        assert(path_error == NULL);
        orphan_metadata_directory = ovc_path_join(orphan_directory_path,
                                                  ".ovstorage-meta");
        assert(orphan_metadata_directory != NULL);
        assert(ovc_file_native_mkdir(orphan_metadata_directory) == 0);
        orphan_leftover = ovc_path_join(orphan_metadata_directory,
                                       "6f727068616e2e747874.meta");
        assert(orphan_leftover != NULL);
        orphan_file = ovc_file_native_create_new(orphan_leftover);
        assert(orphan_file != OVC_INVALID_FILE);
        assert(ovc_file_native_close(orphan_file) == 0);

        ovc_file_test_delete_directory_refused(
            &handle,
            orphan_directory_address,
            OvStoragePlugin_ErrorCode_DirectoryNotEmpty);

        /* The refusal leaves the tree exactly as planted. */
        assert(ovc_file_native_stat_path(orphan_leftover, &orphan_info) == 0);
        assert(orphan_info.is_regular);

        assert(ovc_file_native_unlink(orphan_leftover) == 0);
        assert(ovc_file_native_rmdir(orphan_metadata_directory) == 0);
        ovc_file_test_delete_directory(&handle, orphan_directory_address);
        free(orphan_leftover);
        free(orphan_metadata_directory);
        free(orphan_directory_path);
        free(orphan_directory_address);
    }

    {
        char *staging_directory_address;
        char *staging_directory_path;
        char *staging_child;
        char *staging_temp;
        ovc_file staging_handle;
        ovc_file_stat staging_info;

        /* A directory holding an atomic-write staging temp is decided by
         * the lock the temp's writer holds.  Held: the write is in flight,
         * the kernel counts the entry, and the refusal must be reported as
         * DirectoryNotEmpty with the temp left in place.  Free: the writer
         * died without unwinding, and the removal clears the temp and
         * deletes the directory.
         *
         * The temp is planted directly rather than driven from a parked
         * concurrent write: what these cases pin is the verdict on a name
         * production generates, and ovc_file_temp_sibling is the generator
         * itself, so the name on disk is the real one; the lock the test
         * holds is the one ovc_file_create_temp takes. */
        staging_directory_address = ovc_file_join_address(root_url,
                                                          "staging",
                                                          true);
        ovc_file_test_create_directory(&handle, staging_directory_address);
        path_error = NULL;
        staging_directory_path = ovc_file_url_to_path(
            staging_directory_address, &path_error);
        assert(path_error == NULL);
        staging_child = ovc_path_join(staging_directory_path, "child.bin");
        assert(staging_child != NULL);
        staging_temp = ovc_file_temp_sibling(staging_child, 0);
        assert(staging_temp != NULL);
        staging_handle = ovc_file_native_create_new(staging_temp);
        assert(staging_handle != OVC_INVALID_FILE);
        assert(ovc_file_native_lock_exclusive_nonblocking(staging_handle) ==
               0);

        ovc_file_test_delete_directory_refused(
            &handle,
            staging_directory_address,
            OvStoragePlugin_ErrorCode_DirectoryNotEmpty);

        /* The refused removal must leave the live temp in place: a removal
         * that read the temp as an orphan would have cleared it already. */
        assert(ovc_file_native_stat_path(staging_temp, &staging_info) == 0);
        assert(staging_info.is_regular);

        /* Closing the handle releases the lock, which is what a writer's
         * death does; the temp is an orphan and the directory deletes,
         * taking the temp with it. */
        assert(ovc_file_native_close(staging_handle) == 0);
        ovc_file_test_delete_directory(&handle, staging_directory_address);
        assert(ovc_file_native_stat_path(staging_temp, &staging_info) != 0);
        assert(ovc_file_native_stat_path(staging_directory_path,
                                         &staging_info) != 0);

        /* The same orphan planted without ever taking the lock: the temp is
         * the removal's only occupant, and the directory still deletes. */
        ovc_file_test_create_directory(&handle, staging_directory_address);
        staging_handle = ovc_file_native_create_new(staging_temp);
        assert(staging_handle != OVC_INVALID_FILE);
        assert(ovc_file_native_close(staging_handle) == 0);
        ovc_file_test_delete_directory(&handle, staging_directory_address);
        assert(ovc_file_native_stat_path(staging_temp, &staging_info) != 0);

        /* A directory wearing the exact staging shape is not the backend's
         * temp: refused as DirectoryNotEmpty, not surfaced as the raw errno
         * its unlink would produce, and left standing. */
        ovc_file_test_create_directory(&handle, staging_directory_address);
        assert(ovc_file_native_mkdir(staging_temp) == 0);
        ovc_file_test_delete_directory_refused(
            &handle,
            staging_directory_address,
            OvStoragePlugin_ErrorCode_DirectoryNotEmpty);
        assert(ovc_file_native_stat_path(staging_temp, &staging_info) == 0);
        assert(staging_info.is_directory);
        assert(ovc_file_native_rmdir(staging_temp) == 0);

        /* A name the Rust host hides but this host serves as an object: it
         * has no leading segment, so the removal must not call it a staging
         * temp, and the honest DirectoryNotEmpty stands. */
        {
            char *object_name;
            ovc_file object_handle;

            object_name = ovc_path_join(staging_directory_path,
                                        ".2024.01.15.tmp");
            assert(object_name != NULL);
            object_handle = ovc_file_native_create_new(object_name);
            assert(object_handle != OVC_INVALID_FILE);
            assert(ovc_file_native_close(object_handle) == 0);
            ovc_file_test_delete_directory_refused(
                &handle,
                staging_directory_address,
                OvStoragePlugin_ErrorCode_DirectoryNotEmpty);
            assert(ovc_file_native_stat_path(object_name, &staging_info) == 0);
            assert(ovc_file_native_unlink(object_name) == 0);
            free(object_name);
        }

        /* The writer side: ovc_file_create_temp hands back a handle that
         * holds the staging lock, so a probe on a second handle reads it as
         * held and delete_directory refuses naming the in-flight write; the
         * handle closing is the writer going away, and the removal clears
         * the temp.  Pins that a future edit restoring a pre-rename close
         * would be caught by the C suite, not only the Rust one. */
        {
            char *live_temp;
            ovc_file writer_handle;
            ovc_file probe_handle;
            OvStoragePlugin_Error *create_error;

            create_error = NULL;
            live_temp = ovc_file_create_temp(staging_child,
                                             &writer_handle,
                                             &create_error);
            assert(live_temp != NULL);
            assert(create_error == NULL);
            assert(ovc_file_is_clearable_staging_temp_name(
                ovc_file_test_basename(live_temp)));
            probe_handle = ovc_file_native_open_probe(live_temp,
                                                      OVC_FILE_PROBE_READ);
            assert(probe_handle != OVC_INVALID_FILE);
            assert(ovc_file_native_lock_exclusive_nonblocking(probe_handle) ==
                   -1);
            assert(ovc_file_lock_is_held(errno));
            assert(ovc_file_native_close(probe_handle) == 0);

            ovc_file_test_delete_directory_refused_naming(
                &handle,
                staging_directory_address,
                OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                "in-flight write");
            assert(ovc_file_native_stat_path(live_temp, &staging_info) == 0);

            assert(ovc_file_native_close(writer_handle) == 0);
            ovc_file_test_delete_directory(&handle, staging_directory_address);
            assert(ovc_file_native_stat_path(live_temp, &staging_info) != 0);
            free(live_temp);
            ovc_file_test_create_directory(&handle, staging_directory_address);
        }

        /* Helper level: every temp is probed before any is removed, so an
         * unlocked orphan listed before a live temp survives the refusal in
         * either order, where an eager loop would have unlinked it on the
         * way to the live one. */
        {
            char *orphan_child;
            char *orphan_temp;
            char *live_child;
            char *live_temp;
            ovc_file orphan_handle;
            ovc_file live_handle;
            ovc_file_name_list temps;
            OvStoragePlugin_Error *sweep_error;
            unsigned int order;

            orphan_child = ovc_path_join(staging_directory_path, "orphan.bin");
            live_child = ovc_path_join(staging_directory_path, "live.bin");
            assert(orphan_child != NULL && live_child != NULL);
            orphan_temp = ovc_file_temp_sibling(orphan_child, 1);
            live_temp = ovc_file_temp_sibling(live_child, 2);
            assert(orphan_temp != NULL && live_temp != NULL);
            orphan_handle = ovc_file_native_create_new(orphan_temp);
            assert(orphan_handle != OVC_INVALID_FILE);
            assert(ovc_file_native_close(orphan_handle) == 0);
            live_handle = ovc_file_native_create_new(live_temp);
            assert(live_handle != OVC_INVALID_FILE);
            assert(ovc_file_native_lock_exclusive_nonblocking(live_handle) == 0);

            for (order = 0; order < 2; ++order) {
                const char *first;
                const char *second;

                first = order == 0 ? orphan_temp : live_temp;
                second = order == 0 ? live_temp : orphan_temp;
                memset(&temps, 0, sizeof(temps));
                assert(ovc_file_name_list_push(
                           &temps, ovc_file_test_basename(first)) == 0);
                assert(ovc_file_name_list_push(
                           &temps, ovc_file_test_basename(second)) == 0);
                sweep_error = ovc_file_directory_clear_orphaned_staging_temps(
                    staging_directory_path, &temps);
                assert(sweep_error != NULL);
                assert(sweep_error->code ==
                       OvStoragePlugin_ErrorCode_DirectoryNotEmpty);
                ovc_file_error_destroy(sweep_error);
                ovc_file_name_list_free(&temps);
                assert(ovc_file_native_stat_path(orphan_temp, &staging_info) == 0);
                assert(ovc_file_native_stat_path(live_temp, &staging_info) == 0);
            }

            /* A temp the scan saw but the probe no longer finds refuses the
             * sweep as a changed directory, clearing nothing. */
            memset(&temps, 0, sizeof(temps));
            assert(ovc_file_name_list_push(
                       &temps, ovc_file_test_basename(orphan_temp)) == 0);
            assert(ovc_file_name_list_push(&temps,
                                           ".vanished.1.2.3.tmp") == 0);
            sweep_error = ovc_file_directory_clear_orphaned_staging_temps(
                staging_directory_path, &temps);
            assert(sweep_error != NULL);
            assert(sweep_error->code ==
                   OvStoragePlugin_ErrorCode_DirectoryNotEmpty);
            ovc_file_error_destroy(sweep_error);
            ovc_file_name_list_free(&temps);
            assert(ovc_file_native_stat_path(orphan_temp, &staging_info) == 0);

            assert(ovc_file_native_close(live_handle) == 0);
            memset(&temps, 0, sizeof(temps));
            assert(ovc_file_name_list_push(
                       &temps, ovc_file_test_basename(orphan_temp)) == 0);
            assert(ovc_file_name_list_push(
                       &temps, ovc_file_test_basename(live_temp)) == 0);
            sweep_error = ovc_file_directory_clear_orphaned_staging_temps(
                staging_directory_path, &temps);
            assert(sweep_error == NULL);
            ovc_file_name_list_free(&temps);
            assert(ovc_file_native_stat_path(orphan_temp, &staging_info) != 0);
            assert(ovc_file_native_stat_path(live_temp, &staging_info) != 0);
            free(live_temp);
            free(orphan_temp);
            free(live_child);
            free(orphan_child);
        }

#if !defined(_WIN32)
        /* A symlink or a fifo wearing the staging name is classified without
         * being followed or read: the link's target survives, the fifo never
         * holds the probe, and both refuse the removal. */
        {
            char *link_target;
            ovc_file target_handle;

            link_target = ovc_path_join(directory, "link-target.bin");
            assert(link_target != NULL);
            target_handle = ovc_file_native_create_new(link_target);
            assert(target_handle != OVC_INVALID_FILE);
            assert(ovc_file_native_close(target_handle) == 0);
            assert(symlink(link_target, staging_temp) == 0);
            ovc_file_test_delete_directory_refused_naming(
                &handle,
                staging_directory_address,
                OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                "not a regular file");
            assert(ovc_file_native_stat_path(link_target, &staging_info) == 0);
            assert(ovc_file_native_unlink(staging_temp) == 0);
            assert(ovc_file_native_unlink(link_target) == 0);
            free(link_target);

            assert(mkfifo(staging_temp, 0600) == 0);
            ovc_file_test_delete_directory_refused_naming(
                &handle,
                staging_directory_address,
                OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                "not a regular file");
            assert(ovc_file_native_unlink(staging_temp) == 0);

            /* A fifo whose mode denies read, and a socket: neither can be
             * opened as a file, and both must still read as not a regular
             * file rather than as the retryable errno the open gives. */
            assert(mkfifo(staging_temp, 0200) == 0);
            ovc_file_test_delete_directory_refused_naming(
                &handle,
                staging_directory_address,
                OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                "not a regular file");
            assert(ovc_file_native_unlink(staging_temp) == 0);
            {
                char *socket_path;
                struct sockaddr_un address;
                int socket_fd;

                socket_path = ovc_path_join(staging_directory_path,
                                            ".s.1.2.3.tmp");
                assert(socket_path != NULL);
                assert(ovc_file_is_clearable_staging_temp_name(".s.1.2.3.tmp"));
                socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
                assert(socket_fd >= 0);
                memset(&address, 0, sizeof(address));
                address.sun_family = AF_UNIX;
                if (strlen(socket_path) < sizeof(address.sun_path)) {
                    memcpy(address.sun_path, socket_path, strlen(socket_path));
                    assert(bind(socket_fd, (struct sockaddr *)&address,
                                sizeof(address)) == 0);
                    ovc_file_test_delete_directory_refused_naming(
                        &handle,
                        staging_directory_address,
                        OvStoragePlugin_ErrorCode_DirectoryNotEmpty,
                        "not a regular file");
                    assert(ovc_file_native_unlink(socket_path) == 0);
                }
                assert(close(socket_fd) == 0);
                free(socket_path);
            }

            /* A regular file whose leading segment is not UTF-8 is an object
             * on the Rust host; this removal must leave it standing. */
            {
                char *foreign_name;
                ovc_file foreign_handle;

                foreign_name = ovc_path_join(staging_directory_path,
                                             ".\xFF.1.2.3.tmp");
                assert(foreign_name != NULL);
                foreign_handle = ovc_file_native_create_new(foreign_name);
                if (foreign_handle == OVC_INVALID_FILE && errno == EILSEQ) {
                    /* APFS refuses names that are not UTF-8, so no such
                     * object can exist there to keep. */
                    (void)fprintf(stderr,
                                  "skipping non-UTF-8 staging-shape name: "
                                  "the filesystem refuses it\n");
                    (void)fflush(stderr);
                } else {
                    assert(foreign_handle != OVC_INVALID_FILE);
                    assert(ovc_file_native_close(foreign_handle) == 0);
                    ovc_file_test_delete_directory_refused(
                        &handle,
                        staging_directory_address,
                        OvStoragePlugin_ErrorCode_DirectoryNotEmpty);
                    assert(ovc_file_native_stat_path(foreign_name,
                                                     &staging_info) == 0);
                    assert(ovc_file_native_unlink(foreign_name) == 0);
                }
                free(foreign_name);
            }
        }

        /* A copy staged from a write-only source carries that mode; the
         * probe falls back to a write-only open and the orphan still clears.
         * Root reads anything, so the case is checked for its premise. */
        {
            ovc_file mode_handle;

            mode_handle = ovc_file_native_create_new(staging_temp);
            assert(mode_handle != OVC_INVALID_FILE);
            assert(ovc_file_native_close(mode_handle) == 0);
            assert(chmod(staging_temp, 0200) == 0);
            mode_handle = ovc_file_native_open_read(staging_temp);
            if (mode_handle == OVC_INVALID_FILE) {
                ovc_file_test_delete_directory(&handle,
                                               staging_directory_address);
                assert(ovc_file_native_stat_path(staging_temp,
                                                 &staging_info) != 0);
                ovc_file_test_create_directory(&handle,
                                               staging_directory_address);
            } else {
                assert(ovc_file_native_close(mode_handle) == 0);
                assert(ovc_file_native_unlink(staging_temp) == 0);
            }
        }
#endif

        /* The sweep holds one descriptor at a time, so many orphans clear
         * in one removal; under a reduced descriptor limit this is the case
         * that discriminates. */
        {
            unsigned int index;

            for (index = 0; index < 600; ++index) {
                char child_name[64];
                char *many_child;
                char *many_temp;
                ovc_file many_handle;

                (void)snprintf(child_name, sizeof(child_name),
                               "child-%u.bin", index);
                many_child = ovc_path_join(staging_directory_path, child_name);
                assert(many_child != NULL);
                many_temp = ovc_file_temp_sibling(many_child, index);
                assert(many_temp != NULL);
                many_handle = ovc_file_native_create_new(many_temp);
                assert(many_handle != OVC_INVALID_FILE);
                assert(ovc_file_native_close(many_handle) == 0);
                free(many_temp);
                free(many_child);
            }
        }
        ovc_file_test_delete_directory(&handle, staging_directory_address);
        assert(ovc_file_native_stat_path(staging_directory_path,
                                         &staging_info) != 0);
        free(staging_temp);
        free(staging_child);
        free(staging_directory_path);
        free(staging_directory_address);
    }

#if defined(_WIN32)
    {
        char *real_target_address;
        char *real_target_path;
        char *real_target_sentinel;
        char *vlink_address;
        char *vlink_path;
        wchar_t *real_target_wide;
        wchar_t *vlink_wide;
        DWORD link_attributes;
        ovc_file_stat target_info;
        ovc_file_test_completion completion;

        /* Exercise the Win32 no-follow classifier, not just its tag helper:
         * delete_directory must open the directory symlink itself, identify
         * its name-surrogate tag, and refuse it without scanning or removing
         * anything in the target.  The Windows CI runner is elevated; the
         * unprivileged flag also supports non-elevated development machines
         * with Developer Mode enabled. */
        real_target_address = ovc_file_join_address(root_url,
                                                    "vlink-target",
                                                    true);
        ovc_file_test_create_directory(&handle, real_target_address);
        path_error = NULL;
        real_target_path = ovc_file_url_to_path(real_target_address,
                                                &path_error);
        assert(path_error == NULL);
        real_target_sentinel = ovc_path_join(real_target_path, "sentinel");
        assert(real_target_sentinel != NULL);
        assert(ovc_file_native_mkdir(real_target_sentinel) == 0);

        vlink_address = ovc_file_join_address(root_url, "vlink", true);
        path_error = NULL;
        vlink_path = ovc_file_url_to_path(vlink_address, &path_error);
        assert(path_error == NULL);
        real_target_wide = ovc_file_utf8_to_wide(real_target_path);
        vlink_wide = ovc_file_utf8_to_wide(vlink_path);
        assert(real_target_wide != NULL);
        assert(vlink_wide != NULL);
        assert(CreateSymbolicLinkW(
            vlink_wide,
            real_target_wide,
            SYMBOLIC_LINK_FLAG_DIRECTORY |
                SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));

        /* A jail has to resolve the link to place it, so a link that
         * refuses its attribute open is refused under `confine_to_root`. */
        {
            OvStoragePlugin_CreateBackendRequest confined_create =
                ovc_file_test_create_backend_request();
            OvStoragePlugin_LayerHandle confined;
            OvStoragePlugin_Error *confined_error = NULL;
            char *confined_id;

            memset(&confined, 0, sizeof(confined));
            assert(ovc_file_create_backend(NULL, &confined_create, &confined,
                                           &confined_error) ==
                   OvStoragePlugin_FFI_STATUS_OK);
            assert(confined_error == NULL);
            confined_id = ovc_file_test_confined_connection_id(&confined,
                                                               root_url);
            ovc_file_test_win32_refuse_attributes("vlink",
                                                  ERROR_ACCESS_DENIED);
            ovc_file_test_stat_call(&confined, vlink_address, &completion);
            ovc_file_test_expect_error(
                "stat refused reparse point", &completion,
                OvStoragePlugin_ErrorCode_PermissionDenied,
                "resolve file path");
            ovc_file_test_win32_refuse_attributes(NULL, 0);
            free(confined_id);
            confined.vtable->drop(confined.state);
        }

        ovc_file_test_delete_directory_refused(
            &handle,
            vlink_address,
            OvStoragePlugin_ErrorCode_InvalidArgument);

        link_attributes = GetFileAttributesW(vlink_wide);
        assert(link_attributes != INVALID_FILE_ATTRIBUTES);
        assert((link_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
        assert((link_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0);
        assert(ovc_file_native_stat_path(real_target_path, &target_info) == 0);
        assert(target_info.is_directory);
        assert(ovc_file_native_stat_path(real_target_sentinel,
                                         &target_info) == 0);
        assert(target_info.is_directory);

        assert(ovc_win32_remove_directory(vlink_wide, ovc_win32_transient_deadline_after(
            OVC_EMBEDDED_TEST_HELD_NAME_WAIT_NS)));
        assert(ovc_file_native_rmdir(real_target_sentinel) == 0);
        ovc_file_test_delete_directory(&handle, real_target_address);
        free(vlink_wide);
        free(real_target_wide);
        free(vlink_path);
        free(vlink_address);
        free(real_target_sentinel);
        free(real_target_path);
        free(real_target_address);
    }
#endif

#if !defined(_WIN32)
    {
        char *real_target_address;
        char *real_target_path;
        char *real_target_sentinel;
        char *vlink_address;
        char *vlink_path;
        struct stat link_info;
        struct stat target_info;

        /* A link at the addressed path is operator-managed state, so
         * delete_directory must refuse it before scanning through its
         * target; the sentinel inside the target proves nothing was
         * touched. */
        real_target_address = ovc_file_join_address(root_url,
                                                    "vlink-target",
                                                    true);
        ovc_file_test_create_directory(&handle, real_target_address);
        path_error = NULL;
        real_target_path = ovc_file_url_to_path(real_target_address,
                                                &path_error);
        assert(path_error == NULL);
        real_target_sentinel = ovc_path_join(real_target_path, "sentinel");
        assert(real_target_sentinel != NULL);
        assert(ovc_file_native_mkdir(real_target_sentinel) == 0);

        vlink_address = ovc_file_join_address(root_url, "vlink", true);
        path_error = NULL;
        vlink_path = ovc_file_url_to_path(vlink_address, &path_error);
        assert(path_error == NULL);
        assert(symlink(real_target_path, vlink_path) == 0);

        ovc_file_test_delete_directory_refused(
            &handle,
            vlink_address,
            OvStoragePlugin_ErrorCode_InvalidArgument);

        assert(lstat(vlink_path, &link_info) == 0);
        assert(S_ISLNK(link_info.st_mode));
        assert(stat(real_target_path, &target_info) == 0);
        assert(S_ISDIR(target_info.st_mode));
        assert(stat(real_target_sentinel, &target_info) == 0);
        assert(S_ISDIR(target_info.st_mode));

        assert(unlink(vlink_path) == 0);
        assert(rmdir(real_target_sentinel) == 0);
        ovc_file_test_delete_directory(&handle, real_target_address);
        free(vlink_path);
        free(vlink_address);
        free(real_target_sentinel);
        free(real_target_path);
        free(real_target_address);
    }

    {
        char *linked_directory_address;
        char *linked_directory_path;
        char *linked_metadata_directory;
        char *outside_directory;
        char *outside_canary;
        ovc_file canary_handle;
        struct stat canary_info;

        /* A symlink named `.ovstorage-meta` is ordinary content like any
         * other entry: delete_directory reports DirectoryNotEmpty and never
         * opens the link.  Plant an outside directory holding a canary,
         * point the link at it, and assert the refusal leaves the link, the
         * canary, and its directory untouched. */
        linked_directory_address = ovc_file_join_address(root_url,
                                                         "linked-meta",
                                                         true);
        ovc_file_test_create_directory(&handle, linked_directory_address);
        path_error = NULL;
        linked_directory_path = ovc_file_url_to_path(linked_directory_address,
                                                     &path_error);
        assert(path_error == NULL);
        linked_metadata_directory = ovc_path_join(linked_directory_path,
                                                  ".ovstorage-meta");
        assert(linked_metadata_directory != NULL);
        outside_directory = ovc_path_join(directory, "sweep-outside");
        assert(outside_directory != NULL);
        assert(ovc_file_native_mkdir(outside_directory) == 0);
        outside_canary = ovc_path_join(outside_directory, "canary.txt");
        assert(outside_canary != NULL);
        canary_handle = ovc_file_native_create_new(outside_canary);
        assert(canary_handle != OVC_INVALID_FILE);
        assert(ovc_file_native_close(canary_handle) == 0);
        assert(symlink(outside_directory, linked_metadata_directory) == 0);

        ovc_file_test_delete_directory_refused(
            &handle,
            linked_directory_address,
            OvStoragePlugin_ErrorCode_DirectoryNotEmpty);

        /* The link, its target, and the canary are all untouched. */
        assert(stat(outside_canary, &canary_info) == 0);
        assert(lstat(linked_metadata_directory, &canary_info) == 0);
        assert(S_ISLNK(canary_info.st_mode));

        assert(unlink(linked_metadata_directory) == 0);
        ovc_file_test_delete_directory(&handle, linked_directory_address);
        assert(unlink(outside_canary) == 0);
        assert(rmdir(outside_directory) == 0);
        free(outside_canary);
        free(outside_directory);
        free(linked_metadata_directory);
        free(linked_directory_path);
        free(linked_directory_address);
    }
#endif

#if !defined(_WIN32)
    {
        char *dangling_address;
        char *dangling_path;
        struct stat link_info;

        dangling_address = ovc_file_join_address(root_url,
                                                  "dangling-link",
                                                  false);
        path_error = NULL;
        dangling_path = ovc_file_url_to_path(dangling_address, &path_error);
        assert(path_error == NULL);
        assert(symlink("missing-target", dangling_path) == 0);
        ovc_file_test_delete(&handle, dangling_address);
        errno = 0;
        assert(lstat(dangling_path, &link_info) != 0);
        assert(errno == ENOENT);
        free(dangling_path);
        free(dangling_address);
    }

    /* Ask #2: `stat` on a dangling symlink must report the link itself
     * (2.x's `native::stat` fell back to `lstat` for exactly this), not
     * `NotFound` -- the link is a real, present object even though its
     * target is not. */
    {
        char *dangling_address;
        char *dangling_path;
        OvStoragePlugin_StatRequest request;
        ovc_file_test_completion completion;
        OvStoragePlugin_ObjectInfo *result;

        dangling_address = ovc_file_join_address(root_url,
                                                  "dangling-stat-link",
                                                  false);
        path_error = NULL;
        dangling_path = ovc_file_url_to_path(dangling_address, &path_error);
        assert(path_error == NULL);
        assert(symlink("missing-stat-target", dangling_path) == 0);

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.address = ovc_file_owned_string(dangling_address);
        request.options.struct_size = sizeof(request.options);
        ovc_file_test_completion_init(&completion);
        handle.vtable->stat(handle.state,
                            &request,
                            NULL,
                            ovc_file_test_complete,
                            &completion);
        ovc_file_test_expect_success("stat dangling link", &completion);
        result = (OvStoragePlugin_ObjectInfo *)completion.result;
        assert(result != NULL);
        /* `OvStoragePlugin_ObjectKindV1` has no dedicated symlink kind, so
         * the fallback's answer is classified `File` like any other
         * non-directory -- the meaningful check is that this is the
         * *link's own* lstat, not a failed follow onto the (absent)
         * target: its reported size is the length of the stored target
         * path string ("missing-stat-target", 20 bytes), which no real
         * target file at this address could coincidentally produce, since
         * none exists. */
        assert(result->size.present);
        assert(result->size.value == strlen("missing-stat-target"));
        ovc_file_object_info_clear(result);
        ovc_abi_free(result);

        assert(unlink(dangling_path) == 0);
        free(dangling_path);
        free(dangling_address);
    }

    /* Ask #3: a dangling symlink at a copy/rename destination occupies its
     * directory entry -- `no_overwrite` (`IfDestExistsTag_Fail`) must refuse
     * to replace it (AlreadyExists), not treat the follow-only ENOENT as
     * "nothing here" and let the rename/copy clobber the link, and
     * `if_match_etag` must report a mismatch (PreconditionFailed) rather
     * than NotFound. */
    {
        char *source_address;
        char *source_path;
        char *dangling_address;
        char *dangling_path;
        OvStoragePlugin_CopyRequest request;
        ovc_file_test_completion completion;
        char link_target[64];
        ssize_t link_length;

        source_address =
            ovc_file_join_address(root_url, "dangling-precondition-source.txt", false);
        path_error = NULL;
        source_path = ovc_file_url_to_path(source_address, &path_error);
        assert(path_error == NULL);
        {
            FILE *f = fopen(source_path, "wb");
            assert(f != NULL);
            assert(fwrite("payload", 1, 7, f) == 7);
            assert(fclose(f) == 0);
        }

        dangling_address =
            ovc_file_join_address(root_url, "dangling-precondition-dest", false);
        path_error = NULL;
        dangling_path = ovc_file_url_to_path(dangling_address, &path_error);
        assert(path_error == NULL);
        assert(symlink("missing-precondition-target", dangling_path) == 0);

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.source = ovc_file_owned_string(source_address);
        request.destination = ovc_file_owned_string(dangling_address);
        request.options.struct_size = sizeof(request.options);
        request.options.if_dest.tag = OvStoragePlugin_IfDestExistsTag_Fail;
        ovc_file_test_completion_init(&completion);
        handle.vtable->copy(handle.state,
                            &request,
                            NULL,
                            ovc_file_test_complete,
                            &completion);
        ovc_file_test_completion_wait(&completion);
        if (completion.status != OvStoragePlugin_FFI_STATUS_ERR ||
            completion.error == NULL ||
            completion.error->code != OvStoragePlugin_ErrorCode_AlreadyExists) {
            (void)fprintf(stderr,
                          "no_overwrite copy onto a dangling destination "
                          "link: status=%d code=%d (expected refusal with "
                          "AlreadyExists)\n",
                          (int)completion.status,
                          completion.error == NULL
                              ? -1
                              : (int)completion.error->code);
            (void)fflush(stderr);
        }
        assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
        assert(completion.error != NULL);
        assert(completion.error->code == OvStoragePlugin_ErrorCode_AlreadyExists);
        assert(completion.result == NULL);
        ovc_file_error_destroy(completion.error);

        /* The link itself, not a real file, must still occupy the
         * destination, and it must still point at its original target. */
        errno = 0;
        link_length = readlink(dangling_path, link_target, sizeof(link_target) - 1);
        assert(link_length > 0);
        link_target[link_length] = '\0';
        assert(strcmp(link_target, "missing-precondition-target") == 0);

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.source = ovc_file_owned_string(source_address);
        request.destination = ovc_file_owned_string(dangling_address);
        request.options.struct_size = sizeof(request.options);
        request.options.if_dest.tag =
            OvStoragePlugin_IfDestExistsTag_MatchEtag;
        request.options.if_dest.match_etag.etag =
            ovc_file_owned_string("stale-etag");
        ovc_file_test_completion_init(&completion);
        handle.vtable->copy(handle.state,
                            &request,
                            NULL,
                            ovc_file_test_complete,
                            &completion);
        ovc_file_test_completion_wait(&completion);
        if (completion.status != OvStoragePlugin_FFI_STATUS_ERR ||
            completion.error == NULL ||
            completion.error->code !=
                OvStoragePlugin_ErrorCode_PreconditionFailed) {
            (void)fprintf(stderr,
                          "if_match_etag copy onto a dangling destination "
                          "link: status=%d code=%d (expected refusal with "
                          "PreconditionFailed)\n",
                          (int)completion.status,
                          completion.error == NULL
                              ? -1
                              : (int)completion.error->code);
            (void)fflush(stderr);
        }
        assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
        assert(completion.error != NULL);
        assert(completion.error->code ==
               OvStoragePlugin_ErrorCode_PreconditionFailed);
        assert(completion.result == NULL);
        ovc_file_error_destroy(completion.error);

        errno = 0;
        link_length = readlink(dangling_path, link_target, sizeof(link_target) - 1);
        assert(link_length > 0);
        link_target[link_length] = '\0';
        assert(strcmp(link_target, "missing-precondition-target") == 0);

        assert(unlink(dangling_path) == 0);
        assert(unlink(source_path) == 0);
        free(dangling_path);
        free(dangling_address);
        free(source_path);
        free(source_address);
    }

    /* Unexaminable links are absent from both a listing and the changes
     * reported against an empty watch baseline. */
    {
        char *scan_dir = ovc_path_join(directory, "link-scan");
        char *private_dir = ovc_path_join(directory, "link-targets");
        char *target = ovc_path_join(private_dir, "target");
        char *scan_url = ovc_file_path_to_url(scan_dir, true);
        char *ok_url = ovc_file_join_address(scan_url, "ok", false);
        char *link_url = ovc_file_join_address(scan_url, "target-link", false);
        ovc_file_watch_snapshot before, after;
        ovc_file_watch_changes changes;
        ovc_file_item_vector page = {0};
        struct stat info;
        bool can_follow;
        size_t expected;
        int scan_fd;
        int fd;

        assert(mkdir(scan_dir, 0700) == 0);
        assert(mkdir(private_dir, 0700) == 0);
        fd = open(target, O_CREAT | O_EXCL | O_WRONLY, 0600);
        assert(fd >= 0 && close(fd) == 0);
        assert(chmod(private_dir, 0000) == 0);
        /* Privileged callers can still follow the link through mode 000. */
        can_follow = stat(target, &info) == 0;
        assert(can_follow || errno == EACCES);
        expected = can_follow ? 2 : 1;

        assert(ovc_file_watch_snapshot_scan(handle.state, scan_dir, NULL, NULL,
                                            false,
                                            NULL, &before, NULL) == NULL);
        assert(before.len == 0);
        scan_fd = open(scan_dir, O_RDONLY);
        assert(scan_fd >= 0);
        assert(symlinkat("../link-targets/target", scan_fd, "target-link") == 0);
        assert(symlinkat("missing", scan_fd, "dangling") == 0);
        fd = openat(scan_fd, "ok", O_CREAT | O_EXCL | O_WRONLY, 0600);
        assert(fd >= 0 && close(fd) == 0);

        ovc_file_test_drain_list(
            ovc_file_test_list_open(&handle, scan_url, 0, NULL), &page);
        assert(page.len == expected);
        assert(ovc_file_slice_equals(&page.items[0].address, ok_url));
        if (can_follow) {
            assert(ovc_file_slice_equals(&page.items[1].address, link_url));
        }
        ovc_file_item_vector_clear(&page);

        assert(ovc_file_watch_snapshot_scan(handle.state, scan_dir, NULL, NULL,
                                            false,
                                            &before, &after, NULL) == NULL);
        assert(ovc_file_watch_diff(&before, &after, &changes) == NULL);
        assert(changes.len == expected);
        assert(changes.items[0].kind == OvStoragePlugin_ChangeKind_Created);
        assert(strcmp(changes.items[0].address, ok_url) == 0);
        if (can_follow) {
            assert(changes.items[1].kind == OvStoragePlugin_ChangeKind_Created);
            assert(strcmp(changes.items[1].address, link_url) == 0);
        }
        ovc_file_watch_changes_clear(&changes);
        ovc_file_watch_snapshot_clear(&after);
        ovc_file_watch_snapshot_clear(&before);

        assert(unlinkat(scan_fd, "target-link", 0) == 0);
        assert(unlinkat(scan_fd, "dangling", 0) == 0);
        assert(unlinkat(scan_fd, "ok", 0) == 0);
        assert(close(scan_fd) == 0);
        assert(chmod(private_dir, 0700) == 0);
        assert(unlink(target) == 0);
        assert(rmdir(private_dir) == 0);
        assert(rmdir(scan_dir) == 0);
        free(link_url);
        free(ok_url);
        free(scan_url);
        free(target);
        free(private_dir);
        free(scan_dir);
    }
#endif

#if defined(_WIN32)
    {
        /* The dangling-link fallback (`ovc_file_native_stat_path_or_link`)
         * must perform an exact, no-follow lookup of the requested path and
         * never hand it to a directory-enumeration API: `*` and `?` are
         * wildcards to `FindFirstFileW`, so a literal address containing
         * one could otherwise match and disclose an unrelated sibling
         * file's metadata.  Neither `*` nor `?` can appear in a real
         * Windows filename, so the exact-match first lookup always fails
         * for this address and the fallback always runs; the only question
         * is whether it answers with the wildcard's absence (correct) or
         * with a sibling file's stat (the leak this test guards against). */
        char *victim_address;
        char *victim_path;
        char *probe_address;
        FILE *victim_file;
        OvStoragePlugin_StatRequest request;
        ovc_file_test_completion completion;

        victim_address =
            ovc_file_join_address(root_url, "secret.txt", false);
        path_error = NULL;
        victim_path = ovc_file_url_to_path(victim_address, &path_error);
        assert(path_error == NULL);
        victim_file = ovc_file_test_fopen(victim_path, "wb");
        assert(victim_file != NULL);
        assert(fwrite("s3cr3t-payload", 1, 14, victim_file) == 14);
        assert(fclose(victim_file) == 0);

        probe_address = ovc_file_join_address(root_url, "secret*", false);

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.address = ovc_file_owned_string(probe_address);
        request.options.struct_size = sizeof(request.options);
        ovc_file_test_completion_init(&completion);
        handle.vtable->stat(handle.state,
                            &request,
                            NULL,
                            ovc_file_test_complete,
                            &completion);
        ovc_file_test_completion_wait(&completion);
        if (completion.status != OvStoragePlugin_FFI_STATUS_ERR ||
            completion.error == NULL ||
            completion.error->code != OvStoragePlugin_ErrorCode_NotFound) {
            (void)fprintf(stderr,
                          "stat of a literal wildcard address must report "
                          "NotFound, not disclose a sibling file's "
                          "metadata: status=%d code=%d\n",
                          (int)completion.status,
                          completion.error == NULL
                              ? -1
                              : (int)completion.error->code);
            (void)fflush(stderr);
        }
        assert(completion.status == OvStoragePlugin_FFI_STATUS_ERR);
        assert(completion.error != NULL);
        assert(completion.error->code == OvStoragePlugin_ErrorCode_NotFound);
        assert(completion.result == NULL);
        ovc_file_error_destroy(completion.error);

        assert(ovc_file_native_unlink(victim_path) == 0);
        free(victim_path);
        free(victim_address);
        free(probe_address);
    }
#endif

    {
        char *move_source_address;
        char *move_destination_address;
        char *move_source_path;
        char *move_destination_path;
        ovc_file_task move_task;
        ovc_file_stat moved_info;
        ovc_file_stat move_probe;
        OvStoragePlugin_Error *move_error;

        /* The EXDEV rename fallback drives ovc_file_copy_regular_staged with
         * move_source set so the source is retired inside the same publish
         * critical section as the identity re-check.  EXDEV itself needs two
         * filesystems, so exercise the helper directly: the destination must
         * carry the bytes and the source must be gone on success. */
        move_source_address = ovc_file_join_address(root_url,
                                                    "move-source.txt",
                                                    false);
        move_destination_address = ovc_file_join_address(
            root_url, "move-destination.txt", false);
        ovc_file_test_write(&handle,
                            move_source_address,
                            first_payload,
                            sizeof(first_payload) - 1);
        path_error = NULL;
        move_source_path = ovc_file_url_to_path(move_source_address,
                                                &path_error);
        assert(path_error == NULL);
        move_destination_path = ovc_file_url_to_path(
            move_destination_address, &path_error);
        assert(path_error == NULL);
        memset(&move_task, 0, sizeof(move_task));
        move_task.kind = OVC_FILE_TASK_RENAME;
        move_task.layer = (ovc_file_layer *)handle.state;
        move_error = NULL;
        assert(ovc_file_copy_regular_staged(
                   &move_task,
                   move_source_path,
                   move_destination_path,
                   NULL,
                   OvStoragePlugin_IfDestExistsTag_Overwrite,
                   NULL,
                   true,
                   &moved_info,
                   &move_error) == 0);
        assert(move_error == NULL);
        assert(moved_info.size == sizeof(first_payload) - 1);
        errno = 0;
        assert(ovc_file_native_stat_path(move_source_path,
                                         &move_probe) != 0);
        assert(errno == ENOENT);
        assert(ovc_file_native_stat_path(move_destination_path,
                                         &move_probe) == 0);
        assert(move_probe.size == sizeof(first_payload) - 1);
        ovc_file_test_delete(&handle, move_destination_address);
        free(move_destination_path);
        free(move_source_path);
        free(move_destination_address);
        free(move_source_address);
    }

    ovc_file_test_delete(&handle, renamed_address);
    ovc_file_test_delete(&handle, renamed_address);
    ovc_file_test_delete(&handle, first_address);
    ovc_file_test_delete(&handle, second_address);

#if !defined(_WIN32)
    {
        char *out_link_address;
        char *out_link_path;

        OvStoragePlugin_ListEntryStream *link_stream;
        ovc_file_item_vector link_listed;
        OvStoragePlugin_CreateBackendRequest confined_create;
        OvStoragePlugin_LayerHandle confined;
        OvStoragePlugin_Error *confined_error;
        ovc_file_test_completion link_completion;
        char *confined_id;

        /* An in-root symlink resolving outside the root is part of the tree
         * an unconfined root serves: it is listed and its address resolves. */
        out_link_address = ovc_file_join_address(root_url,
                                                 "out-link",
                                                 false);
        path_error = NULL;
        out_link_path = ovc_file_url_to_path(out_link_address, &path_error);
        assert(path_error == NULL);
        assert(symlink("/", out_link_path) == 0);
        memset(&link_listed, 0, sizeof(link_listed));
        link_stream = ovc_file_test_list_open(&handle, root_url, 0, NULL);
        ovc_file_test_drain_list(link_stream, &link_listed);
        assert(link_listed.len == 1);
        ovc_file_item_vector_clear(&link_listed);
        ovc_file_test_root_info_call(&handle, out_link_address,
                                     &link_completion);
        ovc_file_test_expect_success("root_info_for an escaping link",
                                     &link_completion);
        ovc_file_root_info_clear(
            (OvStoragePlugin_RootInfo *)link_completion.result);
        ovc_abi_free(link_completion.result);

        /* Under `confine_to_root` the same link is refused, and list SKIPS
         * it rather than failing the enumeration. */
        confined_create = ovc_file_test_create_backend_request();
        memset(&confined, 0, sizeof(confined));
        confined_error = NULL;
        assert(ovc_file_create_backend(NULL, &confined_create, &confined,
                                       &confined_error) ==
               OvStoragePlugin_FFI_STATUS_OK);
        assert(confined_error == NULL);
        confined_id = ovc_file_test_confined_connection_id(&confined, root_url);
        ovc_file_test_empty_list(&confined, root_url);
        ovc_file_test_root_info_call(&confined, out_link_address,
                                     &link_completion);
        ovc_file_test_expect_error(
            "root_info_for an escaping link under confine_to_root",
            &link_completion,
            OvStoragePlugin_ErrorCode_PermissionDenied,
            "resolves outside the configured root");
        free(confined_id);
        confined.vtable->drop(confined.state);
        assert(unlink(out_link_path) == 0);
        free(out_link_path);
        free(out_link_address);
    }
#endif

    ovc_file_test_connections(&handle, connection_id);
    {
        OvStoragePlugin_ListAddressRootsRequest request;
        ovc_file_test_completion completion;
        OvStoragePlugin_ListAddressRootsResult *result;

        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        ovc_file_test_completion_init(&completion);
        handle.vtable->list_address_roots(handle.state,
                                          &request,
                                          NULL,
                                          ovc_file_test_complete,
                                          &completion);
        ovc_file_test_expect_success("namespace_slots", &completion);
        result =
            (OvStoragePlugin_ListAddressRootsResult *)completion.result;
        assert(result != NULL);
#if defined(_WIN32)
        /* Removing the last connection leaves the Layer unscoped again, so
         * it publishes the synthetic root. */
        assert(result->snapshot.roots.len == 1);
        ovc_file_test_assert_scheme_root(&result->snapshot.roots.ptr[0]);
#else
        assert(result->snapshot.roots.len == 0);
#endif
        ovc_file_test_address_roots_free(result);
    }
    handle.vtable->drop(handle.state);

#if defined(_WIN32)
    assert(ovc_win32_remove_directory(directory_wide, ovc_win32_transient_deadline_after(
            OVC_EMBEDDED_TEST_HELD_NAME_WAIT_NS)));
#else
    assert(rmdir(directory) == 0);
#endif
    free(connection_id);
    free(first_path);
    free(child_directory_address);
    free(parent_directory_address);
    free(renamed_address);
    free(copied_address);
    free(first_address);
    free(second_address);
    free(root_url);
#if defined(_WIN32)
    free(directory);
#endif
    return 0;
}

#endif /* OVC_FILE_BACKEND_TEST_MAIN */
