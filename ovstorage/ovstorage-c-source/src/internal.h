/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Private portability interface for the pure-C ovstorage implementation.
 */

/*
 * This header must be the first include in every ovstorage-c-source
 * translation unit.  In particular, these feature-test macros have to be
 * visible before any libc header is included.
 */
#if !defined(_WIN32)
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
/* Darwin extensions supply flock, O_NOFOLLOW, _SC_NPROCESSORS_ONLN and
 * pthread_cond_timedwait_relative_np alongside the POSIX interfaces. */
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if _POSIX_C_SOURCE < 200809L
#error "ovstorage-c-source requires _POSIX_C_SOURCE >= 200809L"
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#if _XOPEN_SOURCE < 700
#error "ovstorage-c-source requires _XOPEN_SOURCE >= 700"
#endif
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#endif

#ifndef OVSTORAGE_C_SOURCE_INTERNAL_H
#define OVSTORAGE_C_SOURCE_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ovstorage.h"
#include "ovstorage_plugin.h"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
/* SRW locks and condition variables are available starting with Vista. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <windows.h>

#include "win32_file_primitives.h"

typedef struct ovc_thread {
    HANDLE handle;
    int joinable;
} ovc_thread;

typedef struct ovc_mutex {
    SRWLOCK native;
} ovc_mutex;

typedef struct ovc_cond {
    CONDITION_VARIABLE native;
} ovc_cond;

typedef HMODULE ovc_dlhandle;
typedef HANDLE ovc_file;
typedef intptr_t ovc_ssize_t;

#define OVC_MUTEX_INITIALIZER { SRWLOCK_INIT }
#define OVC_COND_INITIALIZER { CONDITION_VARIABLE_INIT }
#define OVC_INVALID_FILE INVALID_HANDLE_VALUE
#define OVC_PATH_SEPARATOR '\\'

#else

#include <pthread.h>
#include <sys/types.h>

typedef struct ovc_thread {
    pthread_t handle;
    int joinable;
} ovc_thread;

typedef struct ovc_mutex {
    pthread_mutex_t native;
} ovc_mutex;

typedef struct ovc_cond {
    pthread_cond_t native;
    /* Nonzero when the condition waits against CLOCK_MONOTONIC (set by
     * ovc_cond_init where the platform supports it). */
    int monotonic;
} ovc_cond;

typedef void *ovc_dlhandle;
typedef int ovc_file;
typedef ssize_t ovc_ssize_t;

#define OVC_MUTEX_INITIALIZER { PTHREAD_MUTEX_INITIALIZER }
#define OVC_COND_INITIALIZER { PTHREAD_COND_INITIALIZER, 0 }
#define OVC_INVALID_FILE (-1)
#define OVC_PATH_SEPARATOR '/'

#endif

/*
 * Private value representations.
 *
 * ovstorage_error_t and ovstorage_bytes_t are complete public structs in
 * ovstorage.h, so they cannot be defined again here.  These aliases record
 * that their public layouts are also the pure-C implementation layouts.
 * Error messages are plain C allocations released with free().
 * Bytes::free_ctx names either a plain C allocation released with free(),
 * a plugin-ABI allocation released with ovc_abi_free(), marked by the
 * low address bit, or a read-only file mapping record (mapped_bytes.c),
 * marked by bit 1. Both allocators return pointers aligned to at least 8,
 * leaving both bits available for the tags; that includes the malloc
 * pointers a caller's write-stream chunk hands ovstorage_destroy_bytes.
 * Bytes::data borrows from the allocation or mapping free_ctx names and is
 * never released separately.
 */
typedef ovstorage_error_t ovc_error;
typedef ovstorage_bytes_t ovc_bytes;

#define OVC_BYTES_OWNER_MAPPING_TAG ((uintptr_t)2)
#define OVC_BYTES_OWNER_TAG_MASK ((uintptr_t)3)

void ovc_bytes_adopt_abi(ovstorage_bytes_t *out,
                         uint8_t *abi_allocation,
                         size_t len);
bool ovc_bytes_owner_is_abi(const ovstorage_bytes_t *bytes);

/* Whether a whole-object read of `size` bytes should be delivered as a
 * mapping: mapping is supported here, OVSTORAGE_C_MMAP is not "0", and
 * `size` is above OVSTORAGE_C_MMAP_MIN_BYTES (default 64 KiB). Both
 * variables are read once per process. */
bool ovc_mapped_bytes_wanted(uint64_t size);
/* Open `path` read-only for mapping, or NULL. On Win32 the handle shares
 * the file for reading and deletion only. */
FILE *ovc_mapped_bytes_open(const char *path);
/* Map the first `len` bytes of `file` read-only into `out`, moving `*lease`
 * (when non-NULL) into the mapping record and clearing it. -1 leaves `out`
 * and `*lease` untouched. `file` may be closed once this returns. */
int ovc_mapped_bytes_map(FILE *file,
                         size_t len,
                         OvStoragePlugin_LeaseHandle *lease,
                         ovstorage_bytes_t *out);
bool ovc_bytes_owner_is_mapping(const ovstorage_bytes_t *bytes);
/* Unmap, then release the lease, then free the record `free_ctx` names. */
void ovc_mapped_bytes_release(void *free_ctx);

/* GCC/Clang __sync builtins and Win32 Interlocked operations use this field. */
typedef struct ovc_ref_count {
    volatile long value;
} ovc_ref_count;

#define OVC_REF_COUNT_INITIALIZER { 1L }

typedef ovstorage_metadata_entry_t ovc_metadata_entry;

/* An owned byte slice.  ptr is not required to be NUL-terminated. */
typedef struct ovc_string_slice {
    char *ptr;
    size_t len;
} ovc_string_slice;

typedef union ovc_config_value_payload {
    char *string;
    int64_t integer;
    bool boolean;
} ovc_config_value_payload;

struct OvStorage_ConfigValue {
    ovstorage_config_value_kind_t kind;
    ovc_config_value_payload payload;
};

struct OvStorage_UpdateMetadataOptions {
    ovc_metadata_entry *set_entries;
    size_t set_len;
    size_t set_capacity;
    char **remove_keys;
    size_t remove_len;
    size_t remove_capacity;
};

typedef void (*ovc_local_delegate_release_fn)(void *context);

struct OvStorage_LocalDelegate {
    char *path;
    ovstorage_info_t *info;
    ovc_local_delegate_release_fn release;
    void *release_context;
};

typedef struct ovc_kind_descriptor {
    int32_t layer_type;
    ovc_string_slice kind;
    ovc_string_slice display_name;
} ovc_kind_descriptor;

/*
 * Descriptor slices point into string_storage.  The storage contains exact
 * bytes with no terminators inserted; an empty valid slice therefore still
 * uses a non-NULL pointer.  Accessors reject an interior NUL at read time as
 * required by the frozen header contract.
 */
struct OvStorage_KindDescriptorList {
    ovc_kind_descriptor *items;
    size_t len;
    char *string_storage;
};

/*
 * Registry factory ownership.
 *
 * A loaded plugin has one ref-counted registration shared by all of its
 * advertised factories.  Each factory is itself ref-counted: the public
 * Plugin handle, a Registry entry, and a Stack declaration may therefore
 * retain it independently.  Releasing the final factory releases the plugin
 * registration; releasing the final registration calls plugin_vtable->drop.
 * The dynamic-library mapping is deliberately not closed (see ovc_dlopen).
 */
typedef struct ovc_plugin_registration ovc_plugin_registration;

typedef struct ovc_layer_factory {
    ovc_ref_count references;
    ovc_plugin_registration *registration;
    void *plugin_state;
    const OvStoragePlugin_PluginVTableV1 *plugin_vtable;
    const OvStoragePlugin_LayerKindDescriptor *descriptor;
    OvStoragePlugin_LayerType layer_type;
    bool accepts_connections;
    ovc_string_slice kind;
    ovc_string_slice display_name;
} ovc_layer_factory;

static inline bool ovc_factory_declares_config_key(
    const ovc_layer_factory *factory,
    const char *key)
{
    size_t index;
    size_t key_len;

    /* The registry does not vet a plugin's schema list, so a descriptor that
     * claims fields without supplying any declares nothing. */
    if (factory == NULL || factory->descriptor == NULL || key == NULL ||
        factory->descriptor->config_schema.ptr == NULL) {
        return false;
    }
    key_len = strlen(key);
    for (index = 0; index < factory->descriptor->config_schema.len; ++index) {
        const OvStoragePlugin_Str *field_key;

        field_key = &factory->descriptor->config_schema.ptr[index].key;
        if (field_key->len == key_len && field_key->ptr != NULL &&
            memcmp(field_key->ptr, key, key_len) == 0) {
            return true;
        }
    }
    return false;
}

struct OvStorage_Plugin {
    ovc_plugin_registration *registration;
    ovc_layer_factory **factories;
    size_t factory_count;
};

struct OvStorage_Registry {
    ovc_layer_factory **factories;
    size_t factory_count;
    size_t factory_capacity;
};

typedef struct ovc_config_entry {
    char *key;
    ovstorage_config_value_t *value;
} ovc_config_entry;

/* Owned eligibility metadata; no plugin registration or state is retained. */
typedef struct ovc_connection_schema {
    ovc_string_slice kind;
    bool declares_persistence_id;
} ovc_connection_schema;

/*
 * Mutable Stack-builder recording.
 *
 * The first declaration of each kind pins its registry-resolved factory, and
 * later declarations of that kind retain the same factory (matching the frozen
 * first-factory-wins builder).  Each declaration still snapshots layer_type
 * from the descriptor resolved by its own add_layer call.  Successful add_layer
 * calls also copy registered backend schema metadata for connection-config
 * eligibility, including kinds with no declared layer.  The latest supplied
 * Registry updates these snapshots; a layer's pinned factory takes precedence.
 * Callers may destroy the Registry (and original Plugin handle) before building
 * or destroying the Stack.  Edges are recorded by instance name rather than
 * by declaration position.  This recording phase validates that named endpoints
 * already exist and that set_inner/set_children target the right layer type.
 *
 * Whole-graph shape rules remain build-time concerns: build chooses the graph
 * reachable from root (leaving orphan declarations uninstantiated), rejects
 * cycles/repeated references, and rejects required edges left unset (for
 * example, a wrapper without inner).  Recording an edge therefore never walks
 * the graph and deliberately permits a self-edge until build.
 */
typedef struct ovc_stack_layer {
    char *instance_id;
    ovc_layer_factory *factory;
    OvStoragePlugin_LayerType layer_type;
    ovc_config_entry *config;
    size_t config_len;
    size_t config_capacity;
    char *inner_id;
    char **child_ids;
    size_t child_count;
} ovc_stack_layer;

typedef struct ovc_stack_connection {
    char *target;
    ovstorage_connection_request_t *request;
} ovc_stack_connection;

struct OvStorage_Stack {
    char *persistence_id;
    char *product_name;
    char *product_version;
    char *root_id;
    ovc_stack_layer *layers;
    size_t layer_count;
    size_t layer_capacity;
    ovc_connection_schema *connection_schemas;
    size_t connection_schema_count;
    ovc_stack_connection *connections;
    size_t connection_count;
    size_t connection_capacity;
};

/* The reserved connection-config keys that carry the stack product identity.
 * stack.c (seed-time precedence and the reserved-only refusal diagnostic) and
 * dispatch.c (runtime and probe request precedence) share this one predicate
 * so the two precedence rules cannot silently disagree. */
static inline bool ovc_config_key_is_product_identity(const char *key)
{
    return strcmp(key, "ovstorage_product_name") == 0 ||
           strcmp(key, "ovstorage_product_version") == 0;
}

/* Connection/auth values are copied out of plugin-ABI values before use. */
typedef struct ovc_secret_bytes {
    uint8_t *data;
    size_t len;
} ovc_secret_bytes;

typedef enum ovc_secret_value_kind {
    OVC_SECRET_VALUE_BYTES = 0,
    OVC_SECRET_VALUE_OAUTH_TOKEN = 1,
    OVC_SECRET_VALUE_FILE = 2,
    OVC_SECRET_VALUE_MTLS_CERT_PAIR = 3,
    OVC_SECRET_VALUE_SYSTEM_IDENTITY = 4
} ovc_secret_value_kind;

typedef struct ovc_secret_oauth_token {
    ovc_secret_bytes token;
    bool has_refresh;
    ovc_secret_bytes refresh;
    bool has_expires_at;
    uint64_t expires_at_unix_nanos;
} ovc_secret_oauth_token;

typedef struct ovc_secret_mtls_cert_pair {
    ovc_secret_bytes cert_pem;
    ovc_secret_bytes key_pem;
} ovc_secret_mtls_cert_pair;

typedef union ovc_secret_value_payload {
    ovc_secret_bytes bytes;
    ovc_secret_oauth_token oauth_token;
    ovc_secret_mtls_cert_pair mtls_cert_pair;
} ovc_secret_value_payload;

struct OvStorage_SecretValue {
    ovc_secret_value_kind kind;
    ovc_secret_value_payload payload;
};

typedef struct ovc_secret_entry {
    char *key;
    ovstorage_secret_value_t *value;
} ovc_secret_entry;

struct OvStorage_SecretBundle {
    ovc_secret_entry *entries;
    size_t len;
    size_t capacity;
    bool consumed;
};

struct OvStorage_ConnectionRequest {
    char *backend_kind;
    ovc_config_entry *config;
    size_t config_len;
    size_t config_capacity;
    ovstorage_secret_bundle_t credentials;
    bool persist;
    char *display_name;
    bool consumed;
};

#ifdef __cplusplus
extern "C" {
#endif

/** Worker entry point used by ovc_thread_create. */
typedef void (*ovc_thread_fn)(void *argument);

/* Thread functions return zero on success and a nonzero platform error. */
int ovc_thread_create(ovc_thread *thread, ovc_thread_fn function, void *argument);
int ovc_thread_join(ovc_thread *thread);
/* Threads ovc_thread_create started whose function has not returned, joined
 * or detached alike: every thread this copy of the C runtime owns, and no
 * thread the host or the operating system adds to the process. */
size_t ovc_thread_live_count(void);

int ovc_mutex_init(ovc_mutex *mutex);
int ovc_mutex_destroy(ovc_mutex *mutex);
int ovc_mutex_lock(ovc_mutex *mutex);
int ovc_mutex_trylock(ovc_mutex *mutex);
int ovc_mutex_unlock(ovc_mutex *mutex);

int ovc_cond_init(ovc_cond *condition);
int ovc_cond_destroy(ovc_cond *condition);
int ovc_cond_wait(ovc_cond *condition, ovc_mutex *mutex);
int ovc_cond_signal(ovc_cond *condition);
int ovc_cond_broadcast(ovc_cond *condition);

/**
 * Wait on `condition` for at most `wait_ns` nanoseconds.  Returns zero when
 * signalled, ETIMEDOUT when the wait elapsed, and another nonzero platform
 * error on failure.  The wait is measured against a monotonic clock where
 * the platform provides one, so a wall-clock step cannot stall it.  Callers
 * re-check their predicate on return, exactly as with ovc_cond_wait.
 */
int ovc_cond_timedwait_ns(ovc_cond *condition,
                          ovc_mutex *mutex,
                          uint64_t wait_ns);

/** A process-global runtime work item. */
typedef void (*ovc_runtime_task_fn)(void *argument);

/**
 * One-shot completion latch that turns an async callback into a blocking
 * internal helper.  Completion is sticky, so completing before wait is safe.
 * A runtime worker must not wait for work submitted to the same fixed-size
 * pool: exhausting every worker that way would deadlock.
 */
typedef struct ovc_completion_latch {
    ovc_mutex mutex;
    ovc_cond condition;
    int completed;
} ovc_completion_latch;

/**
 * Resolve the pure-C runtime worker count without reading process state.
 *
 * A nonzero requested value wins.  Otherwise a strict, positive base-ten
 * environment value wins.  If neither is present, hardware_parallelism is
 * clamped to the inclusive range [2, 32].
 */
uint32_t ovc_runtime_resolve_threads(uint32_t requested,
                                     const char *env_value_string,
                                     uint32_t hw_parallelism);

/**
 * Ensure that the process-lifetime worker pool exists.
 *
 * The first successful call fixes its size.  A later conflicting explicit
 * request is ignored with a warning.  There is deliberately no teardown API:
 * Stack destruction must not stop a runtime shared by another Stack.
 */
int ovc_runtime_ensure(uint32_t requested);

/** Return the fixed worker count, or zero before successful initialization. */
uint32_t ovc_runtime_worker_count(void);

/**
 * Queue one task on the initialized process-global runtime.
 *
 * A ready submission bypasses the init and pool mutexes. If it claims a
 * sleeping worker, it takes that worker's private mutex to signal it.
 * Platforms without native atomics serialize inbox and counter accesses.
 * A nonzero return guarantees that the function was not queued.  After a
 * successful return, argument must remain valid until function returns.
 */
int ovc_runtime_submit(ovc_runtime_task_fn function, void *argument);

/**
 * Queue one task to run once the monotonic clock (ovc_monotonic_ns) reaches
 * `due_ns`. Until then it occupies no worker: a task that must wait for an
 * outside condition to change (a file another process holds) submits its
 * next attempt this way instead of sleeping on a worker the other queued
 * tasks need. A due time already passed queues it at once. The same
 * guarantees as ovc_runtime_submit otherwise.
 */
int ovc_runtime_submit_after(uint64_t due_ns,
                             ovc_runtime_task_fn function,
                             void *argument);

/* Intrusive task storage for allocation-free notification paths. The runtime
 * unlinks the task and copies the callback fields before invoking function.
 * The function may immediately reuse or free the storage. A task must not
 * be queued twice concurrently. Ordinary submissions own their heap storage. */
typedef struct ovc_runtime_task {
    ovc_runtime_task_fn function;
    void *argument;
    struct ovc_runtime_task *next;
    bool heap_owned;
    /* Monotonic time a task from ovc_runtime_submit_after becomes ready; 0
     * for a task that is ready when queued. */
    uint64_t due_ns;
} ovc_runtime_task;

int ovc_runtime_submit_reserved(ovc_runtime_task *task,
                                ovc_runtime_task_fn function,
                                void *argument);

/**
 * Mark the calling thread as running work for this copy until the matching
 * ovc_runtime_thread_leave, which ovstorage_is_runtime_thread reports.
 *
 * Calls nest. A thread this copy starts enters once and never leaves; a call
 * a plugin makes into this copy enters on arrival and leaves on return.
 */
void ovc_runtime_thread_enter(void);
void ovc_runtime_thread_leave(void);

#if defined(OVC_RUNTIME_TEST_MAIN) || \
    defined(OVC_RUNTIME_TEST_QUIESCENCE)
/**
 * Wait until the test-instrumented runtime has no queued or executing tasks.
 *
 * The caller must first stop every external producer. Runtime tasks may still
 * submit follow-up work: the outstanding count covers that transitive work.
 * Returns ETIMEDOUT when the runtime does not quiesce within timeout_ns.
 *
 * This is deliberately absent from production builds. It exists for the
 * embedded runtime suite and the Windows CRT leak gate, whose final heap
 * snapshot must not race detached cleanup tasks.
 */
int ovc_runtime_wait_for_idle(uint64_t timeout_ns);
#endif

int ovc_completion_latch_init(ovc_completion_latch *latch);
int ovc_completion_latch_complete(ovc_completion_latch *latch);
int ovc_completion_latch_wait(ovc_completion_latch *latch);
int ovc_completion_latch_destroy(ovc_completion_latch *latch);

/* Deliberately private test twins: count shared file-watch scans (excluding
 * opening baselines), or pause scans of one native path until release fires.
 * Clear the hook with (NULL, NULL) after all blocked scans have returned. */
size_t ovc_file_watch_scan_count(void);
void ovc_file_watch_test_block_scans(const char *native_path,
                                    ovc_completion_latch *release);

/*
 * Successfully initialized dynamic-library mappings are deliberately
 * process-lifetime: plugins may retain host callbacks, and inspect_plugin's
 * frozen contract requires load + init + permanent pinning.  ovc_dlclose
 * exists only for load-validation failures that occur *before* the plugin's
 * init function has run — once init ran, a mapping must never be closed.
 */
ovc_dlhandle ovc_dlopen(const char *utf8_path); /* utf8_path must be non-NULL. */
void ovc_dlclose(ovc_dlhandle handle);          /* NULL-tolerant. */
void *ovc_dlsym(ovc_dlhandle handle,
                const char *symbol_name); /* Arguments must be non-NULL. */
const char *ovc_dlerror(void);

/*
 * Release every buffer a snapshot owns and zero the struct in place, leaving
 * the struct's own storage to the caller.  A second call is a no-op.  The
 * storage may be an interior element of a list's contiguous item array, so
 * these functions never free the struct itself; each public `_destroy`
 * function is clear-then-free over an independently allocated snapshot.
 */
void ovc_info_clear(ovstorage_info_t *info);

void ovc_checksums_destroy(const ovstorage_checksum_entry_t *entries,
                          size_t length);
void ovc_connection_clear(ovstorage_connection_t *connection);
void ovc_root_info_clear(ovstorage_root_info_t *info);
/* Frees a plugin-side service list's entries, their ABI strings and the list
 * buffer, and leaves the list empty. */
void ovc_plugin_services_clear(OvStoragePlugin_List_ServiceEntry *services);
/* Frees `len` public service entries and every string they own. */
void ovc_service_entries_destroy(const ovstorage_service_entry_t *entries,
                                 size_t len);

/*
 * Zeroize a secret's buffer in place, leaving it allocated and owned.  The
 * secret-clearing path calls this before releasing; it is separate so the
 * wipe can be exercised without also freeing the buffer it just cleared,
 * mirroring the Rust codec's SecretBytes::wipe.
 */
void ovc_pval_secret_bytes_wipe(OvStoragePlugin_SecretBytes *value);

/*
 * Release every buffer a plugin-minted `Error` owns — message, context, and
 * next-action hint — leaving the struct's own storage to the caller, which
 * may be heap (ovc_abi_free) or stack.  The cleared fields are left NULL and
 * zero-length, so a second call is a no-op.
 *
 * The single definition of what an `Error` owns.  Every reclamation path
 * routes through here rather than open-coding the field frees: a field added
 * to the struct is then released everywhere at once, which an open-coded
 * destructor per surface is not (the next_action hint leaked from the Stack
 * and Dispatch surfaces precisely because they each had their own).
 */
void ovc_pval_error_clear(OvStoragePlugin_Error *error);

/*
 * Allocator for values that cross the plugin ABI in either direction.  The
 * Rust marshalling code mints and reclaims these buffers with Rust's System
 * allocator, which resolves to the same pair: malloc/free on POSIX and the
 * process heap on Win32.  That pair names one heap the whole process agrees
 * on, which is the point — the Rust global allocator is a per-binary choice
 * (`#[global_allocator]`), so a value minted on it in one image is not
 * releasable from another.  Every allocation a plugin adopts, and every
 * plugin-produced allocation the host releases, must go through this pair;
 * host-internal allocations remain ordinary C
 * allocations.  ovc_abi_alloc returns a one-byte block for a zero size and
 * NULL on failure; ovc_abi_free is NULL-tolerant.  ovc_abi_copy_bytes
 * returns an ABI copy of `bytes` (a one-byte zeroed block for a zero size)
 * or NULL on failure.
 */
void *ovc_abi_alloc(size_t byte_count);
void ovc_abi_free(void *allocation);
void *ovc_abi_copy_bytes(const void *bytes, size_t byte_count);

/* Validate exactly `length` bytes as Unicode UTF-8. NULL is accepted only
 * for an empty slice. This checks encoding only; callers that forbid an
 * interior NUL enforce that separately. */
bool ovc_utf8_is_valid(const void *value, size_t length);

/*
 * Status/error taxonomy shared by dispatch.c, stack.c, and the public
 * error accessors.  The tables live in values.c, in the declaration
 * order of `ovstorage_status_t` and `OvStoragePlugin_ErrorCode`; keep them
 * that way so a code added to either enum is an obvious gap in review.
 */

/**
 * Public status for a plugin ABI error code.  A code minted by a newer
 * plugin ABI reports OVSTORAGE_STATUS_INTERNAL, per the unknown-code
 * forward-compat rule.
 */
ovstorage_status_t ovc_status_from_plugin_code(OvStoragePlugin_ErrorCode code);

/**
 * Stable ErrorCode variant name for a plugin ABI error code (matches the
 * Rust `ErrorCode::as_str`).  Unknown codes report "Internal".  The
 * result is a static string; it is never freed.
 */
const char *ovc_plugin_error_code_name(OvStoragePlugin_ErrorCode code);

/**
 * Canonical same-named ErrorCode name for a status this implementation
 * mints directly (every non-Ok status has one), or NULL for Ok and
 * unknown values.  The result is a static string; it is never freed.
 */
const char *ovc_status_code_name(ovstorage_status_t status);

/* Normalize a credential realm (`discovery:<url>/`, `nucleus:<host[:port]>/`,
 * `oidc:<url>/`) to the spelling every producer and consumer compares: the
 * kind and host lower-cased, a default port, user info, query and fragment
 * dropped, and the path ending in `/`. Returns a malloc'd string, or NULL when
 * `realm` is malformed or allocation fails. Mirrors the Rust host's
 * `normalize_realm`. */
char *ovc_realm_normalize(const char *realm);

/* Whether `authority` is the credential authority this copy minted. */
bool ovc_credential_authority_is_valid(
    const ovstorage_credential_authority_t *authority);

/* The sink plugin token-change reports go to. The dispatcher installs its
 * watcher registry with `ovc_host_set_token_publisher` when the first watch
 * opens; until then reports have no watcher to reach and are dropped. Kept
 * behind this hook so host_callbacks.c links without the dispatcher. */
typedef struct ovc_token_publisher {
    void (*publish)(const char *target,
                    size_t target_len,
                    const char *id,
                    size_t id_len,
                    const char *realm,
                    size_t realm_len,
                    uint64_t generation,
                    uint64_t expires_at_unix_nanos,
                    uint32_t reason);
} ovc_token_publisher;

/* Install `publisher` (static storage) as the token-change sink. */
void ovc_host_set_token_publisher(const ovc_token_publisher *publisher);

/* Queue one plugin token-change report for every token watcher. Copies the
 * key and the realm of the reporting connection instance (`realm` NULL: it
 * names none); never runs a watcher callback on the calling thread. */
void ovc_token_watchers_publish(const char *target,
                                size_t target_len,
                                const char *id,
                                size_t id_len,
                                const char *realm,
                                size_t realm_len,
                                uint64_t generation,
                                uint64_t expires_at_unix_nanos,
                                uint32_t reason);

/** ABI-v2 entry point exported as `ovstorage_plugin_init_v1`. */
typedef OvStoragePlugin_PluginInitResultV1 (*ovc_plugin_init_v1_fn)(
    const OvStoragePlugin_HostCallbacks *host);

/**
 * Retain/release one registry factory.  `retain` returns NULL only on a NULL
 * input or reference-count overflow.  A retained factory keeps its plugin
 * state alive but never assumes ownership of the loader mapping.
 */
ovc_layer_factory *ovc_layer_factory_retain(
    const ovc_layer_factory *factory);
void ovc_layer_factory_release(ovc_layer_factory *factory);

/**
 * Borrow the last-registered factory whose kind is exactly the supplied C
 * string.  The result remains valid only while the Registry is alive unless
 * the caller retains it with `ovc_layer_factory_retain`.
 */
const ovc_layer_factory *ovc_registry_find_factory(
    const ovstorage_registry_t *registry,
    const char *kind);

/**
 * Add one process-lifetime built-in factory to a Registry.
 *
 * `descriptor`, `plugin_state`, and `plugin_vtable` are borrowed static
 * objects supplied by the pure-C built-in implementation.  Unlike a loaded
 * plugin, their state is not dropped when the factory is released.  The
 * matching create_* slot is validated from descriptor->layer_type.
 */
ovstorage_status_t ovc_registry_register_builtin_kind(
    ovstorage_registry_t *registry,
    const OvStoragePlugin_LayerKindDescriptor *descriptor,
    void *plugin_state,
    const OvStoragePlugin_PluginVTableV1 *plugin_vtable,
    ovstorage_error_t *out_error);

/**
 * Distribution-owned built-in enumeration hook.
 *
 * file_backend.c is the source of truth for the pure-C built-in set and calls
 * `ovc_registry_register_builtin_kind` for each kind it ships.  Returning an
 * error makes `ovstorage_create_registry` fail rather than expose an
 * accidentally unseeded Registry.
 */
ovstorage_status_t ovstorage_c_register_builtin_kinds(
    ovstorage_registry_t *registry,
    ovstorage_error_t *out_error);

/*
 * Positioned I/O returns a byte count, or -1 with errno set.  On Win32,
 * ovc_file must have been opened with FILE_FLAG_OVERLAPPED so these calls do
 * not mutate a shared file pointer.
 */
ovc_ssize_t ovc_pread(ovc_file file,
                      void *buffer,
                      size_t byte_count,
                      uint64_t offset);
ovc_ssize_t ovc_pwrite(ovc_file file,
                       const void *buffer,
                       size_t byte_count,
                       uint64_t offset);

/* Owner-only files for the credential store.
 *
 * These files are never shared with another OS user.  Callers must securely
 * zero every buffer that held file contents before releasing that buffer. */
typedef enum ovc_private_open_mode {
    OVC_PRIVATE_OPEN_CREATE_NEW,
    OVC_PRIVATE_OPEN_ALWAYS,
    OVC_PRIVATE_OPEN_EXISTING
} ovc_private_open_mode;

/**
 * Open a regular owner-only file, or return OVC_INVALID_FILE with errno set.
 * A pre-existing Win32 file must be owned by either the process token's user
 * or its default owner. The latter can be the built-in Administrators group
 * for an elevated administrator token.
 */
ovc_file ovc_private_file_open(const char *path,
                               ovc_private_open_mode mode);

/** Close a file without retrying an interrupted POSIX close. */
int ovc_file_close(ovc_file file);

/**
 * Open an existing file to read as a binary `FILE *`, or return NULL with
 * errno set. Every stream the C source reads a file through comes from here.
 *
 * The handle is never inherited: a child process that any thread of the host
 * starts while the file is open does not get it (O_CLOEXEC, and on Win32 a
 * handle created without SECURITY_ATTRIBUTES). An inherited handle lives as
 * long as the child, so it would keep the file open, and on Win32 refuse
 * every delete or rename of the name, long after this process closed it.
 *
 * On Win32 the open shares read and delete, and refuses writers until it
 * closes: the name can be deleted or renamed while it is read (the reader
 * keeps reading what it opened), and the bytes cannot change under it. The
 * CRT's own `fopen` / `_wfopen_s` share neither delete nor, by default,
 * refuse inheritance, so they are not used for this.
 */
FILE *ovc_file_open_read_stream(const char *path);

/** Flush file contents and metadata to stable storage. */
int ovc_file_sync(ovc_file file);

/** Return the current file length in bytes through out. */
int ovc_file_size(ovc_file file, uint64_t *out);

/**
 * Read exactly the file's current contents, refusing lengths above max_len.
 *
 * The caller owns the malloc'd result and must securely zero it before
 * calling free().  Returns 0 on success or -1 with errno set; an oversized
 * file reports EFBIG.
 */
int ovc_file_read_all(ovc_file file,
                      size_t max_len,
                      uint8_t **out_bytes,
                      size_t *out_len);

/** Write every byte starting at offset zero, handling short writes. */
int ovc_file_write_all_from_start(ovc_file file,
                                  const void *bytes,
                                  size_t len);

/** Atomically rename source over destination where the platform permits. */
int ovc_file_rename_replace(const char *source, const char *destination);

/** Remove one file path. */
int ovc_file_unlink(const char *path);

/** Remove one empty directory. */
int ovc_dir_remove(const char *path);

/**
 * Bound the Win32 transient-hold retries of every file primitive this thread
 * calls, until ovc_transient_retry_end(), to one monotonic `deadline`
 * (ovc_monotonic_ns) that the caller computes for its operation. A no-op on
 * POSIX, where an open handle in another process does not refuse rename or
 * unlink. Ending a scope that was never begun is harmless. Outside a scope
 * every primitive makes a single attempt.
 *
 * A deadline of 0 makes every primitive in the scope a single attempt, for
 * code that holds a lock other requests wait on: it must not sleep through
 * a hold inside the lock. ovc_transient_retry_end() then returns 1 when a
 * primitive in the scope failed on a transient hold (always 0 on POSIX), and
 * the caller releases the lock and runs the whole locked step again at the
 * time ovc_transient_wait_next() names.
 */
void ovc_transient_retry_begin(uint64_t deadline);
int ovc_transient_retry_end(void);

/**
 * A scope nested inside whatever scope this thread has open, for a step that
 * knows its own deadline (a lock acquisition's timeout) but may run inside an
 * operation's scope or under a lock. ovc_transient_retry_push saves the open
 * scope in `*saved` and opens one whose deadline is `deadline`, or the outer
 * scope's deadline when that is earlier (so a step under a lock still makes
 * single attempts); ovc_transient_retry_pop restores `*saved`, carrying a
 * hold the inner scope met into an outer scope, and returns whether the
 * inner scope met one. No-ops returning 0 on POSIX.
 */
typedef struct ovc_transient_scope {
    int scoped;
    int held;
    uint64_t deadline;
} ovc_transient_scope;

void ovc_transient_retry_push(uint64_t deadline, ovc_transient_scope *saved);
int ovc_transient_retry_pop(const ovc_transient_scope *saved);

/**
 * The pacing between whole attempts of a locked step that
 * ovc_transient_retry_end() reported as held: the same backoff as one
 * retried primitive (win32_file_primitives.h), against the operation's
 * monotonic `deadline`. ovc_transient_wait_next() never sleeps: while the
 * deadline lasts it stores the monotonic time of the next attempt in
 * `*out_due_ns` and returns 1, else it returns 0; on POSIX it always
 * returns 0.
 */
typedef struct ovc_transient_wait {
    uint64_t deadline;
    uint64_t backoff_ns;
} ovc_transient_wait;

void ovc_transient_wait_init(ovc_transient_wait *wait, uint64_t deadline);
int ovc_transient_wait_next(ovc_transient_wait *wait, uint64_t *out_due_ns);

/**
 * The embedded *_TEST_MAIN suites' deadline for a cleanup or setup step that
 * may meet a scanner's hold on a file the suite just wrote: the suite is the
 * caller, so it chooses. OVC_TEST_WAITING_OUT_HOLDS runs `statement` in a
 * scope with that deadline, nested in any scope the thread has open.
 */
#define OVC_EMBEDDED_TEST_HELD_NAME_WAIT_NS UINT64_C(10000000000)
#define OVC_TEST_WAITING_OUT_HOLDS(statement)                          \
    do {                                                               \
        ovc_transient_scope ovc_test_saved_scope_;                     \
        ovc_transient_retry_push(ovc_monotonic_ns() +                  \
                                     OVC_EMBEDDED_TEST_HELD_NAME_WAIT_NS, \
                                 &ovc_test_saved_scope_);              \
        statement;                                                     \
        (void)ovc_transient_retry_pop(&ovc_test_saved_scope_);         \
    } while (0)

/** Commit directory-entry changes to stable storage where required. */
int ovc_dir_sync(const char *dir);

typedef struct ovc_lockfile {
    ovc_file file;
    int per_open_file_description;
} ovc_lockfile;

/**
 * Acquire an exclusive whole-file lock, bounded by timeout_ns.
 *
 * On Windows the request is queued in the kernel (an overlapped LockFileEx
 * without LOCKFILE_FAIL_IMMEDIATELY) and the wait is bounded by the timeout,
 * so a waiter waits in the kernel. On POSIX the waiter retries a non-blocking
 * fcntl open-file-description lock with a sleep between attempts. Independent
 * opens exclude each other, including opens by separate runtime copies in one
 * process. Closing an unrelated descriptor does not release the lock.
 *
 * Where OFD locks are unavailable, POSIX falls back to process-owned record
 * locks and sets per_open_file_description to zero. Only this fallback requires
 * callers to serialize threads with a process mutex and avoid other descriptors
 * on the lock file: closing ANY such descriptor drops the process's locks.
 * The fallback does not exclude separate runtime copies in the same process.
 * The credential store rejects this fallback with an unavailable-store error
 * before accessing credential records.
 */
int ovc_lockfile_acquire(const char *path,
                         uint64_t timeout_ns,
                         ovc_lockfile *out);

/** Unlock using the acquired lock type, then close its descriptor. */
void ovc_lockfile_release(ovc_lockfile *lock);

/* Durable credential store. */
typedef enum ovc_cred_status {
    OVC_CRED_OK,
    OVC_CRED_INVALID,
    OVC_CRED_CORRUPT,
    OVC_CRED_NEWER_FORMAT,
    OVC_CRED_UNAVAILABLE,
    OVC_CRED_LOCKED,
    OVC_CRED_NOMEM
} ovc_cred_status;

typedef struct ovc_cred_error {
    ovc_cred_status status;
    char message[320];
} ovc_cred_error;

typedef struct ovc_cred_record {
    uint8_t *backend_kind;
    size_t backend_kind_len;
    uint8_t *connection_id;
    size_t connection_id_len;
    uint8_t *field;
    size_t field_len;
    uint8_t *value;
    size_t value_len;
} ovc_cred_record;

typedef struct ovc_cred_records {
    ovc_cred_record *items;
    size_t count;
} ovc_cred_records;

typedef struct ovc_cred_store ovc_cred_store;

#define OVC_CRED_FORMAT_VERSION 1
#define OVC_CRED_MAX_FILE_BYTES (64u << 20)
#define OVC_CRED_MAX_FIELD_BYTES (16u << 20)
#define OVC_CRED_NAMESPACE_MAX 64
#define OVC_CRED_LOCK_TIMEOUT_NS (UINT64_C(10) * UINT64_C(1000000000))

int ovc_cred_namespace_valid(const char *ns);
char *ovc_cred_namespace_file_stem(const char *ns);
int ovc_cred_encode(const ovc_cred_records *records,
                    uint8_t **out,
                    size_t *out_len,
                    ovc_cred_error *err);
int ovc_cred_decode(const uint8_t *bytes,
                    size_t len,
                    ovc_cred_records *out,
                    ovc_cred_error *err);
ovc_cred_record *ovc_cred_records_find(ovc_cred_records *records,
                                       const uint8_t *backend_kind,
                                       size_t backend_kind_len,
                                       const uint8_t *connection_id,
                                       size_t connection_id_len,
                                       const uint8_t *field,
                                       size_t field_len);
int ovc_cred_records_upsert(ovc_cred_records *records,
                            const uint8_t *backend_kind,
                            size_t backend_kind_len,
                            const uint8_t *connection_id,
                            size_t connection_id_len,
                            const uint8_t *field,
                            size_t field_len,
                            const uint8_t *value,
                            size_t value_len,
                            ovc_cred_error *err);
int ovc_cred_records_remove(ovc_cred_records *records,
                            const uint8_t *backend_kind,
                            size_t backend_kind_len,
                            const uint8_t *connection_id,
                            size_t connection_id_len,
                            const uint8_t *field,
                            size_t field_len);
void ovc_cred_records_clear(ovc_cred_records *records);

/*
 * Store calls have no in-process lock of their own.  The standalone host
 * holds g_ovc_host_secret_mutex across every call.  That serialization is
 * required before acquiring the cross-process lock because POSIX record
 * locks are per-process rather than per-thread.
 */
int ovc_cred_store_open(const char *auth_dir,
                        const char *credential_namespace,
                        ovc_cred_store **out,
                        ovc_cred_error *err);
int ovc_cred_store_get(ovc_cred_store *store,
                       const ovc_cred_record *key,
                       uint8_t **out_copy,
                       size_t *out_len,
                       int *out_found,
                       ovc_cred_error *err);
int ovc_cred_store_put(ovc_cred_store *store,
                       const ovc_cred_record *record,
                       ovc_cred_error *err);
int ovc_cred_store_delete(ovc_cred_store *store,
                          const ovc_cred_record *key,
                          ovc_cred_error *err);
void ovc_cred_store_close(ovc_cred_store *store);

#if defined(OVC_CREDENTIAL_STORE_TEST_MAIN) || \
    defined(OVC_HOST_CALLBACKS_TEST_MAIN)
void ovc_cred_test_set_release_observer(
    void (*observer)(const uint8_t *, size_t));
#endif

/** Irrecoverably overwrite byte_count bytes at data. */
void ovc_secure_zero(void *data, size_t byte_count);

/* Read an environment variable as an OWNED UTF-8 string on every platform, or
 * NULL when unset or on failure (errno set). An unset variable leaves errno 0.
 *
 * The ownership is uniform on purpose. Win32 has no thread-safe borrowing
 * form -- `getenv` there returns a pointer into a snapshot that
 * `_putenv`/`_wputenv` can invalidate -- so the implementation reads the wide
 * Win32 environment and converts it to UTF-8. POSIX duplicates `getenv`.
 * Always-owned storage removes platform conditionals from callers. */
char *ovc_env_dup(const char *name);

#if defined(_WIN32)
/* UTF-8 <-> UTF-16 for Win32 strings. Owned result, NULL with SetLastError
 * on failure for ovc_utf8_to_wide, or errno for ovc_wide_to_utf8.
 * Use ovc_utf8_path_to_wide for filesystem paths; keep ovc_utf8_to_wide for
 * non-path strings (environment names/values) and LoadLibraryW module paths.
 *
 * One pair, in the portability layer, so a Unicode or error-mapping change
 * is made once rather than in every module that converts a path. Callers must reach for the WIDE Win32 entry points: the ANSI
 * ones transcode through the active code page and mangle or reject a path
 * that UTF-8 represents fine. */
wchar_t *ovc_utf8_to_wide(const char *utf8);
char *ovc_wide_to_utf8(const wchar_t *wide);

/* Path-specific sibling of ovc_utf8_to_wide for FILESYSTEM paths handed to
 * Win32. Absolute inputs (per ovc_path_is_absolute) are normalised with
 * GetFullPathNameW and returned in extended-length form (\\?\C:\... or
 * \\?\UNC\server\share\...) so MAX_PATH does not apply. Relative inputs and
 * inputs already starting with \\?\ or \\.\ are returned exactly as
 * ovc_utf8_to_wide returns them. Normalised device paths also pass through.
 * Owned result, NULL with SetLastError on failure, like ovc_utf8_to_wide. */
wchar_t *ovc_utf8_path_to_wide(const char *utf8_path);

#endif

/* Set `errno` to `value` for a failure that did not come from a Win32 call
 * (a check of the C source's own). On Windows it also forgets any primitive
 * failure bound to errno (ovc_win32_errno_failure), so an error built from
 * this errno is never described by an earlier primitive's stage and code.
 * plat.c, file_backend.c and credential_store.c set a constant errno only
 * through this. */
void ovc_errno_set(int value);

#if defined(_WIN32)
/* Set `errno` from a Win32 error code, for the same reason as the pair above:
 * `errno = ovc_win32_errno_for(error)`, the single mapping in
 * win32_file_primitives.h that plat.c, file_backend.c, temp_dir.c and the
 * test drivers all translate through. */
void ovc_win32_set_errno(DWORD error);

/* The deadline a Win32 file primitive called on this thread passes to the
 * retrying wrappers in win32_file_primitives.h: the scope's deadline inside
 * ovc_transient_retry_begin()/_end(), else 0 (a single attempt). */
uint64_t ovc_win32_transient_deadline(void);

/* Record a failed Win32 file primitive for the thread's scope: when a scope
 * is open and the failure met a transient hold
 * (ovc_win32_failure_is_transient with the primitive's `denied_kinds`), the
 * scope's ovc_transient_retry_end() returns 1. `failure` is the primitive's
 * record (OVC_WIN32_LAST_FAILURE in the calling translation unit); the next
 * ovc_win32_set_errno of `error_code` binds it to the errno it sets, for
 * ovc_win32_errno_failure. Leaves `error_code` as the last error. */
void ovc_win32_transient_note_failure(DWORD error_code,
                                      const wchar_t *path,
                                      unsigned denied_kinds,
                                      const ovc_win32_failure *failure);

/* When the thread's errno is `native_errno` and was last set by
 * ovc_win32_set_errno from a primitive failure handed to
 * ovc_win32_transient_note_failure, store that failure's record (stage, raw
 * Win32 error, fallback, deadline) in `*out` and return 1; otherwise return
 * 0. Lets an error message name the call that failed, not only its errno.
 * A record is returned once; ovc_errno_set and any other
 * ovc_win32_set_errno forget it. */
int ovc_win32_errno_failure(int native_errno, ovc_win32_failure *out);

/**
 * Build a protected DACL granting FILE_ALL_ACCESS only to the process user.
 *
 * The returned security descriptor, ACL, and token-user allocation must stay
 * alive together until the descriptor or ACL is no longer in use.  Release
 * all three with `ovc_win32_owner_only_sd_free`.  Returns NULL on failure.
 */
PSECURITY_DESCRIPTOR ovc_win32_owner_only_sd_create(
    PACL *out_acl,
    PTOKEN_USER *out_user);

/** Release allocations returned by `ovc_win32_owner_only_sd_create`. */
void ovc_win32_owner_only_sd_free(PSECURITY_DESCRIPTOR descriptor,
                                  PACL acl,
                                  PTOKEN_USER user);

/** Verify that a filesystem handle is owned by either accepted SID. */
int ovc_win32_handle_owner_is(HANDLE handle,
                              PSID token_user,
                              PSID token_default_owner);
#endif

/** Return monotonic nanoseconds, or zero with errno set if the clock fails. */
uint64_t ovc_monotonic_ns(void);

/** Sleep for at least nanoseconds unless the platform reports an error. */
void ovc_sleep_ns(uint64_t nanoseconds);

/** Return the number of online logical processors, falling back to one. */
unsigned int ovc_cpu_count(void);

/**
 * Ensure that the process-global plugin auth substrate exists.
 *
 * This is the load/inspect-plugin entry point.  Unlike the public
 * explicit-init function, it accepts any substrate that an earlier explicit
 * call pinned; the environment/temp-directory default is resolved only when
 * this call wins first initialization.
 */
ovstorage_status_t ovc_auth_substrate_auto_init(ovstorage_error_t *out_error);

/**
 * Return the process-lifetime callback table passed to plugin init functions.
 *
 * This accessor auto-initializes the default substrate and returns NULL only
 * when that initialization fails.  Callers that need the failure detail call
 * `ovc_auth_substrate_auto_init` first with an error output.
 */
const OvStoragePlugin_HostCallbacks *ovc_host_callbacks_get(void);
/* Emits a host diagnostic from non-NULL, NUL-terminated strings. */
void ovc_host_log_emit(ovstorage_plugin_log_level_t level,
                       const char *target,
                       const char *message);

/**
 * Build the plugin-ABI view of a host cancellation token.
 *
 * The returned value owns one state reference.  It is borrowed by a plugin
 * vtable only for that call's synchronous prologue; after the vtable returns,
 * the caller must invoke `value.drop(value.state)`.  A plugin that retains the
 * state beyond the prologue uses the ABI's clone/drop pair.
 *
 * A NULL host token mints an independent never-canceled state, so plugins see
 * the complete CancelTokenFFI contract even for an uncancellable operation.
 */
OvStoragePlugin_CancelTokenFFI
ovc_cancel_token_mint(const ovstorage_cancel_token_t *token);

/*
 * Cancellation scope shared by a stream-producing operation and its pump.
 *
 * The scope owns a private host token.  It must be created before invoking the
 * producer, and a value returned by `ovc_stream_cancel_scope_mint_producer`
 * must be passed to that producer.  Cancellation of `parent`, when non-NULL,
 * is forwarded into the private token without retaining the parent's public
 * wrapper pointer.  Closing the eventual pump cancels that same private token,
 * which is the producer's signal to wake a blocking stream `next_fn`.
 */
typedef struct ovc_stream_cancel_scope ovc_stream_cancel_scope;

ovc_stream_cancel_scope *
ovc_stream_cancel_scope_create(const ovstorage_cancel_token_t *parent);

/**
 * Mint the producer-facing ABI token.  The returned value owns one reference;
 * drop it after the producer vtable's synchronous prologue returns.
 */
OvStoragePlugin_CancelTokenFFI
ovc_stream_cancel_scope_mint_producer(
    const ovc_stream_cancel_scope *scope);

/** Request cancellation of the producer-facing token. */
void ovc_stream_cancel_scope_cancel(ovc_stream_cancel_scope *scope);

/** Return whether the producer-facing token has been canceled. */
bool ovc_stream_cancel_scope_is_canceled(
    const ovc_stream_cancel_scope *scope);

/**
 * Claim the one readiness publication for this scope.
 *
 * Returns true exactly once, and only if no cancellation (parent forwarding,
 * `ovc_stream_cancel_scope_cancel`, or a pump close) reached the scope
 * first.  The decision is taken under the scope's lock, so a cancellation
 * that races the claim either wins and suppresses readiness or loses and is
 * ordered after it; there is no window in which both are observed as first.
 * The caller invokes the readiness callback after a true return, outside the
 * lock.
 */
bool ovc_stream_cancel_scope_claim_readiness(ovc_stream_cancel_scope *scope);

/**
 * Retain a scope while a handle's watch registry can request cancellation.
 */
void ovc_stream_cancel_scope_retain(ovc_stream_cancel_scope *scope);

/**
 * Release the scope. The final reference cancels the producer and unregisters
 * parent forwarding.
 * A final release during parent forwarding queues reclamation on the
 * initialized runtime so unregister does not join its own callback.
 * A scope transferred to a pump is destroyed by `ovc_stream_pump_destroy`.
 */
void ovc_stream_cancel_scope_destroy(ovc_stream_cancel_scope *scope);

/* Private, unstable support for the shipped C++20 connection-watch wrapper.
 * The opaque owner retains parent forwarding until terminal delivery. The
 * token is borrowed from that owner; destroying the owner cancels it. */
void *ovc_connection_watch_cancel_create(const ovstorage_cancel_token_t *parent);
const ovstorage_cancel_token_t *ovc_connection_watch_cancel_token(const void *owner);
void ovc_connection_watch_cancel_destroy(void *owner);

/*
 * Dedicated-thread adapters for the frozen blocking-pull stream ABI.
 *
 * A successful start transfers `stream`, `stream_owner`, and `cancel_scope`
 * to the returned pump, but leaves the worker behind a one-shot start barrier.
 * The caller first publishes the pump in its owning LayerHandle and then calls
 * `ovc_stream_pump_arm`; no `next_fn` or callback can run before that call.
 * `stream_owner` is a non-NULL outer allocation or producer-specific wrapper
 * context.  `reclaim_stream(stream_owner)` must invoke the producing module's
 * correct stream destructor; that destructor drives the stream's `drop_fn`
 * exactly once and releases its outer allocation.  The callback is invoked
 * by the pump only after the last `next_fn` has returned.  On start failure,
 * ownership remains with the caller.
 *
 * Item callbacks consume the initialized plugin-ABI item before returning.
 * `deliver == true` means convert it and fire the public host callback;
 * `deliver == false` means release it without a host fire because cancellation
 * won the race with `next_fn`.
 *
 * The terminal callback fires exactly once.  `error` is initialized and must
 * be consumed when non-NULL.  It can accompany CANCELED when the producer
 * returned Failed or TransientError while cancellation was being observed;
 * in that case the callback releases the plugin error but reports
 * cancellation to the host.
 * The dispatch adapter maps ENDED to the frozen success final-fire
 * (`event/chunk empty, error NULL, done true`) and every other reason to its
 * terminal-error final-fire (`event/chunk empty, error non-NULL, done true`).
 */
typedef struct ovc_stream_pump ovc_stream_pump;

/* Live legacy pull pumps, including completed pumps awaiting destruction. */
size_t ovc_stream_pump_live_count(void);

void ovc_pull_watch_bridge_start(
    const OvStoragePlugin_LayerVTableV1 *vtable,
    void *state,
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    const OvStoragePlugin_ChangeSink *sink,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data);



typedef enum ovc_stream_terminal_reason {
    OVC_STREAM_TERMINAL_ENDED = 0,
    OVC_STREAM_TERMINAL_FAILED = 1,
    OVC_STREAM_TERMINAL_CANCELED = 2,
    OVC_STREAM_TERMINAL_PROTOCOL_ERROR = 3
} ovc_stream_terminal_reason;

typedef void (*ovc_stream_reclaim_fn)(void *stream_owner);

typedef void (*ovc_auth_stream_item_fn)(
    OvStoragePlugin_AuthEvent *event,
    bool deliver,
    void *user_data);

typedef void (*ovc_byte_stream_item_fn)(
    OvStoragePlugin_Bytes *chunk,
    bool deliver,
    void *user_data);

typedef void (*ovc_backend_change_stream_item_fn)(
    OvStoragePlugin_BackendChangeEvent *event,
    bool deliver,
    void *user_data);

/* One listing entry from a `ListEntryStream`. The item is the pump's own
 * storage; the handler owns its contents and clears them before returning. */
typedef void (*ovc_list_entry_stream_item_fn)(
    OvStoragePlugin_ObjectInfo *item,
    bool deliver,
    void *user_data);

/* The item is the pump's own storage; the handler consumes its contents with
 * `ovstorage_plugin_connection_change_free` before returning. True requests
 * a resync before the next pull when a structural item cannot be applied
 * unambiguously. Updated must return false because its reader may run ahead. */
typedef bool (*ovc_connection_change_stream_item_fn)(
    OvStoragePlugin_ConnectionChange *item,
    bool deliver,
    void *user_data);

/* Runs once on the callback thread before any incremental delivery. The pull
 * thread may already collect updates while this callback is blocked. The
 * handler consumes the snapshot, delivering only when readiness wins cancel. */
typedef void (*ovc_connection_change_stream_start_fn)(
    bool deliver,
    void *user_data);

typedef enum ovc_stream_resync_outcome {
    OVC_STREAM_RESYNC_CONTINUE,
    OVC_STREAM_RESYNC_REPLACE,
    OVC_STREAM_RESYNC_CANCELED,
    OVC_STREAM_RESYNC_FAILED
} ovc_stream_resync_outcome;

/* Runs on the pump thread and consumes `transient_error` in every outcome.
 * The error is NULL when an item callback requests the resync.
 * Blocking work must honor `scope` so cancellation can join the pump.
 * CONTINUE keeps the current stream. REPLACE transfers a heap stream through
 * `out_replacement`, reclaimed with the pump's `reclaim_stream` callback;
 * NULL means the Layer offers no updates and ends the pump with ENDED.
 * Only REPLACE transfers a replacement; the hook leaves the current stream
 * for the pump to reclaim. FAILED initializes `out_terminal_error`, whose
 * contents are consumed by the terminal callback. */
typedef ovc_stream_resync_outcome (*ovc_connection_change_stream_resync_fn)(
    OvStoragePlugin_Error *transient_error,
    ovc_stream_cancel_scope *scope,
    OvStoragePlugin_ConnectionChangeStream **out_replacement,
    OvStoragePlugin_Error *out_terminal_error,
    void *user_data);

typedef void (*ovc_stream_terminal_fn)(
    ovc_stream_terminal_reason reason,
    OvStoragePlugin_Error *error,
    void *user_data);

int ovc_auth_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_AuthEventStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_auth_stream_item_fn on_event,
    ovc_stream_terminal_fn on_terminal,
    void *user_data);

int ovc_byte_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_BodyStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_byte_stream_item_fn on_chunk,
    ovc_stream_terminal_fn on_terminal,
    void *user_data);

int ovc_backend_change_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_BackendChangeStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_backend_change_stream_item_fn on_event,
    ovc_stream_terminal_fn on_terminal,
    void *user_data);

/* Pump for `list_stream` / `list_versions`: one entry per `next_fn` pull,
 * delivered in producer order; the open-time cancel scope ends the walk
 * between entries. */
int ovc_list_entry_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_ListEntryStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_list_entry_stream_item_fn on_entry,
    ovc_stream_terminal_fn on_terminal,
    void *user_data);

/* `on_start` delivers the initial snapshot on the dedicated callback thread,
 * including when stream and stream_owner are NULL for a snapshot-only listing.
 * A separate pull thread coalesces pending Updated frames by (target,id) in a
 * bounded queue, preserving auth-state transitions and structural barriers.
 * `on_resync` runs on the callback thread with the reader parked and decides
 * how TransientError is recovered. */
int ovc_connection_change_stream_pump_start(
    ovc_stream_pump **out_pump,
    OvStoragePlugin_ConnectionChangeStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream,
    ovc_stream_cancel_scope *cancel_scope,
    ovc_connection_change_stream_start_fn on_start,
    ovc_connection_change_stream_item_fn on_item,
    ovc_connection_change_stream_resync_fn on_resync,
    ovc_stream_terminal_fn on_terminal,
    void *user_data);

/* Transfer the initial listing's stream into a connection pump reserved with
 * a NULL stream. Call only before arming or publishing the pump for teardown. */
void ovc_connection_change_stream_pump_set_stream(
    ovc_stream_pump *pump,
    OvStoragePlugin_ConnectionChangeStream *stream,
    void *stream_owner);

/** Release the start barrier after the owner has recorded the pump handle. */
void ovc_stream_pump_arm(ovc_stream_pump *pump);

/**
 * Signal a cooperative stop; the terminal callback reports cancellation.
 * This is not a quiescence barrier: use destroy when callbacks must be done.
 */
void ovc_stream_pump_cancel(ovc_stream_pump *pump);

/* Observe cancellation between callbacks derived from one plugin frame. */
int ovc_stream_pump_is_canceled(ovc_stream_pump *pump);

/**
 * Cancel, join the dedicated thread, and release the pump handle.
 *
 * Item and terminal callbacks run on that dedicated thread.  They must not
 * synchronously destroy this pump or its owning LayerHandle; schedule that
 * destruction on another thread so this function can perform the required
 * join before the Layer vtable is dropped.
 */
void ovc_stream_pump_destroy(ovc_stream_pump *pump);

/*
 * Snapshot-only public calls never drain these update channels.  These
 * helpers synchronously invoke the producer-correct stream destructor.
 */
int ovc_root_updates_discard(
    OvStoragePlugin_RootInfoChangeStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream);

int ovc_connection_updates_discard(
    OvStoragePlugin_ConnectionChangeStream *stream,
    void *stream_owner,
    ovc_stream_reclaim_fn reclaim_stream);

/** Mark a builder handed off, rejecting a repeated handoff. */
bool ovc_connection_request_mark_consumed(ovstorage_connection_request_t *request);
bool ovc_secret_bundle_mark_consumed(ovstorage_secret_bundle_t *bundle);

/** Return nonzero when character is a native path separator. */
int ovc_path_is_separator(char character);

/** Return nonzero when a UTF-8 path is absolute on the current platform. */
int ovc_path_is_absolute(const char *utf8_path);

/**
 * Allocate base + one native separator + child as a UTF-8 path.
 *
 * A duplicate separator at the join is collapsed.  The caller owns the
 * returned allocation.  NULL is returned with errno set on failure.
 */
char *ovc_path_join(const char *base, const char *child);

/**
 * Return an owned copy of the parent portion of `path`.
 *
 * The native root separator is retained, including the separator after a
 * Win32 drive designator.  A path with no separator has the empty string as
 * its parent.  NULL is returned with errno set on failure.
 */
char *ovc_path_parent_dup(const char *path);

/**
 * Create or harden `path` as an owner-only directory.
 *
 * Missing parents retain ordinary platform defaults: on POSIX they are
 * created with mode 0777 subject to the process umask, rather than narrowing
 * unrelated data directories such as a fresh ~/.local.  The leaf is created
 * with mode 0700 instead of being created and then chmod'd; the latter leaves
 * a traversable window in which another process can open a handle that
 * survives the chmod.  Win32 follows the same policy by using a NULL security
 * descriptor for missing parents and a protected owner-only DACL for the
 * leaf.
 *
 * A pre-existing POSIX leaf must be a non-symlink directory owned by getuid();
 * otherwise this fails with ELOOP, ENOTDIR, or EACCES respectively.  Existing
 * directories are narrowed to mode 0700.  A pre-existing Win32 leaf must be
 * owned by either the process token's user or its default owner (which can be
 * the built-in Administrators group for an elevated administrator token);
 * Win32 rejects other owners, reparse points, and non-directories before
 * applying a protected owner-only DACL. Returns 0 on success or -1 with errno
 * set.
 */
int ovc_private_dir_ensure(const char *path);

#ifdef __cplusplus
} /* extern "C" */
#endif

/* Only transparent proxies opt in: a wrapper overriding the async slot
 * must not inherit a synchronous bypass of its policy. */
bool ovc_passthrough_root_info_for_cached(
    void *state,
    const OvStoragePlugin_RootInfoForRequest *request,
    OvStoragePlugin_RootInfo **out,
    OvStoragePlugin_Error **out_error);

#endif /* OVSTORAGE_C_SOURCE_INTERNAL_H */
