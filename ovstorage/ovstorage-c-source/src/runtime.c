/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Process-global worker runtime for the pure-C ovstorage implementation.
 */

#include "internal.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct ovc_runtime_pool ovc_runtime_pool;

typedef struct ovc_runtime_worker_slot {
    ovc_runtime_pool *pool;
    ovc_thread thread;
    volatile long parked;
    ovc_mutex mutex;
    ovc_cond wake;
} ovc_runtime_worker_slot;

#if defined(OVC_RUNTIME_TEST_MAIN) || \
    defined(OVC_RUNTIME_TEST_QUIESCENCE)
#define OVC_RUNTIME_TRACK_QUIESCENCE 1
#endif

struct ovc_runtime_pool {
    ovc_mutex mutex;
    ovc_runtime_worker_slot *workers;
#if defined(OVC_RUNTIME_TRACK_QUIESCENCE)
    ovc_cond idle;
    volatile long outstanding_tasks;
#endif
    ovc_runtime_task *volatile inbox_head;
    /* The pool mutex serializes consumers at this end of the inbox. */
    ovc_runtime_task *inbox_tail;
    ovc_runtime_task inbox_stub;
    /* A producer publishes the predecessor's next link before reading
     * sleepers. A worker increments sleepers before its final link check.
     * All four operations are seq_cst: if the producer misses the sleeper,
     * the worker sees the link. For a push still missing a link, the
     * producer that fills the gap makes its own wake check. A notifier
     * claims one parked worker and signals under that worker's mutex. */
    volatile long sleepers;
    /* Tasks submitted with ovc_runtime_submit_after, earliest due first.
     * They hold no worker while they wait: an idle worker that finds no
     * ready task waits until the earliest is due, then
     * moves every due task onto the ready queue. */
    ovc_runtime_task *delayed;
    uint32_t worker_count;

    /* Used only to roll back an unpublished, partially-created pool. */
    int stop_startup;
};

static void ovc_runtime_sync_success(int result)
{
    if (result != 0) {
        abort();
    }
}

/* The initialization mutex elects one creator. After every worker exists
 * and is detached, the creator publishes the pool once with a release store.
 * Readers use an acquire load. The runtime never clears the pointer or frees
 * the published pool. */
static ovc_mutex g_ovc_runtime_init_mutex = OVC_MUTEX_INITIALIZER;
static ovc_runtime_pool *volatile g_ovc_runtime_pool;

/* Keep typed pointer slots at the call site, including in the C99 mutex
 * fallback. Only the Win32 intrinsics require a PVOID volatile * cast. */
#if defined(_WIN32) && !defined(__MINGW32__)
#define OVC_RUNTIME_PTR_LOAD(slot, out) \
    ((out) = ReadPointerAcquire((PVOID volatile *)(slot)))
#define OVC_RUNTIME_PTR_STORE(slot, value) \
    WritePointerRelease((PVOID volatile *)(slot), (value))
#define OVC_RUNTIME_PTR_EXCHANGE(slot, value, out) \
    ((out) = InterlockedExchangePointer((PVOID volatile *)(slot), (value)))
#define OVC_RUNTIME_LINK_STORE(slot, value) \
    ((void)InterlockedExchangePointer((PVOID volatile *)(slot), (value)))
#define OVC_RUNTIME_LINK_LOAD(slot, out) do { \
    MemoryBarrier(); \
    OVC_RUNTIME_PTR_LOAD(slot, out); \
} while (0)
#elif defined(__GNUC__) || defined(__clang__)
#define OVC_RUNTIME_PTR_LOAD(slot, out) \
    ((out) = __atomic_load_n((slot), __ATOMIC_ACQUIRE))
#define OVC_RUNTIME_PTR_STORE(slot, value) \
    __atomic_store_n((slot), (value), __ATOMIC_RELEASE)
#define OVC_RUNTIME_PTR_EXCHANGE(slot, value, out) \
    ((out) = __atomic_exchange_n((slot), (value), __ATOMIC_SEQ_CST))
#define OVC_RUNTIME_LINK_STORE(slot, value) \
    __atomic_store_n((slot), (value), __ATOMIC_SEQ_CST)
#define OVC_RUNTIME_LINK_LOAD(slot, out) \
    ((out) = __atomic_load_n((slot), __ATOMIC_SEQ_CST))
#else
static ovc_mutex g_ovc_runtime_atomic_lock = OVC_MUTEX_INITIALIZER;
#define OVC_RUNTIME_ATOMIC(statement) do { \
    ovc_runtime_sync_success(ovc_mutex_lock(&g_ovc_runtime_atomic_lock)); \
    statement; \
    ovc_runtime_sync_success(ovc_mutex_unlock(&g_ovc_runtime_atomic_lock)); \
} while (0)
#define OVC_RUNTIME_PTR_LOAD(slot, out) OVC_RUNTIME_ATOMIC((out) = *(slot))
#define OVC_RUNTIME_PTR_STORE(slot, value) OVC_RUNTIME_ATOMIC(*(slot) = (value))
#define OVC_RUNTIME_PTR_EXCHANGE(slot, value, out) \
    OVC_RUNTIME_ATOMIC((out) = *(slot); *(slot) = (value))
#define OVC_RUNTIME_LINK_STORE OVC_RUNTIME_PTR_STORE
#define OVC_RUNTIME_LINK_LOAD OVC_RUNTIME_PTR_LOAD
#endif

static long ovc_runtime_count_load(volatile long *count)
{
#if defined(_WIN32)
    MemoryBarrier();
    return *count;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(count, __ATOMIC_SEQ_CST);
#else
    long value;
    OVC_RUNTIME_ATOMIC(value = *count);
    return value;
#endif
}

static long ovc_runtime_set_parked(ovc_runtime_worker_slot *worker, long value)
{
#if defined(_WIN32)
    return InterlockedExchange(&worker->parked, value);
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_exchange_n(&worker->parked, value, __ATOMIC_SEQ_CST);
#else
    long previous;
    OVC_RUNTIME_ATOMIC(previous = worker->parked; worker->parked = value);
    return previous;
#endif
}

static void ovc_runtime_count_increment(volatile long *count)
{
    long value;

#if defined(_WIN32)
    value = InterlockedIncrement(count);
#elif defined(__GNUC__) || defined(__clang__)
    value = __atomic_add_fetch(count, 1L, __ATOMIC_SEQ_CST);
#else
    OVC_RUNTIME_ATOMIC(value = *count == LONG_MAX ? 0 : ++*count);
#endif
    if (value <= 0) {
        abort();
    }
}

static long ovc_runtime_count_decrement(volatile long *count)
{
    long value;

#if defined(_WIN32)
    value = InterlockedDecrement(count);
#elif defined(__GNUC__) || defined(__clang__)
    value = __atomic_sub_fetch(count, 1L, __ATOMIC_SEQ_CST);
#else
    OVC_RUNTIME_ATOMIC(value = --*count);
#endif
    if (value < 0) {
        abort();
    }
    return value;
}

static ovc_runtime_pool *ovc_runtime_pool_load(void)
{
    ovc_runtime_pool *pool;
    OVC_RUNTIME_PTR_LOAD(&g_ovc_runtime_pool, pool);
    return pool;
}

static void ovc_runtime_pool_publish(ovc_runtime_pool *pool)
{
    OVC_RUNTIME_PTR_STORE(&g_ovc_runtime_pool, pool);
}

#if defined(_MSC_VER)
#define OVC_RUNTIME_THREAD_LOCAL __declspec(thread)
#else
#define OVC_RUNTIME_THREAD_LOCAL __thread
#endif

/* Nonzero while this thread runs work for this copy of the runtime. */
static OVC_RUNTIME_THREAD_LOCAL size_t g_ovc_runtime_thread_depth;

void ovc_runtime_thread_enter(void)
{
    if (g_ovc_runtime_thread_depth == SIZE_MAX) {
        abort();
    }
    ++g_ovc_runtime_thread_depth;
}

void ovc_runtime_thread_leave(void)
{
    if (g_ovc_runtime_thread_depth == 0) {
        abort();
    }
    --g_ovc_runtime_thread_depth;
}

bool ovstorage_is_runtime_thread(void)
{
    return g_ovc_runtime_thread_depth != 0;
}

static int ovc_runtime_thread_detach(ovc_thread *thread)
{
    if (thread == NULL || !thread->joinable) {
        return EINVAL;
    }

#if defined(_WIN32)
    if (!CloseHandle(thread->handle)) {
        return (int)GetLastError();
    }
    thread->handle = NULL;
    thread->joinable = 0;
    return 0;
#else
    {
        int result;

        result = pthread_detach(thread->handle);
        if (result == 0) {
            thread->joinable = 0;
        }
        return result;
    }
#endif
}

static int ovc_runtime_parse_thread_count(const char *value,
                                          uint32_t *thread_count)
{
    uint32_t parsed;
    const unsigned char *cursor;

    if (value == NULL || value[0] == '\0' || thread_count == NULL) {
        return 0;
    }

    parsed = 0;
    cursor = (const unsigned char *)value;
    do {
        uint32_t digit;

        if (*cursor < (unsigned char)'0' ||
            *cursor > (unsigned char)'9') {
            return 0;
        }
        digit = (uint32_t)(*cursor - (unsigned char)'0');
        if (parsed > (UINT32_MAX - digit) / UINT32_C(10)) {
            return 0;
        }
        parsed = parsed * UINT32_C(10) + digit;
        ++cursor;
    } while (*cursor != '\0');

    if (parsed == 0) {
        return 0;
    }
    *thread_count = parsed;
    return 1;
}

uint32_t ovc_runtime_resolve_threads(uint32_t requested,
                                     const char *env_value_string,
                                     uint32_t hw_parallelism)
{
    uint32_t environment_threads;

    if (requested != 0) {
        return requested;
    }
    if (ovc_runtime_parse_thread_count(env_value_string,
                                       &environment_threads)) {
        return environment_threads;
    }
    if (hw_parallelism < UINT32_C(2)) {
        return UINT32_C(2);
    }
    if (hw_parallelism > UINT32_C(32)) {
        return UINT32_C(32);
    }
    return hw_parallelism;
}

static void ovc_runtime_inbox_push(ovc_runtime_pool *pool,
                                   ovc_runtime_task *task)
{
    ovc_runtime_task *previous;

    OVC_RUNTIME_PTR_STORE(&task->next, NULL);
    OVC_RUNTIME_PTR_EXCHANGE(&pool->inbox_head, task, previous);
    OVC_RUNTIME_LINK_STORE(&previous->next, task);
}

static ovc_runtime_task *ovc_runtime_inbox_next(ovc_runtime_task *task)
{
    ovc_runtime_task *next;
    OVC_RUNTIME_LINK_LOAD(&task->next, next);
    return next;
}

/* Vyukov's intrusive MPSC queue, with one logical consumer under the pool
 * mutex. A node is safe to return as soon as its successor is linked: the
 * producer that exchanged it out of inbox_head has finished writing it. */
static ovc_runtime_task *ovc_runtime_inbox_pop(ovc_runtime_pool *pool)
{
    ovc_runtime_task *tail = pool->inbox_tail;
    ovc_runtime_task *next;
    ovc_runtime_task *head;

    next = ovc_runtime_inbox_next(tail);
    if (tail == &pool->inbox_stub) {
        if (next == NULL) {
            return NULL;
        }
        pool->inbox_tail = next;
        tail = next;
        next = ovc_runtime_inbox_next(tail);
    }
    if (next == NULL) {
        OVC_RUNTIME_PTR_LOAD(&pool->inbox_head, head);
        if (tail != head) {
            return NULL; /* A producer has exchanged the head and is linking. */
        }
        /* Give the last task a successor so its callback can reuse it. */
        ovc_runtime_inbox_push(pool, &pool->inbox_stub);
        next = ovc_runtime_inbox_next(tail);
        if (next == NULL) {
            return NULL; /* A racing producer precedes the stub. */
        }
    }
    pool->inbox_tail = next;
    return tail;
}

/* Append due tasks behind work already in the inbox, in due order.
 * Called with the pool mutex held. */
static void ovc_runtime_promote_due(ovc_runtime_pool *pool, uint64_t now)
{
    while (pool->delayed != NULL && pool->delayed->due_ns <= now) {
        ovc_runtime_task *task;

        task = pool->delayed;
        pool->delayed = task->next;
        ovc_runtime_inbox_push(pool, task);
    }
}

/* Only the producer that claims this sleep needs to take the private mutex.
 * If its signal precedes the wait, the worker sees parked == 0. */
static bool ovc_runtime_wake(ovc_runtime_worker_slot *worker)
{
    if (ovc_runtime_count_load(&worker->parked) == 0 ||
        ovc_runtime_set_parked(worker, 0) == 0) {
        return false;
    }
    ovc_runtime_sync_success(ovc_mutex_lock(&worker->mutex));
    ovc_runtime_sync_success(ovc_cond_signal(&worker->wake));
    ovc_runtime_sync_success(ovc_mutex_unlock(&worker->mutex));
    return true;
}

static void ovc_runtime_wake_one(ovc_runtime_pool *pool)
{
    uint32_t index;

    if (ovc_runtime_count_load(&pool->sleepers) != 0) {
        for (index = 0; index < pool->worker_count; ++index) {
            if (ovc_runtime_wake(&pool->workers[index])) {
                break;
            }
        }
    }
}

/* Enter and leave with the pool mutex held. Only the private mutex spans
 * the worker's final parked check and condition wait. */
static void ovc_runtime_worker_wait(ovc_runtime_worker_slot *worker, uint64_t due_ns)
{
    ovc_runtime_sync_success(ovc_mutex_unlock(&worker->pool->mutex));
    ovc_runtime_sync_success(ovc_mutex_lock(&worker->mutex));
    if (ovc_runtime_count_load(&worker->parked) != 0) {
        if (due_ns == 0) {
            ovc_runtime_sync_success(ovc_cond_wait(&worker->wake, &worker->mutex));
        } else {
            uint64_t now = ovc_monotonic_ns();
            if (now < due_ns) {
                int result = ovc_cond_timedwait_ns(&worker->wake, &worker->mutex, due_ns - now);
                if (result != ETIMEDOUT) {
                    ovc_runtime_sync_success(result);
                }
            }
        }
    }
    ovc_runtime_sync_success(ovc_mutex_unlock(&worker->mutex));
    ovc_runtime_sync_success(ovc_mutex_lock(&worker->pool->mutex));
}

static void ovc_runtime_worker(void *argument)
{
    ovc_runtime_worker_slot *worker = (ovc_runtime_worker_slot *)argument;
    ovc_runtime_pool *pool = worker->pool;
    /* A worker never leaves: every task it runs is runtime work. */
    ovc_runtime_thread_enter();
    for (;;) {
        ovc_runtime_task *task;
        ovc_runtime_task_fn function;
        void *task_argument;
        bool heap_owned;

        ovc_runtime_sync_success(ovc_mutex_lock(&pool->mutex));
        for (;;) {
            uint64_t now;

            now = pool->delayed != NULL ? ovc_monotonic_ns() : 0;
            ovc_runtime_promote_due(pool, now);
            task = ovc_runtime_inbox_pop(pool);
            if (task != NULL || pool->stop_startup) {
                break;
            }

            (void)ovc_runtime_set_parked(worker, 1);
            ovc_runtime_count_increment(&pool->sleepers);
            task = ovc_runtime_inbox_pop(pool);
            if (task == NULL) {
                ovc_runtime_worker_wait(worker, pool->delayed == NULL ? 0 : pool->delayed->due_ns);
            }
            (void)ovc_runtime_set_parked(worker, 0);
            (void)ovc_runtime_count_decrement(&pool->sleepers);
            if (task != NULL) {
                break;
            }
        }
        if (task == NULL) { /* Unpublished pool rolling back startup. */
            ovc_runtime_sync_success(ovc_mutex_unlock(&pool->mutex));
            return;
        }

        /* Another worker takes the next ready task, or keeps the clock on
         * the delayed ones, while this one runs. */
        if (pool->delayed != NULL ||
            pool->inbox_tail != &pool->inbox_stub ||
            ovc_runtime_inbox_next(&pool->inbox_stub) != NULL) {
            ovc_runtime_wake_one(pool);
        }
        function = task->function;
        task_argument = task->argument;
        heap_owned = task->heap_owned;
        ovc_runtime_sync_success(ovc_mutex_unlock(&pool->mutex));

        if (heap_owned) {
            free(task);
        }
        function(task_argument);
#if defined(OVC_RUNTIME_TRACK_QUIESCENCE)
        ovc_runtime_sync_success(ovc_mutex_lock(&pool->mutex));
        if (ovc_runtime_count_decrement(&pool->outstanding_tasks) == 0) {
            ovc_runtime_sync_success(ovc_cond_broadcast(&pool->idle));
        }
        ovc_runtime_sync_success(ovc_mutex_unlock(&pool->mutex));
#endif
    }
}

static void ovc_runtime_pool_destroy_unpublished(ovc_runtime_pool *pool)
{
#if defined(OVC_RUNTIME_TRACK_QUIESCENCE)
    ovc_runtime_sync_success(ovc_cond_destroy(&pool->idle));
#endif
    ovc_runtime_sync_success(ovc_mutex_destroy(&pool->mutex));
    free(pool->workers);
    free(pool);
}

static int ovc_runtime_start_worker(ovc_runtime_worker_slot *worker,
                                    ovc_runtime_pool *pool)
{
    int result;

    worker->pool = pool;
    result = ovc_mutex_init(&worker->mutex);
    if (result == 0) {
        result = ovc_cond_init(&worker->wake);
        if (result == 0) {
            result = ovc_thread_create(&worker->thread, ovc_runtime_worker, worker);
            if (result == 0) {
                return 0;
            }
            ovc_runtime_sync_success(ovc_cond_destroy(&worker->wake));
        }
        ovc_runtime_sync_success(ovc_mutex_destroy(&worker->mutex));
    }
    return result;
}

static int ovc_runtime_pool_create(uint32_t worker_count,
                                   ovc_runtime_pool **out_pool)
{
    ovc_runtime_pool *pool;
    size_t worker_bytes;
    size_t worker_slots;
    uint32_t created;
    int result;

    if (worker_count == 0 || out_pool == NULL) {
        return EINVAL;
    }
    *out_pool = NULL;

    pool = (ovc_runtime_pool *)calloc(1, sizeof(*pool));
    if (pool == NULL) {
        return ENOMEM;
    }
    pool->worker_count = worker_count;
    pool->inbox_head = &pool->inbox_stub;
    pool->inbox_tail = &pool->inbox_stub;

    result = ovc_mutex_init(&pool->mutex);
    if (result != 0) {
        free(pool);
        return result;
    }
#if defined(OVC_RUNTIME_TRACK_QUIESCENCE)
    result = ovc_cond_init(&pool->idle);
    if (result != 0) {
        ovc_runtime_sync_success(ovc_mutex_destroy(&pool->mutex));
        free(pool);
        return result;
    }
#endif

    worker_slots = (size_t)worker_count;
    worker_bytes = worker_slots * sizeof(*pool->workers);
    if ((uint32_t)worker_slots != worker_count ||
        worker_bytes / sizeof(*pool->workers) != worker_slots) {
        ovc_runtime_pool_destroy_unpublished(pool);
        return ENOMEM;
    }
    pool->workers = (ovc_runtime_worker_slot *)calloc(worker_slots, sizeof(*pool->workers));
    if (pool->workers == NULL) {
        ovc_runtime_pool_destroy_unpublished(pool);
        return ENOMEM;
    }

    created = 0;
    while (created < worker_count) {
        result = ovc_runtime_start_worker(&pool->workers[created], pool);
        if (result != 0) {
            uint32_t index;

            ovc_runtime_sync_success(ovc_mutex_lock(&pool->mutex));
            pool->stop_startup = 1;
            ovc_runtime_sync_success(ovc_mutex_unlock(&pool->mutex));

            for (index = 0; index < created; ++index) {
                ovc_runtime_worker_slot *worker = &pool->workers[index];
                (void)ovc_runtime_wake(worker);
                ovc_runtime_sync_success(ovc_thread_join(&worker->thread));
                ovc_runtime_sync_success(ovc_cond_destroy(&worker->wake));
                ovc_runtime_sync_success(ovc_mutex_destroy(&worker->mutex));
            }
            ovc_runtime_pool_destroy_unpublished(pool);
            return result;
        }
        ++created;
    }

    /*
     * Once detached, the workers and pool deliberately live until process
     * termination.  POSIX process exit and Win32 ExitProcess do not wait for
     * these workers; queued work is not implicitly drained at exit.  Blocking
     * callers that need a result must use a completion latch before returning.
    */
    for (created = 0; created < worker_count; ++created) {
        /*
         * A successfully-created thread is necessarily joinable here.  Once
         * an earlier worker is detached, a later detach failure cannot be
         * rolled back safely, so treat that impossible handle-state failure
         * like the mutex/condition invariant failures in this module.
         */
        ovc_runtime_sync_success(
            ovc_runtime_thread_detach(&pool->workers[created].thread));
    }

    *out_pool = pool;
    return 0;
}

int ovc_runtime_ensure(uint32_t requested)
{
    ovc_runtime_pool *pool;
    uint32_t worker_count;
    unsigned int hardware_parallelism;
    int result;

    pool = ovc_runtime_pool_load();
    if (pool != NULL && (requested == 0 || requested == pool->worker_count)) {
        return 0;
    }

    ovc_runtime_sync_success(ovc_mutex_lock(&g_ovc_runtime_init_mutex));
    pool = ovc_runtime_pool_load();
    if (pool != NULL) {
        if (requested != 0 && requested != pool->worker_count) {
            (void)fprintf(
                stderr,
                "ovstorage: ovstorage_build_stack_sync ignored "
                "runtime_threads=%lu; the process-global pure-C runtime was "
                "already built with %lu worker thread(s) and is shared by "
                "every Stack, so the new value has no effect.\n",
                (unsigned long)requested,
                (unsigned long)pool->worker_count);
        }
        ovc_runtime_sync_success(
            ovc_mutex_unlock(&g_ovc_runtime_init_mutex));
        return 0;
    }

    if (requested != 0) {
        worker_count =
            ovc_runtime_resolve_threads(requested, NULL, UINT32_C(0));
    } else {
        hardware_parallelism = ovc_cpu_count();
        {
            char *configured;

            errno = 0;
            configured = ovc_env_dup("OVSTORAGE_C_RUNTIME_THREADS");
            if (configured == NULL && errno != 0) {
                ovc_runtime_sync_success(
                    ovc_mutex_unlock(&g_ovc_runtime_init_mutex));
                return ENOMEM;
            }
            worker_count = ovc_runtime_resolve_threads(
                requested,
                configured,
                (uint32_t)(hardware_parallelism > 32U
                               ? 32U
                               : hardware_parallelism));
            free(configured);
        }
    }
    result = ovc_runtime_pool_create(worker_count, &pool);
    if (result == 0) {
        ovc_runtime_pool_publish(pool);
    }
    ovc_runtime_sync_success(ovc_mutex_unlock(&g_ovc_runtime_init_mutex));
    return result;
}

uint32_t ovc_runtime_worker_count(void)
{
    ovc_runtime_pool *pool;

    pool = ovc_runtime_pool_load();
    return pool == NULL ? 0 : pool->worker_count;
}

/* Ready submissions push onto the inbox. Delayed submissions enter the
 * due-ordered list under the pool mutex. Both can wake a parked worker. */
static int ovc_runtime_queue(ovc_runtime_task *task)
{
    ovc_runtime_pool *pool;

    pool = ovc_runtime_pool_load();
    if (pool == NULL) {
        return EINVAL;
    }

#if defined(OVC_RUNTIME_TRACK_QUIESCENCE)
    if (ovc_runtime_count_load(&pool->outstanding_tasks) == LONG_MAX) {
        return EOVERFLOW;
    }
    ovc_runtime_count_increment(&pool->outstanding_tasks);
#endif
    if (task->due_ns == 0) {
        ovc_runtime_inbox_push(pool, task);
    } else {
        ovc_runtime_task **link;

        ovc_runtime_sync_success(ovc_mutex_lock(&pool->mutex));
        link = &pool->delayed;
        while (*link != NULL && (*link)->due_ns <= task->due_ns) {
            link = &(*link)->next;
        }
        task->next = *link;
        *link = task;
        ovc_runtime_sync_success(ovc_mutex_unlock(&pool->mutex));
    }
    /* Either there is ready work, or a waiting worker must re-read the
     * earliest due time. */
    ovc_runtime_wake_one(pool);
    return 0;
}

static int ovc_runtime_submit_due(uint64_t due_ns,
                                  ovc_runtime_task_fn function,
                                  void *argument)
{
    ovc_runtime_task *task;
    int result;

    if (function == NULL) {
        return EINVAL;
    }
    task = (ovc_runtime_task *)malloc(sizeof(*task));
    if (task == NULL) {
        return ENOMEM;
    }
    task->function = function;
    task->argument = argument;
    task->heap_owned = true;
    task->due_ns = due_ns;
    result = ovc_runtime_queue(task);
    if (result != 0) {
        free(task);
    }
    return result;
}

int ovc_runtime_submit_after(uint64_t due_ns,
                             ovc_runtime_task_fn function,
                             void *argument)
{
    /* 0 is the ready queue's marker; a due time that early is past anyway. */
    return ovc_runtime_submit_due(due_ns == 0 ? 1 : due_ns, function, argument);
}

int ovc_runtime_submit_reserved(ovc_runtime_task *task,
                                ovc_runtime_task_fn function,
                                void *argument)
{
    if (task == NULL || function == NULL) {
        return EINVAL;
    }
    task->function = function;
    task->argument = argument;
    task->heap_owned = false;
    task->due_ns = 0;
    return ovc_runtime_queue(task);
}

int ovc_runtime_submit(ovc_runtime_task_fn function, void *argument)
{
    return ovc_runtime_submit_due(0, function, argument);
}

#if defined(OVC_RUNTIME_TRACK_QUIESCENCE)
int ovc_runtime_wait_for_idle(uint64_t timeout_ns)
{
    ovc_runtime_pool *pool;
    uint64_t deadline;
    uint64_t now;
    int result;
    int unlock_result;

    pool = ovc_runtime_pool_load();
    if (pool == NULL) {
        return EINVAL;
    }

    errno = 0;
    now = ovc_monotonic_ns();
    if (now == 0 && errno != 0) {
        return errno;
    }
    deadline = timeout_ns > UINT64_MAX - now
                   ? UINT64_MAX
                   : now + timeout_ns;

    result = ovc_mutex_lock(&pool->mutex);
    if (result != 0) {
        return result;
    }
    while (ovc_runtime_count_load(&pool->outstanding_tasks) != 0) {
        uint64_t remaining;

        errno = 0;
        now = ovc_monotonic_ns();
        if (now == 0 && errno != 0) {
            result = errno;
            break;
        }
        if (now >= deadline) {
            result = ETIMEDOUT;
            break;
        }
        remaining = deadline - now;
        result =
            ovc_cond_timedwait_ns(&pool->idle, &pool->mutex, remaining);
        if (result == ETIMEDOUT) {
            if (ovc_runtime_count_load(&pool->outstanding_tasks) == 0) {
                result = 0;
            }
            break;
        }
        if (result != 0) {
            break;
        }
    }
    unlock_result = ovc_mutex_unlock(&pool->mutex);
    return result != 0 ? result : unlock_result;
}
#endif

int ovc_completion_latch_init(ovc_completion_latch *latch)
{
    int result;

    if (latch == NULL) {
        return EINVAL;
    }
    latch->completed = 0;
    result = ovc_mutex_init(&latch->mutex);
    if (result != 0) {
        return result;
    }
    result = ovc_cond_init(&latch->condition);
    if (result != 0) {
        ovc_runtime_sync_success(ovc_mutex_destroy(&latch->mutex));
        return result;
    }
    return 0;
}

int ovc_completion_latch_complete(ovc_completion_latch *latch)
{
    int result;
    int unlock_result;

    if (latch == NULL) {
        return EINVAL;
    }
    result = ovc_mutex_lock(&latch->mutex);
    if (result != 0) {
        return result;
    }
    latch->completed = 1;
    result = ovc_cond_broadcast(&latch->condition);
    unlock_result = ovc_mutex_unlock(&latch->mutex);
    return result != 0 ? result : unlock_result;
}

int ovc_completion_latch_wait(ovc_completion_latch *latch)
{
    int result;
    int unlock_result;

    if (latch == NULL) {
        return EINVAL;
    }
    result = ovc_mutex_lock(&latch->mutex);
    if (result != 0) {
        return result;
    }
    while (!latch->completed) {
        result = ovc_cond_wait(&latch->condition, &latch->mutex);
        if (result != 0) {
            break;
        }
    }
    unlock_result = ovc_mutex_unlock(&latch->mutex);
    return result != 0 ? result : unlock_result;
}

int ovc_completion_latch_destroy(ovc_completion_latch *latch)
{
    int result;
    int mutex_result;

    if (latch == NULL) {
        return EINVAL;
    }
    result = ovc_cond_destroy(&latch->condition);
    mutex_result = ovc_mutex_destroy(&latch->mutex);
    return result != 0 ? result : mutex_result;
}

#if defined(OVC_RUNTIME_TEST_MAIN)

#include <assert.h>

#if defined(NDEBUG)
#error "OVC_RUNTIME_TEST_MAIN requires assertions to be enabled"
#endif

typedef struct ovc_runtime_test_submission {
    struct ovc_runtime_test_batch *batch;
    bool ran;
} ovc_runtime_test_submission;

typedef struct ovc_runtime_test_batch {
    ovc_runtime_test_submission *submissions;
    ovc_mutex mutex;
    ovc_completion_latch completed;
    uint32_t finished;
    uint32_t target;
} ovc_runtime_test_batch;

typedef struct ovc_runtime_test_submitter {
    ovc_runtime_test_batch *batch;
    uint32_t first;
    uint32_t target;
    bool saw_einval_after_success;
    bool saw_other_error;
    ovc_completion_latch first_attempt;
    ovc_completion_latch *start;
} ovc_runtime_test_submitter;

enum { OVC_RUNTIME_TEST_SUBMITTERS = 8 };

typedef struct ovc_runtime_test_submitters {
    ovc_runtime_test_submitter calls[OVC_RUNTIME_TEST_SUBMITTERS];
    ovc_thread threads[OVC_RUNTIME_TEST_SUBMITTERS];
    ovc_completion_latch start;
} ovc_runtime_test_submitters;

typedef struct ovc_runtime_test_ensure_call {
    uint32_t requested;
    int result;
} ovc_runtime_test_ensure_call;

typedef struct ovc_runtime_test_parked_task {
    ovc_completion_latch started;
    ovc_completion_latch release;
} ovc_runtime_test_parked_task;

static void ovc_runtime_test_ensure(void *argument)
{
    ovc_runtime_test_ensure_call *call;

    call = (ovc_runtime_test_ensure_call *)argument;
    call->result = ovc_runtime_ensure(call->requested);
}

static void ovc_runtime_test_task(void *argument)
{
    ovc_runtime_test_submission *submission = (ovc_runtime_test_submission *)argument;
    ovc_runtime_test_batch *batch;
    int is_last;

    batch = submission->batch;
    ovc_runtime_sync_success(ovc_mutex_lock(&batch->mutex));
    assert(!submission->ran);
    submission->ran = true;
    ++batch->finished;
    is_last = batch->finished == batch->target;
    ovc_runtime_sync_success(ovc_mutex_unlock(&batch->mutex));
    if (is_last) {
        ovc_runtime_sync_success(
            ovc_completion_latch_complete(&batch->completed));
    }
}

static void ovc_runtime_test_park(void *argument)
{
    ovc_runtime_test_parked_task *task;

    task = (ovc_runtime_test_parked_task *)argument;
    ovc_runtime_sync_success(
        ovc_completion_latch_complete(&task->started));
    ovc_runtime_sync_success(
        ovc_completion_latch_wait(&task->release));
}

typedef struct ovc_runtime_test_marker_probe {
    ovc_completion_latch done;
    bool observed;
} ovc_runtime_test_marker_probe;

static void ovc_runtime_test_record_marker(void *argument)
{
    ovc_runtime_test_marker_probe *probe;

    probe = (ovc_runtime_test_marker_probe *)argument;
    probe->observed = ovstorage_is_runtime_thread();
    ovc_runtime_sync_success(ovc_completion_latch_complete(&probe->done));
}

static void ovc_runtime_test_marker_off_pool(void *argument)
{
    ovc_runtime_test_marker_probe *probe;

    probe = (ovc_runtime_test_marker_probe *)argument;
    probe->observed = ovstorage_is_runtime_thread();
}

/* Workers report true; other threads only while entered, and entries nest. */
static void ovc_runtime_test_thread_marker(void)
{
    ovc_runtime_test_marker_probe probe;
    ovc_thread thread;

    assert(!ovstorage_is_runtime_thread());
    ovc_runtime_thread_enter();
    assert(ovstorage_is_runtime_thread());
    ovc_runtime_thread_enter();
    ovc_runtime_thread_leave();
    assert(ovstorage_is_runtime_thread());

    probe.observed = true;
    ovc_runtime_sync_success(
        ovc_thread_create(&thread, ovc_runtime_test_marker_off_pool, &probe));
    ovc_runtime_sync_success(ovc_thread_join(&thread));
    assert(!probe.observed);

    ovc_runtime_thread_leave();
    assert(!ovstorage_is_runtime_thread());

    probe.observed = false;
    ovc_runtime_sync_success(ovc_completion_latch_init(&probe.done));
    ovc_runtime_sync_success(
        ovc_runtime_submit(ovc_runtime_test_record_marker, &probe));
    ovc_runtime_sync_success(ovc_completion_latch_wait(&probe.done));
    assert(probe.observed);
    assert(ovc_runtime_wait_for_idle(UINT64_C(5000000000)) == 0);
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&probe.done));
    assert(!ovstorage_is_runtime_thread());
}

#if !defined(_WIN32)
#include <signal.h>

typedef struct ovc_runtime_test_signal_probe {
    int sigint_blocked;
    int sigterm_blocked;
} ovc_runtime_test_signal_probe;

static void ovc_runtime_test_record_signal_mask(void *argument)
{
    ovc_runtime_test_signal_probe *probe;
    sigset_t current;

    probe = (ovc_runtime_test_signal_probe *)argument;
    assert(pthread_sigmask(SIG_BLOCK, NULL, &current) == 0);
    probe->sigint_blocked = sigismember(&current, SIGINT);
    probe->sigterm_blocked = sigismember(&current, SIGTERM);
}

/* A thread ovc_thread_create starts blocks the host signals; its creator's
 * mask is left as it was. */
static void ovc_runtime_test_thread_blocks_host_signals(void)
{
    ovc_runtime_test_signal_probe probe;
    ovc_thread thread;
    sigset_t creator;

    probe.sigint_blocked = 0;
    probe.sigterm_blocked = 0;
    ovc_runtime_sync_success(ovc_thread_create(
        &thread, ovc_runtime_test_record_signal_mask, &probe));
    ovc_runtime_sync_success(ovc_thread_join(&thread));
    assert(probe.sigint_blocked == 1);
    assert(probe.sigterm_blocked == 1);

    assert(pthread_sigmask(SIG_BLOCK, NULL, &creator) == 0);
    assert(sigismember(&creator, SIGINT) == 0);
    assert(sigismember(&creator, SIGTERM) == 0);
}
#endif

static void ovc_runtime_test_resolver(void)
{
    assert(ovc_runtime_resolve_threads(7, "11", 64) == 7);
    assert(ovc_runtime_resolve_threads(UINT32_MAX, NULL, 1) == UINT32_MAX);

    assert(ovc_runtime_resolve_threads(0, "11", 64) == 11);
    assert(ovc_runtime_resolve_threads(0, "0007", 64) == 7);
    assert(ovc_runtime_resolve_threads(0, "4294967295", 64) == UINT32_MAX);

    assert(ovc_runtime_resolve_threads(0, NULL, 9) == 9);
    assert(ovc_runtime_resolve_threads(0, "", 9) == 9);
    assert(ovc_runtime_resolve_threads(0, "0", 9) == 9);
    assert(ovc_runtime_resolve_threads(0, "-1", 9) == 9);
    assert(ovc_runtime_resolve_threads(0, "+1", 9) == 9);
    assert(ovc_runtime_resolve_threads(0, " 1", 9) == 9);
    assert(ovc_runtime_resolve_threads(0, "1x", 9) == 9);
    assert(ovc_runtime_resolve_threads(0, "4294967296", 9) == 9);

    assert(ovc_runtime_resolve_threads(0, NULL, 0) == 2);
    assert(ovc_runtime_resolve_threads(0, NULL, 1) == 2);
    assert(ovc_runtime_resolve_threads(0, NULL, 2) == 2);
    assert(ovc_runtime_resolve_threads(0, NULL, 17) == 17);
    assert(ovc_runtime_resolve_threads(0, NULL, 32) == 32);
    assert(ovc_runtime_resolve_threads(0, NULL, 33) == 32);
}

static void ovc_runtime_test_batch_init(ovc_runtime_test_batch *batch,
                                        uint32_t target)
{
    uint32_t index;

    ovc_runtime_sync_success(ovc_mutex_init(&batch->mutex));
    ovc_runtime_sync_success(ovc_completion_latch_init(&batch->completed));
    batch->finished = 0;
    batch->target = target;
    batch->submissions = calloc(target, sizeof(*batch->submissions));
    assert(batch->submissions != NULL);
    for (index = 0; index < target; ++index) {
        batch->submissions[index].batch = batch;
    }
}

static void ovc_runtime_test_batch_destroy(ovc_runtime_test_batch *batch)
{
    assert(ovc_runtime_wait_for_idle(UINT64_C(5000000000)) == 0);
    assert(batch->finished == batch->target);
    free(batch->submissions);
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&batch->completed));
    ovc_runtime_sync_success(ovc_mutex_destroy(&batch->mutex));
}

static void ovc_runtime_test_submit_batch(uint32_t task_count)
{
    ovc_runtime_test_batch batch;
    uint32_t index;

    ovc_runtime_test_batch_init(&batch, task_count);
    for (index = 0; index < task_count; ++index) {
        ovc_runtime_sync_success(
            ovc_runtime_submit(ovc_runtime_test_task, &batch.submissions[index]));
    }
    ovc_runtime_sync_success(ovc_completion_latch_wait(&batch.completed));
    ovc_runtime_test_batch_destroy(&batch);
}

static void ovc_runtime_test_submit_until_target(void *argument)
{
    ovc_runtime_test_submitter *call = (ovc_runtime_test_submitter *)argument;
    uint32_t accepted = 0;
    bool first_attempt = true;

    while (accepted < call->target) {
        int result = ovc_runtime_submit(
            ovc_runtime_test_task, &call->batch->submissions[call->first + accepted]);
        if (first_attempt) {
            first_attempt = false;
            ovc_runtime_sync_success(
                ovc_completion_latch_complete(&call->first_attempt));
            ovc_runtime_sync_success(ovc_completion_latch_wait(call->start));
        }
        if (result == 0) {
            ++accepted;
        } else if (result == EINVAL) {
            if (accepted != 0) {
                call->saw_einval_after_success = true;
                return;
            }
        } else {
            call->saw_other_error = true;
            return;
        }
    }
}

static void ovc_runtime_test_start_submitters(ovc_runtime_test_submitters *group,
                                              ovc_runtime_test_batch *batch,
                                              uint32_t per_thread)
{
    uint32_t index;

    ovc_runtime_test_batch_init(batch, OVC_RUNTIME_TEST_SUBMITTERS * per_thread);
    ovc_runtime_sync_success(ovc_completion_latch_init(&group->start));
    for (index = 0; index < OVC_RUNTIME_TEST_SUBMITTERS; ++index) {
        ovc_runtime_test_submitter *call = &group->calls[index];
        call->batch = batch;
        call->first = index * per_thread;
        call->target = per_thread;
        call->saw_einval_after_success = false;
        call->saw_other_error = false;
        call->start = &group->start;
        ovc_runtime_sync_success(ovc_completion_latch_init(&call->first_attempt));
        ovc_runtime_sync_success(ovc_thread_create(
            &group->threads[index], ovc_runtime_test_submit_until_target, call));
    }
    /* Release all producers after each has made its first attempt. */
    for (index = 0; index < OVC_RUNTIME_TEST_SUBMITTERS; ++index) {
        ovc_runtime_sync_success(
            ovc_completion_latch_wait(&group->calls[index].first_attempt));
    }
    ovc_runtime_sync_success(ovc_completion_latch_complete(&group->start));
}

static void ovc_runtime_test_join_submitters(ovc_runtime_test_submitters *group)
{
    uint32_t index;

    for (index = 0; index < OVC_RUNTIME_TEST_SUBMITTERS; ++index) {
        ovc_runtime_test_submitter *call = &group->calls[index];
        ovc_runtime_sync_success(ovc_thread_join(&group->threads[index]));
        assert(!call->saw_einval_after_success);
        assert(!call->saw_other_error);
        ovc_runtime_sync_success(ovc_completion_latch_destroy(&call->first_attempt));
    }
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&group->start));
}

static void ovc_runtime_test_quiescence(void)
{
    ovc_runtime_test_parked_task task;

    ovc_runtime_sync_success(
        ovc_completion_latch_init(&task.started));
    ovc_runtime_sync_success(
        ovc_completion_latch_init(&task.release));
    ovc_runtime_sync_success(
        ovc_runtime_submit(ovc_runtime_test_park, &task));
    ovc_runtime_sync_success(
        ovc_completion_latch_wait(&task.started));

    assert(ovc_runtime_wait_for_idle(UINT64_C(10000000)) == ETIMEDOUT);

    ovc_runtime_sync_success(
        ovc_completion_latch_complete(&task.release));
    assert(ovc_runtime_wait_for_idle(UINT64_C(5000000000)) == 0);
    ovc_runtime_sync_success(
        ovc_completion_latch_destroy(&task.release));
    ovc_runtime_sync_success(
        ovc_completion_latch_destroy(&task.started));
}

typedef struct ovc_runtime_test_delayed {
    ovc_completion_latch ran;
    uint64_t ran_at;
} ovc_runtime_test_delayed;

static void ovc_runtime_test_record_delayed(void *argument)
{
    ovc_runtime_test_delayed *delayed;

    delayed = (ovc_runtime_test_delayed *)argument;
    delayed->ran_at = ovc_monotonic_ns();
    ovc_runtime_sync_success(ovc_completion_latch_complete(&delayed->ran));
}

typedef struct ovc_runtime_test_fifo {
    bool ready_ran;
    ovc_completion_latch checked;
} ovc_runtime_test_fifo;

static void ovc_runtime_test_record_ready(void *argument)
{
    ovc_runtime_test_fifo *fifo = (ovc_runtime_test_fifo *)argument;

    fifo->ready_ran = true;
}

static void ovc_runtime_test_check_ready(void *argument)
{
    ovc_runtime_test_fifo *fifo = (ovc_runtime_test_fifo *)argument;

    assert(fifo->ready_ran);
    ovc_runtime_sync_success(ovc_completion_latch_complete(&fifo->checked));
}

/* The other worker is parked. Both tasks are eligible when this callback
 * returns, and promotion must put the due task behind the ready one. */
static void ovc_runtime_test_queue_ready_and_due(void *argument)
{
    ovc_runtime_sync_success(
        ovc_runtime_submit(ovc_runtime_test_record_ready, argument));
    ovc_runtime_sync_success(ovc_runtime_submit_after(
        ovc_monotonic_ns(), ovc_runtime_test_check_ready, argument));
}

/* A task submitted for later runs no earlier than its due time, and while it
 * waits it holds no worker: with every worker but one parked and the
 * delayed tasks still pending, an ordinary task submitted after them runs at
 * once on the remaining worker. Later-due tasks queued first run after
 * earlier-due ones queued later. */
static void ovc_runtime_test_submit_after(void)
{
    ovc_runtime_test_parked_task parked;
    ovc_runtime_test_delayed late;
    ovc_runtime_test_delayed early;
    ovc_runtime_test_marker_probe immediate;
    ovc_runtime_test_fifo fifo;
    uint64_t submitted;
    uint64_t delay_ns;

    delay_ns = UINT64_C(200000000);
    ovc_runtime_sync_success(ovc_completion_latch_init(&parked.started));
    ovc_runtime_sync_success(ovc_completion_latch_init(&parked.release));
    ovc_runtime_sync_success(ovc_completion_latch_init(&late.ran));
    ovc_runtime_sync_success(ovc_completion_latch_init(&early.ran));
    ovc_runtime_sync_success(ovc_completion_latch_init(&immediate.done));
    ovc_runtime_sync_success(ovc_runtime_submit(ovc_runtime_test_park,
                                                &parked));
    ovc_runtime_sync_success(ovc_completion_latch_wait(&parked.started));

    submitted = ovc_monotonic_ns();
    ovc_runtime_sync_success(
        ovc_runtime_submit_after(submitted + 2u * delay_ns,
                                 ovc_runtime_test_record_delayed,
                                 &late));
    ovc_runtime_sync_success(
        ovc_runtime_submit_after(submitted + delay_ns,
                                 ovc_runtime_test_record_delayed,
                                 &early));
    ovc_runtime_sync_success(
        ovc_runtime_submit(ovc_runtime_test_record_marker, &immediate));
    ovc_runtime_sync_success(ovc_completion_latch_wait(&immediate.done));
    assert(ovc_monotonic_ns() - submitted < delay_ns);

    ovc_runtime_sync_success(ovc_completion_latch_wait(&early.ran));
    ovc_runtime_sync_success(ovc_completion_latch_wait(&late.ran));
    assert(early.ran_at >= submitted + delay_ns);
    assert(late.ran_at >= submitted + 2u * delay_ns);
    assert(early.ran_at <= late.ran_at);

    fifo.ready_ran = false;
    ovc_runtime_sync_success(ovc_completion_latch_init(&fifo.checked));
    ovc_runtime_sync_success(
        ovc_runtime_submit(ovc_runtime_test_queue_ready_and_due, &fifo));
    ovc_runtime_sync_success(ovc_completion_latch_wait(&fifo.checked));

    ovc_runtime_sync_success(ovc_completion_latch_complete(&parked.release));
    assert(ovc_runtime_wait_for_idle(UINT64_C(5000000000)) == 0);
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&fifo.checked));
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&immediate.done));
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&early.ran));
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&late.ran));
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&parked.release));
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&parked.started));
}

static void ovc_runtime_test_concurrent_submit_during_publish(void)
{
    ovc_runtime_test_batch batch;
    ovc_runtime_test_submitters group;
    ovc_runtime_test_ensure_call ensure_calls[4];
    ovc_thread ensure_threads[4];
    size_t index;

    ovc_runtime_test_start_submitters(&group, &batch, 256);
    for (index = 0; index < sizeof(ensure_threads) / sizeof(ensure_threads[0]);
         ++index) {
        ensure_calls[index].requested = 2;
        ensure_calls[index].result = -1;
        ovc_runtime_sync_success(
            ovc_thread_create(&ensure_threads[index],
                              ovc_runtime_test_ensure,
                              &ensure_calls[index]));
    }
    for (index = 0; index < sizeof(ensure_threads) / sizeof(ensure_threads[0]);
         ++index) {
        ovc_runtime_sync_success(ovc_thread_join(&ensure_threads[index]));
        assert(ensure_calls[index].result == 0);
    }
    ovc_runtime_test_join_submitters(&group);
    ovc_runtime_sync_success(ovc_completion_latch_wait(&batch.completed));
    ovc_runtime_test_batch_destroy(&batch);
    assert(ovc_runtime_worker_count() == 2);
}

static void ovc_runtime_test_submit_storm(void)
{
    ovc_runtime_test_batch batch;
    ovc_runtime_test_submitters group;
    ovc_runtime_test_parked_task parked;

    ovc_runtime_sync_success(ovc_completion_latch_init(&parked.started));
    ovc_runtime_sync_success(ovc_completion_latch_init(&parked.release));
    ovc_runtime_sync_success(ovc_runtime_submit(ovc_runtime_test_park, &parked));
    ovc_runtime_sync_success(ovc_completion_latch_wait(&parked.started));

    ovc_runtime_test_start_submitters(&group, &batch, 512);
    ovc_runtime_test_join_submitters(&group);
    ovc_runtime_sync_success(ovc_completion_latch_wait(&batch.completed));
    ovc_runtime_sync_success(ovc_completion_latch_complete(&parked.release));
    ovc_runtime_test_batch_destroy(&batch);
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&parked.release));
    ovc_runtime_sync_success(ovc_completion_latch_destroy(&parked.started));
}

typedef struct ovc_runtime_test_wake_probe {
    long submitted;
    bool ran;
} ovc_runtime_test_wake_probe;

static void ovc_runtime_test_record_wake(void *argument)
{
    ovc_runtime_test_wake_probe *probe = (ovc_runtime_test_wake_probe *)argument;

    probe->ran = true;
}

static void ovc_runtime_test_submit_to_sleepers(void *argument)
{
    ovc_runtime_test_wake_probe *probe = (ovc_runtime_test_wake_probe *)argument;

    ovc_runtime_sync_success(
        ovc_runtime_submit(ovc_runtime_test_record_wake, probe));
    ovc_runtime_count_increment(&probe->submitted);
}

static void ovc_runtime_test_wake_without_pool_mutex(void)
{
    ovc_runtime_pool *pool = ovc_runtime_pool_load();
    ovc_thread producer;
    ovc_runtime_test_wake_probe probe = {0};
    uint64_t start = ovc_monotonic_ns();

    for (;;) {
        ovc_runtime_sync_success(ovc_mutex_lock(&pool->mutex));
        if (ovc_runtime_count_load(&pool->sleepers) == (long)pool->worker_count) {
            break;
        }
        ovc_runtime_sync_success(ovc_mutex_unlock(&pool->mutex));
        assert(ovc_monotonic_ns() - start < UINT64_C(5000000000));
        ovc_sleep_ns(UINT64_C(1000000));
    }

    /* The producer must finish waking a sleeper while this lock prevents
     * any worker from consuming the task. */
    ovc_runtime_sync_success(ovc_thread_create(
        &producer, ovc_runtime_test_submit_to_sleepers, &probe));
    start = ovc_monotonic_ns();
    while (ovc_runtime_count_load(&probe.submitted) == 0) {
        assert(ovc_monotonic_ns() - start < UINT64_C(5000000000));
        ovc_sleep_ns(UINT64_C(1000000));
    }
    ovc_runtime_sync_success(ovc_mutex_unlock(&pool->mutex));
    ovc_runtime_sync_success(ovc_thread_join(&producer));
    assert(ovc_runtime_wait_for_idle(UINT64_C(5000000000)) == 0);
    assert(probe.ran);
}

static void ovc_runtime_test_inbox_link_gap(void)
{
    ovc_runtime_pool *pool = ovc_runtime_pool_load();
    ovc_runtime_task first, second;
    ovc_runtime_task *previous;

    /* Hold the consumer mutex and pause the second push after its exchange.
     * The consumer must leave first alive until that producer links it. */
    ovc_runtime_sync_success(ovc_mutex_lock(&pool->mutex));
    ovc_runtime_inbox_push(pool, &first);
    OVC_RUNTIME_PTR_STORE(&second.next, NULL);
    OVC_RUNTIME_PTR_EXCHANGE(&pool->inbox_head, &second, previous);
    assert(previous == &first);
    assert(ovc_runtime_inbox_pop(pool) == NULL);
    OVC_RUNTIME_LINK_STORE(&previous->next, &second);
    assert(ovc_runtime_inbox_pop(pool) == &first);
    assert(ovc_runtime_inbox_pop(pool) == &second);
    assert(ovc_runtime_inbox_pop(pool) == NULL);
    ovc_runtime_sync_success(ovc_mutex_unlock(&pool->mutex));
}

typedef struct ovc_runtime_test_reusable {
    ovc_runtime_task task;
    unsigned remaining;
} ovc_runtime_test_reusable;

static void ovc_runtime_test_resubmit(void *argument)
{
    ovc_runtime_test_reusable *state = (ovc_runtime_test_reusable *)argument;

    assert(state->remaining > 0);
    if (--state->remaining != 0) {
        ovc_runtime_sync_success(ovc_runtime_submit_reserved(
            &state->task, ovc_runtime_test_resubmit, state));
    }
}

static void ovc_runtime_test_reserved_reuse(void)
{
    ovc_runtime_test_reusable state;

    state.remaining = 128;
    ovc_runtime_sync_success(ovc_runtime_submit_reserved(
        &state.task, ovc_runtime_test_resubmit, &state));
    assert(ovc_runtime_wait_for_idle(UINT64_C(5000000000)) == 0);
    assert(state.remaining == 0);
}

int main(void)
{
    ovc_completion_latch already_completed;

    ovc_runtime_test_resolver();
    assert(ovc_runtime_worker_count() == 0);
    assert(ovc_runtime_wait_for_idle(0) == EINVAL);
    assert(ovc_runtime_submit(ovc_runtime_test_task, NULL) != 0);
    assert(ovc_runtime_submit(NULL, NULL) == EINVAL);

    ovc_runtime_sync_success(
        ovc_completion_latch_init(&already_completed));
    ovc_runtime_sync_success(
        ovc_completion_latch_complete(&already_completed));
    ovc_runtime_sync_success(
        ovc_completion_latch_wait(&already_completed));
    ovc_runtime_sync_success(
        ovc_completion_latch_destroy(&already_completed));

    ovc_runtime_test_concurrent_submit_during_publish();
    assert(ovc_runtime_ensure(2) == 0);
    assert(ovc_runtime_wait_for_idle(0) == 0);
    ovc_runtime_test_wake_without_pool_mutex();
    ovc_runtime_test_inbox_link_gap();
    ovc_runtime_test_reserved_reuse();
    ovc_runtime_test_quiescence();
    ovc_runtime_test_submit_after();
    ovc_runtime_test_thread_marker();
#if !defined(_WIN32)
    ovc_runtime_test_thread_blocks_host_signals();
#endif
    ovc_runtime_test_submit_batch(128);
    ovc_runtime_test_submit_storm();

    ovc_runtime_sync_success(ovc_runtime_ensure(0));
    ovc_runtime_sync_success(ovc_runtime_ensure(3));
    assert(ovc_runtime_worker_count() == 2);
    ovc_runtime_test_submit_batch(128);

    /* Exercise normal process exit while the permanent workers are idle. */
    return 0;
}

#endif /* OVC_RUNTIME_TEST_MAIN */
