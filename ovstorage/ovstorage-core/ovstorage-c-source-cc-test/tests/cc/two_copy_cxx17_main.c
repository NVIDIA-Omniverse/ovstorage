/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Two components in one process, each embedding its own copy of the pure-C
 * runtime AND including the C++17 wrapper `ovstorage_cxx17.hpp` with default
 * visibility (two_copy_cxx17_lib.cpp), share one Stack through the wrapper:
 * Stack::share() in one, Stack::adopt() in the other.
 *
 * build.rs links this driver against libovstorage_two_copy_cxx17_a.so and
 * libovstorage_two_copy_cxx17_b.so as ordinary DT_NEEDED dependencies, so
 * both sit in the global symbol scope. If the wrapper's inline functions were
 * exported from both, the dynamic loader would bind library B's references to
 * library A's definitions, and B's wrapper calls would run A's code against
 * A's C runtime. The identity leg checks each library's wrapper code is its
 * own; the harness separately checks `nm -D` on both libraries.
 *
 * usage: two_copy_cxx17 SCRATCH_DIR
 * SCRATCH_DIR is an existing, writable, empty directory the caller removes.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* dladdr, RTLD_DEFAULT */
#endif

#include "ovstorage.h"

#include "file_url.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define CXX17_COPY_EXPORT
#define CXX17_COPY_CONCAT_(prefix, name) prefix##name
#define CXX17_COPY_CONCAT(prefix, name) CXX17_COPY_CONCAT_(prefix, name)
#define CXX17_COPY_FN(name) CXX17_COPY_CONCAT(OVSTORAGE_CXX17_COPY_PREFIX, name)

#define OVSTORAGE_CXX17_COPY_PREFIX cxx17_copy_a_
#include "two_copy_cxx17.h"
#undef OVSTORAGE_CXX17_COPY_PREFIX
#define OVSTORAGE_CXX17_COPY_PREFIX cxx17_copy_b_
#include "two_copy_cxx17.h"
#undef OVSTORAGE_CXX17_COPY_PREFIX

typedef struct Copy {
    const char *name;
    const char *library_stem;
    const void *(*wrapper_address)(void);
    const void *(*c_api_address)(void);
    int (*build_file_stack)(const char *);
    int (*share)(OvStoragePlugin_LayerHandle *);
    int (*adopt)(OvStoragePlugin_LayerHandle);
    void (*discard)(OvStoragePlugin_LayerHandle);
    int (*read_equals)(int, const char *, const void *, size_t);
    int (*write)(int, const char *, const void *, size_t);
    void (*release)(int);
    void (*teardown)(void);
} Copy;

#define CXX17_COPY_TABLE(prefix, label, stem)         \
    {                                                 \
        label,                                        \
        stem,                                         \
        CXX17_COPY_CONCAT(prefix, wrapper_address),   \
        CXX17_COPY_CONCAT(prefix, c_api_address),     \
        CXX17_COPY_CONCAT(prefix, build_file_stack),  \
        CXX17_COPY_CONCAT(prefix, share),             \
        CXX17_COPY_CONCAT(prefix, adopt),             \
        CXX17_COPY_CONCAT(prefix, discard),           \
        CXX17_COPY_CONCAT(prefix, read_equals),       \
        CXX17_COPY_CONCAT(prefix, write),             \
        CXX17_COPY_CONCAT(prefix, release),           \
        CXX17_COPY_CONCAT(prefix, teardown),          \
    }

static const Copy COPY_A =
    CXX17_COPY_TABLE(cxx17_copy_a_, "copy A", "libovstorage_two_copy_cxx17_a");
static const Copy COPY_B =
    CXX17_COPY_TABLE(cxx17_copy_b_, "copy B", "libovstorage_two_copy_cxx17_b");

enum { BUILT = 0, ADOPTED = 1 };

static int g_failures;

#define EXPECT(condition, ...)                                      \
    do {                                                            \
        if (!(condition)) {                                         \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);    \
            fprintf(stderr, __VA_ARGS__);                           \
            fputc('\n', stderr);                                    \
            ++g_failures;                                           \
            return 0;                                               \
        }                                                           \
    } while (0)

#define EXPECT_OK(expression, label)                                     \
    do {                                                                 \
        int expect_ok_value = (expression);                              \
        EXPECT(expect_ok_value == (int)OvStorage_Status_Ok,              \
               "%s returned status %d",                                  \
               (label),                                                  \
               expect_ok_value);                                         \
    } while (0)

static const char *image_of(const void *address)
{
    Dl_info info;

    if (address == NULL || dladdr(address, &info) == 0 ||
        info.dli_fname == NULL) {
        return "";
    }
    return info.dli_fname;
}

/* ------------------------------------------------------------------------- */
/* Leg 0: each library runs its own wrapper code and its own C runtime. */

static int leg_identity(void)
{
    const void *a_wrapper = COPY_A.wrapper_address();
    const void *b_wrapper = COPY_B.wrapper_address();
    const void *a_api = COPY_A.c_api_address();
    const void *b_api = COPY_B.c_api_address();

    EXPECT(a_api != b_api && strstr(image_of(a_api), COPY_A.library_stem) &&
               strstr(image_of(b_api), COPY_B.library_stem),
           "the C runtimes are not separate: A's ovstorage_import_handle in "
           "'%s', B's in '%s'",
           image_of(a_api),
           image_of(b_api));
    EXPECT(dlsym(RTLD_DEFAULT, "ovstorage_import_handle") == NULL,
           "ovstorage_import_handle is visible in the global scope");
    EXPECT(a_wrapper != NULL && b_wrapper != NULL,
           "a copy reported no wrapper address");
    EXPECT(a_wrapper != b_wrapper,
           "both libraries reached the same ovstorage_cxx17::Stack::adopt "
           "(%p, in '%s'): the wrapper's inline code is exported and one "
           "library's references bound to the other's definitions",
           a_wrapper,
           image_of(a_wrapper));
    EXPECT(strstr(image_of(a_wrapper), COPY_A.library_stem) != NULL,
           "copy A's ovstorage_cxx17::Stack::adopt lives in '%s'",
           image_of(a_wrapper));
    EXPECT(strstr(image_of(b_wrapper), COPY_B.library_stem) != NULL,
           "copy B's ovstorage_cxx17::Stack::adopt lives in '%s'",
           image_of(b_wrapper));
    printf("identity: two runtimes, two private wrapper copies (A=%s, B=%s)\n",
           image_of(a_wrapper),
           image_of(b_wrapper));
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Fixture: a file root with one seeded object. */

static const char SEED_PAYLOAD[] = "seeded on disk, read through the wrapper";
static const char REPLY_PAYLOAD[] = "written through one copy's wrapper";

typedef struct Addresses {
    char root[3 * 1024 + 64];
    char seed[3 * 1024 + 64];
    char reply[3 * 1024 + 64];
} Addresses;

static int prepare_root(const char *scratch, Addresses *addresses)
{
    char directory[1024];
    char seed_path[1100];
    char encoded[3 * 1024 + 8];
    FILE *seed;
    int written;

    written = snprintf(directory, sizeof(directory), "%s/root", scratch);
    EXPECT(written > 0 && (size_t)written < sizeof(directory),
           "scratch path is too long");
    EXPECT(mkdir(directory, 0700) == 0,
           "mkdir %s: %s",
           directory,
           strerror(errno));
    written = snprintf(seed_path, sizeof(seed_path), "%s/seed.bin", directory);
    EXPECT(written > 0 && (size_t)written < sizeof(seed_path),
           "seed path is too long");
    seed = fopen(seed_path, "wb");
    EXPECT(seed != NULL, "fopen %s: %s", seed_path, strerror(errno));
    written = fwrite(SEED_PAYLOAD, 1, sizeof(SEED_PAYLOAD) - 1, seed) ==
              sizeof(SEED_PAYLOAD) - 1;
    EXPECT(fclose(seed) == 0 && written, "writing %s failed", seed_path);

    EXPECT(test_file_url_path(directory, encoded, sizeof(encoded)) == 0,
           "cannot encode %s as a file URL",
           directory);
    (void)snprintf(addresses->root,
                   sizeof(addresses->root),
                   "file://%s/",
                   encoded);
    (void)snprintf(addresses->seed,
                   sizeof(addresses->seed),
                   "file://%s/seed.bin",
                   encoded);
    (void)snprintf(addresses->reply,
                   sizeof(addresses->reply),
                   "file://%s/reply.bin",
                   encoded);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Leg 1: producer shares through the wrapper, consumer adopts through its
 * own wrapper, and both drive the one Stack. */

static int leg_share_adopt(const Copy *producer,
                           const Copy *consumer,
                           const Addresses *addresses)
{
    OvStoragePlugin_LayerHandle shared;

    memset(&shared, 0, sizeof(shared));
    EXPECT_OK(producer->build_file_stack(addresses->root),
              "producer Stack::build");
    EXPECT_OK(producer->share(&shared), "producer Stack::share");
    EXPECT(shared.state != NULL && shared.vtable != NULL,
           "%s shared an empty handle",
           producer->name);
    EXPECT_OK(consumer->adopt(shared), "consumer Stack::adopt");
    memset(&shared, 0, sizeof(shared)); /* consumed by the adopt */

    EXPECT_OK(consumer->read_equals(ADOPTED,
                                    addresses->seed,
                                    SEED_PAYLOAD,
                                    sizeof(SEED_PAYLOAD) - 1),
              "consumer read_bytes(seed)");
    EXPECT_OK(consumer->write(ADOPTED,
                              addresses->reply,
                              REPLY_PAYLOAD,
                              sizeof(REPLY_PAYLOAD) - 1),
              "consumer write(reply)");
    EXPECT_OK(producer->read_equals(BUILT,
                                    addresses->reply,
                                    REPLY_PAYLOAD,
                                    sizeof(REPLY_PAYLOAD) - 1),
              "producer read_bytes(reply)");

    /* The adopted Stack outlives the producer's own. */
    producer->release(BUILT);
    EXPECT_OK(consumer->read_equals(ADOPTED,
                                    addresses->seed,
                                    SEED_PAYLOAD,
                                    sizeof(SEED_PAYLOAD) - 1),
              "consumer read_bytes(seed) after the producer released");
    consumer->release(ADOPTED);
    printf("share/adopt: %s -> %s through the wrapper\n",
           producer->name,
           consumer->name);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Leg 2: a SharedStack the consumer never adopts is dropped through the
 * producer's vtable by the consumer's wrapper, and the producer's own Stack
 * keeps working. */

static int leg_discard(const Copy *producer,
                       const Copy *consumer,
                       const Addresses *addresses)
{
    OvStoragePlugin_LayerHandle shared;

    memset(&shared, 0, sizeof(shared));
    EXPECT_OK(producer->build_file_stack(addresses->root),
              "producer Stack::build");
    EXPECT_OK(producer->share(&shared), "producer Stack::share");
    consumer->discard(shared);
    EXPECT_OK(producer->read_equals(BUILT,
                                    addresses->seed,
                                    SEED_PAYLOAD,
                                    sizeof(SEED_PAYLOAD) - 1),
              "producer read_bytes(seed) after the consumer discarded");
    producer->release(BUILT);
    printf("discard: %s dropped %s's unadopted SharedStack\n",
           consumer->name,
           producer->name);
    return 1;
}

int main(int argc, char **argv)
{
    Addresses addresses;
    int ok;

    if (argc != 2) {
        fprintf(stderr, "usage: %s SCRATCH_DIR\n", argv[0]);
        return 2;
    }
    ok = leg_identity() && prepare_root(argv[1], &addresses) &&
         leg_share_adopt(&COPY_A, &COPY_B, &addresses) &&
         leg_share_adopt(&COPY_B, &COPY_A, &addresses) &&
         leg_discard(&COPY_A, &COPY_B, &addresses);
    COPY_B.teardown();
    COPY_A.teardown();
    if (!ok || g_failures != 0) {
        fprintf(stderr, "two-copy cxx17: FAILED\n");
        return 1;
    }
    printf("two-copy cxx17: ok\n");
    return 0;
}
