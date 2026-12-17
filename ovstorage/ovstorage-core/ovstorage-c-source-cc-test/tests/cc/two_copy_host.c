/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "../../../../ovstorage-c-source/src/internal.h"
#include "ovstorage.h"
#include "file_url.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Run once in a dedicated process: authentication and plugin binding persist.
 * Return bits identify independently reported failures: callbacks=1, lock=2,
 * lifetime=4, setup=8. Cleanup failures use their scenario's bit.
 * The caller owns the existing scratch directory.
 * Compile this driver and the facade into copy A; load copy B locally.
 */
int ovstorage_c_source_two_copy_contract(const char *runtime_so,
                                        const char *rust_plugin,
                                        const char *wrapper_fixture,
                                        const char *scratch_dir);

/* Keep the statically linked declarations and dynamically loaded signatures
 * together. No copy B object is passed to a copy A management function. */
#define COPY_FUNCTIONS(X) \
    X(OvStorage_Status, pin_auth, (const char *, const char *)) \
    X(OvStorage_Status, install_sink, (void)) \
    X(size_t, sink_count, (int)) \
    X(void, sink_last_error, (char *, size_t)) \
    X(OvStorage_Status, load_plugin, (const char *, OvStorage_Plugin **, char *, size_t)) \
    X(OvStorage_Registry *, registry_create, (void)) \
    X(OvStorage_Status, registry_add, (OvStorage_Registry *, const OvStorage_Plugin *)) \
    X(void, registry_destroy, (OvStorage_Registry *)) \
    X(OvStorage_Status, build_test_stack, (OvStorage_Registry *, OvStorage_LayerHandle **, char *, size_t)) \
    X(OvStorage_Status, authenticate, (OvStorage_LayerHandle *, const char *)) \
    X(OvStorage_Status, build_wrapped_file_stack, (OvStorage_Registry *, const char *, OvStorage_LayerHandle **)) \
    X(OvStorage_Status, read, (OvStorage_LayerHandle *, const char *, void *, size_t, size_t *)) \
    X(OvStorage_Status, watch, (OvStorage_LayerHandle *, const char *, const char *)) \
    X(OvStorage_Status, export, (OvStorage_LayerHandle *, OvStoragePlugin_LayerHandle *)) \
    X(OvStorage_Status, import, (OvStoragePlugin_LayerHandle, OvStorage_LayerHandle **)) \
    X(void, destroy_handle, (OvStorage_LayerHandle *)) \
    X(void, destroy_plugin, (OvStorage_Plugin *)) \
    X(int, lock_acquire, (const char *, uint64_t)) \
    X(void, lock_release, (void))

#define COPY_DECLARE(result, name, args) extern result ovc_cc_copy_##name args;
COPY_FUNCTIONS(COPY_DECLARE)
#undef COPY_DECLARE

typedef struct {
#define COPY_FIELD(result, name, args) result (*name) args;
    COPY_FUNCTIONS(COPY_FIELD)
#undef COPY_FIELD
} RuntimeCopy;

static const RuntimeCopy copy_a = {
#define COPY_STATIC(result, name, args) .name = ovc_cc_copy_##name,
    COPY_FUNCTIONS(COPY_STATIC)
#undef COPY_STATIC
};

typedef struct {
    char auth_a[PATH_MAX];
    char auth_b[PATH_MAX];
    char store_a[PATH_MAX];
    char store_b[PATH_MAX];
    char lock[PATH_MAX];
    char data[PATH_MAX];
    char object[PATH_MAX];
    char root_url[3 * PATH_MAX + 16];
    char object_url[3 * PATH_MAX + 32];
} TestPaths;

static int fail(const char *scenario, const char *reason)
{
    fprintf(stderr, "two-copy %s: FAIL: %s\n", scenario, reason);
    return 1;
}

static int join_path(char *out, size_t cap, const char *parent, const char *child)
{
    int n = snprintf(out, cap, "%s/%s", parent, child);
    return n >= 0 && (size_t)n < cap ? 0 : -1;
}

/* Only called on directories this invocation created exclusively. lstat keeps
 * cleanup from following symlinks, including any credential-store artifacts. */
static int remove_tree(const char *path)
{
    struct stat st;
    DIR *dir;
    struct dirent *entry;
    int result = 0;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return unlink(path);
    dir = opendir(path);
    if (dir == NULL) return -1;
    for (;;) {
        char child[PATH_MAX];
        errno = 0;
        entry = readdir(dir);
        if (entry == NULL) {
            if (errno != 0) result = -1;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
        if (join_path(child, sizeof(child), path, entry->d_name) != 0 ||
            remove_tree(child) != 0) result = -1;
    }
    if (closedir(dir) != 0) result = -1;
    if (rmdir(path) != 0) result = -1;
    return result;
}

static int absent(const char *path)
{
    struct stat st;
    return lstat(path, &st) != 0 && errno == ENOENT;
}

static void sync_check(int result)
{
    if (result != 0) {
        fail("callbacks", "connection callback synchronization failed");
        /* A late callback still owns the completion's stack address. */
        abort();
    }
}

typedef struct {
    ovc_completion_latch latch;
    OvStorage_Status status;
    OvStorage_Connection *connection;
} ConnectionCompletion;

static void on_connection(OvStorage_Status status, OvStorage_Connection *connection,
                          const OvStorage_Error *error, void *user_data)
{
    ConnectionCompletion *completion = (ConnectionCompletion *)user_data;
    completion->status = error != NULL ? error->code : status;
    completion->connection = connection;
    sync_check(ovc_completion_latch_complete(&completion->latch));
}

static int authenticate_second_connection(OvStorage_LayerHandle *handle,
                                          const char *first_id)
{
    OvStorage_ConnectionRequest *request = ovstorage_connection_request_create("test");
    OvStorage_ConfigValue *root = ovstorage_config_value_create_string("test://second/");
    OvStorage_ConfigValue *drive = ovstorage_config_value_create_bool(true);
    ConnectionCompletion completion;
    int result = 1;
    memset(&completion, 0, sizeof(completion));
    if (request == NULL || root == NULL || drive == NULL) goto cleanup;
    if (!ovstorage_connection_request_add_config(request, "test_root", root)) goto cleanup;
    root = NULL;
    if (!ovstorage_connection_request_add_config(request, "test_auth_drives_host_callbacks", drive)) goto cleanup;
    drive = NULL;
    if (ovc_completion_latch_init(&completion.latch) != 0) goto cleanup;
    ovstorage_add_connection(handle, "test", &request, NULL, on_connection, &completion);
    sync_check(ovc_mutex_lock(&completion.latch.mutex));
    while (!completion.latch.completed) {
        sync_check(ovc_cond_timedwait_ns(&completion.latch.condition,
                                       &completion.latch.mutex, UINT64_C(30000000000)));
    }
    sync_check(ovc_mutex_unlock(&completion.latch.mutex));
    sync_check(ovc_completion_latch_destroy(&completion.latch));
    if (completion.status == OvStorage_Status_Ok && completion.connection != NULL &&
        completion.connection->id != NULL && strcmp(first_id, completion.connection->id) != 0) {
        result = copy_a.authenticate(handle, completion.connection->id) != OvStorage_Status_Ok;
    }
cleanup:
    ovstorage_connection_destroy(completion.connection);
    ovstorage_config_value_destroy(root);
    ovstorage_config_value_destroy(drive);
    ovstorage_connection_request_destroy(request);
    return result;
}

#define REQUIRE(scenario, condition, reason) do { \
    if (!(condition)) { failed = fail(scenario, reason); goto cleanup; } \
} while (0)

static int callbacks_contract(const RuntimeCopy *b, const char *plugin_path,
                              const TestPaths *paths)
{
    OvStorage_Plugin *plugin_a = NULL, *plugin_b = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_LayerHandle *handle = NULL;
    char error[2048], connection_id[256];
    struct stat st;
    int failed = 0, made_a = 0, made_b = 0;
    if (plugin_path == NULL) {
        fprintf(stderr, "two-copy callbacks: SKIP: Rust test plugin unavailable\n");
        return 0;
    }
    REQUIRE("callbacks", mkdir(paths->auth_a, 0700) == 0, "cannot create fresh auth-a directory");
    made_a = 1;
    REQUIRE("callbacks", mkdir(paths->auth_b, 0700) == 0, "cannot create fresh auth-b directory");
    made_b = 1;
    REQUIRE("callbacks", copy_a.pin_auth(paths->auth_a, "two-copy-a") == OvStorage_Status_Ok &&
            b->pin_auth(paths->auth_b, "two-copy-b") == OvStorage_Status_Ok, "cannot pin distinct auth substrates");
    REQUIRE("callbacks", copy_a.install_sink() == OvStorage_Status_Ok &&
            b->install_sink() == OvStorage_Status_Ok, "cannot install both log sinks");
    REQUIRE("callbacks", copy_a.load_plugin(plugin_path, &plugin_a, error, sizeof(error)) == OvStorage_Status_Ok,
            "A could not load Rust test plugin");
    registry = copy_a.registry_create();
    REQUIRE("callbacks", registry != NULL && copy_a.registry_add(registry, plugin_a) == OvStorage_Status_Ok,
            "A could not register Rust test plugin");
    REQUIRE("callbacks", copy_a.build_test_stack(registry, &handle, connection_id, sizeof(connection_id)) == OvStorage_Status_Ok,
            "A could not build test stack");
    REQUIRE("callbacks", copy_a.authenticate(handle, connection_id) == OvStorage_Status_Ok,
            "A first authentication failed");
    REQUIRE("callbacks", stat(paths->store_a, &st) == 0 && S_ISDIR(st.st_mode) && absent(paths->store_b),
            "first authentication did not touch only A's credential store");

    /* Keep going after a bad B load to also observe callback redirection. */
    if (b->load_plugin(plugin_path, &plugin_b, error, sizeof(error)) == OvStorage_Status_Ok) {
        failed = fail("callbacks", "B accepted the plugin image already bound to A");
    }
    b->sink_last_error(error, sizeof(error));
    if (b->sink_count(OvStorage_PluginLogLevel_Warn) == 0 || strstr(error, "already bound") == NULL) {
        failed = fail("callbacks", "B's WARN sink lacks the already bound diagnostic");
    }
    if (authenticate_second_connection(handle, connection_id) != 0) {
        failed = fail("callbacks", "A could not add and authenticate a distinct second connection");
    }
    if (!absent(paths->store_b)) {
        failed = fail("callbacks", "A's second authentication touched B's credential store");
    }
cleanup:
    copy_a.destroy_handle(handle);
    copy_a.registry_destroy(registry);
    copy_a.destroy_plugin(plugin_a);
    b->destroy_plugin(plugin_b);
    /* Both trees are removed whatever the first removal returned; two
     * statements rather than a bitwise `|` of the two conditions, which clang
     * rejects under -Werror (-Wbitwise-instead-of-logical). */
    {
        const int cleanup_a_failed = made_a && remove_tree(paths->auth_a) != 0;
        const int cleanup_b_failed = made_b && remove_tree(paths->auth_b) != 0;
        if (cleanup_a_failed || cleanup_b_failed) failed = fail("callbacks", "auth scratch cleanup failed");
    }
    if (!failed) fprintf(stderr, "two-copy callbacks: PASS\n");
    return failed ? 1 : 0;
}

/* This harness requires OFD-capable kernels: the supported process-scoped
 * fallback cannot exclude runtime copies within one process. */
static int lock_contract(const RuntimeCopy *b, const TestPaths *paths)
{
    int failed = 0, created = 0;
    int fd = open(paths->lock, O_WRONLY | O_CREAT | O_EXCL, 0600);
    REQUIRE("lock", fd >= 0, "cannot create fresh lock-probe file");
    created = 1;
    REQUIRE("lock", close(fd) == 0, "cannot close lock-probe setup descriptor");
    REQUIRE("lock", copy_a.lock_acquire(paths->lock, 0) == 0, "A initial acquire failed");
    REQUIRE("lock", b->lock_acquire(paths->lock, 300) == ETIMEDOUT, "B first acquire did not time out while A held lock");
    REQUIRE("lock", b->lock_acquire(paths->lock, 300) == ETIMEDOUT, "B retry did not time out while A held lock");
    copy_a.lock_release();
    REQUIRE("lock", b->lock_acquire(paths->lock, 0) == 0, "B could not acquire after A released");
    REQUIRE("lock", copy_a.lock_acquire(paths->lock, 300) == ETIMEDOUT, "A acquire did not time out while B held lock");
    b->lock_release();
    REQUIRE("lock", copy_a.lock_acquire(paths->lock, 0) == 0, "A could not reacquire after B released");
    copy_a.lock_release();
cleanup:
    b->lock_release();
    copy_a.lock_release();
    if (created && unlink(paths->lock) != 0) failed = fail("lock", "lock scratch cleanup failed");
    if (!failed) fprintf(stderr, "two-copy lock: PASS\n");
    return failed ? 2 : 0;
}

static int lifetime_contract(const RuntimeCopy *b, const char *fixture, const TestPaths *paths)
{
    static const unsigned char expected[] = {'t', 'w', 'o', '-', 'c', 'o', 'p', 'y', 0, 255, '\n'};
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_LayerHandle *handle = NULL, *imported = NULL;
    OvStoragePlugin_LayerHandle exported = {0};
    void *image;
    const size_t *drops = NULL;
    const size_t *pull_watches = NULL;
    unsigned char bytes[sizeof(expected) + 1];
    char error[2048];
    char created[PATH_MAX];
    size_t len = 0;
    int failed = 0, made_data = 0;
    FILE *file = NULL;
    REQUIRE("lifetime", mkdir(paths->data, 0700) == 0, "cannot create fresh data directory");
    made_data = 1;
    file = fopen(paths->object, "wb");
    REQUIRE("lifetime", file != NULL && fwrite(expected, 1, sizeof(expected), file) == sizeof(expected),
            "cannot write object bytes");
    {
        int closed = fclose(file);
        file = NULL;
        REQUIRE("lifetime", closed == 0, "cannot close object file");
    }
    image = dlopen(fixture, RTLD_NOW | RTLD_LOCAL);
    REQUIRE("lifetime", image != NULL, "cannot dlopen wrapper fixture");
    /* Keep this reference too: plugin mappings and runtime atexit callbacks
     * must remain executable until process exit. */
    drops = (const size_t *)dlsym(image, "ovstorage_test_two_copy_plugin_drops");
    REQUIRE("lifetime", drops != NULL && *drops == 0, "wrapper drop counter missing or not initially zero");
    pull_watches = (const size_t *)dlsym(image, "ovstorage_test_two_copy_pull_watches");
    REQUIRE("lifetime", pull_watches != NULL && *pull_watches == 0,
            "wrapper pull-watch counter missing or not initially zero");
    REQUIRE("lifetime", copy_a.load_plugin(fixture, &plugin, error, sizeof(error)) == OvStorage_Status_Ok,
            "A could not load wrapper fixture");
    registry = copy_a.registry_create();
    REQUIRE("lifetime", registry != NULL && copy_a.registry_add(registry, plugin) == OvStorage_Status_Ok,
            "A could not register wrapper fixture");
    REQUIRE("lifetime", copy_a.build_wrapped_file_stack(registry, paths->root_url, &handle) == OvStorage_Status_Ok,
            "A could not build wrap-over-file stack");
    REQUIRE("lifetime", join_path(created, sizeof(created), paths->data, "created-a") == 0 &&
            copy_a.watch(handle, paths->root_url, created) == OvStorage_Status_Ok &&
            *pull_watches == 1,
            "A could not watch through the separately linked pull-only wrapper");
    REQUIRE("lifetime", copy_a.export(handle, &exported) == OvStorage_Status_Ok, "A export failed");
    /* The facade supplies a valid full vtable; import consumes it on success
     * and on failure after validation. */
    REQUIRE("lifetime", b->import(exported, &imported) == OvStorage_Status_Ok, "B import failed");
    copy_a.destroy_handle(handle);
    handle = NULL;
    copy_a.registry_destroy(registry);
    registry = NULL;
    copy_a.destroy_plugin(plugin);
    plugin = NULL;
    if (*drops != 0) {
        /* The fixture checks plugin liveness even in Layer drop. Leave the
         * dangling import alone so this regression reports instead of aborting. */
        imported = NULL;
        failed = fail("lifetime", "plugin dropped before B's read (expected counter 0)");
        goto cleanup;
    }
    REQUIRE("lifetime", b->read(imported, paths->object_url, bytes, sizeof(bytes), &len) == OvStorage_Status_Ok &&
            len == sizeof(expected) && memcmp(bytes, expected, sizeof(expected)) == 0,
            "B could not read exact object bytes after producer objects were destroyed");
    REQUIRE("lifetime", join_path(created, sizeof(created), paths->data, "created-b") == 0 &&
            b->watch(imported, paths->root_url, created) == OvStorage_Status_Ok &&
            *pull_watches == 2,
            "B could not watch through the separately linked pull-only wrapper");
    b->destroy_handle(imported);
    imported = NULL;
    REQUIRE("lifetime", *drops == 1, "last import destruction did not drop plugin exactly once");
cleanup:
    if (file != NULL) (void)fclose(file);
    b->destroy_handle(imported);
    copy_a.destroy_handle(handle);
    copy_a.registry_destroy(registry);
    copy_a.destroy_plugin(plugin);
    if (made_data && remove_tree(paths->data) != 0) failed = fail("lifetime", "data scratch cleanup failed");
    if (!failed) fprintf(stderr, "two-copy lifetime: PASS\n");
    return failed ? 4 : 0;
}

int ovstorage_c_source_two_copy_contract(const char *runtime_so,
                                        const char *rust_plugin,
                                        const char *wrapper_fixture,
                                        const char *scratch_dir)
{
    RuntimeCopy b;
    TestPaths paths;
    char absolute[PATH_MAX], encoded[3 * PATH_MAX];
    void *image;
    int result = 0;
    if (runtime_so == NULL || wrapper_fixture == NULL || scratch_dir == NULL ||
        realpath(scratch_dir, absolute) == NULL) {
        fail("setup", "runtime, wrapper fixture and existing scratch directory are required");
        return 8;
    }
    if (join_path(paths.auth_a, sizeof(paths.auth_a), absolute, "auth-a") != 0 ||
        join_path(paths.auth_b, sizeof(paths.auth_b), absolute, "auth-b") != 0 ||
        join_path(paths.store_a, sizeof(paths.store_a), paths.auth_a, "c-credentials") != 0 ||
        join_path(paths.store_b, sizeof(paths.store_b), paths.auth_b, "c-credentials") != 0 ||
        join_path(paths.lock, sizeof(paths.lock), absolute, "lock-probe") != 0 ||
        join_path(paths.data, sizeof(paths.data), absolute, "data") != 0 ||
        join_path(paths.object, sizeof(paths.object), paths.data, "object.bin") != 0 ||
        test_file_url_path(paths.data, encoded, sizeof(encoded)) != 0) {
        fail("setup", "scratch path exceeds buffer capacity");
        return 8;
    }
    /* Buffers include room for the scheme, trailing slash and object suffix. */
    (void)snprintf(paths.root_url, sizeof(paths.root_url), "file://%s/", encoded);
    (void)snprintf(paths.object_url, sizeof(paths.object_url), "%sobject.bin", paths.root_url);
    image = dlopen(runtime_so, RTLD_NOW | RTLD_LOCAL);
    if (image == NULL) {
        fail("setup", dlerror());
        return 8;
    }
    /* Never dlclose copy B: pinned plugins retain callback code in this image,
     * and its process-global runtime installs atexit cleanup functions. */
#define COPY_LOAD(result_type, name, args) do { \
    void *symbol = dlsym(image, "ovc_cc_copy_" #name); \
    if (symbol == NULL || sizeof(b.name) != sizeof(symbol)) { \
        fail("setup", "cannot resolve ovc_cc_copy_" #name); \
        return 8; \
    } \
    memcpy(&b.name, &symbol, sizeof(b.name)); \
    if (b.name == copy_a.name) { \
        fail("setup", "copy B resolved to copy A: ovc_cc_copy_" #name); \
        return 8; \
    } \
} while (0);
    COPY_FUNCTIONS(COPY_LOAD)
#undef COPY_LOAD
    result |= callbacks_contract(&b, rust_plugin, &paths);
    result |= lock_contract(&b, &paths);
    result |= lifetime_contract(&b, wrapper_fixture, &paths);
    return result;
}

#ifdef OVC_TWO_COPY_HOST_TEST_MAIN
/* Arguments: runtime SO, Rust plugin (or '-' to skip), wrapper SO, scratch. */
int main(int argc, char **argv)
{
    if (argc != 5) {
        fail("setup", "expected runtime SO, Rust plugin or '-', wrapper SO, scratch directory");
        return 8;
    }
    return ovstorage_c_source_two_copy_contract(argv[1],
        strcmp(argv[2], "-") == 0 ? NULL : argv[2], argv[3], argv[4]);
}
#endif
