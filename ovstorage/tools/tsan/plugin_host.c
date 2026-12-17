/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* ThreadSanitizer host round-trip for the instrumented plugin cdylibs.
 *
 * Built with `-fsanitize=thread` over the pure-C host source set by
 * `tools/ovtasks/tsan_plugins.py`, which links the pinned nightly's TSan
 * runtime so this executable and the `-Zsanitizer=thread` plugins share one
 * runtime. It loads the core, cache and azure plugins from PLUGIN_DIR,
 * composes
 *
 *     byte_cache -> metadata_cache -> alias -> retry -> router -> file [, azure]
 *
 * drives concurrent write / stat / read / read / delete batches through the
 * whole Stack to completion, and then shuts it down. The azure branch is
 * present when OVSTORAGE_AZURITE_ENDPOINT names an Azurite blob service;
 * OVSTORAGE_REQUIRE_AZURITE=1 makes its absence an error. Any race TSan sees
 * is reported on stderr and turns the exit status into the runtime's
 * `exitcode` (66 by default). */

#include "ovstorage.h"

#include "temp_dir.h"

#include <errno.h>
#include <ftw.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HOST_BATCH 8
#define HOST_ADDRESS_MAX (OVC_TEMP_DIR_PATH_MAX + 256)

static const char AZURITE_ACCOUNT[] = "devstoreaccount1";
static const char AZURITE_CONTAINER[] = "ovstorage";
/* Azurite's published development key; it authorizes only the emulator. */
/* One unbroken literal: `make lint-azurite` matches it against the fixture. */
static const char AZURITE_ACCOUNT_KEY[] =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

/* One fan-out of HOST_BATCH operations; every callback reports here. */
typedef struct Batch {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int pending;
    int failures;
    const char *operation;
    const uint8_t *expected[HOST_BATCH];
    size_t expected_len[HOST_BATCH];
} Batch;

typedef struct Slot {
    Batch *batch;
    int index;
} Slot;

static void batch_report(Batch *batch,
                         int index,
                         OvStorage_Status status,
                         const OvStorage_Error *error,
                         int data_ok)
{
    pthread_mutex_lock(&batch->mutex);
    if (status != OvStorage_Status_Ok || !data_ok) {
        ++batch->failures;
        fprintf(stderr,
                "%s[%d] failed with status %d%s%s\n",
                batch->operation,
                index,
                (int)status,
                error == NULL || error->message == NULL ? "" : ": ",
                error == NULL || error->message == NULL ? "" : error->message);
    }
    if (--batch->pending == 0) {
        pthread_cond_signal(&batch->changed);
    }
    pthread_mutex_unlock(&batch->mutex);
}

static void on_info(OvStorage_Status status,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Slot *slot = (Slot *)user_data;
    int data_ok = status != OvStorage_Status_Ok ||
                  (info != NULL && info->has_size &&
                   info->size == slot->batch->expected_len[slot->index]);

    ovstorage_info_destroy(info);
    batch_report(slot->batch, slot->index, status, error, data_ok);
}

/* Write completion guarantees its status, but not a size-bearing Info. The
 * following stat batch verifies the persisted size for every object. */
static void on_write(OvStorage_Status status,
                     OvStorage_Info *info,
                     const OvStorage_Error *error,
                     void *user_data)
{
    Slot *slot = (Slot *)user_data;

    ovstorage_info_destroy(info);
    batch_report(slot->batch, slot->index, status, error, 1);
}

static void on_read(OvStorage_Status status,
                    OvStorage_Bytes bytes,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Slot *slot = (Slot *)user_data;
    const uint8_t *expected = slot->batch->expected[slot->index];
    size_t expected_len = slot->batch->expected_len[slot->index];
    int data_ok = status != OvStorage_Status_Ok ||
                  (bytes.len == expected_len && bytes.data != NULL &&
                   memcmp(bytes.data, expected, expected_len) == 0);

    ovstorage_bytes_destroy(&bytes);
    ovstorage_info_destroy(info);
    batch_report(slot->batch, slot->index, status, error, data_ok);
}

static void on_status(OvStorage_Status status,
                      const OvStorage_Error *error,
                      void *user_data)
{
    Slot *slot = (Slot *)user_data;

    batch_report(slot->batch, slot->index, status, error, 1);
}

typedef enum Operation {
    OPERATION_WRITE,
    OPERATION_STAT,
    OPERATION_READ,
    OPERATION_DELETE
} Operation;

static const char *operation_name(Operation operation)
{
    switch (operation) {
    case OPERATION_WRITE:
        return "write";
    case OPERATION_STAT:
        return "stat";
    case OPERATION_READ:
        return "read_bytes";
    case OPERATION_DELETE:
        return "delete";
    }
    return "?";
}

/* Issue one operation per object from this thread, then wait for all of
 * their callbacks, which fire on the plugins' runtime threads. */
static int run_batch(const OvStorage_LayerHandle *layer,
                     const char *target,
                     Operation operation,
                     char addresses[HOST_BATCH][HOST_ADDRESS_MAX],
                     char payloads[HOST_BATCH][64])
{
    OvStorage_WriteOptions write_options = {0};
    OvStorage_StatOptions stat_options = {0};
    OvStorage_ReadOptions read_options = {0};
    Slot slots[HOST_BATCH];
    Batch batch;
    int index;
    int failures;

    memset(&batch, 0, sizeof(batch));
    pthread_mutex_init(&batch.mutex, NULL);
    pthread_cond_init(&batch.changed, NULL);
    batch.pending = HOST_BATCH;
    batch.operation = operation_name(operation);
    for (index = 0; index < HOST_BATCH; ++index) {
        batch.expected[index] = (const uint8_t *)payloads[index];
        batch.expected_len[index] = strlen(payloads[index]);
        slots[index].batch = &batch;
        slots[index].index = index;
    }

    for (index = 0; index < HOST_BATCH; ++index) {
        switch (operation) {
        case OPERATION_WRITE:
            ovstorage_write(layer, addresses[index], batch.expected[index],
                            batch.expected_len[index], &write_options, NULL,
                            on_write, &slots[index]);
            break;
        case OPERATION_STAT:
            ovstorage_stat(layer, addresses[index], &stat_options, NULL,
                           on_info, &slots[index]);
            break;
        case OPERATION_READ:
            ovstorage_read_bytes(layer, addresses[index], &read_options, NULL,
                                 on_read, &slots[index]);
            break;
        case OPERATION_DELETE:
            ovstorage_delete(layer, addresses[index], NULL, on_status,
                             &slots[index]);
            break;
        }
    }

    pthread_mutex_lock(&batch.mutex);
    while (batch.pending != 0) {
        pthread_cond_wait(&batch.changed, &batch.mutex);
    }
    failures = batch.failures;
    pthread_mutex_unlock(&batch.mutex);
    pthread_cond_destroy(&batch.changed);
    pthread_mutex_destroy(&batch.mutex);

    printf("%s: %s x%d %s\n", target, batch.operation, HOST_BATCH,
           failures == 0 ? "ok" : "FAILED");
    return failures == 0;
}

/* write, stat, read twice (the second read is served by the byte cache),
 * delete: every Layer in the Stack takes part at least once. */
static int round_trip(const OvStorage_LayerHandle *layer,
                      const char *target,
                      const char *prefix)
{
    static const Operation sequence[] = {OPERATION_WRITE, OPERATION_STAT,
                                         OPERATION_READ, OPERATION_READ,
                                         OPERATION_DELETE};
    char addresses[HOST_BATCH][HOST_ADDRESS_MAX];
    char payloads[HOST_BATCH][64];
    size_t step;
    int index;
    int written;

    for (index = 0; index < HOST_BATCH; ++index) {
        written = snprintf(addresses[index], sizeof(addresses[index]),
                           "%stsan-host-%d.bin", prefix, index);
        if (written < 0 || (size_t)written >= sizeof(addresses[index])) {
            fprintf(stderr, "%s: object address is too long\n", target);
            return 0;
        }
        (void)snprintf(payloads[index], sizeof(payloads[index]),
                       "ovstorage TSan host payload %d for %s", index, target);
    }
    for (step = 0; step < sizeof(sequence) / sizeof(sequence[0]); ++step) {
        if (!run_batch(layer, target, sequence[step], addresses, payloads)) {
            return 0;
        }
    }
    return 1;
}

static int status_ok(const char *operation,
                     OvStorage_Status status,
                     OvStorage_Error *error)
{
    if (status == OvStorage_Status_Ok) {
        return 1;
    }
    fprintf(stderr, "%s failed with status %d%s%s\n", operation, (int)status,
            error->message == NULL ? "" : ": ",
            error->message == NULL ? "" : error->message);
    ovstorage_error_clear(error);
    return 0;
}

static int load_plugin(OvStorage_Registry *registry,
                       const char *plugin_dir,
                       const char *stem)
{
    char path[OVC_TEMP_DIR_PATH_MAX + 128];
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Error error = {0};
    int ok;
    int written;

    written = snprintf(path, sizeof(path), "%s/libovstorage_plugin_%s.so",
                       plugin_dir, stem);
    if (written < 0 || (size_t)written >= sizeof(path)) {
        fprintf(stderr, "plugin path is too long\n");
        return 0;
    }
    if (!status_ok(path,
                   ovstorage_load_plugin(path, false, &plugin, &error),
                   &error)) {
        return 0;
    }
    ok = status_ok("registry_add_plugin",
                   ovstorage_registry_add_plugin(registry, plugin, &error),
                   &error);
    /* The registry holds its own clones of the factories. */
    ovstorage_plugin_destroy(plugin);
    return ok;
}

static int add_layer(OvStorage_Stack *stack,
                     OvStorage_Registry *registry,
                     const char *name,
                     const char *kind,
                     const char *inner)
{
    OvStorage_Error error = {0};

    if (!status_ok(name,
                   ovstorage_stack_add_layer(stack, registry, name, kind,
                                             &error),
                   &error)) {
        return 0;
    }
    return inner == NULL ||
           status_ok(name, ovstorage_stack_set_inner(stack, name, inner, &error),
                     &error);
}

static int add_layer_string(OvStorage_Stack *stack,
                            const char *layer,
                            const char *key,
                            const char *value)
{
    OvStorage_ConfigValue *config = ovstorage_config_value_create_string(value);
    OvStorage_Error error = {0};
    int ok;

    ok = config != NULL &&
         status_ok(key,
                   ovstorage_stack_add_layer_config(stack, layer, key, config,
                                                    &error),
                   &error);
    /* The Stack owns the value once the call succeeds. */
    if (!ok) {
        ovstorage_config_value_destroy(config);
    }
    return ok;
}

static int add_config(OvStorage_ConnectionRequest *request,
                      const char *key,
                      const char *value)
{
    OvStorage_ConfigValue *config = ovstorage_config_value_create_string(value);

    if (config == NULL) {
        return 0;
    }
    if (!ovstorage_connection_request_add_config(request, key, config)) {
        ovstorage_config_value_destroy(config);
        return 0;
    }
    return 1;
}

static int add_connection(OvStorage_Stack *stack,
                          const char *layer,
                          OvStorage_ConnectionRequest *request)
{
    OvStorage_Error error = {0};
    int ok;

    ok = status_ok(layer,
                   ovstorage_stack_add_connection(stack, layer, &request,
                                                  &error),
                   &error);
    /* NULL once the Stack took it; still ours on failure. */
    ovstorage_connection_request_destroy(request);
    return ok;
}

static int add_azure(OvStorage_Stack *stack,
                     OvStorage_Registry *registry,
                     const char *endpoint)
{
    char blob_endpoint[512];
    OvStorage_ConnectionRequest *request;
    OvStorage_SecretValue *key;
    size_t length = strlen(endpoint);
    int written;

    while (length > 0 && endpoint[length - 1] == '/') {
        --length;
    }
    written = snprintf(blob_endpoint, sizeof(blob_endpoint), "%.*s/%s",
                       (int)length, endpoint, AZURITE_ACCOUNT);
    if (written < 0 || (size_t)written >= sizeof(blob_endpoint)) {
        fprintf(stderr, "OVSTORAGE_AZURITE_ENDPOINT is too long\n");
        return 0;
    }
    if (!add_layer(stack, registry, "blobs", "azure", NULL)) {
        return 0;
    }
    request = ovstorage_connection_request_create("azure");
    if (request == NULL || !add_config(request, "account", AZURITE_ACCOUNT) ||
        !add_config(request, "container", AZURITE_CONTAINER) ||
        !add_config(request, "blob_endpoint", blob_endpoint)) {
        fprintf(stderr, "failed to build the azure connection request\n");
        ovstorage_connection_request_destroy(request);
        return 0;
    }
    key = ovstorage_secret_value_create_bytes(
        (const uint8_t *)AZURITE_ACCOUNT_KEY, sizeof(AZURITE_ACCOUNT_KEY) - 1);
    if (key == NULL ||
        !ovstorage_connection_request_add_credential(request, "account_key",
                                                     key)) {
        fprintf(stderr, "failed to add the azure account key\n");
        ovstorage_secret_value_destroy(key);
        ovstorage_connection_request_destroy(request);
        return 0;
    }
    return add_connection(stack, "blobs", request);
}

static int remove_entry(const char *path,
                        const struct stat *info,
                        int type,
                        struct FTW *walk)
{
    (void)info;
    (void)walk;
    return type == FTW_DP ? rmdir(path) : unlink(path);
}

/* Only characters that need no percent-encoding in a URL path, which a
 * `mkdtemp` result under an ordinary $TMPDIR satisfies. */
static int url_safe(const char *path)
{
    for (; *path != '\0'; ++path) {
        char c = *path;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '_' ||
              c == '-')) {
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char path[OVC_TEMP_DIR_PATH_MAX + 64];
    /* Holds file:// + the widest path + / + NUL, so snprintf cannot truncate. */
    char files_root[sizeof("file://") + sizeof(path)];
    char azure_prefix[256];
    const char *azurite = getenv("OVSTORAGE_AZURITE_ENDPOINT");
    const char *require_azurite = getenv("OVSTORAGE_REQUIRE_AZURITE");
    const char *children[2] = {"files", "blobs"};
    OvStorage_Registry *registry = NULL;
    OvStorage_Stack *stack = NULL;
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_LayerHandle *layer = NULL;
    OvStorage_StackBuildOptions build_options = {0};
    OvStorage_Error error = {0};
    int have_directory = 0;
    int azure;
    int exit_code = EXIT_FAILURE;

    if (argc != 2) {
        fprintf(stderr, "usage: %s PLUGIN_DIR\n", argv[0]);
        return 2;
    }
    azure = azurite != NULL && azurite[0] != '\0';
    if (!azure && require_azurite != NULL && strcmp(require_azurite, "1") == 0) {
        fprintf(stderr, "OVSTORAGE_REQUIRE_AZURITE=1 requires "
                        "OVSTORAGE_AZURITE_ENDPOINT\n");
        return EXIT_FAILURE;
    }
    if (ovc_temp_dir_create("ovstorage-tsan-host", directory,
                            sizeof(directory)) != 0) {
        fprintf(stderr, "creating a temporary directory failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    have_directory = 1;
    if (!url_safe(directory)) {
        fprintf(stderr, "temporary directory %s needs URL escaping; point "
                        "TMPDIR at a plain path\n", directory);
        goto cleanup;
    }
    (void)snprintf(path, sizeof(path), "%s/files", directory);
    if (mkdir(path, 0700) != 0) {
        fprintf(stderr, "creating %s failed: %s\n", path, strerror(errno));
        goto cleanup;
    }
    (void)snprintf(files_root, sizeof(files_root), "file://%s/", path);
    (void)snprintf(azure_prefix, sizeof(azure_prefix),
                   "azure://%s/%s/tsan-host/%ld/", AZURITE_ACCOUNT,
                   AZURITE_CONTAINER, (long)getpid());

    registry = ovstorage_registry_create();
    stack = ovstorage_stack_create();
    if (registry == NULL || stack == NULL) {
        fprintf(stderr, "failed to create the registry or Stack builder\n");
        goto cleanup;
    }
    if (!load_plugin(registry, argv[1], "core") ||
        !load_plugin(registry, argv[1], "cache") ||
        !load_plugin(registry, argv[1], "azure")) {
        goto cleanup;
    }

    if (!add_layer(stack, registry, "files", "file", NULL)) {
        goto cleanup;
    }
    request = ovstorage_connection_request_create("file");
    if (request == NULL ||
        !add_config(request, "root", files_root)) {
        fprintf(stderr, "failed to build the file connection request\n");
        goto cleanup;
    }
    if (!add_connection(stack, "files", request)) {
        request = NULL;
        goto cleanup;
    }
    request = NULL;
    if (azure && !add_azure(stack, registry, azurite)) {
        goto cleanup;
    }

    (void)snprintf(path, sizeof(path), "%s/content", directory);
    if (!add_layer(stack, registry, "routes", "router", NULL) ||
        !status_ok("routes",
                   ovstorage_stack_set_children(stack, "routes", children,
                                                azure ? 2 : 1, &error),
                   &error) ||
        !add_layer(stack, registry, "retries", "retry", "routes") ||
        !add_layer(stack, registry, "aliases", "alias", "retries") ||
        !add_layer(stack, registry, "metadata", "metadata_cache", "aliases") ||
        !add_layer(stack, registry, "content", "byte_cache", "metadata") ||
        !add_layer_string(stack, "content", "cache_root", path)) {
        goto cleanup;
    }
    if (!status_ok("set_root",
                   ovstorage_stack_set_root(stack, "content", &error),
                   &error)) {
        goto cleanup;
    }
    if (!status_ok("stack_build",
                   ovstorage_stack_build(stack, &build_options, &layer, &error),
                   &error)) {
        goto cleanup;
    }
    stack = NULL;

    if (!round_trip(layer, "file", files_root)) {
        goto cleanup;
    }
    if (azure) {
        if (!round_trip(layer, "azure", azure_prefix)) {
            goto cleanup;
        }
    } else {
        printf("azure: skipped (OVSTORAGE_AZURITE_ENDPOINT is not set)\n");
    }
    exit_code = EXIT_SUCCESS;

cleanup:
    /* Destroying the root handle exercises Layer and Stack destruction. */
    ovstorage_layer_handle_destroy(layer);
    ovstorage_stack_destroy(stack);
    ovstorage_connection_request_destroy(request);
    ovstorage_registry_destroy(registry);
    if (have_directory &&
        nftw(directory, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) {
        fprintf(stderr, "removing %s failed\n", directory);
        exit_code = EXIT_FAILURE;
    }
    if (exit_code == EXIT_SUCCESS) {
        printf("TSan plugin host round trip succeeded\n");
    }
    return exit_code;
}
