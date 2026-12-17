/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* Exercise persistence defaults through the shipped C host and a loaded
 * plugin, observing the config that actually reaches each connection. */
#include "ovstorage.h"
#include "../../../../ovstorage-c-source/src/temp_dir.h"
#include "file_url.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#else
#include <pthread.h>
#include <unistd.h>
#endif

typedef struct Completion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    int had_error;
    int has_connection;
    int has_size;
    uint64_t size;
    OvStorage_Status status;
    OvStorage_Bytes bytes;
    char message[512];
} Completion;

static int completion_init(Completion *c)
{
    memset(c, 0, sizeof(*c));
    if (pthread_mutex_init(&c->mutex, NULL) != 0) {
        return 0;
    }
    if (pthread_cond_init(&c->changed, NULL) != 0) {
        (void)pthread_mutex_destroy(&c->mutex);
        return 0;
    }
    return 1;
}

static void completion_prepare(Completion *c)
{
    (void)pthread_mutex_lock(&c->mutex);
    ovstorage_bytes_destroy(&c->bytes);
    c->done = 0;
    c->had_error = 0;
    c->has_connection = 0;
    c->has_size = 0;
    c->size = 0;
    c->status = OvStorage_Status_Internal;
    c->message[0] = '\0';
    (void)pthread_mutex_unlock(&c->mutex);
}

/* Called with the mutex held; copy the borrowed error before waking the
 * waiter. All callback-owned outputs are released or retained by the latch. */
static void completion_finish(Completion *c,
                              OvStorage_Status status,
                              const OvStorage_Error *error)
{
    c->status = status;
    c->had_error = error != NULL;
    if (error != NULL && error->message != NULL) {
        (void)snprintf(c->message, sizeof(c->message), "%s", error->message);
    }
    c->done = 1;
    (void)pthread_cond_signal(&c->changed);
    (void)pthread_mutex_unlock(&c->mutex);
}

static void on_read(OvStorage_Status status,
                    OvStorage_Bytes bytes,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Completion *c = (Completion *)user_data;
    ovstorage_info_destroy(info);
    (void)pthread_mutex_lock(&c->mutex);
    c->bytes = bytes;
    completion_finish(c, status, error);
}

static void on_info(OvStorage_Status status,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    if (info != NULL) {
        c->has_size = info->has_size;
        c->size = info->size;
    }
    ovstorage_info_destroy(info);
    completion_finish(c, status, error);
}

static void on_connection(OvStorage_Status status,
                          OvStorage_Connection *connection,
                          const OvStorage_Error *error,
                          void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    c->has_connection = connection != NULL;
    ovstorage_connection_destroy(connection);
    completion_finish(c, status, error);
}

static int completion_succeeded(Completion *c)
{
    (void)pthread_mutex_lock(&c->mutex);
    while (!c->done) {
        (void)pthread_cond_wait(&c->changed, &c->mutex);
    }
    (void)pthread_mutex_unlock(&c->mutex);
    if (c->status != OvStorage_Status_Ok || c->had_error) {
        fprintf(stderr, "completion status=%d: %s\n", (int)c->status, c->message);
        return 0;
    }
    return 1;
}

static int bytes_contain(const OvStorage_Bytes *bytes, const char *needle)
{
    size_t length = strlen(needle);
    size_t i;
    if (bytes->data == NULL || bytes->len < length) {
        return 0;
    }
    for (i = 0; i <= bytes->len - length; ++i) {
        if (memcmp(bytes->data + i, needle, length) == 0) {
            return 1;
        }
    }
    return 0;
}

static int check_config(OvStorage_LayerHandle *handle,
                        const char *address,
                        const char *expected,
                        const char *absent,
                        Completion *c)
{
    completion_prepare(c);
    ovstorage_read_bytes(handle, address, NULL, NULL, on_read, c);
    if (!completion_succeeded(c) ||
        !bytes_contain(&c->bytes, expected) ||
        (absent != NULL && bytes_contain(&c->bytes, absent))) {
        fprintf(stderr, "unexpected connection config at %s\n", address);
        return 0;
    }
    return 1;
}

static int add_string(OvStorage_ConnectionRequest *request,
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

static OvStorage_ConnectionRequest *make_request(const char *kind,
                                                 const char *root_key,
                                                 const char *root,
                                                 const char *explicit_id)
{
    OvStorage_ConnectionRequest *request = ovstorage_connection_request_create(kind);
    if (request == NULL || !add_string(request, root_key, root) ||
        (explicit_id != NULL && !add_string(request, "persistence_id", explicit_id))) {
        ovstorage_connection_request_destroy(request);
        return NULL;
    }
    return request;
}

static OvStorage_Stack *make_stack(const OvStorage_Registry *registry,
                                  const char *kind,
                                  const char *root_key,
                                  const char *root,
                                  const char *explicit_id,
                                  OvStorage_Error *error)
{
    OvStorage_Stack *stack = ovstorage_stack_create();
    OvStorage_ConnectionRequest *request = make_request(kind, root_key, root, explicit_id);
    if (stack == NULL || request == NULL ||
        ovstorage_stack_set_persistence_id(stack, "app-a", error) != OvStorage_Status_Ok ||
        ovstorage_stack_add_layer(stack, registry, kind, kind, error) != OvStorage_Status_Ok ||
        ovstorage_stack_add_connection(stack, kind, &request, error) != OvStorage_Status_Ok ||
        ovstorage_stack_set_root(stack, kind, error) != OvStorage_Status_Ok) {
        ovstorage_connection_request_destroy(request);
        ovstorage_stack_destroy(stack);
        return NULL;
    }
    return stack;
}

static int build_stack(OvStorage_Stack **stack,
                       OvStorage_LayerHandle **handle,
                       OvStorage_Error *error)
{
    if (ovstorage_stack_build(*stack, NULL, handle, error) != OvStorage_Status_Ok) {
        return 0;
    }
    *stack = NULL; /* A successful build consumes the builder. */
    return *handle != NULL;
}

int ovstorage_c_source_persistence_id_contract(const char *plugin_path)
{
    static const char demo_meta[] = "test://demo/__test_meta/connection_config.json";
    static const uint8_t payload[] = "persistence scope";
    OvStorage_Plugin *plugin = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_Stack *stack = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_Error error = {0};
    Completion completion;
    char directory[OVC_TEMP_DIR_PATH_MAX] = {0};
    char encoded_directory[3 * (OVC_TEMP_DIR_PATH_MAX + 2) + 8];
    char root_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char object_address[3 * OVC_TEMP_DIR_PATH_MAX + 160];
    char object_path[OVC_TEMP_DIR_PATH_MAX + 32] = {0};
    int have_directory = 0;
    int written;
    int result = 1;

    if (!completion_init(&completion)) {
        return result;
    }
    registry = ovstorage_registry_create();
    if (registry == NULL ||
        ovstorage_load_plugin(plugin_path, true, &plugin, &error) != OvStorage_Status_Ok ||
        ovstorage_registry_add_plugin(registry, plugin, &error) != OvStorage_Status_Ok) {
        goto cleanup;
    }

    /* (1) A declaring plugin kind receives the stack default at build. */
    result = 10;
    stack = make_stack(registry, "test", "test_root", "test://demo/", NULL, &error);
    if (stack == NULL || !build_stack(&stack, &handle, &error) ||
        !check_config(handle, demo_meta, "\"persistence_id\":\"app-a\"", NULL, &completion)) {
        goto cleanup;
    }

    /* (3) Runtime add and probe use the built handle's copied default. */
    result = 30;
    request = make_request("test", "test_root", "test://runtime/", NULL);
    if (request == NULL) {
        goto cleanup;
    }
    completion_prepare(&completion);
    ovstorage_add_connection(handle, "test", &request, NULL, on_connection, &completion);
    if (!completion_succeeded(&completion) || !completion.has_connection ||
        !check_config(handle, "test://runtime/__test_meta/connection_config.json",
                      "\"persistence_id\":\"app-a\"", NULL, &completion)) {
        goto cleanup;
    }
    ovstorage_connection_request_destroy(request);
    request = make_request("test", "test_root", "test://probe/", NULL);
    result = 31;
    if (request == NULL) {
        goto cleanup;
    }
    completion_prepare(&completion);
    ovstorage_probe(handle, "test", request, NULL, on_connection, &completion);
    if (!completion_succeeded(&completion) || !completion.has_connection) {
        goto cleanup;
    }
    ovstorage_connection_request_destroy(request);
    request = NULL;
    ovstorage_layer_handle_destroy(handle);
    handle = NULL;

    /* (2) Explicit connection config wins over the stack default. */
    result = 20;
    stack = make_stack(registry, "test", "test_root", "test://demo/", "mine", &error);
    if (stack == NULL || !build_stack(&stack, &handle, &error) ||
        !check_config(handle, demo_meta, "\"persistence_id\":\"mine\"", "app-a", &completion)) {
        goto cleanup;
    }
    ovstorage_layer_handle_destroy(handle);
    handle = NULL;

    /* (4) Reject padding, then clear an existing default with the empty string. */
    result = 40;
    stack = make_stack(registry, "test", "test_root", "test://demo/", NULL, &error);
    if (stack == NULL ||
        ovstorage_stack_set_persistence_id(stack, " padded ", &error) !=
            OvStorage_Status_InvalidArgument) {
        goto cleanup;
    }
    ovstorage_error_clear(&error);
    result = 41;
    if (ovstorage_stack_set_persistence_id(stack, "", &error) != OvStorage_Status_Ok ||
        !build_stack(&stack, &handle, &error) ||
        !check_config(handle, demo_meta, "\"test_root\":\"test://demo/\"",
                      "\"persistence_id\"", &completion)) {
        goto cleanup;
    }
    ovstorage_layer_handle_destroy(handle);
    handle = NULL;

    /* (5) The file kind does not declare persistence_id; building it and
     * performing a real write/stat must still succeed with a stack id. */
    result = 50;
    if (ovc_temp_dir_create("ovstorage-c-persistence-id", directory, sizeof(directory)) != 0) {
        goto cleanup;
    }
    have_directory = 1;
    if (test_file_url_path(directory, encoded_directory, sizeof(encoded_directory)) != 0) {
        goto cleanup;
    }
    written = snprintf(root_address, sizeof(root_address), "file://%s/", encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(root_address)) {
        goto cleanup;
    }
    written = snprintf(object_address, sizeof(object_address), "%sscope.txt", root_address);
    if (written < 0 || (size_t)written >= sizeof(object_address)) {
        goto cleanup;
    }
    written = snprintf(object_path, sizeof(object_path), "%s/scope.txt", directory);
    if (written < 0 || (size_t)written >= sizeof(object_path)) {
        object_path[0] = '\0';
        goto cleanup;
    }
    stack = make_stack(registry, "file", "root", root_address, NULL, &error);
    if (stack == NULL || !build_stack(&stack, &handle, &error)) {
        goto cleanup;
    }
    result = 51;
    completion_prepare(&completion);
    ovstorage_write(handle, object_address, payload, sizeof(payload) - 1,
                    NULL, NULL, on_info, &completion);
    if (!completion_succeeded(&completion)) {
        goto cleanup;
    }
    result = 52;
    completion_prepare(&completion);
    ovstorage_stat(handle, object_address, NULL, NULL, on_info, &completion);
    if (!completion_succeeded(&completion) || !completion.has_size ||
        completion.size != sizeof(payload) - 1) {
        goto cleanup;
    }
    result = 0;

cleanup:
    if (result != 0) {
        fprintf(stderr, "persistence_id C contract failed (%d): %s\n", result,
                error.message == NULL ? "see scenario diagnostics" : error.message);
    }
    ovstorage_connection_request_destroy(request);
    ovstorage_layer_handle_destroy(handle);
    ovstorage_stack_destroy(stack);
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(plugin);
    ovstorage_error_clear(&error);
    ovstorage_bytes_destroy(&completion.bytes);
    (void)pthread_cond_destroy(&completion.changed);
    (void)pthread_mutex_destroy(&completion.mutex);
    if (object_path[0] != '\0' && unlink(object_path) != 0 && errno != ENOENT) {
        fprintf(stderr, "failed to remove persistence_id test file\n");
        if (result == 0) {
            result = 53;
        }
    }
    if (have_directory && rmdir(directory) != 0) {
        fprintf(stderr, "failed to remove persistence_id test directory\n");
        if (result == 0) {
            result = 54;
        }
    }
    return result;
}
