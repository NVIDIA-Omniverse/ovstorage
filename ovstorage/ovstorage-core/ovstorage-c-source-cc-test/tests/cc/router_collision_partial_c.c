/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* internal.h must precede every libc header in this translation unit. */
#include "../../../../ovstorage-c-source/src/internal.h"

#include "ovstorage.h"
#include "ovstorage_defaults.h"
#include "../../../../ovstorage-c-source/src/temp_dir.h"
#include "file_url.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#define fopen(path, mode) ovc_test_fopen(path, mode)
#else
#include <pthread.h>
#include <unistd.h>
#endif

typedef struct Completion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    int had_error;
    int has_size;
    uint64_t size;
    size_t connection_count;
    OvStorage_Status status;
    char owning_target[64];
    char incumbent_id[128];
    char refused_id[128];
    char refused_target[64];
    char message[512];
} Completion;

typedef struct Fixture {
    Completion completion;
    pthread_mutex_t log_mutex;
    int completion_ready;
    int log_ready;
    int sink_installed;
    int collision_warn;
    int collision_warn_s;
    int rollback_warn;
    int rollback_warn_s;
    int log_overflow;
    OvStorage_Plugin *core;
    OvStorage_Plugin *mini;
    OvStorage_Registry *registry;
    OvStorage_StackConfig *config;
    OvStorage_LayerHandle *root;
    OvStorage_Error error;
} Fixture;

static void completion_prepare(Completion *c)
{
    (void)pthread_mutex_lock(&c->mutex);
    c->done = 0;
    c->had_error = 0;
    c->has_size = 0;
    c->size = 0;
    c->connection_count = 0;
    c->status = OvStorage_Status_Internal;
    c->owning_target[0] = '\0';
    c->incumbent_id[0] = '\0';
    c->refused_id[0] = '\0';
    c->refused_target[0] = '\0';
    c->message[0] = '\0';
    (void)pthread_mutex_unlock(&c->mutex);
}

/* Copy borrowed payloads and destroy callback-owned outputs before signaling. */
static void completion_finish(Completion *c, OvStorage_Status status,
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

static void on_connections(OvStorage_Status status, OvStorage_ConnectionList *list,
                           const OvStorage_Error *error, void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    c->connection_count = list == NULL ? 0 : list->len;
    ovstorage_connection_list_destroy(list);
    completion_finish(c, status, error);
}

static void on_added_connection(OvStorage_Status status, OvStorage_Connection *connection,
                               const OvStorage_Error *error, void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    c->connection_count = connection == NULL ? 0 : 1;
    ovstorage_connection_destroy(connection);
    completion_finish(c, status, error);
}

static void on_rollback_connections(OvStorage_Status status, OvStorage_ConnectionList *list,
                                    const OvStorage_Error *error, void *user_data)
{
    Completion *c = (Completion *)user_data;
    size_t i;
    (void)pthread_mutex_lock(&c->mutex);
    c->connection_count = list == NULL ? 0 : list->len;
    for (i = 0; i < c->connection_count; ++i) {
        const OvStorage_Connection *connection = &list->items[i];
        if (connection->owning_target == NULL || connection->id == NULL) continue;
        if (strcmp(connection->owning_target, "p") == 0) {
            (void)snprintf(c->incumbent_id, sizeof(c->incumbent_id), "%s", connection->id);
        } else if (strcmp(connection->owning_target, "s") == 0) {
            (void)snprintf(c->refused_id, sizeof(c->refused_id), "%s", connection->id);
            (void)snprintf(c->refused_target, sizeof(c->refused_target), "%s",
                           connection->owning_target);
        }
    }
    ovstorage_connection_list_destroy(list);
    completion_finish(c, status, error);
}

static void on_status(OvStorage_Status status, const OvStorage_Error *error, void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    completion_finish(c, status, error);
}

static void on_root_info(OvStorage_Status status, OvStorage_RootInfo *info,
                         const OvStorage_Error *error, void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    if (info != NULL && info->owning_target != NULL) {
        (void)snprintf(c->owning_target, sizeof(c->owning_target), "%s", info->owning_target);
    }
    ovstorage_root_info_destroy(info);
    completion_finish(c, status, error);
}

static void on_info(OvStorage_Status status, OvStorage_Info *info,
                    const OvStorage_Error *error, void *user_data)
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

static void completion_wait(Completion *c)
{
    (void)pthread_mutex_lock(&c->mutex);
    while (!c->done) (void)pthread_cond_wait(&c->changed, &c->mutex);
    (void)pthread_mutex_unlock(&c->mutex);
}

static int completion_succeeded(Completion *c)
{
    completion_wait(c);
    if (c->status != OvStorage_Status_Ok || c->had_error) {
        fprintf(stderr, "completion status=%d: %s\n", (int)c->status, c->message);
        return 0;
    }
    return 1;
}

static void capture_log(void *state, OvStorage_PluginLogLevel level,
                        const char *target, size_t target_len,
                        const char *message, size_t message_len)
{
    Fixture *f = (Fixture *)state;
    char line[2048];
    if (level != OvStorage_PluginLogLevel_Warn ||
        target_len != sizeof("ovstorage.stack") - 1 ||
        memcmp(target, "ovstorage.stack", target_len) != 0) return;
    (void)pthread_mutex_lock(&f->log_mutex);
    if (message_len >= sizeof(line)) {
        f->log_overflow = 1;
    } else {
        if (message_len != 0) memcpy(line, message, message_len);
        line[message_len] = '\0';
        if (strstr(line, "skipping a declared connection whose route is already served") != NULL) {
            f->collision_warn++;
            if (strstr(line, "layer=`s`") != NULL) f->collision_warn_s++;
        }
        if (strstr(line, "a refused declared connection remains registered because rollback failed") != NULL &&
            strstr(line, "cannot route in this graph") != NULL &&
            strstr(line, "must be removed manually") != NULL) {
            f->rollback_warn++;
            if (strstr(line, "layer=`s`") != NULL) f->rollback_warn_s++;
        }
    }
    (void)pthread_mutex_unlock(&f->log_mutex);
}

static int fixture_init(Fixture *f, const char *core_plugin, const char *mini_plugin)
{
    OvStorage_PluginLogOptions options = {OvStorage_PluginLogLevel_Warn, capture_log, f};
    memset(f, 0, sizeof(*f));
    if (pthread_mutex_init(&f->completion.mutex, NULL) != 0) return 0;
    if (pthread_cond_init(&f->completion.changed, NULL) != 0) {
        (void)pthread_mutex_destroy(&f->completion.mutex);
        return 0;
    }
    f->completion_ready = 1;
    if (pthread_mutex_init(&f->log_mutex, NULL) != 0) return 0;
    f->log_ready = 1;
    if (ovstorage_set_plugin_log_options(&options, &f->error) != OvStorage_Status_Ok) return 0;
    f->sink_installed = 1;
    f->registry = ovstorage_registry_create();
    if (f->registry == NULL ||
        ovstorage_load_plugin(core_plugin, false, &f->core, &f->error) != OvStorage_Status_Ok ||
        ovstorage_registry_add_plugin(f->registry, f->core, &f->error) != OvStorage_Status_Ok) {
        return 0;
    }
    return mini_plugin == NULL ||
        (ovstorage_load_plugin(mini_plugin, true, &f->mini, &f->error) == OvStorage_Status_Ok &&
         ovstorage_registry_add_plugin(f->registry, f->mini, &f->error) == OvStorage_Status_Ok);
}

static int fixture_destroy(Fixture *f, int result)
{
    if (result != 0 && f->error.message != NULL) fprintf(stderr, "%s\n", f->error.message);
    ovstorage_layer_handle_destroy(f->root);
    ovstorage_stack_config_destroy(f->config);
    ovstorage_registry_destroy(f->registry);
    ovstorage_plugin_destroy(f->mini);
    ovstorage_plugin_destroy(f->core);
    ovstorage_error_clear(&f->error);
    if (f->sink_installed &&
        ovstorage_set_plugin_log_options(NULL, &f->error) != OvStorage_Status_Ok) {
        fprintf(stderr, "failed to reset router collision log sink\n");
        if (result == 0) result = 90;
    }
    ovstorage_error_clear(&f->error);
    if (f->log_ready) (void)pthread_mutex_destroy(&f->log_mutex);
    if (f->completion_ready) {
        (void)pthread_cond_destroy(&f->completion.changed);
        (void)pthread_mutex_destroy(&f->completion.mutex);
    }
    return result;
}

static int build_config(Fixture *f, const char *toml)
{
    ovstorage_layer_handle_destroy(f->root);
    f->root = NULL;
    ovstorage_stack_config_destroy(f->config);
    f->config = NULL;
    (void)pthread_mutex_lock(&f->log_mutex);
    f->collision_warn = 0;
    f->collision_warn_s = 0;
    f->rollback_warn = 0;
    f->rollback_warn_s = 0;
    f->log_overflow = 0;
    (void)pthread_mutex_unlock(&f->log_mutex);
    return ovstorage_stack_config_from_toml_str(toml, &f->config, &f->error) ==
               OvStorage_Status_Ok &&
           ovstorage_stack_build_from_config(f->config, f->registry, NULL, &f->root, &f->error) ==
               OvStorage_Status_Ok && f->root != NULL;
}

static int check_connections(Fixture *f, size_t expected)
{
    completion_prepare(&f->completion);
    ovstorage_list_connections(f->root, NULL, on_connections, &f->completion);
    if (!completion_succeeded(&f->completion)) return 0;
    if (f->completion.connection_count != expected) {
        fprintf(stderr, "expected %zu connections, got %zu\n",
                expected, f->completion.connection_count);
        return 0;
    }
    return 1;
}

static int check_owner(Fixture *f, const char *address, const char *owner)
{
    completion_prepare(&f->completion);
    ovstorage_root_info_for(f->root, address, NULL, on_root_info, &f->completion);
    if (!completion_succeeded(&f->completion)) return 0;
    if (strcmp(f->completion.owning_target, owner) != 0) {
        fprintf(stderr, "%s: expected owner %s, got %s\n",
                address, owner, f->completion.owning_target);
        return 0;
    }
    return 1;
}

static int check_warnings(Fixture *f, int expected)
{
    int valid;
    (void)pthread_mutex_lock(&f->log_mutex);
    valid = !f->log_overflow && f->collision_warn == expected &&
        f->collision_warn_s == expected;
    (void)pthread_mutex_unlock(&f->log_mutex);
    return valid;
}

#define REQUIRE(condition, code, reason) do { \
    if (!(condition)) { \
        result = (code); \
        fprintf(stderr, "router partial/file C contract (%d): %s\n", result, (reason)); \
        goto cleanup; \
    } \
} while (0)

int ovstorage_c_source_router_partial_collision_contract(const char *core_plugin,
                                                         const char *mini_plugin)
{
    /* Seed roots stay distinct from each other and from connection roots. */
    static const char partial_toml[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"p\", \"s\", \"u\"]\n"
        "[ovstorage.layers.p]\nkind = \"mini-v2\"\n"
        "root = \"mini://seed-p/\"\n"
        "[ovstorage.layers.s]\nkind = \"mini-v2\"\n"
        "root = \"mini://seed-s/\"\n"
        "[ovstorage.layers.u]\nkind = \"mini-v2\"\n"
        "root = \"mini://seed-u/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"p\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://shared/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"s\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://s-only/\"\nextra_roots = \"mini://shared/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"u\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://u/\"\n";
    static const char reversed_toml[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"p\", \"s\"]\n"
        "[ovstorage.layers.p]\nkind = \"mini-v2\"\n"
        "root = \"mini://seed-p/\"\n"
        "[ovstorage.layers.s]\nkind = \"mini-v2\"\n"
        "root = \"mini://seed-s/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"s\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://shared/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"p\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://p-only/\"\nextra_roots = \"mini://shared/\"\n";
    static const char total_toml[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"p\", \"s\"]\n"
        "[ovstorage.layers.p]\nkind = \"mini-v2\"\n"
        "root = \"mini://seed-p/\"\n"
        "[ovstorage.layers.s]\nkind = \"mini-v2\"\n"
        "root = \"mini://seed-s/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"p\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://a/\"\nextra_roots = \"mini://b/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"s\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://a/\"\nextra_roots = \"mini://b/\"\n";
    Fixture f;
    int result = 0;

    REQUIRE(fixture_init(&f, core_plugin, mini_plugin), 1, "initialize core and mini-v2 plugins");
    REQUIRE(build_config(&f, partial_toml), 10, "partial overlap must build");
    REQUIRE(check_connections(&f, 3), 11, "partial overlap must keep all connections");
    REQUIRE(check_owner(&f, "mini://shared/x", "p"), 12, "incumbent owns shared root");
    REQUIRE(check_owner(&f, "mini://s-only/x", "s"), 13, "newcomer owns unique root");
    REQUIRE(check_owner(&f, "mini://u/x", "u"), 14, "unrelated root stays routable");
    REQUIRE(check_warnings(&f, 0), 15, "partial overlap must not warn of a skipped connection");

    REQUIRE(build_config(&f, reversed_toml), 20, "reversed declaration order must build");
    REQUIRE(check_connections(&f, 2), 21, "reversed order must keep both connections");
    REQUIRE(check_owner(&f, "mini://shared/x", "s"), 22, "incumbent wins despite child order");
    REQUIRE(check_owner(&f, "mini://p-only/x", "p"), 23, "earlier child owns its unique root");
    REQUIRE(check_warnings(&f, 0), 24, "reversed partial overlap must not skip a connection");

    REQUIRE(build_config(&f, total_toml), 30, "total multi-root overlap must build");
    REQUIRE(check_connections(&f, 1), 31, "total multi-root overlap must roll back newcomer");
    REQUIRE(check_owner(&f, "mini://a/x", "p"), 32, "incumbent keeps first root");
    REQUIRE(check_owner(&f, "mini://b/x", "p"), 33, "incumbent keeps second root");
    REQUIRE(check_warnings(&f, 1), 34, "total overlap must WARN exactly once and name s");

cleanup:
    return fixture_destroy(&f, result);
}

int ovstorage_c_source_router_file_children_contract(const char *core_plugin)
{
    static const char toml_template[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"p\", \"s\"]\n"
        "[ovstorage.layers.p]\nkind = \"file\"\n"
        "[ovstorage.layers.s]\nkind = \"file\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"file\"\ntarget = \"p\"\n"
        "[ovstorage.connections.config]\nroot = \"%s\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"file\"\ntarget = \"s\"\n"
        "[ovstorage.connections.config]\nroot = \"%s\"\n";
    static const uint8_t payload[] = "router over C file children";
    Fixture f;
    char directory[OVC_TEMP_DIR_PATH_MAX] = {0};
    char encoded_directory[3 * (OVC_TEMP_DIR_PATH_MAX + 2) + 8];
    char root_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char object_address[3 * OVC_TEMP_DIR_PATH_MAX + 160];
    char object_path[OVC_TEMP_DIR_PATH_MAX + 32] = {0};
    char toml[2 * sizeof(root_address) + 1024];
    int have_directory = 0;
    int written;
    int result = 0;

    REQUIRE(fixture_init(&f, core_plugin, NULL), 40, "initialize core plugin for C file children");
    REQUIRE(ovc_temp_dir_create("ovstorage-c-router-collision", directory, sizeof(directory)) == 0,
            41, "create temp directory");
    have_directory = 1;
    REQUIRE(test_file_url_path(directory, encoded_directory, sizeof(encoded_directory)) == 0,
            42, "encode directory as file URL");
    written = snprintf(root_address, sizeof(root_address), "file://%s/", encoded_directory);
    REQUIRE(written >= 0 && (size_t)written < sizeof(root_address), 43, "format file root");
    written = snprintf(object_address, sizeof(object_address), "%scollision.txt", root_address);
    REQUIRE(written >= 0 && (size_t)written < sizeof(object_address), 44, "format object address");
    written = snprintf(object_path, sizeof(object_path), "%s/collision.txt", directory);
    if (written < 0 || (size_t)written >= sizeof(object_path)) {
        object_path[0] = '\0';
        REQUIRE(0, 45, "format object path");
    }
    written = snprintf(toml, sizeof(toml), toml_template, root_address, root_address);
    REQUIRE(written >= 0 && (size_t)written < sizeof(toml), 46, "format file children TOML");
    REQUIRE(build_config(&f, toml), 47, "router over colliding C file children must build");
    REQUIRE(check_connections(&f, 1), 48, "file newcomer must be rolled back across ABI");
    REQUIRE(check_warnings(&f, 1), 49, "file rollback must WARN and name s");
    REQUIRE(check_owner(&f, object_address, "p"), 50, "incumbent file child owns root");
    completion_prepare(&f.completion);
    ovstorage_write(f.root, object_address, payload, sizeof(payload) - 1,
                    NULL, NULL, on_info, &f.completion);
    REQUIRE(completion_succeeded(&f.completion), 51, "write through router to C file child");
    completion_prepare(&f.completion);
    ovstorage_stat(f.root, object_address, NULL, NULL, on_info, &f.completion);
    REQUIRE(completion_succeeded(&f.completion) && f.completion.has_size &&
                f.completion.size == sizeof(payload) - 1,
            52, "stat through router must report written file size");

cleanup:
    result = fixture_destroy(&f, result);
    if (object_path[0] != '\0' && unlink(object_path) != 0 && errno != ENOENT) {
        fprintf(stderr, "failed to remove router collision test file\n");
        if (result == 0) result = 53;
    }
    if (have_directory && rmdir(directory) != 0) {
        fprintf(stderr, "failed to remove router collision test directory\n");
        if (result == 0) result = 54;
    }
    return result;
}

int ovstorage_c_source_router_file_case_contract(const char *core_plugin)
{
    static const char layers[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"p\"]\n"
        "[ovstorage.layers.p]\nkind = \"file\"\n";
    static const char connection[] =
        "[[ovstorage.connections]]\nbackend_kind = \"file\"\ntarget = \"p\"\n"
        "[ovstorage.connections.config]\nroot = \"%s\"\n%s";
    static const uint8_t payload[] = "served";
    Fixture f;
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_ConfigValue *value = NULL;
    char directory[OVC_TEMP_DIR_PATH_MAX] = {0};
    char upper_path[OVC_TEMP_DIR_PATH_MAX + 32] = {0};
    char object_path[OVC_TEMP_DIR_PATH_MAX + 64] = {0};
    char encoded_directory[3 * (OVC_TEMP_DIR_PATH_MAX + 2) + 8];
    char root_address[sizeof(encoded_directory) + 32];
    char object_address[sizeof(root_address) + 32];
    char recased[sizeof(object_address)];
    char toml[sizeof(root_address) + 1024];
    int have_directory = 0;
    int mode, runtime, written;
    int result = 0;
#if !defined(_WIN32)
    char lower_path[sizeof(upper_path)] = {0};
    char sibling_object[sizeof(object_path)] = {0};
    FILE *sibling = NULL;
#endif

    REQUIRE(fixture_init(&f, core_plugin, NULL), 100, "initialize C file case fixture");
    REQUIRE(ovc_temp_dir_create("ovstorage-c-case", directory, sizeof(directory)) == 0,
            101, "create case fixture directory");
    have_directory = 1;
    written = snprintf(upper_path, sizeof(upper_path), "%s/Data", directory);
    REQUIRE(written >= 0 && (size_t)written < sizeof(upper_path) &&
                ovc_private_dir_ensure(upper_path) == 0,
            102, "create configured Data directory");
    written = snprintf(object_path, sizeof(object_path), "%s/x.txt", upper_path);
    REQUIRE(written >= 0 && (size_t)written < sizeof(object_path), 103, "format native object");
#if !defined(_WIN32)
    written = snprintf(lower_path, sizeof(lower_path), "%s/data", directory);
    REQUIRE(written >= 0 && (size_t)written < sizeof(lower_path) &&
                ovc_private_dir_ensure(lower_path) == 0,
            104, "create distinct case sibling");
    written = snprintf(sibling_object, sizeof(sibling_object), "%s/x.txt", lower_path);
    REQUIRE(written >= 0 && (size_t)written < sizeof(sibling_object), 105, "format sibling object");
    sibling = fopen(sibling_object, "wb");
    REQUIRE(sibling != NULL, 106, "open sibling object");
    REQUIRE(fwrite("unserved sibling", 1, 16, sibling) == 16, 107, "write sibling object");
    written = fclose(sibling);
    sibling = NULL;
    REQUIRE(written == 0, 108, "close sibling object");
#endif
    REQUIRE(test_file_url_path(directory, encoded_directory, sizeof(encoded_directory)) == 0,
            109, "encode directory URL");
    written = snprintf(root_address, sizeof(root_address), "file://%s/Data/", encoded_directory);
    REQUIRE(written >= 0 && (size_t)written < sizeof(root_address), 110, "format root URL");
    written = snprintf(object_address, sizeof(object_address), "%sx.txt", root_address);
    REQUIRE(written >= 0 && (size_t)written < sizeof(object_address), 111, "format object URL");

    for (runtime = 0; runtime < 2; ++runtime) {
        for (mode = 0; mode < 3; ++mode) {
            int folds = mode == 1;
            const char *setting = mode == 0 ? "" : mode == 1
                ? "case_insensitive = true\n" : "case_insensitive = false\n";
#if defined(_WIN32)
            if (mode == 0) folds = 1;
#endif
            written = snprintf(toml, sizeof(toml), "%s", layers);
            REQUIRE(written >= 0 && (size_t)written < sizeof(toml), 112, "format layers");
            if (!runtime) {
                size_t used = (size_t)written;
                written = snprintf(toml + used, sizeof(toml) - used,
                                   connection, root_address, setting);
                REQUIRE(written >= 0 && (size_t)written < sizeof(toml) - used,
                        113, "format declared connection");
            }
            REQUIRE(build_config(&f, toml), 114, "build C-hosted file Router");
            if (runtime) {
                request = ovstorage_connection_request_create("file");
                REQUIRE(request != NULL, 115, "create runtime connection");
                value = ovstorage_config_value_create_string(root_address);
                REQUIRE(value != NULL && ovstorage_connection_request_add_config(request, "root", value),
                        116, "set runtime root");
                value = NULL;
                if (mode != 0) {
                    value = ovstorage_config_value_create_bool(mode == 1);
                    REQUIRE(value != NULL && ovstorage_connection_request_add_config(
                                request, "case_insensitive", value),
                            117, "set runtime case override");
                    value = NULL;
                }
                completion_prepare(&f.completion);
                ovstorage_add_connection(f.root, "p", &request, NULL,
                                         on_added_connection, &f.completion);
                REQUIRE(completion_succeeded(&f.completion) && f.completion.connection_count == 1,
                        118, "admit runtime file root");
            }
            REQUIRE(check_owner(&f, object_address, "p"), 119, "discover configured spelling");
            completion_prepare(&f.completion);
            ovstorage_write(f.root, object_address, payload, sizeof(payload) - 1,
                            NULL, NULL, on_info, &f.completion);
            REQUIRE(completion_succeeded(&f.completion), 120, "write served object");
            written = snprintf(recased, sizeof(recased), "file://%s/data/x.txt", encoded_directory);
            REQUIRE(written >= 0 && (size_t)written < sizeof(recased), 121, "format recased path");
            completion_prepare(&f.completion);
            ovstorage_stat(f.root, recased, NULL, NULL, on_info, &f.completion);
            completion_wait(&f.completion);
            REQUIRE(folds ? f.completion.status == OvStorage_Status_Ok &&
                                f.completion.has_size && f.completion.size == sizeof(payload) - 1
                          : f.completion.status == OvStorage_Status_NoRoute,
                    122, "root case rule selects configured directory, never its sibling");
#if defined(_WIN32)
            (void)snprintf(recased, sizeof(recased), "%s", object_address);
            /* The eight-byte file:/// prefix precedes the drive letter. */
            REQUIRE(recased[9] == ':', 123, "Windows fixture has a drive designator");
            recased[8] = recased[8] >= 'A' && recased[8] <= 'Z'
                ? (char)(recased[8] - 'A' + 'a') : (char)(recased[8] - 'a' + 'A');
            completion_prepare(&f.completion);
            ovstorage_stat(f.root, recased, NULL, NULL, on_info, &f.completion);
            completion_wait(&f.completion);
            REQUIRE(folds ? f.completion.status == OvStorage_Status_Ok &&
                                f.completion.has_size && f.completion.size == sizeof(payload) - 1
                          : f.completion.status == OvStorage_Status_NoRoute,
                    124, "Windows drive variants honor default and both overrides");
#endif
        }
    }
    written = snprintf(toml, sizeof(toml), "%s", layers);
    REQUIRE(written >= 0 && (size_t)written < sizeof(toml), 125, "format invalid-config layers");
    {
        size_t used = (size_t)written;
        written = snprintf(toml + used, sizeof(toml) - used, connection,
                           root_address, "case_insensitive = \"true\"\n");
        REQUIRE(written >= 0 && (size_t)written < sizeof(toml) - used,
                126, "format nonboolean override");
    }
    REQUIRE(!build_config(&f, toml) && f.error.code == OvStorage_Status_InvalidArgument &&
                f.error.message != NULL && strstr(f.error.message, "case_insensitive") != NULL,
            127, "nonboolean override must be rejected");

    REQUIRE(build_config(&f, layers), 129, "build runtime invalid-config fixture");
    request = ovstorage_connection_request_create("file");
    REQUIRE(request != NULL, 130, "create invalid runtime connection");
    value = ovstorage_config_value_create_string(root_address);
    REQUIRE(value != NULL && ovstorage_connection_request_add_config(request, "root", value),
            131, "set invalid runtime connection root");
    value = NULL;
    value = ovstorage_config_value_create_string("true");
    REQUIRE(value != NULL && ovstorage_connection_request_add_config(
                request, "case_insensitive", value),
            132, "set nonboolean runtime override");
    value = NULL;
    completion_prepare(&f.completion);
    ovstorage_add_connection(f.root, "p", &request, NULL,
                             on_added_connection, &f.completion);
    completion_wait(&f.completion);
    REQUIRE(f.completion.status == OvStorage_Status_InvalidArgument &&
                strstr(f.completion.message, "case_insensitive") != NULL,
            133, "runtime override error must name case_insensitive");

cleanup:
    ovstorage_config_value_destroy(value);
    ovstorage_connection_request_destroy(request);
    result = fixture_destroy(&f, result);
    if (object_path[0] != '\0') (void)unlink(object_path);
    if (upper_path[0] != '\0') (void)rmdir(upper_path);
#if !defined(_WIN32)
    if (sibling != NULL) (void)fclose(sibling);
    if (sibling_object[0] != '\0') (void)unlink(sibling_object);
    if (lower_path[0] != '\0') (void)rmdir(lower_path);
#endif
    if (have_directory && rmdir(directory) != 0 && result == 0) result = 128;
    return result;
}

typedef struct FailedRollbackLayer {
    /* First member for OVSTORAGE_PASSTHROUGH_VTABLE. */
    OvStoragePlugin_LayerHandle inner;
    OvStoragePlugin_LayerVTableV1 vtable;
    int failed_once;
} FailedRollbackLayer;

static void failed_rollback_remove(
    void *state, const OvStoragePlugin_RemoveConnectionRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete, void *user_data)
{
    FailedRollbackLayer *layer = (FailedRollbackLayer *)state;
    if (!layer->failed_once) {
        layer->failed_once = 1;
        /* The default slot releases the owned request and reports Unsupported
         * without mutating the child, forcing the real router's rollback error. */
        OVSTORAGE_UNSUPPORTED_VTABLE.remove_connection(
            NULL, request, cancel, on_complete, user_data);
        return;
    }
    layer->inner.vtable->remove_connection(
        layer->inner.state, request, cancel, on_complete, user_data);
}

static void failed_rollback_layer_drop(void *state)
{
    FailedRollbackLayer *layer = (FailedRollbackLayer *)state;
    layer->inner.vtable->drop(layer->inner.state);
    free(layer);
}

static void failed_rollback_plugin_drop(void *state)
{
    (void)state;
}

static OvStoragePlugin_FfiStatus failed_rollback_create_wrapper(
    void *state, const OvStoragePlugin_CreateWrapperRequest *request,
    OvStoragePlugin_LayerHandle *out, OvStoragePlugin_Error **error)
{
    FailedRollbackLayer *layer = (FailedRollbackLayer *)calloc(1, sizeof(*layer));
    OvStoragePlugin_ConnectionRequest moved = {0};
    OvStoragePlugin_Str instance_id = request->instance_id;

    (void)state;
    if (layer == NULL || request->config.len != 0) abort();
    layer->inner = request->inner;
    layer->vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
    layer->vtable.remove_connection = failed_rollback_remove;
    layer->vtable.drop = failed_rollback_layer_drop;
    out->state = layer;
    out->vtable = &layer->vtable;
    *error = NULL;
    moved.backend_kind = request->kind;
    moved.config = request->config;
    ovstorage_plugin_connection_request_free(&moved);
    ovstorage_plugin_str_free(&instance_id);
    return OvStoragePlugin_FFI_STATUS_OK;
}

int ovstorage_c_source_router_failed_rollback_contract(const char *core_plugin,
                                                       const char *mini_plugin)
{
    static char kind[] = "fail-first-remove";
    static char display_name[] = "Fail first removal";
    static const OvStoragePlugin_LayerKindDescriptor descriptor = {
        .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
        .layer_type = OvStoragePlugin_LayerType_Wrapper,
        .kind = {kind, sizeof(kind) - 1},
        .display_name = {display_name, sizeof(display_name) - 1},
    };
    static const OvStoragePlugin_PluginVTableV1 vtable = {
        .struct_size = sizeof(OvStoragePlugin_PluginVTableV1),
        .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
        .drop = failed_rollback_plugin_drop,
        .create_wrapper = failed_rollback_create_wrapper,
    };
    static const char toml[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"p\", \"refuser\", \"u\"]\n"
        "[ovstorage.layers.p]\nkind = \"mini-v2\"\nroot = \"mini://seed-p/\"\n"
        "[ovstorage.layers.refuser]\nkind = \"fail-first-remove\"\ninner = \"s\"\n"
        "[ovstorage.layers.s]\nkind = \"mini-v2\"\nroot = \"mini://seed-s/\"\n"
        "[ovstorage.layers.u]\nkind = \"mini-v2\"\nroot = \"mini://seed-u/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"p\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://shared/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"s\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://shared/\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"mini-v2\"\ntarget = \"u\"\n"
        "[ovstorage.connections.config]\nroot = \"mini://u/\"\n";
    Fixture f;
    char incumbent_id[128], refused_id[128], refused_target[64];
    int warnings_valid;
    int result = 0;

    REQUIRE(fixture_init(&f, core_plugin, mini_plugin), 70, "initialize failed rollback fixture");
    REQUIRE(ovc_registry_register_builtin_kind(f.registry, &descriptor, NULL,
                                               &vtable, &f.error) == OvStorage_Status_Ok,
            71, "register wrapper that fails the first removal");
    REQUIRE(build_config(&f, toml), 72, "failed rollback must allow the stack to build");
    completion_prepare(&f.completion);
    ovstorage_list_connections(f.root, NULL, on_rollback_connections, &f.completion);
    REQUIRE(completion_succeeded(&f.completion) && f.completion.connection_count == 3 &&
                f.completion.incumbent_id[0] != '\0' && f.completion.refused_id[0] != '\0' &&
                strcmp(f.completion.refused_target, "s") == 0,
            73, "refused connection must remain listed with its target and id");
    (void)snprintf(incumbent_id, sizeof(incumbent_id), "%s", f.completion.incumbent_id);
    (void)snprintf(refused_id, sizeof(refused_id), "%s", f.completion.refused_id);
    (void)snprintf(refused_target, sizeof(refused_target), "%s", f.completion.refused_target);
    REQUIRE(check_owner(&f, "mini://shared/x", "p"), 74, "incumbent must keep serving shared root");
    REQUIRE(check_owner(&f, "mini://u/x", "u"), 75, "declaration after failed rollback must be applied");
    (void)pthread_mutex_lock(&f.log_mutex);
    warnings_valid = !f.log_overflow && f.rollback_warn == 1 && f.rollback_warn_s == 1 &&
        f.collision_warn == 0;
    (void)pthread_mutex_unlock(&f.log_mutex);
    REQUIRE(warnings_valid, 76, "failed rollback must emit its distinct manual-removal WARN naming s");

    /* Removing the incumbent forces catch-up: the refused connection must
     * stay quarantined even when no other child serves its root. */
    completion_prepare(&f.completion);
    ovstorage_remove_connection(f.root, "p", incumbent_id, NULL, on_status, &f.completion);
    REQUIRE(completion_succeeded(&f.completion), 77, "remove incumbent to test quarantine");
    completion_prepare(&f.completion);
    ovstorage_root_info_for(f.root, "mini://shared/x", NULL, on_root_info, &f.completion);
    completion_wait(&f.completion);
    REQUIRE(f.completion.status == OvStorage_Status_NoRoute && f.completion.had_error &&
                f.completion.owning_target[0] == '\0',
            78, "refused connection must not start routing after incumbent removal");
    completion_prepare(&f.completion);
    ovstorage_list_connections(f.root, NULL, on_rollback_connections, &f.completion);
    REQUIRE(completion_succeeded(&f.completion) && f.completion.connection_count == 2 &&
                f.completion.incumbent_id[0] == '\0' &&
                strcmp(f.completion.refused_id, refused_id) == 0 &&
                strcmp(f.completion.refused_target, refused_target) == 0,
            79, "quarantined connection must remain available for manual removal");

    completion_prepare(&f.completion);
    ovstorage_remove_connection(f.root, refused_target, refused_id, NULL, on_status, &f.completion);
    REQUIRE(completion_succeeded(&f.completion), 80, "manually remove refused connection by listed identity");
    completion_prepare(&f.completion);
    ovstorage_list_connections(f.root, NULL, on_rollback_connections, &f.completion);
    REQUIRE(completion_succeeded(&f.completion) && f.completion.connection_count == 1 &&
                f.completion.refused_id[0] == '\0',
            81, "manual removal must remove the refused connection from enumeration");
    REQUIRE(check_owner(&f, "mini://u/x", "u"), 82, "unrelated connection must remain routable");

cleanup:
    return fixture_destroy(&f, result);
}

typedef struct RetainedChildRouter {
    /* First member for OVSTORAGE_PASSTHROUGH_VTABLE. */
    OvStoragePlugin_LayerHandle inner;
    OvStoragePlugin_LayerHandle *retained;
    OvStoragePlugin_LayerVTableV1 vtable;
} RetainedChildRouter;

static void retained_child_router_drop(void *state)
{
    RetainedChildRouter *router = (RetainedChildRouter *)state;
    if (router->retained->vtable != NULL) abort();
    *router->retained = router->inner;
    free(router);
}

static void retained_child_plugin_drop(void *state)
{
    (void)state;
}

static OvStoragePlugin_FfiStatus retained_child_create_router(
    void *state, const OvStoragePlugin_CreateRouterRequest *request,
    OvStoragePlugin_LayerHandle *out, OvStoragePlugin_Error **error)
{
    RetainedChildRouter *router;

    /* This fixture has one child and no router configuration entries. */
    if (request->child_count != 1 || request->config.len != 0) abort();
    router = (RetainedChildRouter *)malloc(sizeof(*router));
    if (router == NULL) abort();
    router->inner = request->children[0].handle;
    router->retained = (OvStoragePlugin_LayerHandle *)state;
    router->vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
    router->vtable.drop = retained_child_router_drop;
    out->state = router;
    out->vtable = &router->vtable;
    *error = NULL;
    /* The factory consumes the request values; the child array is borrowed. */
    ovc_abi_free(request->kind.ptr);
    ovc_abi_free(request->instance_id.ptr);
    ovc_abi_free(request->config.ptr);
    return OvStoragePlugin_FFI_STATUS_OK;
}

int ovstorage_c_source_router_retained_child_contract(const char *core_plugin,
                                                      const char *mini_plugin)
{
    static char kind[] = "retained-child-router";
    static char display_name[] = "Retained child router";
    static const OvStoragePlugin_LayerKindDescriptor descriptor = {
        .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
        .layer_type = OvStoragePlugin_LayerType_Router,
        .kind = {kind, sizeof(kind) - 1},
        .display_name = {display_name, sizeof(display_name) - 1},
    };
    static const OvStoragePlugin_PluginVTableV1 vtable = {
        .struct_size = sizeof(OvStoragePlugin_PluginVTableV1),
        .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
        .drop = retained_child_plugin_drop,
        .create_router = retained_child_create_router,
    };
    static const char toml[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"retained-child-router\"\nchildren = [\"child\"]\n"
        "[ovstorage.layers.child]\nkind = \"mini-v2\"\nroot = \"mini://retained-child/\"\n";
    Fixture f;
    OvStoragePlugin_LayerHandle retained = {0};
    OvStoragePlugin_Str name = {0};
    int result = 0;

    REQUIRE(fixture_init(&f, core_plugin, mini_plugin), 60, "initialize retained child fixture");
    REQUIRE(ovc_registry_register_builtin_kind(f.registry, &descriptor, &retained,
                                               &vtable, &f.error) == OvStorage_Status_Ok,
            61, "register retaining router factory");
    REQUIRE(build_config(&f, toml), 62, "build retaining router over mini-v2 child");

    /* Model a router watcher or callback retirement retaining a child beyond
     * root destruction, without depending on a particular thread schedule. */
    ovstorage_layer_handle_destroy(f.root);
    f.root = NULL;
    REQUIRE(retained.vtable != NULL, 63, "router drop must retain the child");
    ovstorage_stack_config_destroy(f.config);
    f.config = NULL;
    ovstorage_registry_destroy(f.registry);
    f.registry = NULL;
    ovstorage_plugin_destroy(f.mini);
    f.mini = NULL;
    ovstorage_plugin_destroy(f.core);
    f.core = NULL;

    /* The child owns its producer until its own drop, after every public
     * Stack, registry, and plugin handle has already been destroyed. */
    retained.vtable->name(retained.state, &name);
    REQUIRE(name.len == sizeof("child") - 1 && name.ptr != NULL &&
                memcmp(name.ptr, "child", sizeof("child") - 1) == 0,
            64, "retained child must remain usable after plugin destruction");

cleanup:
    ovstorage_plugin_str_free(&name);
    ovstorage_layer_handle_destroy(f.root);
    f.root = NULL;
    if (retained.vtable != NULL) retained.vtable->drop(retained.state);
    return fixture_destroy(&f, result);
}
