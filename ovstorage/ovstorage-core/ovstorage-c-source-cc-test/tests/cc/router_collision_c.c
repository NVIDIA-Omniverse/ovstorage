/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "ovstorage.h"

#include <stdio.h>
#include <string.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#else
#include <pthread.h>
#endif

typedef struct Completion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    int had_error;
    int has_info;
    int has_connection;
    size_t connection_count;
    int has_bytes;
    size_t bytes_len;
    OvStorage_Status status;
    char code_name[64];
    char message[512];
} Completion;

typedef struct LogCapture {
    pthread_mutex_t mutex;
    char messages[16384];
    size_t len;
    int overflow;
    int collision_warn;
    int collision_warn_a;
    int collision_warn_b;
} LogCapture;

/* The dedicated Rust test binary isolates this process-global log sink. */
static LogCapture logs;

static int completion_init(Completion *c)
{
    memset(c, 0, sizeof(*c));
    if (pthread_mutex_init(&c->mutex, NULL) != 0) return 0;
    if (pthread_cond_init(&c->changed, NULL) != 0) {
        (void)pthread_mutex_destroy(&c->mutex);
        return 0;
    }
    return 1;
}

static void completion_prepare(Completion *c)
{
    (void)pthread_mutex_lock(&c->mutex);
    c->done = 0;
    c->had_error = 0;
    c->has_info = 0;
    c->has_connection = 0;
    c->connection_count = 0;
    c->has_bytes = 0;
    c->bytes_len = 0;
    c->status = OvStorage_Status_Internal;
    c->code_name[0] = '\0';
    c->message[0] = '\0';
    (void)pthread_mutex_unlock(&c->mutex);
}

/* Copy borrowed errors and release callback outputs before waking the waiter. */
static void completion_finish(Completion *c, OvStorage_Status status,
                              const OvStorage_Error *error)
{
    c->status = status;
    c->had_error = error != NULL;
    if (error != NULL) {
        const char *code_name = ovstorage_error_code_name(error);
        (void)snprintf(c->code_name, sizeof(c->code_name), "%s",
                       code_name == NULL ? "" : code_name);
        (void)snprintf(c->message, sizeof(c->message), "%s",
                       error->message == NULL ? "" : error->message);
    }
    c->done = 1;
    (void)pthread_cond_signal(&c->changed);
    (void)pthread_mutex_unlock(&c->mutex);
}

static void on_info(OvStorage_Status status, OvStorage_Info *info,
                    const OvStorage_Error *error, void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    c->has_info = info != NULL;
    ovstorage_info_destroy(info);
    completion_finish(c, status, error);
}

static void on_bytes(OvStorage_Status status, OvStorage_Bytes bytes, OvStorage_Info *info,
                     const OvStorage_Error *error, void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    c->has_bytes = status == OvStorage_Status_Ok;
    c->bytes_len = bytes.len;
    c->has_info = info != NULL;
    ovstorage_bytes_destroy(&bytes);
    ovstorage_info_destroy(info);
    completion_finish(c, status, error);
}

static void on_connection(OvStorage_Status status, OvStorage_Connection *connection,
                          const OvStorage_Error *error, void *user_data)
{
    Completion *c = (Completion *)user_data;
    (void)pthread_mutex_lock(&c->mutex);
    c->has_connection = connection != NULL;
    ovstorage_connection_destroy(connection);
    completion_finish(c, status, error);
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
        fprintf(stderr, "completion status=%d code=%s: %s\n",
                (int)c->status, c->code_name, c->message);
        return 0;
    }
    return 1;
}

static void capture_log(void *state, OvStorage_PluginLogLevel level,
                        const char *target, size_t target_len,
                        const char *message, size_t message_len)
{
    LogCapture *capture = (LogCapture *)state;
    (void)target;
    (void)target_len;
    (void)pthread_mutex_lock(&capture->mutex);
    if (message_len >= sizeof(capture->messages) - capture->len - 1) {
        capture->overflow = 1;
    } else {
        char *line = capture->messages + capture->len;
        if (message_len != 0) memcpy(line, message, message_len);
        line[message_len] = '\0';
        if (level == OvStorage_PluginLogLevel_Warn &&
            strstr(line, "skipping a declared connection whose route is already served") != NULL) {
            capture->collision_warn++;
            if (strstr(line, "layer=`a`") != NULL) capture->collision_warn_a++;
            if (strstr(line, "layer=`b`") != NULL) capture->collision_warn_b++;
        }
        capture->len += message_len;
        capture->messages[capture->len++] = '\n';
        capture->messages[capture->len] = '\0';
    }
    (void)pthread_mutex_unlock(&capture->mutex);
}

static void reset_capture(void)
{
    (void)pthread_mutex_lock(&logs.mutex);
    logs.messages[0] = '\0';
    logs.len = 0;
    logs.overflow = 0;
    logs.collision_warn = 0;
    logs.collision_warn_a = 0;
    logs.collision_warn_b = 0;
    (void)pthread_mutex_unlock(&logs.mutex);
}

/* A zero layer expects no collision skip; otherwise exactly one named skip. */
static int captured_safe_warning(char layer)
{
    int valid;
    (void)pthread_mutex_lock(&logs.mutex);
    valid = !logs.overflow &&
        (layer == 0 ? logs.collision_warn == 0 :
         logs.collision_warn == 1 &&
         (layer == 'a' ? logs.collision_warn_a == 1 : logs.collision_warn_b == 1)) &&
        strstr(logs.messages, "alice-secret") == NULL &&
        strstr(logs.messages, "bob-secret") == NULL;
    (void)pthread_mutex_unlock(&logs.mutex);
    return valid;
}

#define REQUIRE(condition, code, reason) do { \
    if (!(condition)) { \
        result = (code); \
        fprintf(stderr, "router collision C contract (%d): %s\n", result, (reason)); \
        goto cleanup; \
    } \
} while (0)

int ovstorage_c_source_router_total_collision_contract(const char *core_plugin,
                                                       const char *http_plugin,
                                                       const char *endpoint)
{
    static const char toml_template[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"a\", \"b\"]\n"
        "[ovstorage.layers.a]\nkind = \"http\"\n"
        "[ovstorage.layers.b]\nkind = \"http\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"http\"\ntarget = \"a\"\n"
        "[ovstorage.connections.config]\nroot_url = \"%s\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"http\"\ntarget = \"b\"\n"
        "[ovstorage.connections.config]\nroot_url = \"%s\"\n";
    OvStorage_Plugin *core = NULL;
    OvStorage_Plugin *http = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_StackConfig *config = NULL;
    OvStorage_LayerHandle *roots[2] = {NULL, NULL};
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_ConfigValue *value = NULL;
    OvStorage_Error error = {0};
    OvStorage_PluginLogOptions options = {OvStorage_PluginLogLevel_Warn, capture_log, &logs};
    Completion completion;
    char root_a[1024], root_b[1024], object[1024], toml[4096];
    int result = 0;
    int written;
    int i;

    if (!completion_init(&completion)) {
        fprintf(stderr, "router collision C contract (1): completion init failed\n");
        return 1;
    }
    if (pthread_mutex_init(&logs.mutex, NULL) != 0) {
        fprintf(stderr, "router collision C contract (2): log mutex init failed\n");
        (void)pthread_cond_destroy(&completion.changed);
        (void)pthread_mutex_destroy(&completion.mutex);
        return 2;
    }
    reset_capture();
    REQUIRE(ovstorage_set_plugin_log_options(&options, &error) == OvStorage_Status_Ok,
            3, "install WARN sink");
    registry = ovstorage_registry_create();
    REQUIRE(registry != NULL, 4, "create registry");
    REQUIRE(ovstorage_load_plugin(core_plugin, false, &core, &error) == OvStorage_Status_Ok,
            5, "load core plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, core, &error) == OvStorage_Status_Ok,
            6, "register core plugin");
    REQUIRE(ovstorage_load_plugin(http_plugin, false, &http, &error) == OvStorage_Status_Ok,
            7, "load http plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, http, &error) == OvStorage_Status_Ok,
            8, "register http plugin");
    REQUIRE(strncmp(endpoint, "http://", 7) == 0, 9, "fixture endpoint must use http");

    for (i = 0; i < 2; ++i) {
        int base = (i + 1) * 10;
        reset_capture();
        written = i == 0
            ? snprintf(root_a, sizeof(root_a), "%s/case1/assets/", endpoint)
            : snprintf(root_a, sizeof(root_a), "http://alice:alice-secret@%s/case2/assets/", endpoint + 7);
        REQUIRE(written >= 0 && (size_t)written < sizeof(root_a), base, "format incumbent root");
        written = i == 0
            ? snprintf(root_b, sizeof(root_b), "%s", root_a)
            : snprintf(root_b, sizeof(root_b), "http://bob:bob-secret@%s/case2/assets/", endpoint + 7);
        REQUIRE(written >= 0 && (size_t)written < sizeof(root_b), base + 1, "format colliding root");
        written = snprintf(toml, sizeof(toml), toml_template, root_a, root_b);
        REQUIRE(written >= 0 && (size_t)written < sizeof(toml), base + 2, "format TOML");
        REQUIRE(ovstorage_stack_config_from_toml_str(toml, &config, &error) == OvStorage_Status_Ok,
                base + 3, "parse collision TOML");
        REQUIRE(ovstorage_stack_build_from_config(config, registry, NULL, &roots[i], &error) ==
                    OvStorage_Status_Ok && roots[i] != NULL,
                base + 4, "collision TOML must build a root");
        ovstorage_stack_config_destroy(config);
        config = NULL;
        completion_prepare(&completion);
        ovstorage_list_connections(roots[i], NULL, on_connections, &completion);
        REQUIRE(completion_succeeded(&completion) && completion.connection_count == 1,
                base + 5, "build must retain exactly one connection");
        written = snprintf(object, sizeof(object), "%s/case%d/assets/obj", endpoint, i + 1);
        REQUIRE(written >= 0 && (size_t)written < sizeof(object), base + 6, "format stat address");
        completion_prepare(&completion);
        ovstorage_stat(roots[i], object, NULL, NULL, on_info, &completion);
        REQUIRE(completion_succeeded(&completion) && completion.has_info,
                base + 7, "incumbent must serve stat");
        REQUIRE(captured_safe_warning('b'), base + 8, "WARN must name layer b without credentials");
    }

    /* Runtime admission keeps the error contract and rolls the newcomer back. */
    written = snprintf(root_b, sizeof(root_b), "%s/case1/assets/", endpoint);
    REQUIRE(written >= 0 && (size_t)written < sizeof(root_b), 70, "format runtime root");
    request = ovstorage_connection_request_create("http");
    REQUIRE(request != NULL, 71, "create runtime request");
    value = ovstorage_config_value_create_string(root_b);
    REQUIRE(value != NULL, 72, "create runtime root_url value");
    REQUIRE(ovstorage_connection_request_add_config(request, "root_url", value),
            73, "set runtime root_url");
    value = NULL; /* The request owns the config value. */
    completion_prepare(&completion);
    ovstorage_add_connection(roots[0], "b", &request, NULL, on_connection, &completion);
    completion_wait(&completion);
    REQUIRE(completion.status == OvStorage_Status_PreconditionFailed && completion.had_error &&
                !completion.has_connection && strcmp(completion.code_name, "RouteConflict") == 0,
            74, "runtime collision must report PreconditionFailed and RouteConflict");
    completion_prepare(&completion);
    ovstorage_list_connections(roots[0], NULL, on_connections, &completion);
    REQUIRE(completion_succeeded(&completion) && completion.connection_count == 1,
            75, "runtime refusal must leave exactly one connection");

cleanup:
    if (result != 0 && error.message != NULL) fprintf(stderr, "%s\n", error.message);
    ovstorage_config_value_destroy(value);
    ovstorage_connection_request_destroy(request);
    ovstorage_layer_handle_destroy(roots[1]);
    ovstorage_layer_handle_destroy(roots[0]);
    ovstorage_stack_config_destroy(config);
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(http);
    ovstorage_plugin_destroy(core);
    ovstorage_error_clear(&error);
    if (ovstorage_set_plugin_log_options(NULL, &error) != OvStorage_Status_Ok) {
        fprintf(stderr, "router collision C contract (76): reset log options\n");
        if (result == 0) result = 76;
    }
    ovstorage_error_clear(&error);
    (void)pthread_mutex_destroy(&logs.mutex);
    (void)pthread_cond_destroy(&completion.changed);
    (void)pthread_mutex_destroy(&completion.mutex);
    return result;
}

int ovstorage_c_source_router_collision_shapes_contract(const char *core_plugin,
                                                        const char *http_plugin,
                                                        const char *endpoint)
{
    static const char toml_template[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"a\", \"b\"]\n"
        "[ovstorage.layers.a]\nkind = \"http\"\n"
        "[ovstorage.layers.b]\nkind = \"http\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"http\"\ntarget = \"%s\"\n"
        "[ovstorage.connections.config]\nroot_url = \"%s\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"http\"\ntarget = \"%s\"\n"
        "[ovstorage.connections.config]\nroot_url = \"%s\"\n";
    static const char malformed_toml[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"a\"]\n"
        "[ovstorage.layers.a]\nkind = \"http\"\n"
        "[[ovstorage.connections]]\nbackend_kind = \"http\"\ntarget = \"a\"\n"
        "[ovstorage.connections.config]\nroot_url = \"not a url\"\n";
    OvStorage_Plugin *core = NULL;
    OvStorage_Plugin *http = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_StackConfig *config = NULL;
    OvStorage_LayerHandle *root = NULL;
    OvStorage_Error error = {0};
    OvStorage_PluginLogOptions options = {OvStorage_PluginLogLevel_Warn, capture_log, &logs};
    Completion completion;
    char root_a[1024], root_b[1024], object[1024], toml[4096];
    int result = 0;
    int written;
    int case_id;

    if (!completion_init(&completion)) {
        fprintf(stderr, "router collision C shapes contract (1): completion init failed\n");
        return 1;
    }
    if (pthread_mutex_init(&logs.mutex, NULL) != 0) {
        fprintf(stderr, "router collision C shapes contract (2): log mutex init failed\n");
        (void)pthread_cond_destroy(&completion.changed);
        (void)pthread_mutex_destroy(&completion.mutex);
        return 2;
    }
    reset_capture();
    REQUIRE(ovstorage_set_plugin_log_options(&options, &error) == OvStorage_Status_Ok,
            3, "install WARN sink");
    registry = ovstorage_registry_create();
    REQUIRE(registry != NULL, 4, "create registry");
    REQUIRE(ovstorage_load_plugin(core_plugin, false, &core, &error) == OvStorage_Status_Ok,
            5, "load core plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, core, &error) == OvStorage_Status_Ok,
            6, "register core plugin");
    REQUIRE(ovstorage_load_plugin(http_plugin, false, &http, &error) == OvStorage_Status_Ok,
            7, "load http plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, http, &error) == OvStorage_Status_Ok,
            8, "register http plugin");
    REQUIRE(strncmp(endpoint, "http://", 7) == 0, 9, "fixture endpoint must use http");

    for (case_id = 3; case_id <= 5; ++case_id) {
        int base = case_id * 10;
        const char *path_a = case_id == 3 ? "assets" : case_id == 4 ? "a/" : "assets/";
        const char *path_b = case_id == 4 ? "a/b/" : "assets/";
        reset_capture();
        written = snprintf(root_a, sizeof(root_a), "http://alice:alice-secret@%s/case%d/%s",
                           endpoint + 7, case_id, path_a);
        REQUIRE(written >= 0 && (size_t)written < sizeof(root_a), base, "format Alice root");
        written = snprintf(root_b, sizeof(root_b), "http://bob:bob-secret@%s/case%d/%s",
                           endpoint + 7, case_id, path_b);
        REQUIRE(written >= 0 && (size_t)written < sizeof(root_b), base + 1, "format Bob root");
        /* Child order stays [a,b]; case 5 declares b's connection first. */
        written = case_id == 5
            ? snprintf(toml, sizeof(toml), toml_template, "b", root_b, "a", root_a)
            : snprintf(toml, sizeof(toml), toml_template, "a", root_a, "b", root_b);
        REQUIRE(written >= 0 && (size_t)written < sizeof(toml), base + 2, "format TOML");
        REQUIRE(ovstorage_stack_config_from_toml_str(toml, &config, &error) == OvStorage_Status_Ok,
                base + 3, "parse shapes TOML");
        REQUIRE(ovstorage_stack_build_from_config(config, registry, NULL, &root, &error) ==
                    OvStorage_Status_Ok && root != NULL,
                base + 4, "shapes TOML must build a root");
        ovstorage_stack_config_destroy(config);
        config = NULL;
        completion_prepare(&completion);
        ovstorage_list_connections(root, NULL, on_connections, &completion);
        REQUIRE(completion_succeeded(&completion) &&
                    completion.connection_count == (case_id == 4 ? 2u : 1u),
                base + 5, "nested prefixes retain both connections; collisions retain one");
        written = snprintf(object, sizeof(object), "%s/case%d/%s", endpoint, case_id,
                           case_id == 4 ? "a/b/x" : "assets/obj");
        REQUIRE(written >= 0 && (size_t)written < sizeof(object), base + 6, "format stat address");
        completion_prepare(&completion);
        ovstorage_stat(root, object, NULL, NULL, on_info, &completion);
        REQUIRE(completion_succeeded(&completion) && completion.has_info,
                base + 7, "selected child must serve stat");
        if (case_id == 4) {
            written = snprintf(object, sizeof(object), "%s/case4/a/y", endpoint);
            REQUIRE(written >= 0 && (size_t)written < sizeof(object), 80, "format parent-prefix stat");
            completion_prepare(&completion);
            ovstorage_stat(root, object, NULL, NULL, on_info, &completion);
            REQUIRE(completion_succeeded(&completion) && completion.has_info,
                    81, "parent prefix must also serve stat");
        }
        REQUIRE(captured_safe_warning(case_id == 4 ? 0 : case_id == 5 ? 'a' : 'b'),
                base + 8, "WARN must name only the skipped layer, omit secrets, and spare nested roots");
        ovstorage_layer_handle_destroy(root);
        root = NULL;
    }

    reset_capture();
    REQUIRE(ovstorage_stack_config_from_toml_str(malformed_toml, &config, &error) ==
                OvStorage_Status_Ok,
            60, "malformed root_url must reach the builder");
    REQUIRE(ovstorage_stack_build_from_config(config, registry, NULL, &root, &error) !=
                OvStorage_Status_Ok && root == NULL,
            61, "malformed root_url must fail the build without publishing a root");
    REQUIRE(captured_safe_warning(0), 62, "malformed root_url must not be skipped as a collision");

cleanup:
    if (result != 0 && error.message != NULL) fprintf(stderr, "%s\n", error.message);
    ovstorage_layer_handle_destroy(root);
    ovstorage_stack_config_destroy(config);
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(http);
    ovstorage_plugin_destroy(core);
    ovstorage_error_clear(&error);
    if (ovstorage_set_plugin_log_options(NULL, &error) != OvStorage_Status_Ok) {
        fprintf(stderr, "router collision C shapes contract (82): reset log options\n");
        if (result == 0) result = 82;
    }
    ovstorage_error_clear(&error);
    (void)pthread_mutex_destroy(&logs.mutex);
    (void)pthread_cond_destroy(&completion.changed);
    (void)pthread_mutex_destroy(&completion.mutex);
    return result;
}

/* The anonymous http fallback through the C host path an embedding
 * application uses: a router over the dlopened http plugin, granted
 * `anonymous_fallback = ["http"]` in the TOML handed to
 * ovstorage_stack_build_from_config. The array-valued layer key crosses the C
 * config translation and the plugin ABI; with it, an address no connection
 * serves is fetched, and without it the same shape answers NoRoute. The Rust
 * side asserts what reached the fixture: one anonymous request for the
 * granted stack and none for the ungranted one. */
int ovstorage_c_source_anonymous_http_fallback_contract(const char *core_plugin,
                                                        const char *http_plugin,
                                                        const char *endpoint)
{
    static const char graph[] =
        "[ovstorage]\nroot = \"router\"\n"
        "[ovstorage.layers.router]\nkind = \"router\"\nchildren = [\"http\"]\n"
        "[ovstorage.layers.http]\nkind = \"http\"\n";
    static const char grant[] = "anonymous_fallback = [\"http\"]\n";
    OvStorage_Plugin *core = NULL;
    OvStorage_Plugin *http = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_StackConfig *config = NULL;
    OvStorage_LayerHandle *roots[2] = {NULL, NULL};
    OvStorage_Error error = {0};
    Completion completion;
    char object[1024], toml[2048];
    int result = 0;
    int written;
    int i;

    if (!completion_init(&completion)) {
        fprintf(stderr, "anonymous http fallback C contract (1): completion init failed\n");
        return 1;
    }
    registry = ovstorage_registry_create();
    REQUIRE(registry != NULL, 2, "create registry");
    REQUIRE(ovstorage_load_plugin(core_plugin, false, &core, &error) == OvStorage_Status_Ok,
            3, "load core plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, core, &error) == OvStorage_Status_Ok,
            4, "register core plugin");
    REQUIRE(ovstorage_load_plugin(http_plugin, false, &http, &error) == OvStorage_Status_Ok,
            5, "load http plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, http, &error) == OvStorage_Status_Ok,
            6, "register http plugin");
    REQUIRE(strncmp(endpoint, "http://", 7) == 0, 7, "fixture endpoint must use http");

    for (i = 0; i < 2; ++i) {
        int base = (i + 1) * 10;
        int granted = i == 0;
        written = snprintf(toml, sizeof(toml), "%s%s", graph, granted ? grant : "");
        REQUIRE(written >= 0 && (size_t)written < sizeof(toml), base, "format TOML");
        REQUIRE(ovstorage_stack_config_from_toml_str(toml, &config, &error) == OvStorage_Status_Ok,
                base + 1, "parse fallback TOML");
        REQUIRE(ovstorage_stack_build_from_config(config, registry, NULL, &roots[i], &error) ==
                    OvStorage_Status_Ok && roots[i] != NULL,
                base + 2, "fallback TOML must build a root");
        ovstorage_stack_config_destroy(config);
        config = NULL;
        completion_prepare(&completion);
        ovstorage_list_connections(roots[i], NULL, on_connections, &completion);
        REQUIRE(completion_succeeded(&completion) && completion.connection_count == 0,
                base + 3, "the grant must seed no connection");
        written = snprintf(object, sizeof(object), "%s/fallback/%s/obj", endpoint,
                           granted ? "granted" : "ungranted");
        REQUIRE(written >= 0 && (size_t)written < sizeof(object), base + 4, "format stat address");
        completion_prepare(&completion);
        ovstorage_stat(roots[i], object, NULL, NULL, on_info, &completion);
        if (granted) {
            REQUIRE(completion_succeeded(&completion) && completion.has_info,
                    base + 5, "the granted stack must serve the unrouted stat");
            /* The fixture answers every request with an empty 200 body. */
            completion_prepare(&completion);
            ovstorage_read_bytes(roots[i], object, NULL, NULL, on_bytes, &completion);
            REQUIRE(completion_succeeded(&completion) && completion.has_bytes &&
                        completion.bytes_len == 0,
                    base + 7, "the granted stack must serve the unrouted read");
        } else {
            completion_wait(&completion);
            REQUIRE(completion.status != OvStorage_Status_Ok && completion.had_error &&
                        strcmp(completion.code_name, "NoRoute") == 0,
                    base + 6, "the ungranted stack must answer NoRoute");
        }
    }

cleanup:
    if (result != 0 && error.message != NULL) fprintf(stderr, "%s\n", error.message);
    ovstorage_layer_handle_destroy(roots[1]);
    ovstorage_layer_handle_destroy(roots[0]);
    ovstorage_stack_config_destroy(config);
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(http);
    ovstorage_plugin_destroy(core);
    ovstorage_error_clear(&error);
    (void)pthread_cond_destroy(&completion.changed);
    (void)pthread_mutex_destroy(&completion.mutex);
    return result;
}
