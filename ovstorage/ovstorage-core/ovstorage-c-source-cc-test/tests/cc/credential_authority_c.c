/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Credential authority contracts for the C host: issuance, token reads by
 * connection and by realm, token watches fed by the host's token_rotated
 * callback, realm normalization, and the
 * current_access_token slot forwarded through the root proxy and the
 * passthrough wrapper table.
 *
 * The authority and the auth substrate are process-global, so each contract
 * runs in its own Rust test binary.
 */

#include "ovstorage.h"
#include "ovstorage_defaults.h"
#include "ovstorage_plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#else
#include <pthread.h>
#endif

/* Private C-runtime entry points; this test drives them directly. */
void *ovc_abi_alloc(size_t byte_count);
const OvStoragePlugin_HostCallbacks *ovc_host_callbacks_get(void);
char *ovc_realm_normalize(const char *realm);

#define REQUIRE(condition, code, reason)                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            fprintf(stderr, "credential authority C contract (%d): %s\n",  \
                    (code), (reason));                                      \
            result = (code);                                                \
            goto cleanup;                                                   \
        }                                                                   \
    } while (0)

/* ------------------------------------------------------------------------- */
/* A native Layer holding a mutable set of connections. */

enum { CONN_TOKEN = 0, CONN_PARKED = 1, CONN_STATIC = 2 };

typedef struct TestConn {
    const char *id;
    const char *realm;
    int kind;
    const char *token;
    uint64_t expires;
    uint64_t generation;
    int listed;
} TestConn;

typedef struct TestLayer {
    const char *name;
    pthread_mutex_t mutex;
    TestConn conns[16];
    size_t count;
    int list_calls;
    pthread_cond_t listed;
    OvStoragePlugin_LayerVTableV1 vtable;
} TestLayer;

static OvStoragePlugin_Str abi_str(const char *text)
{
    OvStoragePlugin_Str value;
    size_t len = strlen(text);

    value.ptr = (char *)ovc_abi_alloc(len == 0 ? 1 : len);
    if (value.ptr != NULL) {
        memcpy(value.ptr, text, len);
    }
    value.len = value.ptr != NULL ? len : 0;
    return value;
}

static int str_is(const OvStoragePlugin_Str *value, const char *text)
{
    return value->len == strlen(text) &&
           (value->len == 0 || memcmp(value->ptr, text, value->len) == 0);
}

static OvStoragePlugin_Error *plugin_error(OvStoragePlugin_ErrorCode code,
                                           const char *message)
{
    OvStoragePlugin_Error *error;
    OvStoragePlugin_Str text = abi_str(message);

    error = (OvStoragePlugin_Error *)ovc_abi_alloc(sizeof(*error));
    if (error == NULL) {
        abort();
    }
    memset(error, 0, sizeof(*error));
    error->code = code;
    error->message_ptr = text.ptr;
    error->message_len = text.len;
    error->context = NULL;
    error->next_action.present = false;
    return error;
}

static void layer_list_connections(
    void *state,
    const OvStoragePlugin_ListConnectionsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    TestLayer *layer = (TestLayer *)state;
    OvStoragePlugin_ListConnectionsResult *result;
    OvStoragePlugin_Connection *rows;
    size_t index;
    size_t listed = 0;

    (void)cancel;
    ovstorage_plugin_list_connections_request_release(request);
    result = (OvStoragePlugin_ListConnectionsResult *)ovc_abi_alloc(
        sizeof(*result));
    rows = (OvStoragePlugin_Connection *)ovc_abi_alloc(
        sizeof(*rows) * 16);
    if (result == NULL || rows == NULL) {
        abort();
    }
    memset(result, 0, sizeof(*result));
    memset(rows, 0, sizeof(*rows) * 16);
    (void)pthread_mutex_lock(&layer->mutex);
    ++layer->list_calls;
    /* The test thread is this condition's only waiter. */
    (void)pthread_cond_signal(&layer->listed);
    for (index = 0; index < layer->count; ++index) {
        const TestConn *conn = &layer->conns[index];
        OvStoragePlugin_Connection *row;

        if (!conn->listed) {
            continue;
        }
        row = &rows[listed++];
        row->id.id = abi_str(conn->id);
        row->backend_kind = abi_str("token-test");
        row->display_name = abi_str(conn->id);
        row->source.tag = OvStoragePlugin_ConnectionSourceTag_Runtime;
        row->auth_state.tag =
            conn->kind == CONN_PARKED
                ? OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth
                : OvStoragePlugin_ConnectionAuthStateTag_Authenticated;
        row->owning_target.present = true;
        row->owning_target.value = abi_str(layer->name);
        if (conn->realm != NULL) {
            row->realm.present = true;
            row->realm.value = abi_str(conn->realm);
        }
    }
    (void)pthread_mutex_unlock(&layer->mutex);
    result->snapshot.connections.ptr = rows;
    result->snapshot.connections.len = listed;
    result->snapshot.updates = false;
    result->updates = NULL;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

static void layer_current_access_token(
    void *state,
    const OvStoragePlugin_CurrentAccessTokenRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    TestLayer *layer = (TestLayer *)state;
    const TestConn *found = NULL;
    TestConn copy;
    OvStoragePlugin_AccessToken *token;
    size_t index;

    (void)cancel;
    memset(&copy, 0, sizeof(copy));
    (void)pthread_mutex_lock(&layer->mutex);
    if (str_is(&request->key.target, layer->name)) {
        for (index = 0; index < layer->count; ++index) {
            if (str_is(&request->key.id, layer->conns[index].id)) {
                copy = layer->conns[index];
                found = &copy;
                break;
            }
        }
    }
    (void)pthread_mutex_unlock(&layer->mutex);
    ovstorage_plugin_current_access_token_request_release(request);
    if (found == NULL) {
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                    plugin_error(OvStoragePlugin_ErrorCode_NotFound,
                                 "no such connection"),
                    user_data);
        return;
    }
    if (found->kind == CONN_PARKED) {
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                    plugin_error(OvStoragePlugin_ErrorCode_AuthRequired,
                                 "sign in first"),
                    user_data);
        return;
    }
    if (found->kind == CONN_STATIC) {
        on_complete(OvStoragePlugin_FFI_STATUS_ERR, NULL,
                    plugin_error(OvStoragePlugin_ErrorCode_Unsupported,
                                 "static keys hold no access token"),
                    user_data);
        return;
    }
    token = (OvStoragePlugin_AccessToken *)ovc_abi_alloc(sizeof(*token));
    if (token == NULL) {
        abort();
    }
    memset(token, 0, sizeof(*token));
    token->struct_size = sizeof(*token);
    token->access_token = abi_str(found->token);
    token->expires_at_unix_nanos = found->expires;
    token->generation = found->generation;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, token, NULL, user_data);
}

/* One root published by connection `connection_id`, with services when
 * `with_services` is set: one without a requested realm, one requesting its
 * connection's realm, and one requesting another realm. */
static void fill_root(OvStoragePlugin_RootInfo *root,
                      const char *address,
                      const char *owner,
                      const char *connection_id,
                      int with_services)
{
    OvStoragePlugin_ServiceEntry *entries;
    size_t index;

    memset(root, 0, sizeof(*root));
    root->struct_size = sizeof(*root);
    root->root = abi_str(address);
    root->layer_kind = abi_str("token-test");
    root->connection_id.present = true;
    root->connection_id.value.id = abi_str(connection_id);
    root->owning_target.present = true;
    root->owning_target.value = abi_str(owner);
    root->visible = true;
    if (!with_services) {
        return;
    }
    entries = (OvStoragePlugin_ServiceEntry *)ovc_abi_alloc(
        sizeof(*entries) * 3);
    if (entries == NULL) {
        abort();
    }
    memset(entries, 0, sizeof(*entries) * 3);
    for (index = 0; index < 3; ++index) {
        entries[index].endpoint = abi_str("https://live.example.com");
        entries[index].transport = abi_str("grpc");
        entries[index].source = OvStoragePlugin_ServiceSource_Discovered;
    }
    entries[0].kind = abi_str("unrequested");
    entries[1].kind = abi_str("requests-own-realm");
    entries[1].requested_realm.present = true;
    entries[1].requested_realm.value =
        abi_str("discovery:https://svc.example.com/");
    entries[2].kind = abi_str("requests-other-realm");
    entries[2].requested_realm.present = true;
    entries[2].requested_realm.value = abi_str("nucleus:other.example.com/");
    root->services.ptr = entries;
    root->services.len = 3;
}

static void layer_root_info_for(
    void *state,
    const OvStoragePlugin_RootInfoForRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    TestLayer *layer = (TestLayer *)state;
    OvStoragePlugin_RootInfo *root;
    int with_services;

    (void)cancel;
    with_services = !str_is(&request->url, "svc://plain/");
    ovstorage_plugin_root_info_for_request_release(request);
    root = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(sizeof(*root));
    if (root == NULL) {
        abort();
    }
    fill_root(root, with_services ? "svc://live/" : "svc://plain/",
              layer->name, with_services ? "token" : "static", with_services);
    on_complete(OvStoragePlugin_FFI_STATUS_OK, root, NULL, user_data);
}

static void layer_list_address_roots(
    void *state,
    const OvStoragePlugin_ListAddressRootsRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete,
    void *user_data)
{
    TestLayer *layer = (TestLayer *)state;
    OvStoragePlugin_ListAddressRootsResult *result;
    OvStoragePlugin_RootInfo *roots;

    (void)cancel;
    ovstorage_plugin_list_address_roots_request_release(request);
    result = (OvStoragePlugin_ListAddressRootsResult *)ovc_abi_alloc(
        sizeof(*result));
    roots = (OvStoragePlugin_RootInfo *)ovc_abi_alloc(sizeof(*roots) * 2);
    if (result == NULL || roots == NULL) {
        abort();
    }
    memset(result, 0, sizeof(*result));
    fill_root(&roots[0], "svc://plain/", layer->name, "static", 0);
    fill_root(&roots[1], "svc://live/", layer->name, "token", 1);
    result->snapshot.roots.ptr = roots;
    result->snapshot.roots.len = 2;
    on_complete(OvStoragePlugin_FFI_STATUS_OK, result, NULL, user_data);
}

static void layer_drop(void *state)
{
    (void)state;
}

static void test_layer_init(TestLayer *layer, const char *name)
{
    memset(layer, 0, sizeof(*layer));
    layer->name = name;
    (void)pthread_mutex_init(&layer->mutex, NULL);
    (void)pthread_cond_init(&layer->listed, NULL);
    layer->vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    layer->vtable.drop = layer_drop;
    layer->vtable.list_connections = layer_list_connections;
    layer->vtable.current_access_token = layer_current_access_token;
    layer->vtable.root_info_for = layer_root_info_for;
    layer->vtable.list_address_roots = layer_list_address_roots;
}

static void test_layer_add(TestLayer *layer, const char *id, const char *realm,
                           int kind, const char *token, uint64_t generation)
{
    TestConn *conn;

    (void)pthread_mutex_lock(&layer->mutex);
    conn = &layer->conns[layer->count++];
    conn->id = id;
    conn->realm = realm;
    conn->kind = kind;
    conn->token = token;
    conn->expires = UINT64_C(1700000000000000000);
    conn->generation = generation;
    conn->listed = 1;
    (void)pthread_mutex_unlock(&layer->mutex);
}

static int test_layer_list_calls(TestLayer *layer)
{
    int calls;

    (void)pthread_mutex_lock(&layer->mutex);
    calls = layer->list_calls;
    (void)pthread_mutex_unlock(&layer->mutex);
    return calls;
}

/* Wait until the Layer has answered `calls` listings in total. */
static void test_layer_wait_list_calls(TestLayer *layer, int calls)
{
    (void)pthread_mutex_lock(&layer->mutex);
    while (layer->list_calls < calls) {
        (void)pthread_cond_wait(&layer->listed, &layer->mutex);
    }
    (void)pthread_mutex_unlock(&layer->mutex);
}

static void test_layer_set_listed(TestLayer *layer, const char *id, int listed)
{
    size_t index;

    (void)pthread_mutex_lock(&layer->mutex);
    for (index = 0; index < layer->count; ++index) {
        if (strcmp(layer->conns[index].id, id) == 0) {
            layer->conns[index].listed = listed;
        }
    }
    (void)pthread_mutex_unlock(&layer->mutex);
}

/* A pure passthrough wrapper: its state starts with the inner handle. */
typedef struct TestWrapper {
    OvStoragePlugin_LayerHandle inner;
    OvStoragePlugin_LayerVTableV1 vtable;
} TestWrapper;

static void wrapper_drop(void *state)
{
    TestWrapper *wrapper = (TestWrapper *)state;

    if (wrapper->inner.vtable != NULL) {
        wrapper->inner.vtable->drop(wrapper->inner.state);
    }
}

/* ------------------------------------------------------------------------- */
/* Completions. */

typedef struct TokenAnswer {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    OvStorage_Status status;
    char code_name[64];
    char token[128];
    char realm[256];
    char target[64];
    char id[64];
    uint64_t generation;
    uint64_t expires;
} TokenAnswer;

static void answer_init(TokenAnswer *a)
{
    memset(a, 0, sizeof(*a));
    (void)pthread_mutex_init(&a->mutex, NULL);
    (void)pthread_cond_init(&a->changed, NULL);
}

static void answer_reset(TokenAnswer *a)
{
    (void)pthread_mutex_lock(&a->mutex);
    a->done = 0;
    a->status = OvStorage_Status_Internal;
    a->code_name[0] = a->token[0] = a->realm[0] = '\0';
    a->target[0] = a->id[0] = '\0';
    a->generation = a->expires = 0;
    (void)pthread_mutex_unlock(&a->mutex);
}

static void on_token(OvStorage_Status status,
                     const OvStorage_AccessToken *token,
                     const OvStorage_Error *error,
                     void *user_data)
{
    TokenAnswer *a = (TokenAnswer *)user_data;
    const char *name;

    (void)pthread_mutex_lock(&a->mutex);
    a->status = status;
    if (error != NULL) {
        name = ovstorage_error_code_name(error);
        (void)snprintf(a->code_name, sizeof(a->code_name), "%s",
                       name == NULL ? "" : name);
    }
    if (token != NULL) {
        (void)snprintf(a->token, sizeof(a->token), "%s", token->access_token);
        (void)snprintf(a->realm, sizeof(a->realm), "%s",
                       token->realm == NULL ? "" : token->realm);
        (void)snprintf(a->target, sizeof(a->target), "%s",
                       token->owning_target);
        (void)snprintf(a->id, sizeof(a->id), "%s", token->connection_id);
        a->generation = token->generation;
        a->expires = token->expires_at_unix_nanos;
    }
    a->done = 1;
    (void)pthread_cond_signal(&a->changed);
    (void)pthread_mutex_unlock(&a->mutex);
}

static void answer_wait(TokenAnswer *a)
{
    (void)pthread_mutex_lock(&a->mutex);
    while (!a->done) {
        (void)pthread_cond_wait(&a->changed, &a->mutex);
    }
    (void)pthread_mutex_unlock(&a->mutex);
}

static void token_for_target(OvStorage_CredentialAuthority *authority,
                             OvStorage_LayerHandle *handle,
                             const char *target,
                             const char *id,
                             const char *realm,
                             TokenAnswer *a)
{
    OvStorage_TokenSelector selector;

    selector.struct_size = sizeof(selector);
    selector.owning_target = target;
    selector.connection_id = id;
    selector.realm = realm;
    answer_reset(a);
    ovstorage_token_for(authority, handle, &selector, NULL, on_token, a);
    answer_wait(a);
}

typedef struct WatchEvent {
    char target[64];
    char id[64];
    char realm[256];
    uint64_t generation;
    uint64_t expires;
    OvStorage_TokenChangeReason reason;
} WatchEvent;

typedef struct Watch {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    WatchEvent events[32];
    size_t count;
    int done;
    OvStorage_Status final_status;
    /* Reads the token back from inside the callback. */
    OvStorage_CredentialAuthority *authority;
    OvStorage_LayerHandle *handle;
    TokenAnswer *reentrant;
    /* While set, deliveries wait, so reports queue behind the first one.
     * The gate has its own condition: the watcher's drain is its only waiter,
     * so a signal reaches it (the Windows shim has no broadcast). */
    int gated;
    pthread_cond_t gate;
} Watch;

static void watch_init(Watch *w)
{
    memset(w, 0, sizeof(*w));
    (void)pthread_mutex_init(&w->mutex, NULL);
    (void)pthread_cond_init(&w->changed, NULL);
    (void)pthread_cond_init(&w->gate, NULL);
}

static void on_watch(OvStorage_AuthEvent *event,
                     const OvStorage_Error *error,
                     bool done,
                     void *user_data)
{
    Watch *w = (Watch *)user_data;
    OvStorage_TokenSelector selector;
    TokenAnswer *reentrant = NULL;

    (void)pthread_mutex_lock(&w->mutex);
    while (w->gated && event != NULL) {
        (void)pthread_cond_wait(&w->gate, &w->mutex);
    }
    if (event != NULL && event->kind == OvStorage_AuthEventKind_TokenChanged &&
        event->as.token_changed.reason == OvStorage_TokenChangeReason_Rotated) {
        reentrant = w->reentrant;
        w->reentrant = NULL;
    }
    (void)pthread_mutex_unlock(&w->mutex);
    if (reentrant != NULL) {
        /* A watcher may read the token back from its own callback. */
        selector.struct_size = sizeof(selector);
        selector.owning_target = event->as.token_changed.owning_target;
        selector.connection_id = event->as.token_changed.connection_id;
        selector.realm = NULL;
        ovstorage_token_for(w->authority, w->handle, &selector, NULL, on_token,
                            reentrant);
    }
    (void)pthread_mutex_lock(&w->mutex);
    if (event != NULL && event->kind == OvStorage_AuthEventKind_TokenChanged &&
        w->count < 32) {
        WatchEvent *e = &w->events[w->count++];
        (void)snprintf(e->target, sizeof(e->target), "%s",
                       event->as.token_changed.owning_target);
        (void)snprintf(e->id, sizeof(e->id), "%s",
                       event->as.token_changed.connection_id);
        (void)snprintf(e->realm, sizeof(e->realm), "%s",
                       event->as.token_changed.realm == NULL
                           ? ""
                           : event->as.token_changed.realm);
        e->generation = event->as.token_changed.generation;
        e->expires = event->as.token_changed.expires_at_unix_nanos;
        e->reason = event->as.token_changed.reason;
    }
    if (done) {
        w->done = 1;
        w->final_status = error != NULL ? error->code : OvStorage_Status_Ok;
    }
    (void)pthread_cond_signal(&w->changed);
    (void)pthread_mutex_unlock(&w->mutex);
    ovstorage_auth_event_destroy(event);
}

static void watch_wait_count(Watch *w, size_t count)
{
    (void)pthread_mutex_lock(&w->mutex);
    while (w->count < count && !w->done) {
        (void)pthread_cond_wait(&w->changed, &w->mutex);
    }
    (void)pthread_mutex_unlock(&w->mutex);
}

static void watch_wait_done(Watch *w)
{
    (void)pthread_mutex_lock(&w->mutex);
    while (!w->done) {
        (void)pthread_cond_wait(&w->changed, &w->mutex);
    }
    (void)pthread_mutex_unlock(&w->mutex);
}

static void watch_set_gate(Watch *w, int gated)
{
    (void)pthread_mutex_lock(&w->mutex);
    w->gated = gated;
    (void)pthread_cond_signal(&w->gate);
    (void)pthread_mutex_unlock(&w->mutex);
}

/* Report a change as a plugin does: under the reporting connection
 * instance's own realm (NULL: it names none). */
static void report(const char *target, const char *id, const char *realm,
                   uint64_t generation, uint64_t expires,
                   OvStoragePlugin_TokenChangeReasonV1 reason)
{
    const OvStoragePlugin_HostCallbacks *host = ovc_host_callbacks_get();
    OvStoragePlugin_ConnectionKey key;
    OvStoragePlugin_Str realm_view;

    key.target.ptr = (char *)target;
    key.target.len = strlen(target);
    key.id.ptr = (char *)id;
    key.id.len = strlen(id);
    realm_view.ptr = (char *)realm;
    realm_view.len = realm != NULL ? strlen(realm) : 0;
    host->token_rotated(host->host_state, &key,
                        realm != NULL ? &realm_view : NULL, generation,
                        expires, (uint32_t)reason);
}

static OvStorage_Status import_layer(OvStoragePlugin_LayerHandle raw,
                                     OvStorage_LayerHandle **out)
{
    OvStorage_Error error = {0};
    OvStorage_Status status = ovstorage_import_handle(raw, out, &error);

    ovstorage_error_clear(&error);
    return status;
}

/* ------------------------------------------------------------------------- */
/* Contracts. */

int ovstorage_c_source_credential_authority_contract(const char *auth_dir)
{
    OvStorage_InitAuthSubstrateOptions options;
    OvStorage_CredentialAuthority *authority = NULL;
    OvStorage_CredentialAuthority *again = (OvStorage_CredentialAuthority *)1;
    OvStorage_CredentialAuthority *forged;
    OvStorage_Error error = {0};
    TestLayer layer;
    TestLayer wrapped_layer;
    TestLayer repro_layer;
    TestWrapper *wrapper = NULL;
    OvStorage_LayerHandle *handle = NULL;
    OvStorage_LayerHandle *repro_handle = NULL;
    OvStorage_LayerHandle *wrapped = NULL;
    OvStorage_LayerHandle *refused = NULL;
    OvStoragePlugin_LayerHandle raw;
    OvStoragePlugin_LayerVTableV1 null_slot;
    const OvStoragePlugin_HostCallbacks *host;
    TokenAnswer answer;
    TokenAnswer reentrant;
    Watch all;
    Watch by_realm;
    Watch ended_by_destroy;
    Watch old_realm;
    Watch new_realm;
    Watch repro_all;
    Watch repro_old;
    Watch repro_new;
    OvStorage_TokenSelector selector;
    OvStorage_CancelToken *cancel = NULL;
    int watching = 0;
    int lists;
    int result = 0;

    answer_init(&answer);
    answer_init(&reentrant);
    watch_init(&all);
    watch_init(&by_realm);
    watch_init(&ended_by_destroy);
    watch_init(&old_realm);
    watch_init(&new_realm);
    watch_init(&repro_all);
    watch_init(&repro_old);
    watch_init(&repro_new);
    test_layer_init(&layer, "svc");
    test_layer_init(&wrapped_layer, "inner");
    test_layer_init(&repro_layer, "repro");

    /* Issuance: exactly one authority, on the call that creates the
     * substrate; every later call answers AlreadyInitialized. */
    memset(&options, 0, sizeof(options));
    options.auth_dir = auth_dir;
    REQUIRE(ovstorage_init_auth_substrate_with_authority(&options, NULL,
                                                         &error) ==
                OvStorage_Status_InvalidArgument,
            1, "a NULL out_authority is refused before anything is pinned");
    REQUIRE(ovstorage_init_auth_substrate_with_authority(&options, &authority,
                                                         &error) ==
                    OvStorage_Status_Ok &&
                authority != NULL,
            2, "the first call creates the substrate and mints the authority");
    REQUIRE(ovstorage_init_auth_substrate_with_authority(&options, &again,
                                                         &error) ==
                    OvStorage_Status_AlreadyInitialized &&
                again == NULL &&
                strcmp(ovstorage_error_code_name(&error),
                       "AlreadyInitialized") == 0 &&
                !ovstorage_status_is_retryable(
                    OvStorage_Status_AlreadyInitialized),
            3, "a second call answers AlreadyInitialized without a handle");
    REQUIRE(ovstorage_init_auth_substrate(&options, &error) ==
                OvStorage_Status_Ok,
            4, "the idempotent init path still succeeds");
    again = (OvStorage_CredentialAuthority *)1;
    REQUIRE(ovstorage_init_auth_substrate_with_authority(NULL, &again,
                                                         &error) ==
                    OvStorage_Status_AlreadyInitialized &&
                again == NULL,
            5, "no later call mints a second authority");
    host = ovc_host_callbacks_get();
    REQUIRE(host != NULL &&
                host->struct_size >=
                    offsetof(OvStoragePlugin_HostCallbacks, token_rotated) +
                        sizeof(host->token_rotated) &&
                host->token_rotated != NULL,
            6, "the host table advertises token_rotated");

    /* A native Layer imported through the root proxy. */
    test_layer_add(&layer, "token", "discovery:https://Svc.Example.com",
                   CONN_TOKEN, "secret-token-1", 7);
    test_layer_add(&layer, "parked", "nucleus:Srv.example.com/", CONN_PARKED,
                   NULL, 0);
    test_layer_add(&layer, "static", NULL, CONN_STATIC, NULL, 0);
    test_layer_add(&layer, "oidc-a", "oidc:https://login.example.com/realm",
                   CONN_TOKEN, "a", 1);
    test_layer_add(&layer, "oidc-b", "OIDC:https://LOGIN.example.com:443/realm/",
                   CONN_TOKEN, "b", 1);
    raw.state = &layer;
    raw.vtable = &layer.vtable;
    REQUIRE(import_layer(raw, &handle) == OvStorage_Status_Ok && handle != NULL,
            10, "import the native Layer");

    forged = (OvStorage_CredentialAuthority *)&layer;
    token_for_target(forged, handle, "svc", "token", NULL, &answer);
    REQUIRE(answer.status == OvStorage_Status_InvalidArgument, 11,
            "a foreign authority pointer is refused");
    token_for_target(authority, handle, "svc", NULL, NULL, &answer);
    REQUIRE(answer.status == OvStorage_Status_InvalidArgument, 12,
            "a half connection key is refused");
    token_for_target(authority, handle, NULL, NULL, "s3:bucket", &answer);
    REQUIRE(answer.status == OvStorage_Status_InvalidArgument, 13,
            "a malformed realm is refused");

    token_for_target(authority, handle, "svc", "token", NULL, &answer);
    REQUIRE(answer.status == OvStorage_Status_Ok &&
                strcmp(answer.token, "secret-token-1") == 0 &&
                strcmp(answer.realm, "discovery:https://svc.example.com/") == 0 &&
                strcmp(answer.target, "svc") == 0 &&
                strcmp(answer.id, "token") == 0 && answer.generation == 7 &&
                answer.expires == UINT64_C(1700000000000000000),
            14, "token_for by connection answers the token and its realm");
    token_for_target(authority, handle, NULL, NULL,
                     "discovery:HTTPS://svc.example.com:443", &answer);
    REQUIRE(answer.status == OvStorage_Status_Ok &&
                strcmp(answer.token, "secret-token-1") == 0 &&
                strcmp(answer.id, "token") == 0,
            15, "token_for by realm normalizes and selects the connection");
    token_for_target(authority, handle, "svc", "parked", NULL, &answer);
    REQUIRE(answer.status == OvStorage_Status_PermissionDenied &&
                strcmp(answer.code_name, "AuthRequired") == 0,
            16, "a parked connection answers AuthRequired");
    token_for_target(authority, handle, NULL, NULL, "nucleus:srv.example.com",
                     &answer);
    REQUIRE(answer.status == OvStorage_Status_PermissionDenied &&
                strcmp(answer.code_name, "AuthRequired") == 0,
            17, "a parked connection answers AuthRequired by realm");
    token_for_target(authority, handle, "svc", "static", NULL, &answer);
    REQUIRE(answer.status == OvStorage_Status_Unsupported, 18,
            "a static-key connection answers Unsupported");
    token_for_target(authority, handle, "svc", "missing", NULL, &answer);
    REQUIRE(answer.status == OvStorage_Status_NotFound, 19,
            "an unknown connection answers NotFound");
    token_for_target(authority, handle, "elsewhere", "token", NULL, &answer);
    REQUIRE(answer.status == OvStorage_Status_NotFound, 20,
            "an unknown target answers NotFound");
    token_for_target(authority, handle, NULL, NULL,
                     "discovery:https://other.example.com/", &answer);
    REQUIRE(answer.status == OvStorage_Status_NotFound, 21,
            "a realm no connection serves answers NotFound");
    token_for_target(authority, handle, NULL, NULL,
                     "oidc:https://login.example.com/realm", &answer);
    REQUIRE(answer.status == OvStorage_Status_Conflict &&
                strcmp(answer.code_name, "AmbiguousRealm") == 0,
            22, "a realm several connections serve answers AmbiguousRealm");
    token_for_target(authority, handle, "svc", "token",
                     "nucleus:srv.example.com", &answer);
    REQUIRE(answer.status == OvStorage_Status_NotFound, 23,
            "a realm beside a connection must be that connection's realm");

    /* The passthrough wrapper table forwards the slot to its inner Layer. */
    test_layer_add(&wrapped_layer, "token", "oidc:https://inner.example.com",
                   CONN_TOKEN, "inner-token", 3);
    wrapper = (TestWrapper *)calloc(1, sizeof(*wrapper));
    REQUIRE(wrapper != NULL, 30, "allocate wrapper");
    wrapper->inner.state = &wrapped_layer;
    wrapper->inner.vtable = &wrapped_layer.vtable;
    wrapper->vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
    wrapper->vtable.drop = wrapper_drop;
    REQUIRE(wrapper->vtable.current_access_token ==
                ovstorage_passthrough_current_access_token,
            31, "the passthrough table installs the forwarding slot");
    raw.state = wrapper;
    raw.vtable = &wrapper->vtable;
    REQUIRE(import_layer(raw, &wrapped) == OvStorage_Status_Ok, 32,
            "import the wrapped Layer");
    token_for_target(authority, wrapped, "inner", "token", NULL, &answer);
    REQUIRE(answer.status == OvStorage_Status_Ok &&
                strcmp(answer.token, "inner-token") == 0 &&
                answer.generation == 3 &&
                strcmp(answer.realm, "oidc:https://inner.example.com/") == 0,
            33, "the slot crosses the wrapper and the root proxy");

    /* A vtable without the slot is refused at import. */
    null_slot = OVSTORAGE_UNSUPPORTED_VTABLE;
    null_slot.current_access_token = NULL;
    raw.state = &layer;
    raw.vtable = &null_slot;
    REQUIRE(import_layer(raw, &refused) == OvStorage_Status_IncompatibleType &&
                refused == NULL,
            34, "a NULL current_access_token slot is refused at import");

    /* Token watches. */
    cancel = ovstorage_cancel_token_create();
    REQUIRE(cancel != NULL, 50, "create cancel token");
    all.authority = authority;
    all.handle = handle;
    all.reentrant = &reentrant;
    ovstorage_watch_tokens(authority, handle, NULL, cancel, on_watch, &all);
    selector.struct_size = sizeof(selector);
    selector.owning_target = NULL;
    selector.connection_id = NULL;
    selector.realm = "discovery:https://svc.example.com";
    ovstorage_watch_tokens(authority, handle, &selector, NULL, on_watch,
                           &by_realm);
    ovstorage_watch_tokens(authority, wrapped, NULL, NULL, on_watch,
                           &ended_by_destroy);
    selector.realm = "nucleus:OLD.example";
    ovstorage_watch_tokens(authority, handle, &selector, NULL, on_watch,
                           &old_realm);
    selector.realm = "nucleus:new.example";
    ovstorage_watch_tokens(authority, handle, &selector, NULL, on_watch,
                           &new_realm);
    watching = 1;

    /* A report for another stack's key, then this stack's rotations. */
    report("other-stack", "token", NULL, 5, 0,
           OvStoragePlugin_TokenChangeReasonV1_Rotated);
    report("svc", "token", "discovery:https://Svc.Example.com", 1, UINT64_C(42),
           OvStoragePlugin_TokenChangeReasonV1_Rotated);
    report("svc", "token", "discovery:https://Svc.Example.com", 2, UINT64_C(43),
           OvStoragePlugin_TokenChangeReasonV1_Rotated);
    report("svc", "oidc-a", "oidc:https://login.example.com/realm", 2,
           0, OvStoragePlugin_TokenChangeReasonV1_Rotated);
    watch_wait_count(&all, 3);
    watch_wait_count(&by_realm, 2);
    REQUIRE(all.count == 3 && strcmp(all.events[0].id, "token") == 0 &&
                all.events[0].generation == 1 &&
                all.events[0].expires == UINT64_C(42) &&
                all.events[0].reason == OvStorage_TokenChangeReason_Rotated &&
                strcmp(all.events[0].realm,
                       "discovery:https://svc.example.com/") == 0 &&
                all.events[1].generation == 2 &&
                strcmp(all.events[2].id, "oidc-a") == 0,
            51, "a watch delivers this stack's changes in report order");
    REQUIRE(by_realm.count == 2 && strcmp(by_realm.events[1].id, "token") == 0,
            52, "a realm selector keeps only that realm's changes");
    answer_wait(&reentrant);
    REQUIRE(reentrant.status == OvStorage_Status_Ok &&
                strcmp(reentrant.token, "secret-token-1") == 0,
            53, "a watcher reads the token back from its callback");

    /* A connection added after the watch started is found by re-listing;
     * after its removal the revocation keeps the realm. */
    test_layer_add(&layer, "late", "nucleus:late.example.com", CONN_TOKEN,
                   "late-token", 1);
    report("svc", "late", "nucleus:late.example.com", 1, 0,
           OvStoragePlugin_TokenChangeReasonV1_Rotated);
    watch_wait_count(&all, 4);
    test_layer_set_listed(&layer, "late", 0);
    report("svc", "late", "nucleus:late.example.com", 2, 0,
           OvStoragePlugin_TokenChangeReasonV1_Revoked);
    report("svc", "token", "discovery:https://Svc.Example.com", 3, 0,
           OvStoragePlugin_TokenChangeReasonV1_Revoked);
    watch_wait_count(&all, 6);
    REQUIRE(all.count == 6 && strcmp(all.events[3].id, "late") == 0 &&
                strcmp(all.events[3].realm, "nucleus:late.example.com/") == 0 &&
                strcmp(all.events[4].id, "late") == 0 &&
                all.events[4].reason == OvStorage_TokenChangeReason_Revoked &&
                strcmp(all.events[4].realm, "nucleus:late.example.com/") == 0 &&
                all.events[5].generation == 3 &&
                all.events[5].reason == OvStorage_TokenChangeReason_Revoked,
            54, "late additions are delivered and removed rows keep their realm");
    watch_wait_count(&by_realm, 3);
    REQUIRE(by_realm.count == 3 &&
                by_realm.events[2].reason == OvStorage_TokenChangeReason_Revoked,
            55, "the realm watch sees the revocation");

    /* A connection removed and succeeded in another realm. A connection's
     * realm is fixed for its id, so the successor has an id of its own: the
     * revocation carries the removed connection's realm, the successor's
     * rotation carries the new one, and realm-selected watches follow. */
    test_layer_add(&layer, "readd", "nucleus:old.example", CONN_TOKEN,
                   "readd-token", 1);
    report("svc", "readd", "nucleus:old.example", 1, 0,
           OvStoragePlugin_TokenChangeReasonV1_Rotated);
    watch_wait_count(&all, 7);
    watch_wait_count(&old_realm, 1);
    test_layer_set_listed(&layer, "readd", 0);
    report("svc", "readd", "nucleus:old.example", 2, 0,
           OvStoragePlugin_TokenChangeReasonV1_Revoked);
    watch_wait_count(&all, 8);
    watch_wait_count(&old_realm, 2);
    test_layer_add(&layer, "readd-successor", "nucleus:new.example",
                   CONN_TOKEN, "successor-token", 1);
    report("svc", "readd-successor", "nucleus:new.example", 1, 0,
           OvStoragePlugin_TokenChangeReasonV1_Rotated);
    watch_wait_count(&all, 9);
    REQUIRE(all.count == 9 &&
                strcmp(all.events[6].realm, "nucleus:old.example/") == 0 &&
                all.events[6].reason == OvStorage_TokenChangeReason_Rotated &&
                strcmp(all.events[7].realm, "nucleus:old.example/") == 0 &&
                all.events[7].reason == OvStorage_TokenChangeReason_Revoked &&
                strcmp(all.events[8].id, "readd-successor") == 0 &&
                strcmp(all.events[8].realm, "nucleus:new.example/") == 0 &&
                all.events[8].reason == OvStorage_TokenChangeReason_Rotated &&
                all.events[8].generation == 1,
            60, "a successor carries its new realm, the revocation the old");
    watch_wait_count(&new_realm, 1);
    watch_wait_count(&old_realm, 2);

    /* Removal and succession both complete before any queued report is
     * delivered: the gated watches hold delivery while c2 rotates, c1 is
     * removed and revoked in its old realm, and its successor c3 is added
     * and rotates in the new realm. Each report keeps its own connection's
     * realm. The
     * watches get a Layer of their own, so the only listings it answers
     * before the reports are their three snapshots. */
    test_layer_add(&repro_layer, "c1", "nucleus:c1-old.example", CONN_TOKEN,
                   "c1", 1);
    test_layer_add(&repro_layer, "c2", "nucleus:c2.example", CONN_TOKEN, "c2",
                   1);
    raw.state = &repro_layer;
    raw.vtable = &repro_layer.vtable;
    REQUIRE(import_layer(raw, &repro_handle) == OvStorage_Status_Ok &&
                repro_handle != NULL,
            64, "import the repro Layer");
    repro_all.gated = 1;
    repro_old.gated = 1;
    repro_new.gated = 1;
    lists = test_layer_list_calls(&repro_layer);
    ovstorage_watch_tokens(authority, repro_handle, NULL, NULL, on_watch,
                           &repro_all);
    selector.realm = "nucleus:c1-old.example";
    ovstorage_watch_tokens(authority, repro_handle, &selector, NULL, on_watch,
                           &repro_old);
    selector.realm = "nucleus:c1-new.example";
    ovstorage_watch_tokens(authority, repro_handle, &selector, NULL, on_watch,
                           &repro_new);
    /* The three watches have listed c1 before it is removed: membership is
     * the handle's connections as a watch first lists them. */
    test_layer_wait_list_calls(&repro_layer, lists + 3);
    report("repro", "c2", "nucleus:c2.example", 1, 0,
           OvStoragePlugin_TokenChangeReasonV1_Rotated);
    test_layer_set_listed(&repro_layer, "c1", 0);
    report("repro", "c1", "nucleus:c1-old.example", 2, 0,
           OvStoragePlugin_TokenChangeReasonV1_Revoked);
    test_layer_add(&repro_layer, "c3", "nucleus:c1-new.example", CONN_TOKEN,
                   "c3", 1);
    report("repro", "c3", "nucleus:c1-new.example", 1, 0,
           OvStoragePlugin_TokenChangeReasonV1_Rotated);
    watch_set_gate(&repro_all, 0);
    watch_set_gate(&repro_old, 0);
    watch_set_gate(&repro_new, 0);
    watch_wait_count(&repro_all, 3);
    REQUIRE(repro_all.count == 3 && strcmp(repro_all.events[0].id, "c2") == 0 &&
                repro_all.events[0].generation == 1 &&
                strcmp(repro_all.events[0].realm, "nucleus:c2.example/") == 0 &&
                strcmp(repro_all.events[1].id, "c1") == 0 &&
                repro_all.events[1].generation == 2 &&
                repro_all.events[1].reason ==
                    OvStorage_TokenChangeReason_Revoked &&
                strcmp(repro_all.events[1].realm, "nucleus:c1-old.example/") ==
                    0 &&
                strcmp(repro_all.events[2].id, "c3") == 0 &&
                repro_all.events[2].generation == 1 &&
                strcmp(repro_all.events[2].realm, "nucleus:c1-new.example/") ==
                    0,
            62, "queued reports keep their own connection's realm");
    /* Each realm watch receives its one event before the handle is destroyed:
     * destruction cancels a watch ahead of the events it still queues. */
    watch_wait_count(&repro_old, 1);
    watch_wait_count(&repro_new, 1);

    /* Cancellation and handle destruction end watches with Cancelled. */
    ovstorage_cancel_token_cancel(cancel);
    watch_wait_done(&all);
    REQUIRE(all.final_status == OvStorage_Status_Cancelled, 56,
            "cancellation ends the watch with Cancelled");
    ovstorage_layer_handle_destroy(wrapped);
    wrapped = NULL;
    watch_wait_done(&ended_by_destroy);
    REQUIRE(ended_by_destroy.final_status == OvStorage_Status_Cancelled &&
                ended_by_destroy.count == 0,
            57, "destroying the handle ends its watches with Cancelled");
    ovstorage_layer_handle_destroy(handle);
    handle = NULL;
    ovstorage_layer_handle_destroy(repro_handle);
    repro_handle = NULL;
    watch_wait_done(&by_realm);
    watch_wait_done(&old_realm);
    watch_wait_done(&new_realm);
    watch_wait_done(&repro_all);
    watch_wait_done(&repro_old);
    watch_wait_done(&repro_new);
    REQUIRE(repro_old.count == 1 && repro_old.events[0].generation == 2 &&
                repro_old.events[0].reason ==
                    OvStorage_TokenChangeReason_Revoked &&
                repro_new.count == 1 && repro_new.events[0].generation == 1 &&
                repro_new.events[0].reason ==
                    OvStorage_TokenChangeReason_Rotated &&
                repro_all.count == 3,
            63, "realm watches see only their own connection's reports");
    /* Checked once the watches ended, so a late wrong delivery counts. */
    REQUIRE(old_realm.count == 2 &&
                old_realm.events[0].generation == 1 &&
                old_realm.events[1].reason ==
                    OvStorage_TokenChangeReason_Revoked &&
                new_realm.count == 1 && new_realm.events[0].generation == 1,
            61, "realm watches follow a removed connection to its successor");
    watching = 0;
    REQUIRE(by_realm.final_status == OvStorage_Status_Cancelled, 58,
            "destroying the handle ends the realm watch");

cleanup:
    if (watching) {
        if (cancel != NULL) {
            ovstorage_cancel_token_cancel(cancel);
        }
    }
    ovstorage_layer_handle_destroy(wrapped);
    ovstorage_layer_handle_destroy(handle);
    ovstorage_layer_handle_destroy(repro_handle);
    ovstorage_cancel_token_destroy(cancel);
    free(wrapper);
    ovstorage_error_clear(&error);
    return result;
}

/* The substrate exists before the first explicit call: auto-initialization
 * by ovstorage_load_plugin, or a plain init. No authority is minted. */
int ovstorage_c_source_credential_authority_after_auto_init_contract(
    const char *plugin_path)
{
    OvStorage_Plugin *plugin = NULL;
    OvStorage_CredentialAuthority *authority =
        (OvStorage_CredentialAuthority *)1;
    OvStorage_Error error = {0};
    int result = 0;

    REQUIRE(ovstorage_load_plugin(plugin_path, true, &plugin, &error) ==
                OvStorage_Status_Ok,
            1, "load a plugin, which auto-initializes the substrate");
    REQUIRE(ovstorage_init_auth_substrate_with_authority(NULL, &authority,
                                                         &error) ==
                    OvStorage_Status_AlreadyInitialized &&
                authority == NULL,
            2, "auto-initialization leaves no authority to mint");
    authority = (OvStorage_CredentialAuthority *)1;
    REQUIRE(ovstorage_init_auth_substrate(NULL, &error) == OvStorage_Status_Ok,
            3, "the idempotent init path succeeds");
    REQUIRE(ovstorage_init_auth_substrate_with_authority(NULL, &authority,
                                                         &error) ==
                    OvStorage_Status_AlreadyInitialized &&
                authority == NULL,
            4, "the idempotent path never mints an authority");

cleanup:
    ovstorage_plugin_destroy(plugin);
    ovstorage_error_clear(&error);
    return result;
}

int ovstorage_c_source_realm_normalization_contract(void)
{
    static const char *const valid[][2] = {
        {"discovery:https://Storage.Example.com",
         "discovery:https://storage.example.com/"},
        {"DISCOVERY:https://storage.example.com:443/api?x=1#f",
         "discovery:https://storage.example.com/api/"},
        {"discovery:http://u:p@localhost:8080/root/",
         "discovery:http://localhost:8080/root/"},
        {"oidc:https://login.example.com/realms/ov",
         "oidc:https://login.example.com/realms/ov/"},
        {"nucleus:Server.Example.com", "nucleus:server.example.com/"},
        {"nucleus:server:3009/", "nucleus:server:3009/"},
        {"nucleus:omniverse://Server.example.com/Projects",
         "nucleus:server.example.com/"},
        {"discovery:http://host:80/", "discovery:http://host/"},
        {"oidc:https://issuer.example/a/../tenant",
         "oidc:https://issuer.example/tenant/"},
        {"discovery:https://[0:0:0:0:0:0:0:1]", "discovery:https://[::1]/"},
        {"discovery:https://b\xc3\xbc" "cher.example",
         "discovery:https://xn--bcher-kva.example/"},
        {"nucleus:b\xc3\xbc" "cher.example:3009",
         "nucleus:xn--bcher-kva.example:3009/"},
        {"nucleus:[0:0:0:0:0:0:0:1]", "nucleus:[::1]/"},
        {"discovery:https://B\xc3\x9c" "CHER.example",
         "discovery:https://xn--bcher-kva.example/"},
        {"discovery:https://stra\xc3\x9f" "e.de",
         "discovery:https://xn--strae-oqa.de/"},
        {"discovery:https://0x7f.1/", "discovery:https://127.0.0.1/"},
        {"discovery:https://[2001:db8:0:0:1:0:0:1]",
         "discovery:https://[2001:db8::1:0:0:1]/"},
        {"discovery:https://[::ffff:192.168.1.1]",
         "discovery:https://[::ffff:c0a8:101]/"},
        {"discovery:https://h/./a/%2e%2E/b c", "discovery:https://h/b%20c/"},
        /* Canonical ASCII Punycode outside the Latin-1 mapping table. */
        {"discovery:https://xn--fsqu00a.example",
         "discovery:https://xn--fsqu00a.example/"},
        {"discovery:https://XN--FSQU00A.example",
         "discovery:https://xn--fsqu00a.example/"},
        {"oidc:https://login.xn--p1ai/", "oidc:https://login.xn--p1ai/"},
    };
    static const char *const invalid[] = {
        "",
        "discovery",
        "discovery:",
        "s3:bucket",
        "discovery:ftp://host/",
        "discovery:not a url",
        "nucleus:",
        "nucleus:host/path",
        "nucleus:user@host",
        "discovery:https://host:99999/",
        "discovery:https://xn--a.example/",
        "discovery:https://h%20x/",
        "discovery:https://[::1/",
        "discovery:https://256.1.1.1/",
        "nucleus:host:",
        "nucleus:host:70000",
        /* Needs a UTS-46 mapping this host does not implement. */
        "discovery:https://\xe2\x84\xab.example/",
        /* Unicode input outside the mapping table, though its Punycode
         * spelling is accepted above. */
        "discovery:https://\xe4\xbe\x8b\xe5\xad\x90.example",
        /* A forbidden code point inside a non-ASCII label. */
        "discovery:https://b\xc3\xbc%20cher.example/",
    };
    size_t index;
    char *normalized;
    char *again;
    int result = 0;

    for (index = 0; index < sizeof(valid) / sizeof(valid[0]); ++index) {
        normalized = ovc_realm_normalize(valid[index][0]);
        again = normalized != NULL ? ovc_realm_normalize(normalized) : NULL;
        if (normalized == NULL || strcmp(normalized, valid[index][1]) != 0 ||
            again == NULL || strcmp(again, valid[index][1]) != 0) {
            fprintf(stderr, "realm %s normalized to %s\n", valid[index][0],
                    normalized == NULL ? "(invalid)" : normalized);
            result = 1;
        }
        free(normalized);
        free(again);
    }
    for (index = 0; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
        normalized = ovc_realm_normalize(invalid[index]);
        if (normalized != NULL) {
            fprintf(stderr, "realm %s must be refused, got %s\n",
                    invalid[index], normalized);
            free(normalized);
            result = 2;
        }
    }
    return result;
}

/* ------------------------------------------------------------------------- */
/* Services stamped with the publishing connection's realm. */

typedef struct RootAnswer {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    OvStorage_Status status;
    OvStorage_RootInfo *root;
    OvStorage_RootInfoList *list;
} RootAnswer;

static void on_root(OvStorage_Status status, OvStorage_RootInfo *root,
                    const OvStorage_Error *error, void *user_data)
{
    RootAnswer *a = (RootAnswer *)user_data;

    (void)error;
    (void)pthread_mutex_lock(&a->mutex);
    a->status = status;
    a->root = root;
    a->done = 1;
    (void)pthread_cond_signal(&a->changed);
    (void)pthread_mutex_unlock(&a->mutex);
}

static void on_root_list(OvStorage_Status status, OvStorage_RootInfoList *list,
                         const OvStorage_Error *error, void *user_data)
{
    RootAnswer *a = (RootAnswer *)user_data;

    (void)error;
    (void)pthread_mutex_lock(&a->mutex);
    a->status = status;
    a->list = list;
    a->done = 1;
    (void)pthread_cond_signal(&a->changed);
    (void)pthread_mutex_unlock(&a->mutex);
}

static void root_wait(RootAnswer *a)
{
    (void)pthread_mutex_lock(&a->mutex);
    while (!a->done) {
        (void)pthread_cond_wait(&a->changed, &a->mutex);
    }
    a->done = 0;
    (void)pthread_mutex_unlock(&a->mutex);
}

/* The two services the stamp keeps, both on the publishing connection. */
static int stamped_services_ok(const OvStorage_RootInfo *root)
{
    size_t index;

    if (root->services_len != 2 ||
        strcmp(root->services[0].kind, "unrequested") != 0 ||
        strcmp(root->services[1].kind, "requests-own-realm") != 0) {
        return 0;
    }
    for (index = 0; index < 2; ++index) {
        const OvStorage_ServiceEntry *entry = &root->services[index];

        if (strcmp(entry->auth_realm, "discovery:https://svc.example.com/") != 0 ||
            entry->auth_owning_target == NULL ||
            strcmp(entry->auth_owning_target, "svc") != 0 ||
            entry->auth_connection_id == NULL ||
            strcmp(entry->auth_connection_id, "token") != 0) {
            return 0;
        }
    }
    return 1;
}

int ovstorage_c_source_root_services_realm_contract(void)
{
    TestLayer layer;
    OvStoragePlugin_LayerHandle raw;
    OvStorage_LayerHandle *handle = NULL;
    RootAnswer answer;
    int lists;
    int result = 0;

    memset(&answer, 0, sizeof(answer));
    (void)pthread_mutex_init(&answer.mutex, NULL);
    (void)pthread_cond_init(&answer.changed, NULL);
    test_layer_init(&layer, "svc");
    test_layer_add(&layer, "token", "discovery:https://Svc.Example.com",
                   CONN_TOKEN, "t", 1);
    test_layer_add(&layer, "static", NULL, CONN_STATIC, NULL, 0);
    raw.state = &layer;
    raw.vtable = &layer.vtable;
    REQUIRE(import_layer(raw, &handle) == OvStorage_Status_Ok, 101,
            "import the native Layer");

    ovstorage_root_info_for(handle, "svc://live/obj", NULL, on_root, &answer);
    root_wait(&answer);
    REQUIRE(answer.status == OvStorage_Status_Ok && answer.root != NULL &&
                stamped_services_ok(answer.root),
            102,
            "root_info_for stamps the connection's realm and drops a "
            "differing requested realm");
    ovstorage_root_info_destroy(answer.root);
    answer.root = NULL;
    REQUIRE(layer.list_calls == 1, 103,
            "a root with services lists the connections once");

    ovstorage_root_info_for(handle, "svc://plain/", NULL, on_root, &answer);
    root_wait(&answer);
    REQUIRE(answer.status == OvStorage_Status_Ok && answer.root != NULL &&
                answer.root->services_len == 0 && layer.list_calls == 1,
            104, "a root without services converts without a listing");
    ovstorage_root_info_destroy(answer.root);
    answer.root = NULL;

    ovstorage_list_address_roots(handle, NULL, on_root_list, &answer);
    root_wait(&answer);
    REQUIRE(answer.status == OvStorage_Status_Ok && answer.list != NULL &&
                answer.list->len == 2 &&
                answer.list->items[0].services_len == 0 &&
                stamped_services_ok(&answer.list->items[1]),
            105, "list_address_roots stamps each root from its connection");
    lists = layer.list_calls;
    REQUIRE(lists == 2, 106, "one listing serves the whole snapshot");

    /* A connection that names no realm stamps "none" and no auth connection;
     * every requested realm then differs and is dropped. */
    test_layer_set_listed(&layer, "token", 0);
    ovstorage_root_info_destroy(answer.root);
    ovstorage_root_info_list_destroy(answer.list);
    answer.list = NULL;
    ovstorage_root_info_for(handle, "svc://live/obj", NULL, on_root, &answer);
    root_wait(&answer);
    REQUIRE(answer.status == OvStorage_Status_Ok && answer.root != NULL &&
                answer.root->services_len == 1 &&
                strcmp(answer.root->services[0].auth_realm, "none") == 0 &&
                answer.root->services[0].auth_owning_target == NULL &&
                answer.root->services[0].auth_connection_id == NULL,
            107, "an unlisted publishing connection stamps none");

cleanup:
    ovstorage_root_info_destroy(answer.root);
    ovstorage_root_info_list_destroy(answer.list);
    ovstorage_layer_handle_destroy(handle);
    return result;
}
