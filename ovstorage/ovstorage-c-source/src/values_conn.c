/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Connection, authentication, secret, and root-info value handles.
 */

#include "internal.h"

#include <stdlib.h>
#include <string.h>

static char *ovc_conn_string_duplicate(const char *value)
{
    size_t length;
    char *copy;

    length = strlen(value);
    if (length == SIZE_MAX) {
        return NULL;
    }
    copy = (char *)malloc(length + 1);
    if (copy != NULL) {
        memcpy(copy, value, length + 1);
    }
    return copy;
}

static bool ovc_conn_string_is_utf8(const char *value)
{
    return value != NULL && ovc_utf8_is_valid(value, strlen(value));
}

static bool ovc_config_entries_reserve(ovstorage_connection_request_t *request)
{
    size_t capacity;
    ovc_config_entry *entries;

    if (request->config_len < request->config_capacity) {
        return true;
    }
    capacity = request->config_capacity == 0
                   ? 4
                   : request->config_capacity * 2;
    if (capacity < request->config_capacity ||
        capacity > SIZE_MAX / sizeof(*entries)) {
        return false;
    }
    entries = (ovc_config_entry *)realloc(request->config,
                                          capacity * sizeof(*entries));
    if (entries == NULL) {
        return false;
    }
    request->config = entries;
    request->config_capacity = capacity;
    return true;
}

static bool ovc_secret_entries_reserve(ovstorage_secret_bundle_t *bundle)
{
    size_t capacity;
    ovc_secret_entry *entries;

    if (bundle->len < bundle->capacity) {
        return true;
    }
    capacity = bundle->capacity == 0 ? 4 : bundle->capacity * 2;
    if (capacity < bundle->capacity ||
        capacity > SIZE_MAX / sizeof(*entries)) {
        return false;
    }
    entries = (ovc_secret_entry *)realloc(bundle->entries,
                                          capacity * sizeof(*entries));
    if (entries == NULL) {
        return false;
    }
    bundle->entries = entries;
    bundle->capacity = capacity;
    return true;
}

static size_t ovc_config_entry_find(const ovstorage_connection_request_t *request,
                                    const char *key)
{
    size_t index;

    for (index = 0; index < request->config_len; ++index) {
        if (strcmp(request->config[index].key, key) == 0) {
            return index;
        }
    }
    return SIZE_MAX;
}

static size_t ovc_secret_entry_find(const ovstorage_secret_bundle_t *bundle,
                                    const char *key)
{
    size_t index;

    for (index = 0; index < bundle->len; ++index) {
        if (strcmp(bundle->entries[index].key, key) == 0) {
            return index;
        }
    }
    return SIZE_MAX;
}

static bool ovc_secret_bytes_copy(ovc_secret_bytes *out,
                                  const uint8_t *data,
                                  size_t len)
{
    out->data = NULL;
    out->len = 0;
    if (data == NULL || len == 0) {
        return true;
    }
    out->data = (uint8_t *)malloc(len);
    if (out->data == NULL) {
        return false;
    }
    memcpy(out->data, data, len);
    out->len = len;
    return true;
}

static void ovc_secret_bytes_clear(ovc_secret_bytes *bytes)
{
    if (bytes->data != NULL) {
        ovc_secure_zero(bytes->data, bytes->len);
        free(bytes->data);
    }
    bytes->data = NULL;
    bytes->len = 0;
}

static void ovc_secret_bundle_clear(ovstorage_secret_bundle_t *bundle)
{
    size_t index;

    if (bundle == NULL) {
        return;
    }
    for (index = 0; index < bundle->len; ++index) {
        free(bundle->entries[index].key);
        ovstorage_destroy_secret_value(bundle->entries[index].value);
    }
    free(bundle->entries);
    bundle->entries = NULL;
    bundle->len = 0;
    bundle->capacity = 0;
    bundle->consumed = true;
}

static void ovc_metadata_entries_destroy(const ovc_metadata_entry *entries,
                                         size_t len)
{
    size_t index;

    if (entries == NULL) {
        return;
    }
    for (index = 0; index < len; ++index) {
        free((void *)entries[index].key);
        free((void *)entries[index].value);
    }
    free((void *)entries);
}

void ovc_service_entries_destroy(const ovstorage_service_entry_t *entries,
                                 size_t len)
{
    size_t index;

    if (entries == NULL) {
        return;
    }
    for (index = 0; index < len; ++index) {
        free((void *)entries[index].kind);
        free((void *)entries[index].endpoint);
        free((void *)entries[index].transport);
        free((void *)entries[index].auth_realm);
        free((void *)entries[index].auth_owning_target);
        free((void *)entries[index].auth_connection_id);
        free((void *)entries[index].provider);
        ovc_metadata_entries_destroy(entries[index].metadata,
                                     entries[index].metadata_len);
    }
    free((void *)entries);
}

static ovstorage_secret_value_t *ovc_secret_value_create_bytes_kind(
    ovc_secret_value_kind kind,
    const uint8_t *data,
    size_t len)
{
    ovstorage_secret_value_t *value;

    value = (ovstorage_secret_value_t *)calloc(1, sizeof(*value));
    if (value == NULL) {
        return NULL;
    }
    value->kind = kind;
    if (!ovc_secret_bytes_copy(&value->payload.bytes, data, len)) {
        free(value);
        return NULL;
    }
    return value;
}

ovstorage_secret_value_t *ovstorage_create_secret_value_from_bytes(
    const uint8_t *data,
    size_t len)
{
    return ovc_secret_value_create_bytes_kind(OVC_SECRET_VALUE_BYTES,
                                              data,
                                              len);
}

ovstorage_secret_value_t *ovstorage_create_secret_value_from_file(
    const uint8_t *data,
    size_t len)
{
    return ovc_secret_value_create_bytes_kind(OVC_SECRET_VALUE_FILE,
                                              data,
                                              len);
}

ovstorage_secret_value_t *ovstorage_create_secret_value_from_oauth_token(
    const uint8_t *token,
    size_t token_len,
    const uint8_t *refresh,
    size_t refresh_len,
    bool has_refresh,
    uint64_t expires_at_unix_nanos,
    bool has_expires_at)
{
    ovstorage_secret_value_t *value;

    value = (ovstorage_secret_value_t *)calloc(1, sizeof(*value));
    if (value == NULL) {
        return NULL;
    }
    value->kind = OVC_SECRET_VALUE_OAUTH_TOKEN;
    value->payload.oauth_token.has_refresh = has_refresh;
    value->payload.oauth_token.has_expires_at = has_expires_at;
    value->payload.oauth_token.expires_at_unix_nanos =
        has_expires_at ? expires_at_unix_nanos : 0;
    if (!ovc_secret_bytes_copy(&value->payload.oauth_token.token,
                               token,
                               token_len) ||
        (has_refresh &&
         !ovc_secret_bytes_copy(&value->payload.oauth_token.refresh,
                                refresh,
                                refresh_len))) {
        ovstorage_destroy_secret_value(value);
        return NULL;
    }
    return value;
}

ovstorage_secret_value_t *ovstorage_create_secret_value_from_mtls_cert_pair(
    const uint8_t *cert_pem,
    size_t cert_len,
    const uint8_t *key_pem,
    size_t key_len)
{
    ovstorage_secret_value_t *value;

    value = (ovstorage_secret_value_t *)calloc(1, sizeof(*value));
    if (value == NULL) {
        return NULL;
    }
    value->kind = OVC_SECRET_VALUE_MTLS_CERT_PAIR;
    if (!ovc_secret_bytes_copy(&value->payload.mtls_cert_pair.cert_pem,
                               cert_pem,
                               cert_len) ||
        !ovc_secret_bytes_copy(&value->payload.mtls_cert_pair.key_pem,
                               key_pem,
                               key_len)) {
        ovstorage_destroy_secret_value(value);
        return NULL;
    }
    return value;
}

ovstorage_secret_value_t *ovstorage_create_secret_value_for_system_identity(void)
{
    ovstorage_secret_value_t *value;

    value = (ovstorage_secret_value_t *)calloc(1, sizeof(*value));
    if (value != NULL) {
        value->kind = OVC_SECRET_VALUE_SYSTEM_IDENTITY;
    }
    return value;
}

void ovstorage_destroy_secret_value(ovstorage_secret_value_t *value)
{
    if (value == NULL) {
        return;
    }
    switch (value->kind) {
    case OVC_SECRET_VALUE_BYTES:
    case OVC_SECRET_VALUE_FILE:
        ovc_secret_bytes_clear(&value->payload.bytes);
        break;
    case OVC_SECRET_VALUE_OAUTH_TOKEN:
        ovc_secret_bytes_clear(&value->payload.oauth_token.token);
        ovc_secret_bytes_clear(&value->payload.oauth_token.refresh);
        break;
    case OVC_SECRET_VALUE_MTLS_CERT_PAIR:
        ovc_secret_bytes_clear(&value->payload.mtls_cert_pair.cert_pem);
        ovc_secret_bytes_clear(&value->payload.mtls_cert_pair.key_pem);
        break;
    case OVC_SECRET_VALUE_SYSTEM_IDENTITY:
        break;
    }
    free(value);
}

ovstorage_connection_request_t *ovstorage_create_connection_request(
    const char *backend_kind)
{
    ovstorage_connection_request_t *request;
    char *kind_copy;

    if (backend_kind == NULL || !ovc_conn_string_is_utf8(backend_kind)) {
        return NULL;
    }
    kind_copy = ovc_conn_string_duplicate(backend_kind);
    if (kind_copy == NULL) {
        return NULL;
    }
    request = (ovstorage_connection_request_t *)calloc(1, sizeof(*request));
    if (request == NULL) {
        free(kind_copy);
        return NULL;
    }
    request->backend_kind = kind_copy;
    return request;
}

void ovstorage_destroy_connection_request(ovstorage_connection_request_t *request)
{
    size_t index;

    if (request == NULL) {
        return;
    }
    for (index = 0; index < request->config_len; ++index) {
        free(request->config[index].key);
        ovstorage_destroy_config_value(request->config[index].value);
    }
    free(request->config);
    ovc_secret_bundle_clear(&request->credentials);
    free(request->backend_kind);
    free(request->display_name);
    free(request);
}

void ovstorage_set_connection_request_display_name(
    ovstorage_connection_request_t *request,
    const char *display_name)
{
    char *copy;

    if (request == NULL || request->consumed) {
        return;
    }
    if (display_name == NULL) {
        free(request->display_name);
        request->display_name = NULL;
        return;
    }
    if (!ovc_conn_string_is_utf8(display_name)) {
        return;
    }
    copy = ovc_conn_string_duplicate(display_name);
    if (copy == NULL) {
        return;
    }
    free(request->display_name);
    request->display_name = copy;
}

void ovstorage_set_connection_request_persist(
    ovstorage_connection_request_t *request,
    bool persist)
{
    if (request != NULL && !request->consumed) {
        request->persist = persist;
    }
}

bool ovstorage_add_config_to_connection_request(
    ovstorage_connection_request_t *request,
    const char *key,
    ovstorage_config_value_t *value)
{
    size_t index;
    char *key_copy;

    if (request == NULL || request->consumed || key == NULL ||
        value == NULL || !ovc_conn_string_is_utf8(key)) {
        return false;
    }
    index = ovc_config_entry_find(request, key);
    if (index != SIZE_MAX) {
        ovstorage_destroy_config_value(request->config[index].value);
        request->config[index].value = value;
        return true;
    }
    key_copy = ovc_conn_string_duplicate(key);
    if (key_copy == NULL) {
        return false;
    }
    if (!ovc_config_entries_reserve(request)) {
        free(key_copy);
        return false;
    }
    request->config[request->config_len].key = key_copy;
    request->config[request->config_len].value = value;
    ++request->config_len;
    return true;
}

bool ovstorage_add_credential_to_connection_request(
    ovstorage_connection_request_t *request,
    const char *key,
    ovstorage_secret_value_t *value)
{
    size_t index;
    char *key_copy;
    ovstorage_secret_bundle_t *credentials;

    if (request == NULL || request->consumed || key == NULL ||
        value == NULL || !ovc_conn_string_is_utf8(key)) {
        return false;
    }
    credentials = &request->credentials;
    index = ovc_secret_entry_find(credentials, key);
    if (index != SIZE_MAX) {
        ovstorage_destroy_secret_value(credentials->entries[index].value);
        credentials->entries[index].value = value;
        return true;
    }
    key_copy = ovc_conn_string_duplicate(key);
    if (key_copy == NULL) {
        return false;
    }
    if (!ovc_secret_entries_reserve(credentials)) {
        free(key_copy);
        return false;
    }
    credentials->entries[credentials->len].key = key_copy;
    credentials->entries[credentials->len].value = value;
    ++credentials->len;
    return true;
}

ovstorage_secret_bundle_t *ovstorage_create_secret_bundle(void)
{
    return (ovstorage_secret_bundle_t *)calloc(1,
                                            sizeof(ovstorage_secret_bundle_t));
}

void ovstorage_destroy_secret_bundle(ovstorage_secret_bundle_t *bundle)
{
    if (bundle == NULL) {
        return;
    }
    ovc_secret_bundle_clear(bundle);
    free(bundle);
}

bool ovstorage_add_secret_to_secret_bundle(ovstorage_secret_bundle_t *bundle,
                                           const char *key,
                                           ovstorage_secret_value_t *value)
{
    size_t index;
    char *key_copy;

    if (bundle == NULL || bundle->consumed || key == NULL || value == NULL ||
        !ovc_conn_string_is_utf8(key)) {
        return false;
    }
    index = ovc_secret_entry_find(bundle, key);
    if (index != SIZE_MAX) {
        ovstorage_destroy_secret_value(bundle->entries[index].value);
        bundle->entries[index].value = value;
        return true;
    }
    key_copy = ovc_conn_string_duplicate(key);
    if (key_copy == NULL) {
        return false;
    }
    if (!ovc_secret_entries_reserve(bundle)) {
        free(key_copy);
        return false;
    }
    bundle->entries[bundle->len].key = key_copy;
    bundle->entries[bundle->len].value = value;
    ++bundle->len;
    return true;
}

bool ovc_connection_request_mark_consumed(ovstorage_connection_request_t *request)
{
    if (request == NULL || request->consumed) {
        return false;
    }
    request->consumed = true;
    return true;
}

bool ovc_secret_bundle_mark_consumed(ovstorage_secret_bundle_t *bundle)
{
    if (bundle == NULL || bundle->consumed) {
        return false;
    }
    bundle->consumed = true;
    return true;
}

void ovc_connection_clear(ovstorage_connection_t *connection)
{
    size_t index;

    if (connection == NULL) {
        return;
    }
    free((void *)connection->id);
    free((void *)connection->backend_kind);
    free((void *)connection->display_name);
    if (connection->addresses != NULL) {
        for (index = 0; index < connection->addresses_len; ++index) {
            free((void *)connection->addresses[index]);
        }
    }
    free((void *)connection->addresses);
    ovc_metadata_entries_destroy(connection->user_metadata,
                                 connection->user_metadata_len);
    free((void *)connection->source_broker_principal);
    free((void *)connection->auth_failed_message);
    free((void *)connection->awaiting_auth_unknown_details);
    free((void *)connection->owning_target);
    free((void *)connection->access_mode);
    free((void *)connection->realm);
    memset(connection, 0, sizeof(*connection));
}

void ovstorage_destroy_connection(ovstorage_connection_t *connection)
{
    if (connection == NULL) {
        return;
    }
    ovc_connection_clear(connection);
    free(connection);
}

void ovstorage_destroy_connection_list(ovstorage_connection_list_t *list)
{
    ovstorage_connection_t *items;
    size_t index;

    if (list == NULL) {
        return;
    }
    items = (ovstorage_connection_t *)(void *)list->items;
    if (items != NULL) {
        for (index = 0; index < list->len; ++index) {
            ovc_connection_clear(&items[index]);
        }
    }
    free(items);
    free(list);
}

void ovstorage_destroy_auth_event(ovstorage_auth_event_t *event)
{
    if (event == NULL) {
        return;
    }
    switch (event->kind) {
    case OVSTORAGE_AUTH_EVENT_KIND_OPEN_BROWSER:
        free((void *)event->as.open_browser.url);
        break;
    case OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE:
        free((void *)event->as.device_code.user_code);
        free((void *)event->as.device_code.verification_url);
        break;
    case OVSTORAGE_AUTH_EVENT_KIND_PROGRESS:
        free((void *)event->as.progress.message);
        break;
    case OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED:
        ovstorage_destroy_connection(
            (ovstorage_connection_t *)(void *)event->as.succeeded.connection);
        ovstorage_destroy_secret_bundle(event->as.succeeded.credentials);
        break;
    case OVSTORAGE_AUTH_EVENT_KIND_FAILED:
        free((void *)event->as.failed.message);
        break;
    case OVSTORAGE_AUTH_EVENT_KIND_TOKEN_CHANGED:
        free((void *)event->as.token_changed.realm);
        free((void *)event->as.token_changed.owning_target);
        free((void *)event->as.token_changed.connection_id);
        break;
    case OVSTORAGE_AUTH_EVENT_KIND_CANCELLED:
    default:
        break;
    }
    free(event);
}

ovstorage_secret_bundle_t *ovstorage_take_succeeded_credentials(
    ovstorage_auth_event_t *event)
{
    ovstorage_secret_bundle_t *taken;

    if (event == NULL || event->kind != OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED) {
        return NULL;
    }
    taken = event->as.succeeded.credentials;
    event->as.succeeded.credentials = NULL;
    return taken;
}

void ovc_root_info_clear(ovstorage_root_info_t *info)
{
    if (info == NULL) {
        return;
    }
    free((void *)info->root);
    free((void *)info->layer_kind);
    free((void *)info->display_name);
    free((void *)info->connection_id);
    free((void *)info->source_connection_id);
    free((void *)info->source_broker_principal);
    free((void *)info->source_alias_to);
    free((void *)info->source_alias_source_broker_principal);
    free((void *)info->alias_state_chain_too_long_reason);
    free((void *)info->owning_target);
    ovc_metadata_entries_destroy(info->user_metadata,
                                 info->user_metadata_len);
    free((void *)info->icon);
    ovc_service_entries_destroy(info->services, info->services_len);
    memset(info, 0, sizeof(*info));
}

void ovstorage_destroy_root_info(ovstorage_root_info_t *info)
{
    if (info == NULL) {
        return;
    }
    ovc_root_info_clear(info);
    free(info);
}

void ovstorage_destroy_root_info_list(ovstorage_root_info_list_t *list)
{
    ovstorage_root_info_t *items;
    size_t index;

    if (list == NULL) {
        return;
    }
    items = (ovstorage_root_info_t *)(void *)list->items;
    if (items != NULL) {
        for (index = 0; index < list->len; ++index) {
            ovc_root_info_clear(&items[index]);
        }
    }
    free(items);
    free(list);
}

#if defined(OVC_VALUES_CONN_TEST_MAIN)

#include <assert.h>
#include <stdio.h>

#if defined(NDEBUG)
#error "OVC_VALUES_CONN_TEST_MAIN requires assertions to be enabled"
#endif

static void ovc_values_conn_test_info_clone(void)
{
    ovstorage_info_t *clone;
    ovstorage_info_t *source;
    ovstorage_metadata_entry_t *metadata;

    source = (ovstorage_info_t *)calloc(1, sizeof(*source));
    metadata =
        (ovstorage_metadata_entry_t *)calloc(1, sizeof(*metadata));
    assert(source != NULL);
    assert(metadata != NULL);
    source->address = ovc_conn_string_duplicate("file:///source");
    source->etag = ovc_conn_string_duplicate("etag-1");
    source->kind = OVSTORAGE_OBJECT_KIND_FILE;
    source->has_size = true;
    source->size = 42;
    metadata[0].key = ovc_conn_string_duplicate("owner");
    metadata[0].value = ovc_conn_string_duplicate("test");
    source->user_metadata = metadata;
    source->user_metadata_len = 1;
    assert(source->address != NULL);
    assert(source->etag != NULL);
    assert(metadata[0].key != NULL);
    assert(metadata[0].value != NULL);

    clone = ovstorage_clone_info(source);
    assert(clone != NULL);
    assert(clone != source);
    assert(clone->address != source->address);
    assert(clone->user_metadata != source->user_metadata);
    assert(clone->user_metadata[0].key != source->user_metadata[0].key);
    ovstorage_destroy_info(source);
    assert(strcmp(clone->address, "file:///source") == 0);
    assert(strcmp(clone->etag, "etag-1") == 0);
    assert(strcmp(clone->user_metadata[0].key, "owner") == 0);

    ovstorage_destroy_info(clone);
}

static void ovc_values_conn_test_auth_event_variants(void)
{
    ovstorage_auth_event_t *event;
    ovstorage_connection_t *connection;

    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    assert(event != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_OPEN_BROWSER;
    event->as.open_browser.url = ovc_conn_string_duplicate("https://auth");
    assert(event->as.open_browser.url != NULL);
    ovstorage_destroy_auth_event(event);

    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    assert(event != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE;
    event->as.device_code.user_code = ovc_conn_string_duplicate("ABCD");
    event->as.device_code.verification_url =
        ovc_conn_string_duplicate("https://verify");
    assert(event->as.device_code.user_code != NULL);
    assert(event->as.device_code.verification_url != NULL);
    ovstorage_destroy_auth_event(event);

    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    assert(event != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_PROGRESS;
    event->as.progress.message = ovc_conn_string_duplicate("waiting");
    assert(event->as.progress.message != NULL);
    ovstorage_destroy_auth_event(event);

    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    connection =
        (ovstorage_connection_t *)calloc(1, sizeof(*connection));
    assert(event != NULL);
    assert(connection != NULL);
    connection->id = ovc_conn_string_duplicate("connection");
    assert(connection->id != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED;
    event->as.succeeded.connection = connection;
    ovstorage_destroy_auth_event(event);

    /* Succeeded with credentials, never taken: ovstorage_destroy_auth_event
     * must free the bundle itself, or the sanitizer leak check this suite
     * runs under would catch it. */
    {
        ovstorage_secret_value_t *value;
        ovstorage_secret_bundle_t *taken;

        event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
        connection = (ovstorage_connection_t *)calloc(1, sizeof(*connection));
        assert(event != NULL);
        assert(connection != NULL);
        connection->id = ovc_conn_string_duplicate("connection");
        assert(connection->id != NULL);
        event->kind = OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED;
        event->as.succeeded.connection = connection;
        event->as.succeeded.credentials = ovstorage_create_secret_bundle();
        assert(event->as.succeeded.credentials != NULL);
        value = ovstorage_create_secret_value_from_bytes(
            (const uint8_t *)"token-bytes", 11);
        assert(value != NULL);
        assert(ovstorage_add_secret_to_secret_bundle(
            event->as.succeeded.credentials, "oauth", value));
        ovstorage_destroy_auth_event(event);

        /* Taken exactly once: the caller now owns it, and a second take on
         * the same event answers NULL rather than double-handing it out. */
        event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
        connection = (ovstorage_connection_t *)calloc(1, sizeof(*connection));
        assert(event != NULL);
        assert(connection != NULL);
        connection->id = ovc_conn_string_duplicate("connection");
        assert(connection->id != NULL);
        event->kind = OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED;
        event->as.succeeded.connection = connection;
        event->as.succeeded.credentials = ovstorage_create_secret_bundle();
        assert(event->as.succeeded.credentials != NULL);
        value = ovstorage_create_secret_value_from_bytes(
            (const uint8_t *)"token-bytes", 11);
        assert(value != NULL);
        assert(ovstorage_add_secret_to_secret_bundle(
            event->as.succeeded.credentials, "oauth", value));

        taken = ovstorage_take_succeeded_credentials(event);
        assert(taken != NULL);
        assert(event->as.succeeded.credentials == NULL);
        assert(ovstorage_take_succeeded_credentials(event) ==
               NULL);
        /* Destroying the event now must not touch `taken`: ownership
         * already left. Freeing `taken` separately is what proves it. */
        ovstorage_destroy_auth_event(event);
        ovstorage_destroy_secret_bundle(taken);
    }

    /* Take on the wrong event kind, and on NULL, both answer NULL rather
     * than reading an inactive union member. */
    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    assert(event != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_PROGRESS;
    event->as.progress.message = ovc_conn_string_duplicate("waiting");
    assert(event->as.progress.message != NULL);
    assert(ovstorage_take_succeeded_credentials(event) == NULL);
    assert(ovstorage_take_succeeded_credentials(NULL) == NULL);
    ovstorage_destroy_auth_event(event);

    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    assert(event != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_FAILED;
    event->as.failed.message = ovc_conn_string_duplicate("denied");
    assert(event->as.failed.message != NULL);
    ovstorage_destroy_auth_event(event);

    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    assert(event != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_CANCELLED;
    ovstorage_destroy_auth_event(event);

    /*
     * OOM conversion failures destroy partially initialized active variants.
     * The tag must therefore select exactly the payloads allocated so far.
     */
    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    assert(event != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE;
    event->as.device_code.user_code = ovc_conn_string_duplicate("ABCD");
    assert(event->as.device_code.user_code != NULL);
    ovstorage_destroy_auth_event(event);

    event = (ovstorage_auth_event_t *)calloc(1, sizeof(*event));
    assert(event != NULL);
    event->kind = OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED;
    ovstorage_destroy_auth_event(event);
}

int main(void)
{
    ovc_values_conn_test_info_clone();
    ovc_values_conn_test_auth_event_variants();
    printf("values_conn suite passed\n");
    return 0;
}

#endif /* OVC_VALUES_CONN_TEST_MAIN */
