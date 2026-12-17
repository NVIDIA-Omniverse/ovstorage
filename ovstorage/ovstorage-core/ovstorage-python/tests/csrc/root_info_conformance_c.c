/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The C side of the root-info conformance test
 * (`ovstorage-core/ovstorage-python/tests/test_root_info_conformance.py`).
 *
 * The test asks every surface the same root-info questions about one stack
 * configuration and requires the same answers. `tools/ovtasks/_test_plugins.py`
 * compiles this translation unit with the full pure-C source distribution
 * into the staged handoff fixture library, so the stacks here run on the C
 * runtime through the public `ovstorage.h` API. The test `ctypes`-loads the
 * library and reaches three of its surfaces through it:
 *
 *  - a stack the C host builds from the test's configuration, asked through
 *    `ovstorage_root_info_for` with the Layer's synchronous lookup slot in
 *    place;
 *  - the same stack exported and imported again behind a copy of its vtable
 *    whose synchronous slot is NULL, which is what a Layer without the slot
 *    looks like to the host;
 *  - a stack another runtime exported (the test passes one a Python process
 *    built), imported into this C runtime.
 *
 * Every answer leaves as JSON text in one shape, which the Rust and Python
 * sides of the test produce too. POSIX only: the waits use pthreads.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ovstorage.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A C-runtime stack under test, and its twin without the synchronous slot. */
typedef struct ovsx_conformance_stack {
    OvStorage_Registry *registry;
    OvStorage_Plugin **plugins;
    size_t plugin_count;
    OvStorage_LayerHandle *handle;
    /* The same root behind `slotless_vtable`; NULL until asked for. */
    OvStorage_LayerHandle *slotless;
    OvStoragePlugin_LayerVTableV1 slotless_vtable;
} ovsx_conformance_stack;

/* ---- JSON text ---------------------------------------------------------- */

typedef struct ovsx_text {
    char *data;
    size_t len;
    size_t capacity;
} ovsx_text;

static void ovsx_text_reserve(ovsx_text *text, size_t extra)
{
    size_t needed = text->len + extra + 1;

    if (needed <= text->capacity) {
        return;
    }
    while (text->capacity < needed) {
        text->capacity = text->capacity == 0 ? 256 : text->capacity * 2;
    }
    text->data = (char *)realloc(text->data, text->capacity);
    if (text->data == NULL) {
        abort();
    }
}

static void ovsx_text_raw(ovsx_text *text, const char *raw)
{
    size_t len = strlen(raw);

    ovsx_text_reserve(text, len);
    memcpy(text->data + text->len, raw, len + 1);
    text->len += len;
}

/* A JSON string, or `null` for a NULL pointer. */
static void ovsx_text_string(ovsx_text *text, const char *value)
{
    const unsigned char *cursor;

    if (value == NULL) {
        ovsx_text_raw(text, "null");
        return;
    }
    ovsx_text_raw(text, "\"");
    for (cursor = (const unsigned char *)value; *cursor != '\0'; ++cursor) {
        char escaped[8];

        if (*cursor == '"' || *cursor == '\\') {
            snprintf(escaped, sizeof(escaped), "\\%c", *cursor);
        } else if (*cursor < 0x20) {
            snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned)*cursor);
        } else {
            snprintf(escaped, sizeof(escaped), "%c", *cursor);
        }
        ovsx_text_raw(text, escaped);
    }
    ovsx_text_raw(text, "\"");
}

static void ovsx_text_key(ovsx_text *text, const char *key)
{
    ovsx_text_string(text, key);
    ovsx_text_raw(text, ":");
}

static void ovsx_text_bool_field(ovsx_text *text, const char *key, bool value)
{
    ovsx_text_key(text, key);
    ovsx_text_raw(text, value ? "true," : "false,");
}

static void ovsx_text_string_field(ovsx_text *text, const char *key,
                                   const char *value)
{
    ovsx_text_key(text, key);
    ovsx_text_string(text, value);
    ovsx_text_raw(text, ",");
}

/* The status names the Rust and Python sides print for the same codes. */
static const char *ovsx_status_name(OvStorage_Status status)
{
    switch (status) {
    case OvStorage_Status_Ok: return "Ok";
    case OvStorage_Status_NotFound: return "NotFound";
    case OvStorage_Status_AlreadyExists: return "AlreadyExists";
    case OvStorage_Status_PermissionDenied: return "PermissionDenied";
    case OvStorage_Status_PreconditionFailed: return "PreconditionFailed";
    case OvStorage_Status_Conflict: return "Conflict";
    case OvStorage_Status_DirectoryNotEmpty: return "DirectoryNotEmpty";
    case OvStorage_Status_Unsupported: return "Unsupported";
    case OvStorage_Status_InvalidArgument: return "InvalidArgument";
    case OvStorage_Status_ObjectModified: return "ObjectModified";
    case OvStorage_Status_NoRoute: return "NoRoute";
    case OvStorage_Status_Transient: return "Transient";
    case OvStorage_Status_Cancelled: return "Cancelled";
    case OvStorage_Status_IncompatibleType: return "IncompatibleType";
    case OvStorage_Status_ResourceExhausted: return "ResourceExhausted";
    case OvStorage_Status_PartialCompletion: return "PartialCompletion";
    case OvStorage_Status_PluginRejected: return "PluginRejected";
    case OvStorage_Status_ReadCapExceeded: return "ReadCapExceeded";
    case OvStorage_Status_AlreadyInitialized: return "AlreadyInitialized";
    default: return "Internal";
    }
}

static char *ovsx_failure(OvStorage_Status status, const char *message)
{
    ovsx_text text = {0};

    ovsx_text_raw(&text, "{");
    ovsx_text_string_field(&text, "failed", ovsx_status_name(status));
    ovsx_text_key(&text, "message");
    ovsx_text_string(&text, message == NULL ? "" : message);
    ovsx_text_raw(&text, "}");
    return text.data;
}

/* ---- Waiting for one completion ----------------------------------------- */

typedef struct ovsx_wait {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    bool done;
    /* The thread that made the call, and whether the callback ran on it. */
    pthread_t caller;
    bool on_caller;
    OvStorage_Status status;
    char *message;
    char *reply;
} ovsx_wait;

static void ovsx_wait_init(ovsx_wait *wait)
{
    memset(wait, 0, sizeof(*wait));
    pthread_mutex_init(&wait->mutex, NULL);
    pthread_cond_init(&wait->changed, NULL);
    wait->caller = pthread_self();
}

static void ovsx_wait_finish(ovsx_wait *wait, OvStorage_Status status,
                             const OvStorage_Error *error)
{
    pthread_mutex_lock(&wait->mutex);
    wait->status = status;
    if (status != OvStorage_Status_Ok) {
        const char *message = error == NULL ? NULL : ovstorage_error_message(error);

        wait->message = strdup(message == NULL ? "" : message);
    }
    wait->on_caller = pthread_equal(wait->caller, pthread_self()) != 0;
    wait->done = true;
    pthread_cond_signal(&wait->changed);
    pthread_mutex_unlock(&wait->mutex);
}

static void ovsx_wait_for(ovsx_wait *wait)
{
    pthread_mutex_lock(&wait->mutex);
    while (!wait->done) {
        pthread_cond_wait(&wait->changed, &wait->mutex);
    }
    pthread_mutex_unlock(&wait->mutex);
}

/* The reply the completion wrote, or the failure it reported. */
static char *ovsx_wait_take(ovsx_wait *wait)
{
    char *reply = wait->reply;

    if (reply == NULL) {
        reply = ovsx_failure(wait->status, wait->message);
    }
    free(wait->message);
    pthread_cond_destroy(&wait->changed);
    pthread_mutex_destroy(&wait->mutex);
    return reply;
}

/* ---- Root info ----------------------------------------------------------- */

static void ovsx_capabilities(ovsx_text *text, const OvStorage_Capabilities *caps)
{
    char number[32];

    ovsx_text_raw(text, "{");
    ovsx_text_bool_field(text, "supports_if_match_write", caps->supports_if_match_write);
    ovsx_text_bool_field(text, "supports_no_overwrite_write", caps->supports_no_overwrite_write);
    ovsx_text_bool_field(text, "supports_native_metadata_patch", caps->supports_native_metadata_patch);
    ovsx_text_bool_field(text, "supports_metadata_rewrite_emulation",
                         caps->supports_metadata_rewrite_emulation);
    ovsx_text_bool_field(text, "writes_are_atomic", caps->writes_are_atomic);
    ovsx_text_bool_field(text, "supports_copy", caps->supports_copy);
    ovsx_text_bool_field(text, "supports_rename", caps->supports_rename);
    ovsx_text_bool_field(text, "supports_server_side_copy", caps->supports_server_side_copy);
    ovsx_text_bool_field(text, "supports_server_side_rename", caps->supports_server_side_rename);
    ovsx_text_bool_field(text, "supports_atomic_rename", caps->supports_atomic_rename);
    ovsx_text_bool_field(text, "has_real_directories", caps->has_real_directories);
    ovsx_text_bool_field(text, "supports_write", caps->supports_write);
    ovsx_text_bool_field(text, "supports_write_stream", caps->supports_write_stream);
    ovsx_text_bool_field(text, "supports_write_redirect", caps->supports_write_redirect);
    ovsx_text_bool_field(text, "supports_delete", caps->supports_delete);
    ovsx_text_bool_field(text, "supports_if_match_delete", caps->supports_if_match_delete);
    ovsx_text_bool_field(text, "supports_list", caps->supports_list);
    ovsx_text_bool_field(text, "wants_list_backed_stat", caps->wants_list_backed_stat);
    ovsx_text_bool_field(text, "supports_recursive_list", caps->supports_recursive_list);
    ovsx_text_bool_field(text, "populates_subdirectory_metadata",
                         caps->populates_subdirectory_metadata);
    ovsx_text_bool_field(text, "supports_create_directory", caps->supports_create_directory);
    ovsx_text_bool_field(text, "supports_delete_directory", caps->supports_delete_directory);
    ovsx_text_bool_field(text, "supports_version_listing", caps->supports_version_listing);
    ovsx_text_bool_field(text, "populates_effective_permissions_on_stat",
                         caps->populates_effective_permissions_on_stat);
    ovsx_text_bool_field(text, "supports_access_check", caps->supports_access_check);
    ovsx_text_bool_field(text, "supports_watch_directory", caps->supports_watch_directory);
    ovsx_text_bool_field(text, "watch_created", caps->watch_directory_kinds.created);
    ovsx_text_bool_field(text, "watch_modified", caps->watch_directory_kinds.modified);
    ovsx_text_bool_field(text, "watch_deleted", caps->watch_directory_kinds.deleted);
    ovsx_text_bool_field(text, "watch_metadata_changed",
                         caps->watch_directory_kinds.metadata_changed);
    ovsx_text_string_field(
        text, "version_list_order",
        !caps->has_version_list_order
            ? NULL
            : caps->version_list_order == OvStorage_VersionListOrder_Newest
                  ? "Newest"
                  : caps->version_list_order == OvStorage_VersionListOrder_Oldest
                        ? "Oldest"
                        : "Unordered");
    ovsx_text_key(text, "watch_directory_max_lag_nanos");
    if (caps->has_watch_directory_max_lag) {
        snprintf(number, sizeof(number), "%llu",
                 (unsigned long long)caps->watch_directory_max_lag_nanos);
        ovsx_text_raw(text, number);
    } else {
        ovsx_text_raw(text, "null");
    }
    ovsx_text_raw(text, ",");
    ovsx_text_key(text, "redirect_size_threshold");
    if (caps->has_redirect_size_threshold) {
        snprintf(number, sizeof(number), "%llu",
                 (unsigned long long)caps->redirect_size_threshold);
        ovsx_text_raw(text, number);
    } else {
        ovsx_text_raw(text, "null");
    }
    ovsx_text_raw(text, "}");
}

static int ovsx_metadata_order(const void *left, const void *right)
{
    const OvStorage_MetadataEntry *a = (const OvStorage_MetadataEntry *)left;
    const OvStorage_MetadataEntry *b = (const OvStorage_MetadataEntry *)right;
    int order = strcmp(a->key, b->key);

    return order != 0 ? order : strcmp(a->value, b->value);
}

static void ovsx_service(ovsx_text *text, const OvStorage_ServiceEntry *entry)
{
    OvStorage_MetadataEntry *sorted = NULL;
    size_t index;

    ovsx_text_raw(text, "{");
    ovsx_text_string_field(text, "kind", entry->kind);
    ovsx_text_string_field(text, "endpoint", entry->endpoint);
    ovsx_text_string_field(text, "transport", entry->transport);
    ovsx_text_string_field(text, "tls",
        entry->tls == OvStorage_TransportSecurity_Required ? "Required"
        : entry->tls == OvStorage_TransportSecurity_Plaintext ? "Plaintext"
        : "Default");
    ovsx_text_string_field(text, "source",
        entry->source == OvStorage_ServiceSource_Declared ? "Declared" : "Discovered");
    ovsx_text_string_field(text, "auth_realm", entry->auth_realm);
    ovsx_text_string_field(text, "auth_owning_target", entry->auth_owning_target);
    ovsx_text_string_field(text, "auth_connection_id", entry->auth_connection_id);
    ovsx_text_string_field(text, "provider", entry->provider);
    ovsx_text_key(text, "metadata");
    ovsx_text_raw(text, "[");
    if (entry->metadata_len != 0) {
        sorted = (OvStorage_MetadataEntry *)malloc(entry->metadata_len * sizeof(*sorted));
        if (sorted == NULL) {
            abort();
        }
        memcpy(sorted, entry->metadata, entry->metadata_len * sizeof(*sorted));
        qsort(sorted, entry->metadata_len, sizeof(*sorted), ovsx_metadata_order);
    }
    for (index = 0; index < entry->metadata_len; ++index) {
        ovsx_text_raw(text, index == 0 ? "[" : ",[");
        ovsx_text_string(text, sorted[index].key);
        ovsx_text_raw(text, ",");
        ovsx_text_string(text, sorted[index].value);
        ovsx_text_raw(text, "]");
    }
    free(sorted);
    ovsx_text_raw(text, "]}");
}

static const char *ovsx_config_layer_name(OvStorage_ConfigLayer layer)
{
    switch (layer) {
    case OvStorage_ConfigLayer_Programmatic:
        return "Programmatic";
    case OvStorage_ConfigLayer_Env:
        return "Env";
    case OvStorage_ConfigLayer_Project:
        return "Project";
    case OvStorage_ConfigLayer_User:
        return "User";
    case OvStorage_ConfigLayer_Machine:
        return "Machine";
    }
    return "?";
}

/* Where the route comes from. A payload field belongs to one variant; under
 * any other it is reported null, whatever the struct holds. */
static void ovsx_route_source(ovsx_text *text, const OvStorage_RootInfo *root)
{
    bool is_static = root->source_kind == OvStorage_RouteSourceKind_Static;
    bool contributed = root->source_kind == OvStorage_RouteSourceKind_ConnectionContributed;
    bool brokered = root->source_kind == OvStorage_RouteSourceKind_BrokerDelivered;
    bool alias = root->source_kind == OvStorage_RouteSourceKind_Alias;
    OvStorage_AliasSourceKind from = root->source_alias_source_kind;

    ovsx_text_raw(text, "{");
    ovsx_text_string_field(text, "kind",
        is_static ? "Static" : contributed ? "ConnectionContributed"
        : brokered ? "BrokerDelivered" : alias ? "Alias" : "?");
    ovsx_text_string_field(text, "static_layer",
        is_static ? ovsx_config_layer_name(root->source_static_layer) : NULL);
    ovsx_text_string_field(text, "connection_id",
        contributed || brokered ? root->source_connection_id : NULL);
    ovsx_text_string_field(text, "broker_principal",
        brokered ? root->source_broker_principal : NULL);
    ovsx_text_string_field(text, "alias_to", alias ? root->source_alias_to : NULL);
    ovsx_text_string_field(text, "alias_source_kind",
        !alias ? NULL
        : from == OvStorage_AliasSourceKind_Static ? "Static"
        : from == OvStorage_AliasSourceKind_Runtime ? "Runtime" : "BrokerDelivered");
    ovsx_text_string_field(text, "alias_source_static_layer",
        alias && from == OvStorage_AliasSourceKind_Static
            ? ovsx_config_layer_name(root->source_alias_source_static_layer) : NULL);
    ovsx_text_string_field(text, "alias_source_broker_principal",
        alias && from == OvStorage_AliasSourceKind_BrokerDelivered
            ? root->source_alias_source_broker_principal : NULL);
    ovsx_text_key(text, "alias_source_runtime_persisted");
    ovsx_text_raw(text,
        !(alias && from == OvStorage_AliasSourceKind_Runtime) ? "null}"
        : root->source_alias_source_runtime_persisted ? "true}" : "false}");
}

static void ovsx_alias_state(ovsx_text *text, const OvStorage_RootInfo *root)
{
    bool too_long = root->alias_state_kind == OvStorage_AliasStateKind_ChainTooLong;

    if (!root->has_alias_state) {
        ovsx_text_raw(text, "null");
        return;
    }
    ovsx_text_raw(text, "{");
    ovsx_text_string_field(text, "kind",
        root->alias_state_kind == OvStorage_AliasStateKind_Live ? "Live"
        : root->alias_state_kind == OvStorage_AliasStateKind_Dangling ? "Dangling"
        : "ChainTooLong");
    ovsx_text_key(text, "chain_too_long_reason");
    ovsx_text_string(text, too_long ? root->alias_state_chain_too_long_reason : NULL);
    ovsx_text_raw(text, "}");
}

static void ovsx_on_root_info(OvStorage_Status status,
                              OvStorage_RootInfo *root,
                              const OvStorage_Error *error,
                              void *user_data)
{
    ovsx_wait *wait = (ovsx_wait *)user_data;
    ovsx_text text = {0};
    size_t index;

    (void)error;
    ovsx_text_raw(&text, "{");
    if (status != OvStorage_Status_Ok || root == NULL) {
        ovsx_text_string_field(&text, "error", ovsx_status_name(status));
    } else {
        ovsx_text_string_field(&text, "root", root->root);
        ovsx_text_string_field(&text, "layer_kind", root->layer_kind);
        ovsx_text_string_field(&text, "display_name", root->display_name);
        ovsx_text_bool_field(&text, "visible", root->visible);
        ovsx_text_string_field(&text, "visibility",
            root->visibility == OvStorage_AddressVisibility_Visible ? "Visible"
            : root->visibility == OvStorage_AddressVisibility_Hidden ? "Hidden"
            : "Suppressed");
        ovsx_text_key(&text, "icon");
        if (root->has_icon) {
            ovsx_text_raw(&text, "\"");
            for (index = 0; index < root->icon_len; ++index) {
                char hex[3];

                snprintf(hex, sizeof(hex), "%02x", root->icon[index]);
                ovsx_text_raw(&text, hex);
            }
            ovsx_text_raw(&text, "\",");
        } else {
            ovsx_text_raw(&text, "null,");
        }
        /* The entries as the runtime ordered them; the reader sorts them. */
        ovsx_text_key(&text, "user_metadata");
        ovsx_text_raw(&text, "[");
        for (index = 0; index < root->user_metadata_len; ++index) {
            ovsx_text_raw(&text, index != 0 ? ",[" : "[");
            ovsx_text_string(&text, root->user_metadata[index].key);
            ovsx_text_raw(&text, ",");
            ovsx_text_string(&text, root->user_metadata[index].value);
            ovsx_text_raw(&text, "]");
        }
        ovsx_text_raw(&text, "],");
        ovsx_text_bool_field(&text, "services_refreshed",
                             root->services_refreshed_at_unix_nanos != 0);
        {
            char nanos[32];

            snprintf(nanos, sizeof(nanos), "%llu,",
                     (unsigned long long)root->services_refreshed_at_unix_nanos);
            ovsx_text_key(&text, "services_refreshed_at_unix_nanos");
            ovsx_text_raw(&text, nanos);
        }
        ovsx_text_string_field(&text, "connection_id",
                               root->has_connection_id ? root->connection_id : NULL);
        ovsx_text_string_field(&text, "owning_target", root->owning_target);
        ovsx_text_bool_field(&text, "reads_in_place", root->reads_in_place);
        ovsx_text_bool_field(&text, "case_insensitive", root->case_insensitive);
        ovsx_text_string_field(&text, "range_read_strategy",
            root->range_read_strategy == OvStorage_RangeReadStrategy_Native ? "Native"
            : root->range_read_strategy == OvStorage_RangeReadStrategy_CachedReadThrough
                ? "CachedReadThrough"
            : root->range_read_strategy == OvStorage_RangeReadStrategy_MaterializeOnly
                ? "MaterializeOnly"
            : "Unsupported");
        ovsx_text_key(&text, "source");
        ovsx_route_source(&text, root);
        ovsx_text_raw(&text, ",");
        ovsx_text_key(&text, "alias_state");
        ovsx_alias_state(&text, root);
        ovsx_text_raw(&text, ",");
        ovsx_text_key(&text, "capabilities");
        ovsx_capabilities(&text, &root->capabilities);
        ovsx_text_raw(&text, ",");
        ovsx_text_key(&text, "services");
        ovsx_text_raw(&text, "[");
        for (index = 0; index < root->services_len; ++index) {
            if (index != 0) {
                ovsx_text_raw(&text, ",");
            }
            ovsx_service(&text, &root->services[index]);
        }
        ovsx_text_raw(&text, "],");
    }
    ovstorage_root_info_destroy(root);
    /* `inline` says the answer arrived on the calling thread, inside the
     * call: the Layer answered from memory. */
    ovsx_text_key(&text, "inline");
    ovsx_text_raw(&text, pthread_equal(wait->caller, pthread_self()) ? "true}" : "false}");
    wait->reply = text.data;
    ovsx_wait_finish(wait, OvStorage_Status_Ok, NULL);
}

/* The twin of `stack` whose Layer has no synchronous root lookup: the same
 * root, exported and imported behind a copy of its vtable with that slot
 * NULL. Built once. */
static OvStorage_LayerHandle *ovsx_slotless(ovsx_conformance_stack *stack,
                                            OvStorage_Error *error)
{
    OvStoragePlugin_LayerHandle exported;

    if (stack->slotless != NULL) {
        return stack->slotless;
    }
    if (ovstorage_export_handle(stack->handle, &exported, error) != OvStorage_Status_Ok) {
        return NULL;
    }
    stack->slotless_vtable = *exported.vtable;
    stack->slotless_vtable.root_info_for_cached = NULL;
    exported.vtable = &stack->slotless_vtable;
    if (ovstorage_import_handle(exported, &stack->slotless, error) != OvStorage_Status_Ok) {
        return NULL;
    }
    return stack->slotless;
}

/* Prepare the twin before any thread asks it. Returns NULL on success. */
char *ovsx_conformance_prepare_slotless(ovsx_conformance_stack *stack)
{
    OvStorage_Error error = {0};
    char *failure = NULL;

    if (ovsx_slotless(stack, &error) == NULL) {
        failure = ovsx_failure(error.code, ovstorage_error_message(&error));
    }
    ovstorage_error_clear(&error);
    return failure;
}

/* One root lookup, as JSON. `without_sync_slot` asks the twin. */
char *ovsx_conformance_lookup(ovsx_conformance_stack *stack,
                              int without_sync_slot,
                              const char *address)
{
    const OvStorage_LayerHandle *handle = stack->handle;
    ovsx_wait wait;

    if (without_sync_slot) {
        handle = stack->slotless;
        if (handle == NULL) {
            return ovsx_failure(OvStorage_Status_InvalidArgument,
                                "ovsx_conformance_prepare_slotless comes first");
        }
    }
    ovsx_wait_init(&wait);
    ovstorage_root_info_for(handle, address, NULL, ovsx_on_root_info, &wait);
    ovsx_wait_for(&wait);
    return ovsx_wait_take(&wait);
}

/* ---- Connections --------------------------------------------------------- */

static void ovsx_on_connections(OvStorage_Status status,
                                OvStorage_ConnectionList *list,
                                const OvStorage_Error *error,
                                void *user_data)
{
    ovsx_wait *wait = (ovsx_wait *)user_data;

    if (status == OvStorage_Status_Ok && list != NULL) {
        ovsx_text text = {0};
        size_t index;

        ovsx_text_raw(&text, "{\"connections\":[");
        for (index = 0; index < list->len; ++index) {
            const OvStorage_Connection *connection = &list->items[index];

            ovsx_text_raw(&text, index == 0 ? "{" : ",{");
            ovsx_text_string_field(&text, "id", connection->id);
            ovsx_text_string_field(&text, "owning_target", connection->owning_target);
            ovsx_text_key(&text, "display_name");
            ovsx_text_string(&text, connection->display_name);
            ovsx_text_raw(&text, "}");
        }
        ovsx_text_raw(&text, "]}");
        wait->reply = text.data;
    }
    ovstorage_connection_list_destroy(list);
    ovsx_wait_finish(wait, status, error);
}

/* The stack's connections, as JSON. */
char *ovsx_conformance_connections(ovsx_conformance_stack *stack)
{
    ovsx_wait wait;

    ovsx_wait_init(&wait);
    ovstorage_list_connections(stack->handle, NULL, ovsx_on_connections, &wait);
    ovsx_wait_for(&wait);
    return ovsx_wait_take(&wait);
}

static void ovsx_on_connection(OvStorage_Status status,
                               OvStorage_Connection *connection,
                               const OvStorage_Error *error,
                               void *user_data)
{
    ovsx_wait *wait = (ovsx_wait *)user_data;

    if (status == OvStorage_Status_Ok && connection != NULL) {
        ovsx_text text = {0};

        ovsx_text_raw(&text, "{");
        ovsx_text_key(&text, "id");
        ovsx_text_string(&text, connection->id);
        ovsx_text_raw(&text, "}");
        wait->reply = text.data;
    }
    ovstorage_connection_destroy(connection);
    ovsx_wait_finish(wait, status, error);
}

/* Add a connection at runtime. `config` and `credentials` are NULL-terminated
 * arrays of alternating keys and string values. */
char *ovsx_conformance_add_connection(ovsx_conformance_stack *stack,
                                      const char *target,
                                      const char *backend_kind,
                                      const char *display_name,
                                      const char *const *config,
                                      const char *const *credentials)
{
    OvStorage_ConnectionRequest *request = ovstorage_connection_request_create(backend_kind);
    ovsx_wait wait;
    size_t index;

    if (request == NULL) {
        return ovsx_failure(OvStorage_Status_InvalidArgument, "no connection request");
    }
    ovstorage_connection_request_set_display_name(request, display_name);
    for (index = 0; config[index] != NULL; index += 2) {
        if (!ovstorage_connection_request_add_config(
                request, config[index],
                ovstorage_config_value_create_string(config[index + 1]))) {
            ovstorage_connection_request_destroy(request);
            return ovsx_failure(OvStorage_Status_InvalidArgument, "config was refused");
        }
    }
    for (index = 0; credentials[index] != NULL; index += 2) {
        const char *secret = credentials[index + 1];

        if (!ovstorage_connection_request_add_credential(
                request, credentials[index],
                ovstorage_secret_value_create_bytes((const uint8_t *)secret,
                                                    strlen(secret)))) {
            ovstorage_connection_request_destroy(request);
            return ovsx_failure(OvStorage_Status_InvalidArgument, "credential was refused");
        }
    }
    ovsx_wait_init(&wait);
    ovstorage_add_connection(stack->handle, target, &request, NULL,
                             ovsx_on_connection, &wait);
    ovstorage_connection_request_destroy(request);
    ovsx_wait_for(&wait);
    return ovsx_wait_take(&wait);
}

/* ---- Lifetime ------------------------------------------------------------ */

void ovsx_conformance_free(char *text)
{
    free(text);
}

void ovsx_conformance_destroy(ovsx_conformance_stack *stack)
{
    size_t index;

    if (stack == NULL) {
        return;
    }
    ovstorage_layer_handle_destroy(stack->slotless);
    ovstorage_layer_handle_destroy(stack->handle);
    ovstorage_registry_destroy(stack->registry);
    for (index = 0; index < stack->plugin_count; ++index) {
        ovstorage_plugin_destroy(stack->plugins[index]);
    }
    free(stack->plugins);
    free(stack);
}

/* Build `toml` on the C host over the plugin libraries at `plugins`. Returns
 * NULL and the stack in `*out_stack`, or the failure as JSON. */
char *ovsx_conformance_build(const char *toml,
                             const char *const *plugins,
                             size_t plugin_count,
                             ovsx_conformance_stack **out_stack)
{
    ovsx_conformance_stack *stack = (ovsx_conformance_stack *)calloc(1, sizeof(*stack));
    OvStorage_StackConfig *config = NULL;
    OvStorage_StackBuildOptions options = {0};
    OvStorage_Error error = {0};
    OvStorage_Status status = OvStorage_Status_Ok;
    char *failure = NULL;
    size_t index;

    if (stack == NULL) {
        abort();
    }
    stack->registry = ovstorage_registry_create();
    stack->plugins = (OvStorage_Plugin **)calloc(plugin_count == 0 ? 1 : plugin_count,
                                                 sizeof(*stack->plugins));
    if (stack->registry == NULL || stack->plugins == NULL) {
        abort();
    }
    for (index = 0; index < plugin_count && status == OvStorage_Status_Ok; ++index) {
        status = ovstorage_load_plugin(plugins[index], true,
                                       &stack->plugins[stack->plugin_count], &error);
        if (status == OvStorage_Status_Ok) {
            ++stack->plugin_count;
            status = ovstorage_registry_add_plugin(
                stack->registry, stack->plugins[stack->plugin_count - 1], &error);
        }
    }
    if (status == OvStorage_Status_Ok) {
        status = ovstorage_stack_config_from_toml_str(toml, &config, &error);
    }
    if (status == OvStorage_Status_Ok) {
        options.runtime_threads = 4;
        status = ovstorage_stack_build_from_config(config, stack->registry, &options,
                                                   &stack->handle, &error);
    }
    ovstorage_stack_config_destroy(config);
    if (status != OvStorage_Status_Ok) {
        failure = ovsx_failure(status, ovstorage_error_message(&error));
        ovsx_conformance_destroy(stack);
        stack = NULL;
    }
    ovstorage_error_clear(&error);
    *out_stack = stack;
    return failure;
}

/* Import a Layer handle another runtime exported; the handle is consumed.
 * Returns NULL and the stack in `*out_stack`, or the failure as JSON. */
char *ovsx_conformance_import(const OvStoragePlugin_LayerHandle *exported,
                              ovsx_conformance_stack **out_stack)
{
    ovsx_conformance_stack *stack = (ovsx_conformance_stack *)calloc(1, sizeof(*stack));
    OvStorage_Error error = {0};
    char *failure = NULL;

    if (stack == NULL) {
        abort();
    }
    if (ovstorage_import_handle(*exported, &stack->handle, &error) != OvStorage_Status_Ok) {
        failure = ovsx_failure(error.code, ovstorage_error_message(&error));
        free(stack);
        stack = NULL;
    }
    ovstorage_error_clear(&error);
    *out_stack = stack;
    return failure;
}
