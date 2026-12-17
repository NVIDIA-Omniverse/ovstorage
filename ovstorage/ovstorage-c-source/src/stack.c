/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Named Stack declaration, edge, and connection recording.
 */

#include "internal.h"

#include "ovstorage_defaults.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ovstorage_status_t ovc_stack_error(ovstorage_error_t *out_error,
                                        ovstorage_status_t status,
                                        const char *format,
                                        ...)
{
    char message[1024];
    size_t length;
    va_list arguments;

    if (out_error == NULL) {
        return status;
    }
    ovstorage_clear_error(out_error);
    out_error->code = status;
    out_error->code_name = ovc_status_code_name(status);
    if (format == NULL) {
        return status;
    }

    va_start(arguments, format);
    if (vsnprintf(message, sizeof(message), format, arguments) < 0) {
        message[0] = '\0';
    }
    va_end(arguments);
    message[sizeof(message) - 1] = '\0';

    length = strlen(message);
    if (length == SIZE_MAX) {
        return status;
    }
    out_error->message = (char *)malloc(length + 1);
    if (out_error->message != NULL) {
        memcpy(out_error->message, message, length + 1);
    }
    return status;
}

static void ovc_stack_success(ovstorage_error_t *out_error)
{
    ovstorage_clear_error(out_error);
}

static bool ovc_stack_utf8_is_valid(const char *value)
{
    return ovc_utf8_is_valid(value, strlen(value));
}

static ovstorage_status_t ovc_stack_validate_string(
    const char *value,
    const char *argument_name,
    ovstorage_error_t *out_error)
{
    if (value == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "%s must not be null",
                               argument_name);
    }
    if (!ovc_stack_utf8_is_valid(value)) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "%s is not valid UTF-8",
                               argument_name);
    }
    return OVSTORAGE_STATUS_OK;
}

static char *ovc_stack_string_duplicate(const char *value)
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

static ovc_stack_layer *ovc_stack_find_layer(ovstorage_stack_t *stack,
                                             const char *instance_id)
{
    size_t index;

    for (index = 0; index < stack->layer_count; ++index) {
        if (strcmp(stack->layers[index].instance_id, instance_id) == 0) {
            return &stack->layers[index];
        }
    }
    return NULL;
}

static const ovc_layer_factory *ovc_stack_find_pinned_factory(
    const ovstorage_stack_t *stack,
    const char *kind)
{
    size_t index;
    size_t kind_length;

    kind_length = strlen(kind);
    for (index = 0; index < stack->layer_count; ++index) {
        const ovc_layer_factory *factory;

        factory = stack->layers[index].factory;
        if (factory->kind.len == kind_length &&
            (kind_length == 0 ||
             memcmp(factory->kind.ptr, kind, kind_length) == 0)) {
            return factory;
        }
    }
    return NULL;
}

static bool ovc_stack_kind_declares_persistence_id(
    const ovstorage_stack_t *stack,
    const char *kind)
{
    const ovc_layer_factory *factory;
    size_t index;
    size_t kind_length;

    factory = ovc_stack_find_pinned_factory(stack, kind);
    if (factory != NULL) {
        return ovc_factory_declares_config_key(factory, "persistence_id");
    }
    kind_length = strlen(kind);
    for (index = 0; index < stack->connection_schema_count; ++index) {
        const ovc_connection_schema *schema = &stack->connection_schemas[index];

        if (schema->kind.len == kind_length &&
            (kind_length == 0 ||
             memcmp(schema->kind.ptr, kind, kind_length) == 0)) {
            return schema->declares_persistence_id;
        }
    }
    return false;
}

static void ovc_stack_connection_schemas_clear(
    ovc_connection_schema *schemas,
    size_t count)
{
    size_t index;

    for (index = 0; index < count; ++index) {
        free(schemas[index].kind.ptr);
    }
    free(schemas);
}

static bool ovc_stack_connection_schema_copy(
    ovc_connection_schema *out,
    ovc_string_slice kind,
    bool declares_persistence_id)
{
    out->kind.ptr = (char *)malloc(kind.len == 0 ? 1 : kind.len);
    if (out->kind.ptr == NULL) {
        return false;
    }
    if (kind.len != 0) {
        memcpy(out->kind.ptr, kind.ptr, kind.len);
    }
    out->kind.len = kind.len;
    out->declares_persistence_id = declares_persistence_id;
    return true;
}

/* Prepare a replacement snapshot without changing the Stack. Schemas from
 * the supplied Registry replace prior snapshots of the same kind; pinned
 * layer factories still win when preparing a connection. */
static ovstorage_status_t ovc_stack_snapshot_connection_schemas(
    const ovstorage_stack_t *stack,
    const ovstorage_registry_t *registry,
    ovc_connection_schema **out_schemas,
    size_t *out_count,
    ovstorage_error_t *out_error)
{
    ovc_connection_schema *schemas;
    size_t capacity;
    size_t count;
    size_t index;

    *out_schemas = NULL;
    *out_count = 0;
    if (registry->factory_count > SIZE_MAX - stack->connection_schema_count) {
        return ovc_stack_error(out_error, OVSTORAGE_STATUS_INTERNAL,
                               "connection schema count overflow");
    }
    capacity = stack->connection_schema_count + registry->factory_count;
    if (capacity > SIZE_MAX / sizeof(*schemas)) {
        return ovc_stack_error(out_error, OVSTORAGE_STATUS_INTERNAL,
                               "connection schema capacity overflow");
    }
    if (capacity == 0) {
        return OVSTORAGE_STATUS_OK;
    }
    schemas = (ovc_connection_schema *)calloc(capacity, sizeof(*schemas));
    if (schemas == NULL) {
        return ovc_stack_error(out_error, OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording connection schemas");
    }
    count = 0;
    for (index = 0; index < stack->connection_schema_count; ++index) {
        const ovc_connection_schema *schema = &stack->connection_schemas[index];
        size_t registry_index;

        for (registry_index = 0;
             registry_index < registry->factory_count;
             ++registry_index) {
            const ovc_layer_factory *replacement =
                registry->factories[registry_index];

            if (schema->kind.len == replacement->kind.len &&
                (schema->kind.len == 0 ||
                 memcmp(schema->kind.ptr, replacement->kind.ptr,
                        schema->kind.len) == 0)) {
                break;
            }
        }
        if (registry_index < registry->factory_count) {
            continue;
        }
        if (!ovc_stack_connection_schema_copy(
                &schemas[count], schema->kind, schema->declares_persistence_id)) {
            goto copy_failed;
        }
        ++count;
    }
    for (index = 0; index < registry->factory_count; ++index) {
        const ovc_layer_factory *factory = registry->factories[index];

        if (factory->layer_type != OvStoragePlugin_LayerType_Backend) {
            continue;
        }
        if (!ovc_stack_connection_schema_copy(
                &schemas[count], factory->kind,
                ovc_factory_declares_config_key(factory, "persistence_id"))) {
            goto copy_failed;
        }
        ++count;
    }
    *out_schemas = schemas;
    *out_count = count;
    return OVSTORAGE_STATUS_OK;

copy_failed:
    ovc_stack_connection_schemas_clear(schemas, count);
    return ovc_stack_error(out_error, OVSTORAGE_STATUS_INTERNAL,
                           "out of memory copying connection schema kind");
}

static ovstorage_status_t ovc_stack_require_layer(
    ovstorage_stack_t *stack,
    const char *instance_id,
    ovc_stack_layer **out_layer,
    ovstorage_error_t *out_error)
{
    ovc_stack_layer *layer;

    layer = ovc_stack_find_layer(stack, instance_id);
    if (layer == NULL) {
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "no layer named `%s` has been declared",
            instance_id);
    }
    *out_layer = layer;
    return OVSTORAGE_STATUS_OK;
}

static ovstorage_status_t ovc_stack_reserve_layers(
    ovstorage_stack_t *stack,
    ovstorage_error_t *out_error)
{
    size_t capacity;
    size_t required;
    ovc_stack_layer *layers;

    if (stack->layer_count == SIZE_MAX) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "stack layer count overflow");
    }
    required = stack->layer_count + 1;
    if (required <= stack->layer_capacity) {
        return OVSTORAGE_STATUS_OK;
    }

    capacity = stack->layer_capacity == 0 ? 4 : stack->layer_capacity;
    while (capacity < required) {
        if (capacity > SIZE_MAX / 2) {
            capacity = required;
            break;
        }
        capacity *= 2;
    }
    if (capacity > SIZE_MAX / sizeof(*layers)) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "stack layer capacity overflow");
    }
    layers = (ovc_stack_layer *)realloc(stack->layers,
                                        capacity * sizeof(*layers));
    if (layers == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording a layer");
    }
    stack->layers = layers;
    stack->layer_capacity = capacity;
    return OVSTORAGE_STATUS_OK;
}

static ovstorage_status_t ovc_stack_reserve_connections(
    ovstorage_stack_t *stack,
    ovstorage_error_t *out_error)
{
    size_t capacity;
    size_t required;
    ovc_stack_connection *connections;

    if (stack->connection_count == SIZE_MAX) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "stack connection count overflow");
    }
    required = stack->connection_count + 1;
    if (required <= stack->connection_capacity) {
        return OVSTORAGE_STATUS_OK;
    }

    capacity = stack->connection_capacity == 0
                   ? 4
                   : stack->connection_capacity;
    while (capacity < required) {
        if (capacity > SIZE_MAX / 2) {
            capacity = required;
            break;
        }
        capacity *= 2;
    }
    if (capacity > SIZE_MAX / sizeof(*connections)) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "stack connection capacity overflow");
    }
    connections = (ovc_stack_connection *)realloc(
        stack->connections, capacity * sizeof(*connections));
    if (connections == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording a connection");
    }
    stack->connections = connections;
    stack->connection_capacity = capacity;
    return OVSTORAGE_STATUS_OK;
}

static void ovc_stack_child_ids_destroy(char **child_ids,
                                        size_t child_count)
{
    size_t index;

    if (child_ids == NULL) {
        return;
    }
    for (index = 0; index < child_count; ++index) {
        free(child_ids[index]);
    }
    free(child_ids);
}

static void ovc_stack_layer_destroy(ovc_stack_layer *layer)
{
    size_t index;

    if (layer == NULL) {
        return;
    }
    for (index = 0; index < layer->config_len; ++index) {
        free(layer->config[index].key);
        ovstorage_destroy_config_value(layer->config[index].value);
    }
    free(layer->instance_id);
    free(layer->config);
    free(layer->inner_id);
    ovc_stack_child_ids_destroy(layer->child_ids, layer->child_count);
    ovc_layer_factory_release(layer->factory);
}

static void ovc_stack_connection_destroy(ovc_stack_connection *connection)
{
    if (connection == NULL) {
        return;
    }
    free(connection->target);
    ovstorage_destroy_connection_request(connection->request);
}

ovstorage_stack_t *ovstorage_create_stack(void)
{
    return (ovstorage_stack_t *)calloc(1, sizeof(ovstorage_stack_t));
}

void ovstorage_destroy_stack(ovstorage_stack_t *stack)
{
    size_t index;

    if (stack == NULL) {
        return;
    }
    for (index = 0; index < stack->connection_count; ++index) {
        ovc_stack_connection_destroy(&stack->connections[index]);
    }
    for (index = 0; index < stack->layer_count; ++index) {
        ovc_stack_layer_destroy(&stack->layers[index]);
    }
    ovc_stack_connection_schemas_clear(stack->connection_schemas,
                                        stack->connection_schema_count);
    free(stack->connections);
    free(stack->layers);
    free(stack->root_id);
    free(stack->product_name);
    free(stack->product_version);
    free(stack->persistence_id);
    free(stack);
}

ovstorage_status_t ovstorage_set_stack_product_info(
    ovstorage_stack_t *stack,
    const char *product_name,
    const char *product_version,
    ovstorage_error_t *out_error)
{
    char *name_copy;
    char *version_copy;

    if (stack == NULL ||
        (product_name != NULL && !ovc_stack_utf8_is_valid(product_name)) ||
        (product_version != NULL && !ovc_stack_utf8_is_valid(product_version))) {
        return ovc_stack_error(out_error, OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "product identity requires a stack and valid UTF-8 strings");
    }
    name_copy = product_name == NULL ? NULL : ovc_stack_string_duplicate(product_name);
    version_copy = product_version == NULL ? NULL : ovc_stack_string_duplicate(product_version);
    if ((product_name != NULL && name_copy == NULL) ||
        (product_version != NULL && version_copy == NULL)) {
        free(name_copy);
        free(version_copy);
        return ovc_stack_error(out_error, OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording product identity");
    }
    free(stack->product_name);
    free(stack->product_version);
    stack->product_name = name_copy;
    stack->product_version = version_copy;
    ovc_stack_success(out_error);
    return OVSTORAGE_STATUS_OK;
}

/* Decode one code point from an already validated UTF-8 string. */
static bool ovc_stack_unicode_whitespace(const unsigned char *value)
{
    uint32_t codepoint = *value++;
    size_t remaining = 0;

    if (codepoint >= 0xF0) {
        codepoint &= 0x07;
        remaining = 3;
    } else if (codepoint >= 0xE0) {
        codepoint &= 0x0F;
        remaining = 2;
    } else if (codepoint >= 0xC0) {
        codepoint &= 0x1F;
        remaining = 1;
    }
    while (remaining-- != 0) {
        codepoint = (codepoint << 6) | (*value++ & 0x3F);
    }
    /* Unicode White_Space, matching Rust str::trim. */
    return (codepoint >= 0x09 && codepoint <= 0x0D) ||
           codepoint == 0x20 || codepoint == 0x85 || codepoint == 0xA0 ||
           codepoint == 0x1680 || (codepoint >= 0x2000 && codepoint <= 0x200A) ||
           codepoint == 0x2028 || codepoint == 0x2029 || codepoint == 0x202F ||
           codepoint == 0x205F || codepoint == 0x3000;
}

ovstorage_status_t ovstorage_set_stack_persistence_id(
    ovstorage_stack_t *stack,
    const char *persistence_id,
    ovstorage_error_t *out_error)
{
    char *copy = NULL;
    size_t length;

    if (stack == NULL ||
        (persistence_id != NULL && !ovc_stack_utf8_is_valid(persistence_id))) {
        return ovc_stack_error(out_error, OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "persistence_id requires a stack and a valid UTF-8 string");
    }
    if (persistence_id != NULL && persistence_id[0] != '\0') {
        length = strlen(persistence_id);
        const unsigned char *first = (const unsigned char *)persistence_id;
        const unsigned char *last = first + length - 1;
        while ((*last & 0xC0) == 0x80) {
            --last;
        }
        if (ovc_stack_unicode_whitespace(first) || ovc_stack_unicode_whitespace(last)) {
            return ovc_stack_error(out_error, OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                   "persistence_id must not begin or end with whitespace");
        }
        copy = ovc_stack_string_duplicate(persistence_id);
        if (copy == NULL) {
            return ovc_stack_error(out_error, OVSTORAGE_STATUS_INTERNAL,
                                   "out of memory recording persistence_id");
        }
    }
    free(stack->persistence_id);
    stack->persistence_id = copy;
    ovc_stack_success(out_error);
    return OVSTORAGE_STATUS_OK;
}

ovstorage_status_t ovstorage_add_layer_to_stack(ovstorage_stack_t *stack,
                                              const ovstorage_registry_t *registry,
                                              const char *instance_id,
                                              const char *kind,
                                              ovstorage_error_t *out_error)
{
    const ovc_layer_factory *pinned_factory;
    const ovc_layer_factory *resolved_factory;
    ovc_layer_factory *retained_factory;
    ovc_connection_schema *connection_schemas;
    size_t connection_schema_count;
    char *instance_copy;
    ovc_stack_layer *layer;
    ovstorage_status_t status;

    if (stack == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack must not be null");
    }
    if (registry == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "registry must not be null");
    }
    status = ovc_stack_validate_string(instance_id,
                                       "instance_id",
                                       out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    status = ovc_stack_validate_string(kind, "kind", out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }

    resolved_factory = ovc_registry_find_factory(registry, kind);
    if (resolved_factory == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "no factory registered for kind `%s`",
                               kind);
    }
    if (ovc_stack_find_layer(stack, instance_id) != NULL) {
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_ALREADY_EXISTS,
            "a layer named `%s` is already declared",
            instance_id);
    }

    instance_copy = ovc_stack_string_duplicate(instance_id);
    if (instance_copy == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording a layer name");
    }
    pinned_factory = ovc_stack_find_pinned_factory(stack, kind);
    if (pinned_factory == NULL) {
        pinned_factory = resolved_factory;
    }
    retained_factory = ovc_layer_factory_retain(pinned_factory);
    if (retained_factory == NULL) {
        free(instance_copy);
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "factory reference count overflow");
    }
    status = ovc_stack_reserve_layers(stack, out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        ovc_layer_factory_release(retained_factory);
        free(instance_copy);
        return status;
    }
    status = ovc_stack_snapshot_connection_schemas(stack, registry,
                                                   &connection_schemas,
                                                   &connection_schema_count,
                                                   out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        ovc_layer_factory_release(retained_factory);
        free(instance_copy);
        return status;
    }

    layer = &stack->layers[stack->layer_count];
    memset(layer, 0, sizeof(*layer));
    layer->instance_id = instance_copy;
    layer->factory = retained_factory;
    /* The Registry cached this value directly from the factory descriptor. */
    layer->layer_type = resolved_factory->layer_type;
    ++stack->layer_count;
    ovc_stack_connection_schemas_clear(stack->connection_schemas,
                                        stack->connection_schema_count);
    stack->connection_schemas = connection_schemas;
    stack->connection_schema_count = connection_schema_count;
    ovc_stack_success(out_error);
    return OVSTORAGE_STATUS_OK;
}

ovstorage_status_t ovstorage_add_layer_config_to_stack(
    ovstorage_stack_t *stack,
    const char *instance_id,
    const char *key,
    ovstorage_config_value_t *value,
    ovstorage_error_t *out_error)
{
    ovc_stack_layer *layer;
    ovc_config_entry *entries;
    char *key_copy;
    size_t capacity;
    size_t index;
    ovstorage_status_t status;

    if (stack == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack must not be null");
    }
    status = ovc_stack_validate_string(instance_id,
                                       "instance_id",
                                       out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    status = ovc_stack_validate_string(key, "key", out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    if (value == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "config value must not be null");
    }
    status = ovc_stack_require_layer(stack,
                                     instance_id,
                                     &layer,
                                     out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    for (index = 0; index < layer->config_len; ++index) {
        if (strcmp(layer->config[index].key, key) == 0) {
            ovstorage_destroy_config_value(layer->config[index].value);
            layer->config[index].value = value;
            ovc_stack_success(out_error);
            return OVSTORAGE_STATUS_OK;
        }
    }
    key_copy = ovc_stack_string_duplicate(key);
    if (key_copy == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording a layer config key");
    }
    if (layer->config_len == layer->config_capacity) {
        capacity = layer->config_capacity == 0
                       ? 4
                       : layer->config_capacity * 2;
        if (capacity < layer->config_capacity ||
            capacity > SIZE_MAX / sizeof(*entries)) {
            free(key_copy);
            return ovc_stack_error(out_error,
                                   OVSTORAGE_STATUS_INTERNAL,
                                   "stack layer config capacity overflow");
        }
        entries = (ovc_config_entry *)realloc(
            layer->config, capacity * sizeof(*entries));
        if (entries == NULL) {
            free(key_copy);
            return ovc_stack_error(out_error,
                                   OVSTORAGE_STATUS_INTERNAL,
                                   "out of memory recording layer config");
        }
        layer->config = entries;
        layer->config_capacity = capacity;
    }
    layer->config[layer->config_len].key = key_copy;
    layer->config[layer->config_len].value = value;
    ++layer->config_len;
    ovc_stack_success(out_error);
    return OVSTORAGE_STATUS_OK;
}

ovstorage_status_t ovstorage_set_stack_root(ovstorage_stack_t *stack,
                                          const char *instance_id,
                                          ovstorage_error_t *out_error)
{
    char *instance_copy;
    ovc_stack_layer *layer;
    ovstorage_status_t status;

    if (stack == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack must not be null");
    }
    status = ovc_stack_validate_string(instance_id,
                                       "instance_id",
                                       out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    status = ovc_stack_require_layer(stack,
                                     instance_id,
                                     &layer,
                                     out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    (void)layer;

    instance_copy = ovc_stack_string_duplicate(instance_id);
    if (instance_copy == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording the root layer");
    }
    free(stack->root_id);
    stack->root_id = instance_copy;
    ovc_stack_success(out_error);
    return OVSTORAGE_STATUS_OK;
}

ovstorage_status_t ovstorage_set_stack_inner(ovstorage_stack_t *stack,
                                           const char *wrapper_id,
                                           const char *inner_id,
                                           ovstorage_error_t *out_error)
{
    char *inner_copy;
    ovc_stack_layer *inner;
    ovc_stack_layer *wrapper;
    ovstorage_status_t status;

    if (stack == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack must not be null");
    }
    status = ovc_stack_validate_string(wrapper_id,
                                       "wrapper_id",
                                       out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    status = ovc_stack_validate_string(inner_id, "inner_id", out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    status = ovc_stack_require_layer(stack, inner_id, &inner, out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    (void)inner;
    status = ovc_stack_require_layer(stack,
                                     wrapper_id,
                                     &wrapper,
                                     out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    if (wrapper->layer_type != OvStoragePlugin_LayerType_Wrapper) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "layer `%s` is not a Wrapper layer",
                               wrapper_id);
    }

    inner_copy = ovc_stack_string_duplicate(inner_id);
    if (inner_copy == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording a wrapper edge");
    }
    free(wrapper->inner_id);
    wrapper->inner_id = inner_copy;
    ovc_stack_success(out_error);
    return OVSTORAGE_STATUS_OK;
}

ovstorage_status_t ovstorage_set_stack_children(ovstorage_stack_t *stack,
                                              const char *router_id,
                                              const char *const *child_ids,
                                              size_t child_count,
                                              ovstorage_error_t *out_error)
{
    char **children;
    ovc_stack_layer *child;
    ovc_stack_layer *router;
    ovstorage_status_t status;
    size_t index;

    if (stack == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack must not be null");
    }
    status = ovc_stack_validate_string(router_id,
                                       "router_id",
                                       out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    if (child_count != 0 && child_ids == NULL) {
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "child_ids must not be null when child_count is nonzero");
    }
    if (child_count > SIZE_MAX / sizeof(*children)) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "router child count overflow");
    }

    children = NULL;
    if (child_count != 0) {
        children = (char **)calloc(child_count, sizeof(*children));
        if (children == NULL) {
            return ovc_stack_error(out_error,
                                   OVSTORAGE_STATUS_INTERNAL,
                                   "out of memory recording router edges");
        }
    }
    for (index = 0; index < child_count; ++index) {
        status = ovc_stack_validate_string(child_ids[index],
                                           "child_id",
                                           out_error);
        if (status != OVSTORAGE_STATUS_OK) {
            ovc_stack_child_ids_destroy(children, child_count);
            return status;
        }
        status = ovc_stack_require_layer(stack,
                                         child_ids[index],
                                         &child,
                                         out_error);
        if (status != OVSTORAGE_STATUS_OK) {
            ovc_stack_child_ids_destroy(children, child_count);
            return status;
        }
        (void)child;
        children[index] = ovc_stack_string_duplicate(child_ids[index]);
        if (children[index] == NULL) {
            ovc_stack_child_ids_destroy(children, child_count);
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INTERNAL,
                "out of memory recording a router child name");
        }
    }

    status = ovc_stack_require_layer(stack, router_id, &router, out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        ovc_stack_child_ids_destroy(children, child_count);
        return status;
    }
    if (router->layer_type != OvStoragePlugin_LayerType_Router) {
        ovc_stack_child_ids_destroy(children, child_count);
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "layer `%s` is not a Router layer",
                               router_id);
    }

    ovc_stack_child_ids_destroy(router->child_ids, router->child_count);
    router->child_ids = children;
    router->child_count = child_count;
    ovc_stack_success(out_error);
    return OVSTORAGE_STATUS_OK;
}

ovstorage_status_t ovstorage_add_connection_to_stack(ovstorage_stack_t *stack,
                                                   const char *target,
                                                   ovstorage_connection_request_t **request_slot,
                                                   ovstorage_error_t *out_error)
{
    char *target_copy;
    ovc_stack_connection *connection;
    ovc_stack_layer *target_layer;
    ovstorage_connection_request_t *request;
    ovstorage_status_t status;

    request = (request_slot == NULL) ? NULL : *request_slot;
    if (stack == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack must not be null");
    }
    status = ovc_stack_validate_string(target, "target", out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    status = ovc_stack_require_layer(stack,
                                     target,
                                     &target_layer,
                                     out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    (void)target_layer;
    if (request == NULL || request->consumed) {
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "request must not be null or already consumed");
    }

    target_copy = ovc_stack_string_duplicate(target);
    if (target_copy == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory recording a connection target");
    }
    status = ovc_stack_reserve_connections(stack, out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        free(target_copy);
        return status;
    }

    /*
     * This is the ownership commit point.  Every operation that can fail has
     * completed, so a false result still leaves the request with its caller,
     * while success transfers it to the Stack without a later error path.
     * Clearing the caller's slot is the signal that the transfer happened,
     * so the caller's cleanup is an unconditional destroy of whatever the
     * slot still holds.
     */
    if (!ovc_connection_request_mark_consumed(request)) {
        free(target_copy);
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "request must not be null or already consumed");
    }
    *request_slot = NULL;
    connection = &stack->connections[stack->connection_count];
    connection->target = target_copy;
    connection->request = request;
    ++stack->connection_count;
    ovc_stack_success(out_error);
    return OVSTORAGE_STATUS_OK;
}

/* ------------------------------------------------------------------------- */
/* Stack finalization. */

/*
 * dispatch.c owns the opaque public handle representation.  Keeping this
 * constructor private lets the recording half of the builder remain ignorant
 * of the handle's operation-drain and stream-pump bookkeeping. On success the
 * handle takes ownership of the connection schemas; failure leaves them alone.
 */
ovstorage_layer_handle_t *ovc_dispatch_layer_handle_create(
    OvStoragePlugin_LayerHandle root,
    ovc_layer_factory *const *factories,
    size_t factory_count,
    const char *product_name,
    const char *product_version,
    const char *persistence_id,
    ovc_connection_schema *connection_schemas,
    size_t connection_schema_count);

typedef struct ovc_stack_build_state {
    ovstorage_stack_t *stack;
    unsigned char *visits;
    unsigned char *owned;
    OvStoragePlugin_LayerHandle *handles;
    /* Borrowed view of the async build's token; NULL for the blocking
     * entry, whose caller has no cancellation handle. */
    const OvStoragePlugin_CancelTokenFFI *cancel;
} ovc_stack_build_state;

/*
 * Heap-owned state behind one build-time async plugin slot call
 * (`list_address_roots`, `add_connection`).
 *
 * Two owners hold independent references: the build thread that issued the
 * call, and the plugin's `on_complete`.  Either may release first and the
 * last release frees the state, so a build thread that stops waiting leaves
 * nothing for a late completion to write through, and a completion that
 * never arrives cannot keep the build thread parked.  That is what lets the
 * build abandon a Layer which ignores the cancellation token it was handed.
 *
 * `discard` reclaims an outcome no waiter reads; the payload type is fixed
 * per slot, so each call site supplies the matching reclaimer.
 */
typedef void (*ovc_stack_build_slot_discard_fn)(
    void *result,
    OvStoragePlugin_Error *error);

typedef struct ovc_stack_build_slot {
    ovc_mutex mutex;
    ovc_cond changed;
    unsigned references;
    int fired;
    int canceled;
    void *result;
    OvStoragePlugin_Error *error;
    ovc_stack_build_slot_discard_fn discard;
    /*
     * The Layer whose call is outstanding, adopted when the build thread
     * abandons the wait, so it outlives the partial build and the plugin
     * still owns live state when it completes.
     *
     * That handle is the root of an adopted SUBTREE, and the layers inside it
     * can come from other factories and other plugins than its own — a
     * quarantined wrapper holds a child some other plugin built.  Releasing
     * any of those factories runs its plugin's `drop`, so the quarantine
     * retains every factory the Stack resolved (the superset the built root
     * handle also takes) rather than just the outstanding layer's.
     */
    OvStoragePlugin_LayerHandle quarantine;
    ovc_layer_factory **quarantine_factories;
    size_t quarantine_factory_count;
    size_t quarantine_factory_capacity;
} ovc_stack_build_slot;

/*
 * Every ovc_stack_abi_* helper handles values that cross the plugin ABI in
 * one direction or the other: request payloads the Layer adopts (built with
 * ovc_abi_alloc, released here only on a pre-adoption failure path) and
 * plugin-minted results/errors this file reclaims.  Both sides must use the
 * plugin-ABI allocator pair (ovc_abi_alloc/ovc_abi_free); host-internal
 * bookkeeping in this file stays on plain malloc/free.
 */
static void ovc_stack_abi_str_clear(OvStoragePlugin_Str *value)
{
    if (value == NULL) {
        return;
    }
    ovc_abi_free(value->ptr);
    value->ptr = NULL;
    value->len = 0;
}

static void ovc_stack_abi_bytes_clear(OvStoragePlugin_Bytes *value,
                                      bool secure)
{
    if (value == NULL) {
        return;
    }
    if (secure && value->ptr != NULL) {
        ovc_secure_zero(value->ptr, value->len);
    }
    ovc_abi_free(value->ptr);
    value->ptr = NULL;
    value->len = 0;
}

static void ovc_stack_abi_key_values_clear(
    OvStoragePlugin_KeyValueList *values)
{
    size_t index;

    if (values == NULL) {
        return;
    }
    for (index = 0; index < values->len; ++index) {
        ovc_stack_abi_str_clear(&values->ptr[index].key);
        ovc_stack_abi_str_clear(&values->ptr[index].value);
    }
    ovc_abi_free(values->ptr);
    values->ptr = NULL;
    values->len = 0;
}

/* The plugin minted this error, so its buffers are plugin-ABI allocations.
 * The field teardown is ovc_pval_error_clear's, so this surface cannot fall
 * behind a field added to the struct; only the heap shell is this
 * function's own. */
static void ovc_stack_plugin_error_destroy(OvStoragePlugin_Error *error)
{
    if (error == NULL) {
        return;
    }
    ovc_pval_error_clear(error);
    ovc_abi_free(error);
}

static ovstorage_status_t ovc_stack_plugin_failure(
    ovstorage_error_t *out_error,
    OvStoragePlugin_Error *plugin_error,
    const char *operation,
    const char *layer_name)
{
    ovstorage_status_t status;
    int message_length;

    status = plugin_error == NULL
                 ? OVSTORAGE_STATUS_INTERNAL
                 : ovc_status_from_plugin_code(plugin_error->code);
    message_length = 0;
    if (plugin_error != NULL && plugin_error->message_ptr != NULL) {
        message_length = plugin_error->message_len > 700
                             ? 700
                             : (int)plugin_error->message_len;
    }
    ovc_stack_error(out_error,
                    status,
                    "%s for layer `%s` failed%s%.*s",
                    operation,
                    layer_name,
                    message_length == 0 ? "" : ": ",
                    message_length,
                    message_length == 0 ? "" : plugin_error->message_ptr);
    /* Report the plugin's fine-grained code name rather than the coarse
     * status-derived one ovc_stack_error recorded. */
    if (out_error != NULL && plugin_error != NULL) {
        out_error->code_name = ovc_plugin_error_code_name(plugin_error->code);
    }
    ovc_stack_plugin_error_destroy(plugin_error);
    return status;
}

static bool ovc_stack_abi_str_copy(OvStoragePlugin_Str *out,
                                   const char *bytes,
                                   size_t len)
{
    size_t allocation_size;

    out->ptr = NULL;
    out->len = 0;
    if (bytes == NULL && len != 0) {
        return false;
    }
    allocation_size = len == 0 ? 1 : len;
    out->ptr = (char *)ovc_abi_alloc(allocation_size);
    if (out->ptr == NULL) {
        return false;
    }
    if (len == 0) {
        out->ptr[0] = '\0';
    } else {
        memcpy(out->ptr, bytes, len);
    }
    out->len = len;
    return true;
}

static bool ovc_stack_abi_bytes_copy(OvStoragePlugin_Bytes *out,
                                     const uint8_t *bytes,
                                     size_t len)
{
    size_t allocation_size;

    out->ptr = NULL;
    out->len = 0;
    if (bytes == NULL && len != 0) {
        return false;
    }
    allocation_size = len == 0 ? 1 : len;
    out->ptr = (uint8_t *)ovc_abi_alloc(allocation_size);
    if (out->ptr == NULL) {
        return false;
    }
    if (len == 0) {
        out->ptr[0] = 0;
    } else {
        memcpy(out->ptr, bytes, len);
    }
    out->len = len;
    return true;
}

static void ovc_stack_abi_config_value_clear(
    OvStoragePlugin_ConfigValue *value)
{
    if (value == NULL) {
        return;
    }
    if (value->tag == OvStoragePlugin_ConfigValueTag_String) {
        ovc_stack_abi_str_clear(&value->string_value);
    } else if (value->tag == OvStoragePlugin_ConfigValueTag_Toml) {
        ovc_stack_abi_str_clear(&value->toml_value);
    }
    memset(value, 0, sizeof(*value));
}

static bool ovc_stack_abi_config_value_copy(
    OvStoragePlugin_ConfigValue *out,
    const ovstorage_config_value_t *value)
{
    memset(out, 0, sizeof(*out));
    if (value == NULL) {
        return false;
    }
    switch (value->kind) {
    case OVSTORAGE_CONFIG_VALUE_KIND_STRING:
        out->tag = OvStoragePlugin_ConfigValueTag_String;
        return ovc_stack_abi_str_copy(&out->string_value,
                                      value->payload.string,
                                      strlen(value->payload.string));
    case OVSTORAGE_CONFIG_VALUE_KIND_INT:
        out->tag = OvStoragePlugin_ConfigValueTag_Int;
        out->int_value = value->payload.integer;
        return true;
    case OVSTORAGE_CONFIG_VALUE_KIND_BOOL:
        out->tag = OvStoragePlugin_ConfigValueTag_Bool;
        out->bool_value = value->payload.boolean;
        return true;
    case OVSTORAGE_CONFIG_VALUE_KIND_TOML:
        out->tag = OvStoragePlugin_ConfigValueTag_Toml;
        return ovc_stack_abi_str_copy(&out->toml_value,
                                      value->payload.string,
                                      strlen(value->payload.string));
    default:
        return false;
    }
}

static void ovc_stack_abi_config_list_clear(
    OvStoragePlugin_List_ConnectionConfigEntry *config)
{
    size_t index;

    if (config == NULL) {
        return;
    }
    for (index = 0; index < config->len; ++index) {
        ovc_stack_abi_str_clear(&config->ptr[index].key);
        ovc_stack_abi_config_value_clear(&config->ptr[index].value);
    }
    ovc_abi_free(config->ptr);
    config->ptr = NULL;
    config->len = 0;
}

static bool ovc_stack_abi_config_entries_copy(
    OvStoragePlugin_List_ConnectionConfigEntry *out,
    const ovc_config_entry *config,
    size_t config_len)
{
    size_t allocation_count;
    size_t index;

    memset(out, 0, sizeof(*out));
    allocation_count = config_len == 0 ? 1 : config_len;
    if (allocation_count > SIZE_MAX / sizeof(*out->ptr)) {
        return false;
    }
    out->ptr = (OvStoragePlugin_ConnectionConfigEntry *)ovc_abi_alloc(
        allocation_count * sizeof(*out->ptr));
    if (out->ptr == NULL) {
        return false;
    }
    memset(out->ptr, 0, allocation_count * sizeof(*out->ptr));
    for (index = 0; index < config_len; ++index) {
        if (!ovc_stack_abi_str_copy(&out->ptr[index].key,
                                    config[index].key,
                                    strlen(config[index].key)) ||
            !ovc_stack_abi_config_value_copy(
                &out->ptr[index].value,
                config[index].value)) {
            out->len = index + 1;
            ovc_stack_abi_config_list_clear(out);
            return false;
        }
        out->len = index + 1;
    }
    return true;
}

static bool ovc_stack_host_config_copy(
    OvStoragePlugin_List_ConnectionConfigEntry *out,
    const ovc_config_entry *config,
    size_t config_len,
    const ovstorage_stack_t *stack,
    bool kind_declares);

static void ovc_stack_abi_secret_value_clear(
    OvStoragePlugin_SecretValue *value)
{
    if (value == NULL) {
        return;
    }
    switch (value->tag) {
    case OvStoragePlugin_SecretValueTag_Bytes:
        ovc_stack_abi_bytes_clear(&value->bytes.bytes, true);
        break;
    case OvStoragePlugin_SecretValueTag_OAuthToken:
        ovc_stack_abi_bytes_clear(&value->oauth_token.token.bytes, true);
        if (value->oauth_token.refresh.present) {
            ovc_stack_abi_bytes_clear(
                &value->oauth_token.refresh.value.bytes, true);
        }
        break;
    case OvStoragePlugin_SecretValueTag_File:
        ovc_stack_abi_bytes_clear(&value->file.bytes, true);
        break;
    case OvStoragePlugin_SecretValueTag_MtlsCertPair:
        ovc_stack_abi_bytes_clear(&value->mtls_cert_pair.cert_pem.bytes,
                                  true);
        ovc_stack_abi_bytes_clear(&value->mtls_cert_pair.key_pem.bytes,
                                  true);
        break;
    case OvStoragePlugin_SecretValueTag_SystemIdentity:
    default:
        break;
    }
    memset(value, 0, sizeof(*value));
}

static bool ovc_stack_abi_secret_value_copy(
    OvStoragePlugin_SecretValue *out,
    const ovstorage_secret_value_t *value)
{
    uint64_t expires_ms;

    memset(out, 0, sizeof(*out));
    if (value == NULL) {
        return false;
    }
    switch (value->kind) {
    case OVC_SECRET_VALUE_BYTES:
        out->tag = OvStoragePlugin_SecretValueTag_Bytes;
        return ovc_stack_abi_bytes_copy(&out->bytes.bytes,
                                        value->payload.bytes.data,
                                        value->payload.bytes.len);
    case OVC_SECRET_VALUE_OAUTH_TOKEN:
        out->tag = OvStoragePlugin_SecretValueTag_OAuthToken;
        if (!ovc_stack_abi_bytes_copy(
                &out->oauth_token.token.bytes,
                value->payload.oauth_token.token.data,
                value->payload.oauth_token.token.len)) {
            return false;
        }
        if (value->payload.oauth_token.has_refresh) {
            out->oauth_token.refresh.present = true;
            if (!ovc_stack_abi_bytes_copy(
                    &out->oauth_token.refresh.value.bytes,
                    value->payload.oauth_token.refresh.data,
                    value->payload.oauth_token.refresh.len)) {
                ovc_stack_abi_secret_value_clear(out);
                return false;
            }
        }
        if (value->payload.oauth_token.has_expires_at) {
            expires_ms =
                value->payload.oauth_token.expires_at_unix_nanos /
                UINT64_C(1000000);
            if (expires_ms > (uint64_t)INT64_MAX) {
                ovc_stack_abi_secret_value_clear(out);
                return false;
            }
            out->oauth_token.expires_at_unix_ms.present = true;
            out->oauth_token.expires_at_unix_ms.value =
                (int64_t)expires_ms;
        }
        return true;
    case OVC_SECRET_VALUE_FILE:
        out->tag = OvStoragePlugin_SecretValueTag_File;
        return ovc_stack_abi_bytes_copy(&out->file.bytes,
                                        value->payload.bytes.data,
                                        value->payload.bytes.len);
    case OVC_SECRET_VALUE_MTLS_CERT_PAIR:
        out->tag = OvStoragePlugin_SecretValueTag_MtlsCertPair;
        if (!ovc_stack_abi_bytes_copy(
                &out->mtls_cert_pair.cert_pem.bytes,
                value->payload.mtls_cert_pair.cert_pem.data,
                value->payload.mtls_cert_pair.cert_pem.len) ||
            !ovc_stack_abi_bytes_copy(
                &out->mtls_cert_pair.key_pem.bytes,
                value->payload.mtls_cert_pair.key_pem.data,
                value->payload.mtls_cert_pair.key_pem.len)) {
            ovc_stack_abi_secret_value_clear(out);
            return false;
        }
        return true;
    case OVC_SECRET_VALUE_SYSTEM_IDENTITY:
        out->tag = OvStoragePlugin_SecretValueTag_SystemIdentity;
        return true;
    default:
        return false;
    }
}

static void ovc_stack_abi_secret_bundle_clear(
    OvStoragePlugin_SecretBundle *bundle)
{
    size_t index;

    if (bundle == NULL) {
        return;
    }
    for (index = 0; index < bundle->entries.len; ++index) {
        ovc_stack_abi_str_clear(&bundle->entries.ptr[index].field);
        ovc_stack_abi_secret_value_clear(
            &bundle->entries.ptr[index].value);
    }
    ovc_abi_free(bundle->entries.ptr);
    bundle->entries.ptr = NULL;
    bundle->entries.len = 0;
}

static bool ovc_stack_abi_secret_bundle_copy(
    OvStoragePlugin_SecretBundle *out,
    const ovstorage_secret_bundle_t *bundle)
{
    size_t allocation_count;
    size_t index;

    memset(out, 0, sizeof(*out));
    allocation_count = bundle->len == 0 ? 1 : bundle->len;
    if (allocation_count > SIZE_MAX / sizeof(*out->entries.ptr)) {
        return false;
    }
    out->entries.ptr = (OvStoragePlugin_SecretBundleEntry *)ovc_abi_alloc(
        allocation_count * sizeof(*out->entries.ptr));
    if (out->entries.ptr == NULL) {
        return false;
    }
    memset(out->entries.ptr, 0, allocation_count * sizeof(*out->entries.ptr));
    for (index = 0; index < bundle->len; ++index) {
        if (!ovc_stack_abi_str_copy(
                &out->entries.ptr[index].field,
                bundle->entries[index].key,
                strlen(bundle->entries[index].key)) ||
            !ovc_stack_abi_secret_value_copy(
                &out->entries.ptr[index].value,
                bundle->entries[index].value)) {
            out->entries.len = index + 1;
            ovc_stack_abi_secret_bundle_clear(out);
            return false;
        }
        out->entries.len = index + 1;
    }
    return true;
}

static void ovc_stack_abi_connection_request_clear(
    OvStoragePlugin_ConnectionRequest *request)
{
    if (request == NULL) {
        return;
    }
    ovc_stack_abi_str_clear(&request->backend_kind);
    ovc_stack_abi_config_list_clear(&request->config);
    ovc_stack_abi_secret_bundle_clear(&request->credentials);
    if (request->display_name.present) {
        ovc_stack_abi_str_clear(&request->display_name.value);
    }
    memset(request, 0, sizeof(*request));
}

/* Serialize a recorded connection with stack metadata for its backend. */
static bool ovc_stack_abi_connection_request_copy(
    OvStoragePlugin_ConnectionRequest *out,
    const ovstorage_connection_request_t *request,
    const ovstorage_stack_t *stack,
    bool kind_declares)
{
    memset(out, 0, sizeof(*out));
    if (!ovc_stack_abi_str_copy(&out->backend_kind,
                                request->backend_kind,
                                strlen(request->backend_kind)) ||
        !ovc_stack_host_config_copy(&out->config,
                                       request->config,
                                       request->config_len,
                                       stack, kind_declares) ||
        !ovc_stack_abi_secret_bundle_copy(&out->credentials,
                                          &request->credentials)) {
        ovc_stack_abi_connection_request_clear(out);
        return false;
    }
    out->persist = request->persist;
    if (request->display_name != NULL) {
        out->display_name.present = true;
        if (!ovc_stack_abi_str_copy(&out->display_name.value,
                                    request->display_name,
                                    strlen(request->display_name))) {
            ovc_stack_abi_connection_request_clear(out);
            return false;
        }
    }
    return true;
}

static void ovc_stack_recorded_bundle_clear(ovstorage_secret_bundle_t *bundle)
{
    size_t secret_index;
    bool had_entries;

    if (bundle == NULL) {
        return;
    }
    had_entries = bundle->len != 0;
    for (secret_index = 0; secret_index < bundle->len; ++secret_index) {
        free(bundle->entries[secret_index].key);
        ovstorage_destroy_secret_value(bundle->entries[secret_index].value);
    }
    free(bundle->entries);
    bundle->entries = NULL;
    bundle->len = 0;
    bundle->capacity = 0;
    /* Only a bundle that actually carried secrets is poisoned: an empty
     * bundle re-serializes identically on a retry, so wiping it loses
     * nothing and config-only connections must survive a failed build. */
    if (had_entries) {
        bundle->consumed = true;
    }
}

static void ovc_stack_recorded_credentials_clear(ovstorage_stack_t *stack)
{
    size_t connection_index;

    if (stack == NULL) {
        return;
    }
    for (connection_index = 0;
         connection_index < stack->connection_count;
         ++connection_index) {
        if (stack->connections[connection_index].request == NULL) {
            continue;
        }
        ovc_stack_recorded_bundle_clear(
            &stack->connections[connection_index].request->credentials);
    }
}

static ovstorage_status_t ovc_stack_consumed_credentials_error(
    ovstorage_error_t *out_error,
    const char *target)
{
    return ovc_stack_error(
        out_error,
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        "connection credentials for `%s` were consumed by a failed build; "
        "destroy this Stack and rebuild it with fresh credentials",
        target);
}

/*
 * A failed build wipes every recorded bundle (credential hygiene) and marks it
 * consumed.  The public contract still leaves the caller owning the Stack
 * after an error, so a rebuild is legal -- but it must fail loudly here
 * rather than silently serialize an empty SecretBundle into add_connection.
 */
static ovstorage_status_t ovc_stack_reject_consumed_credentials(
    const ovstorage_stack_t *stack,
    ovstorage_error_t *out_error)
{
    size_t connection_index;

    for (connection_index = 0;
         connection_index < stack->connection_count;
         ++connection_index) {
        const ovc_stack_connection *connection;

        connection = &stack->connections[connection_index];
        if (connection->request != NULL &&
            connection->request->credentials.consumed) {
            return ovc_stack_consumed_credentials_error(
                out_error, connection->target);
        }
    }
    return OVSTORAGE_STATUS_OK;
}

static size_t ovc_stack_layer_index(const ovstorage_stack_t *stack,
                                    const char *instance_id)
{
    size_t index;

    for (index = 0; index < stack->layer_count; ++index) {
        if (strcmp(stack->layers[index].instance_id, instance_id) == 0) {
            return index;
        }
    }
    return SIZE_MAX;
}

static int ovc_stack_key_compare(const void *left, const void *right)
{
    return strcmp(*(const char *const *)left, *(const char *const *)right);
}

/* Write `keys` as a comma-separated list of `` `key` `` into `out`, or only
 * measure the list when `out` is NULL, and return its length without a
 * terminator.  Every key is written whole.  SIZE_MAX reports a list too long
 * to measure. */
static size_t ovc_stack_key_list(const char *const *keys,
                                 size_t count,
                                 char *out)
{
    size_t length = 0;
    size_t index;

    for (index = 0; index < count; ++index) {
        size_t key_len = strlen(keys[index]);
        size_t separator_len = length == 0 ? 0 : 2;

        if (key_len > SIZE_MAX - length - separator_len - 2) {
            return SIZE_MAX;
        }
        if (out != NULL) {
            if (separator_len != 0) {
                memcpy(out + length, ", ", separator_len);
            }
            out[length + separator_len] = '`';
            memcpy(out + length + separator_len + 1, keys[index], key_len);
            out[length + separator_len + 1 + key_len] = '`';
        }
        length += separator_len + key_len + 2;
    }
    return length;
}

/* Refuse a wrapper or router layer whose config holds a key its kind does not
 * declare.  A kind declares the keys its factory reads in its descriptor's
 * config_schema; the reserved product identity keys are the host's and are
 * accepted on every layer.  Any other key is a misspelling or a setting that
 * belongs to another kind, and a factory that ignored it would keep the
 * default the operator meant to change.  This runs before any factory is
 * called, so it covers every plugin's kinds.
 *
 * A backend layer is not checked here.  Its table is a static connection for
 * the kind plus the layer's own policy keys (the scheme-fallback grants and
 * their tunables), and its config_schema is the kind's connection schema,
 * which does not list the policy keys, so the schema alone cannot say what a
 * backend table may hold.
 *
 * The refusal names every undeclared key whole, in byte order, and is built
 * to its own length rather than through ovc_stack_error's fixed buffer, which
 * would cut a long key short.  StackBuilder's validate_config_keys in
 * ovstorage-layer is the Rust host's copy of this rule and produces the same
 * text. */
static ovstorage_status_t ovc_stack_validate_layer_config(
    const ovc_stack_layer *layer,
    ovstorage_error_t *out_error)
{
    static const char format[] =
        "layer `%s` (kind `%.*s`) sets unknown config key ";
    const char **unknown;
    const char *kind;
    char *message;
    size_t count = 0;
    size_t index;
    size_t keys_len;
    int kind_len;
    int prefix_len;

    if (layer->layer_type == OvStoragePlugin_LayerType_Backend) {
        return OVSTORAGE_STATUS_OK;
    }
    for (index = 0; index < layer->config_len; ++index) {
        const char *key = layer->config[index].key;

        if (!ovc_config_key_is_product_identity(key) &&
            !ovc_factory_declares_config_key(layer->factory, key)) {
            ++count;
        }
    }
    if (count == 0) {
        return OVSTORAGE_STATUS_OK;
    }
    /* Sets the code; the message follows when it can be built. */
    (void)ovc_stack_error(out_error, OVSTORAGE_STATUS_INVALID_ARGUMENT, NULL);
    if (out_error == NULL || count > SIZE_MAX / sizeof(*unknown)) {
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    }
    unknown = (const char **)malloc(count * sizeof(*unknown));
    if (unknown == NULL) {
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    }
    count = 0;
    for (index = 0; index < layer->config_len; ++index) {
        const char *key = layer->config[index].key;

        if (!ovc_config_key_is_product_identity(key) &&
            !ovc_factory_declares_config_key(layer->factory, key)) {
            unknown[count++] = key;
        }
    }
    qsort(unknown, count, sizeof(*unknown), ovc_stack_key_compare);
    kind = layer->factory->kind.ptr == NULL ? "" : layer->factory->kind.ptr;
    kind_len = layer->factory->kind.len > INT_MAX
                   ? INT_MAX
                   : (int)layer->factory->kind.len;
    prefix_len = snprintf(NULL, 0, format, layer->instance_id, kind_len, kind);
    keys_len = ovc_stack_key_list(unknown, count, NULL);
    if (prefix_len < 0 || keys_len == SIZE_MAX ||
        keys_len > SIZE_MAX - (size_t)prefix_len - 1) {
        free(unknown);
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    }
    message = (char *)malloc((size_t)prefix_len + keys_len + 1);
    if (message == NULL) {
        free(unknown);
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    }
    (void)snprintf(message, (size_t)prefix_len + 1, format, layer->instance_id,
                   kind_len, kind);
    (void)ovc_stack_key_list(unknown, count, message + prefix_len);
    message[(size_t)prefix_len + keys_len] = '\0';
    free(unknown);
    out_error->message = message;
    return OVSTORAGE_STATUS_INVALID_ARGUMENT;
}

static ovstorage_status_t ovc_stack_validate_layer_graph(
    ovc_stack_build_state *build,
    size_t index,
    ovstorage_error_t *out_error)
{
    ovc_stack_layer *layer;
    ovstorage_status_t status;
    size_t child_index;

    if (build->visits[index] == 1) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "layer graph contains a cycle at `%s`",
                               build->stack->layers[index].instance_id);
    }
    if (build->visits[index] == 2) {
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "layer `%s` is referenced more than once",
            build->stack->layers[index].instance_id);
    }
    build->visits[index] = 1;
    layer = &build->stack->layers[index];

    if (layer->factory == NULL ||
        layer->factory->layer_type != layer->layer_type) {
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "layer `%s` declares a mismatched layer_type",
            layer->instance_id);
    }
    status = ovc_stack_validate_layer_config(layer, out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    switch (layer->layer_type) {
    case OvStoragePlugin_LayerType_Backend:
        if (layer->inner_id != NULL || layer->child_count != 0) {
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "backend layer `%s` must not declare children",
                layer->instance_id);
        }
        break;
    case OvStoragePlugin_LayerType_Wrapper:
        if (layer->inner_id == NULL || layer->child_count != 0) {
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "wrapper layer `%s` must declare exactly one inner",
                layer->instance_id);
        }
        child_index = ovc_stack_layer_index(build->stack,
                                            layer->inner_id);
        if (child_index == SIZE_MAX) {
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "layer `%s` references undeclared inner `%s`",
                layer->instance_id,
                layer->inner_id);
        }
        status = ovc_stack_validate_layer_graph(build,
                                                child_index,
                                                out_error);
        if (status != OVSTORAGE_STATUS_OK) {
            return status;
        }
        break;
    case OvStoragePlugin_LayerType_Router:
        if (layer->inner_id != NULL) {
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "router layer `%s` must not declare an inner",
                layer->instance_id);
        }
        for (child_index = 0; child_index < layer->child_count;
             ++child_index) {
            size_t declared_index;

            declared_index = ovc_stack_layer_index(
                build->stack, layer->child_ids[child_index]);
            if (declared_index == SIZE_MAX) {
                return ovc_stack_error(
                    out_error,
                    OVSTORAGE_STATUS_INVALID_ARGUMENT,
                    "layer `%s` references undeclared child `%s`",
                    layer->instance_id,
                    layer->child_ids[child_index]);
            }
            status = ovc_stack_validate_layer_graph(build,
                                                    declared_index,
                                                    out_error);
            if (status != OVSTORAGE_STATUS_OK) {
                return status;
            }
        }
        break;
    default:
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "layer `%s` has an unknown layer_type",
                               layer->instance_id);
    }
    build->visits[index] = 2;
    return OVSTORAGE_STATUS_OK;
}

static ovstorage_status_t ovc_stack_validate_shape(
    ovc_stack_build_state *build,
    size_t *out_root_index,
    ovstorage_error_t *out_error)
{
    size_t root_index;
    size_t index;
    ovstorage_status_t status;

    if (build->stack->root_id == NULL) {
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "stack root not set; call ovstorage_set_stack_root before build");
    }
    root_index = ovc_stack_layer_index(build->stack,
                                       build->stack->root_id);
    if (root_index == SIZE_MAX) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack root `%s` is not declared",
                               build->stack->root_id);
    }
    status = ovc_stack_validate_layer_graph(build,
                                            root_index,
                                            out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    for (index = 0; index < build->stack->layer_count; ++index) {
        if (build->visits[index] != 2) {
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "layer `%s` is unreachable from root `%s`",
                build->stack->layers[index].instance_id,
                build->stack->root_id);
        }
    }
    for (index = 0; index < build->stack->connection_count; ++index) {
        if (ovc_stack_layer_index(build->stack,
                                  build->stack->connections[index].target) ==
            SIZE_MAX) {
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "connection target `%s` is not declared",
                build->stack->connections[index].target);
        }
    }
    *out_root_index = root_index;
    return OVSTORAGE_STATUS_OK;
}

static void ovc_stack_layer_handle_drop(OvStoragePlugin_LayerHandle *handle)
{
    if (handle == NULL || handle->vtable == NULL) {
        return;
    }
    if (handle->vtable->drop != NULL) {
        handle->vtable->drop(handle->state);
    }
    memset(handle, 0, sizeof(*handle));
}

/* A composite can retain a child in background work after its own handle
 * drops. Keep the child's factory alive until that child's actual ABI drop,
 * independently of the public Stack handle's factory references. */
typedef struct ovc_stack_pinned_layer {
    /* Must stay first for the passthrough slots. */
    OvStoragePlugin_LayerHandle inner;
    ovc_layer_factory *factory;
    OvStoragePlugin_LayerVTableV1 vtable;
} ovc_stack_pinned_layer;

static void ovc_stack_pinned_layer_drop(void *state)
{
    ovc_stack_pinned_layer *layer;

    layer = (ovc_stack_pinned_layer *)state;
    if (layer == NULL) {
        return;
    }
    ovc_stack_layer_handle_drop(&layer->inner);
    ovc_layer_factory_release(layer->factory);
    free(layer);
}

/* Adopt a validated handle only on success; failure leaves it caller-owned. */
static bool ovc_stack_layer_pin_factory(OvStoragePlugin_LayerHandle *handle,
                                        ovc_layer_factory *factory)
{
    ovc_stack_pinned_layer *layer;

    layer = (ovc_stack_pinned_layer *)calloc(1, sizeof(*layer));
    if (layer == NULL) {
        return false;
    }
    layer->factory = ovc_layer_factory_retain(factory);
    if (layer->factory == NULL) {
        free(layer);
        return false;
    }
    layer->inner = *handle;
    layer->vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
    /* Keep an absent optional slot absent: dispatch uses its presence to
     * decide where a call (including a pre-cancelled one) completes. */
    if (handle->vtable->root_info_for_cached != NULL) {
        layer->vtable.root_info_for_cached = ovc_passthrough_root_info_for_cached;
    }
    layer->vtable.watch_directory_push =
        ovstorage_passthrough_watch_directory_push;
    layer->vtable.drop = ovc_stack_pinned_layer_drop;
    handle->state = layer;
    handle->vtable = &layer->vtable;
    return true;
}

static bool ovc_stack_layer_handle_can_drop(
    const OvStoragePlugin_LayerHandle *handle)
{
    return handle != NULL && handle->vtable != NULL &&
           handle->vtable->struct_size >=
               offsetof(OvStoragePlugin_LayerVTableV1, drop) +
                   sizeof(handle->vtable->drop) &&
           handle->vtable->drop != NULL;
}

static bool ovc_stack_layer_handle_is_valid(
    const OvStoragePlugin_LayerHandle *handle)
{
    return handle != NULL && handle->vtable != NULL &&
           handle->vtable->struct_size >=
               sizeof(OvStoragePlugin_LayerVTableV1) &&
           handle->vtable->abi_version ==
               OVSTORAGE_PLUGIN_ABI_VERSION &&
           handle->vtable->drop != NULL &&
           handle->vtable->name != NULL &&
           handle->vtable->descriptor != NULL &&
           handle->vtable->owned_targets != NULL &&
           handle->vtable->root_info_for != NULL &&
           handle->vtable->list_kinds != NULL &&
           handle->vtable->list_address_roots != NULL &&
           handle->vtable->stat != NULL &&
           handle->vtable->read != NULL &&
           handle->vtable->write != NULL &&
           handle->vtable->write_stream != NULL &&
           handle->vtable->write_redirect != NULL &&
           handle->vtable->continue_write != NULL &&
           handle->vtable->delete_ != NULL &&
           handle->vtable->copy != NULL &&
           handle->vtable->rename != NULL &&
           handle->vtable->update_metadata != NULL &&
           handle->vtable->check_access != NULL &&
           handle->vtable->materialize != NULL &&
           handle->vtable->list_stream != NULL &&
           handle->vtable->list_versions != NULL &&
           handle->vtable->get_latest_version != NULL &&
           handle->vtable->watch_directory != NULL &&
           handle->vtable->watch_directory_push != NULL &&
           handle->vtable->current_access_token != NULL &&
           handle->vtable->create_directory != NULL &&
           handle->vtable->delete_directory != NULL &&
           handle->vtable->probe != NULL &&
           handle->vtable->add_connection != NULL &&
           handle->vtable->remove_connection != NULL &&
           handle->vtable->list_connections != NULL &&
           handle->vtable->update_connection_credentials != NULL &&
           handle->vtable->update_connection_attributes != NULL &&
           handle->vtable->authenticate_connection != NULL &&
           handle->vtable->invalidate_cached_metadata_subtree != NULL &&
           handle->vtable->replace_connection != NULL;
}

/* Copy host metadata without changing the recorded config. Product identity
 * overrides reserved keys; persistence_id fills only an absent connection key
 * declared by its backend. Layer creation passes false to copy only product info.
 * dispatch.c applies the same rules to runtime add_connection and probe. */
static bool ovc_stack_host_config_copy(
    OvStoragePlugin_List_ConnectionConfigEntry *out,
    const ovc_config_entry *config,
    size_t config_len,
    const ovstorage_stack_t *stack,
    bool kind_declares)
{
    ovc_config_entry *entries;
    size_t count = 0;
    size_t index;
    bool ok;
    bool has_product_identity =
        stack->product_name != NULL || stack->product_version != NULL;
    bool inject_persistence_id =
        stack->persistence_id != NULL && kind_declares;
    ovstorage_config_value_t name;
    ovstorage_config_value_t version;
    ovstorage_config_value_t persistence_id;

    if (!has_product_identity && !inject_persistence_id) {
        return ovc_stack_abi_config_entries_copy(out, config, config_len);
    }
    if (config_len > SIZE_MAX / sizeof(*entries) - 3) {
        return false;
    }
    entries = (ovc_config_entry *)calloc(config_len + 3, sizeof(*entries));
    if (entries == NULL) {
        return false;
    }
    for (index = 0; index < config_len; ++index) {
        if (strcmp(config[index].key, "persistence_id") == 0) {
            inject_persistence_id = false;
        }
        if (!has_product_identity ||
            !ovc_config_key_is_product_identity(config[index].key)) {
            entries[count++] = config[index];
        }
    }
    name.kind = OVSTORAGE_CONFIG_VALUE_KIND_STRING;
    name.payload.string = stack->product_name;
    version.kind = OVSTORAGE_CONFIG_VALUE_KIND_STRING;
    version.payload.string = stack->product_version;
    if (stack->product_name != NULL) {
        entries[count].key = "ovstorage_product_name";
        entries[count++].value = &name;
    }
    if (stack->product_version != NULL) {
        entries[count].key = "ovstorage_product_version";
        entries[count++].value = &version;
    }
    if (inject_persistence_id) {
        persistence_id.kind = OVSTORAGE_CONFIG_VALUE_KIND_STRING;
        persistence_id.payload.string = stack->persistence_id;
        entries[count].key = "persistence_id";
        entries[count++].value = &persistence_id;
    }
    ok = ovc_stack_abi_config_entries_copy(out, entries, count);
    free(entries);
    return ok;
}

/* Whether a plugin error's bounded message names `needle`. */
static bool ovc_stack_plugin_message_contains(
    const OvStoragePlugin_Error *error,
    const char *needle)
{
    size_t needle_len;
    size_t index;

    if (error == NULL || error->message_ptr == NULL) {
        return false;
    }
    needle_len = strlen(needle);
    if (needle_len > error->message_len) {
        return false;
    }
    for (index = 0; index + needle_len <= error->message_len; ++index) {
        if (memcmp(error->message_ptr + index, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

/* Whether a backend factory that refused this layer saw nothing but the
 * host's product identity and refused it as such.  A factory built against
 * an SDK that predates the reserved keys treats any non-empty config as a
 * static connection to seed or rejects the keys as unknown, and its own
 * message cannot name them.  Only a refusal plausibly about the config -- an
 * InvalidArgument error, or one naming a reserved key -- qualifies; a factory
 * that failed for another reason keeps its own diagnosis. */
static bool ovc_stack_layer_config_is_reserved_only(
    const ovc_stack_layer *layer,
    const ovstorage_stack_t *stack,
    const OvStoragePlugin_Error *plugin_error)
{
    size_t index;

    if (layer->layer_type != OvStoragePlugin_LayerType_Backend ||
        (stack->product_name == NULL && stack->product_version == NULL)) {
        return false;
    }
    if (plugin_error == NULL ||
        (plugin_error->code != OvStoragePlugin_ErrorCode_InvalidArgument &&
         !ovc_stack_plugin_message_contains(plugin_error,
                                            "ovstorage_product_name") &&
         !ovc_stack_plugin_message_contains(plugin_error,
                                            "ovstorage_product_version"))) {
        return false;
    }
    for (index = 0; index < layer->config_len; ++index) {
        if (!ovc_config_key_is_product_identity(layer->config[index].key)) {
            return false;
        }
    }
    return true;
}

static void ovc_stack_create_backend_request_clear(
    OvStoragePlugin_CreateBackendRequest *request)
{
    ovc_stack_abi_str_clear(&request->kind);
    ovc_stack_abi_str_clear(&request->instance_id);
    ovc_stack_abi_config_list_clear(&request->config);
}

static bool ovc_stack_create_backend_request_init(
    OvStoragePlugin_CreateBackendRequest *request,
    const ovc_stack_layer *layer,
    const ovstorage_stack_t *stack)
{
    memset(request, 0, sizeof(*request));
    request->struct_size = sizeof(*request);
    if (!ovc_stack_abi_str_copy(&request->kind,
                                layer->factory->kind.ptr,
                                layer->factory->kind.len) ||
        !ovc_stack_abi_str_copy(&request->instance_id,
                                layer->instance_id,
                                strlen(layer->instance_id)) ||
        !ovc_stack_host_config_copy(&request->config,
                                       layer->config,
                                       layer->config_len,
                                       stack, false)) {
        ovc_stack_create_backend_request_clear(request);
        return false;
    }
    return true;
}

static void ovc_stack_create_wrapper_request_clear(
    OvStoragePlugin_CreateWrapperRequest *request,
    bool clear_inner)
{
    if (clear_inner) {
        ovc_stack_layer_handle_drop(&request->inner);
    }
    ovc_stack_abi_str_clear(&request->kind);
    ovc_stack_abi_str_clear(&request->instance_id);
    ovc_stack_abi_config_list_clear(&request->config);
}

static bool ovc_stack_create_wrapper_request_init(
    OvStoragePlugin_CreateWrapperRequest *request,
    const ovc_stack_layer *layer,
    const ovstorage_stack_t *stack,
    OvStoragePlugin_LayerHandle inner)
{
    const bool takes_identity =
        ovc_factory_declares_config_key(layer->factory, "ovstorage_product_name") &&
        ovc_factory_declares_config_key(layer->factory, "ovstorage_product_version");

    memset(request, 0, sizeof(*request));
    request->struct_size = sizeof(*request);
    request->inner = inner;
    if (!ovc_stack_abi_str_copy(&request->kind,
                                layer->factory->kind.ptr,
                                layer->factory->kind.len) ||
        !ovc_stack_abi_str_copy(&request->instance_id,
                                layer->instance_id,
                                strlen(layer->instance_id)) ||
        !(takes_identity
              ? ovc_stack_host_config_copy(&request->config, layer->config,
                                           layer->config_len, stack, false)
              : ovc_stack_abi_config_entries_copy(&request->config, layer->config,
                                                  layer->config_len))) {
        ovc_stack_create_wrapper_request_clear(request, false);
        return false;
    }
    return true;
}

static void ovc_stack_root_info_clear(OvStoragePlugin_RootInfo *root)
{
    if (root == NULL) {
        return;
    }
    ovc_stack_abi_str_clear(&root->root);
    if (root->display_name.present) {
        ovc_stack_abi_str_clear(&root->display_name.value);
    }
    ovc_stack_abi_str_clear(&root->layer_kind);
    if (root->connection_id.present) {
        ovc_stack_abi_str_clear(&root->connection_id.value.id);
    }
    if (root->source.connection_id.present) {
        ovc_stack_abi_str_clear(&root->source.connection_id.value.id);
    }
    if (root->source.broker_principal.present) {
        ovc_stack_abi_str_clear(&root->source.broker_principal.value);
    }
    if (root->source.alias_to.present) {
        ovc_stack_abi_str_clear(&root->source.alias_to.value);
    }
    if (root->source.alias_source.present &&
        root->source.alias_source.value.broker_principal.present) {
        ovc_stack_abi_str_clear(
            &root->source.alias_source.value.broker_principal.value);
    }
    if (root->alias_state.present &&
        root->alias_state.value.reason.present) {
        ovc_stack_abi_str_clear(&root->alias_state.value.reason.value);
    }
    if (root->icon.present) {
        ovc_stack_abi_bytes_clear(&root->icon.value, false);
    }
    ovc_stack_abi_key_values_clear(&root->user_metadata);
    if (root->owning_target.present) {
        ovc_stack_abi_str_clear(&root->owning_target.value);
    }
    ovc_plugin_services_clear(&root->services);
    memset(root, 0, sizeof(*root));
}

static void ovc_stack_root_snapshot_clear(
    OvStoragePlugin_RootInfoSnapshot *snapshot)
{
    size_t index;

    if (snapshot == NULL) {
        return;
    }
    if (snapshot->roots.ptr != NULL) {
        for (index = 0; index < snapshot->roots.len; ++index) {
            /* Do not inspect an untrusted tail from a malformed plugin. */
            if (snapshot->roots.ptr[index].struct_size >=
                sizeof(snapshot->roots.ptr[index])) {
                ovc_stack_root_info_clear(&snapshot->roots.ptr[index]);
            }
        }
    }
    ovc_abi_free(snapshot->roots.ptr);
    memset(snapshot, 0, sizeof(*snapshot));
}

static void ovc_stack_root_updates_destroy(
    OvStoragePlugin_RootInfoChangeStream *updates)
{
    if (updates == NULL) {
        return;
    }
    if (updates->drop_fn != NULL) {
        updates->drop_fn(updates->state);
    }
    /* The stream struct itself is a plugin-minted heap allocation. */
    ovc_abi_free(updates);
}

/* Whether the (optional) build-scoped cancel token has been canceled. */
static bool ovc_stack_build_is_canceled(const ovc_stack_build_state *build)
{
    return build->cancel != NULL && build->cancel->state != NULL &&
           build->cancel->is_canceled != NULL &&
           build->cancel->is_canceled(build->cancel->state);
}

/* Mint the per-vtable-call token for a build-phase plugin call: a clone
 * of the build-scoped token when one exists (async builds), so a Layer
 * can observe a mid-build cancellation, else an independent
 * never-canceled state exactly as before. */
static OvStoragePlugin_CancelTokenFFI ovc_stack_build_mint_cancel(
    const ovc_stack_build_state *build)
{
    OvStoragePlugin_CancelTokenFFI minted;

    if (build->cancel == NULL || build->cancel->state == NULL ||
        build->cancel->clone == NULL) {
        return ovc_cancel_token_mint(NULL);
    }
    minted = *build->cancel;
    minted.state = minted.clone(minted.state);
    if (minted.state == NULL) {
        /* As in ovc_cancel_token_mint: the by-value ABI has no way to
         * report a minting failure. */
        abort();
    }
    return minted;
}

/* Reclaims an add_connection outcome no waiter reads; defined beside the
 * Connection destroyer it wraps. The list_address_roots twin follows below. */
static void ovc_stack_build_slot_discard_connection(
    void *result,
    OvStoragePlugin_Error *error);

/* Locking a slot is infallible bookkeeping; a platform failure here means
 * the process cannot uphold the reference counts below. */
static void ovc_stack_slot_sync_success(int result)
{
    if (result != 0) {
        abort();
    }
}

/*
 * Create the state for one slot call, carrying both references: the build
 * thread's and the one the plugin's `on_complete` consumes.
 *
 * The factory table is sized here, where an allocation failure is still an
 * ordinary build error, so abandoning later cannot fail for want of memory.
 */
static ovc_stack_build_slot *ovc_stack_build_slot_create(
    const ovc_stack_build_state *build,
    ovc_stack_build_slot_discard_fn discard)
{
    ovc_stack_build_slot *slot;
    size_t capacity;

    capacity = build->stack->layer_count == 0 ? 1 : build->stack->layer_count;
    if (capacity > SIZE_MAX / sizeof(*slot->quarantine_factories)) {
        return NULL;
    }
    slot = (ovc_stack_build_slot *)calloc(1, sizeof(*slot));
    if (slot == NULL) {
        return NULL;
    }
    slot->quarantine_factories = (ovc_layer_factory **)calloc(
        capacity, sizeof(*slot->quarantine_factories));
    if (slot->quarantine_factories == NULL) {
        free(slot);
        return NULL;
    }
    slot->quarantine_factory_capacity = capacity;
    if (ovc_mutex_init(&slot->mutex) != 0) {
        free(slot->quarantine_factories);
        free(slot);
        return NULL;
    }
    if (ovc_cond_init(&slot->changed) != 0) {
        (void)ovc_mutex_destroy(&slot->mutex);
        free(slot->quarantine_factories);
        free(slot);
        return NULL;
    }
    slot->references = 2;
    slot->discard = discard;
    return slot;
}

/*
 * Reclaim everything the slot still owns.  Reaching this point means the slot
 * call returned and its completion was delivered — the same drain condition
 * dispatch.c requires before it drops a Layer through the vtable.
 */
static void ovc_stack_build_slot_destroy(ovc_stack_build_slot *slot)
{
    size_t index;

    /* An outcome still recorded here is one the build thread never took. */
    if (slot->result != NULL || slot->error != NULL) {
        slot->discard(slot->result, slot->error);
    }
    /* The subtree's layers before the factories that keep their code and
     * plugin state loaded. */
    ovc_stack_layer_handle_drop(&slot->quarantine);
    for (index = 0; index < slot->quarantine_factory_count; ++index) {
        ovc_layer_factory_release(slot->quarantine_factories[index]);
    }
    free(slot->quarantine_factories);
    ovc_stack_slot_sync_success(ovc_cond_destroy(&slot->changed));
    ovc_stack_slot_sync_success(ovc_mutex_destroy(&slot->mutex));
    free(slot);
}

/* Whether tearing the slot down would call back into the plugin. */
static bool ovc_stack_build_slot_reenters_plugin(
    const ovc_stack_build_slot *slot)
{
    return slot->quarantine.vtable != NULL || slot->result != NULL ||
           slot->error != NULL;
}

static void ovc_stack_build_slot_reap(void *argument)
{
    ovc_stack_build_slot_destroy((ovc_stack_build_slot *)argument);
}

/*
 * Drop one reference; the last one tears the slot down.  A Layer that never
 * completes its call holds its reference forever: neither that Layer nor the
 * slot can be reclaimed while the plugin may still write the outcome.
 *
 * `from_completion` marks the release the plugin's own `on_complete` hands
 * back.  Only that one is nested inside a live plugin call frame, so only it
 * has to move plugin-visible teardown — a quarantined subtree's drop, and an
 * unread outcome's reclaimer, which for the roots slot drops a plugin-owned
 * update stream — onto a runtime worker.  A build-thread release runs the
 * same teardown in place, where no plugin frame is on the stack.
 *
 * If that hand-off cannot be queued the slot is stranded rather than torn
 * down in place: re-entering the plugin is the hazard this exists to prevent,
 * so the fallback gives up the memory instead of the invariant.  The cost is
 * one slot and one abandoned subtree, in a process already out of memory or
 * already without a runtime.
 */
static void ovc_stack_build_slot_release(ovc_stack_build_slot *slot,
                                         bool from_completion)
{
    unsigned remaining;

    if (slot == NULL) {
        return;
    }
    ovc_stack_slot_sync_success(ovc_mutex_lock(&slot->mutex));
    if (slot->references == 0) {
        ovc_stack_slot_sync_success(ovc_mutex_unlock(&slot->mutex));
        abort();
    }
    --slot->references;
    remaining = slot->references;
    ovc_stack_slot_sync_success(ovc_mutex_unlock(&slot->mutex));
    if (remaining != 0) {
        return;
    }
    if (from_completion && ovc_stack_build_slot_reenters_plugin(slot)) {
        /* Queued, or stranded when it cannot be; either way this thread
         * leaves the slot alone. */
        (void)ovc_runtime_submit(ovc_stack_build_slot_reap, slot);
        return;
    }
    ovc_stack_build_slot_destroy(slot);
}

/*
 * Uniform `OnComplete` for every build-time slot: record the outcome, wake
 * the build thread, and hand back the reference the call was issued with.
 *
 * The ABI fires each slot exactly once, and that single fire is what the
 * plugin's reference pays for.  The `fired` guard covers only the window in
 * which some other reference still holds the slot alive: there a repeat fire
 * neither overwrites the recorded outcome nor double-releases, and reclaims
 * its own payload through the reclaimer captured under the lock.  Once the
 * last reference is gone `user_data` is a freed pointer, so a repeat fire
 * after that is undefined however this function is written — the exactly-once
 * contract is the guarantee, not the guard.
 *
 * The delivered `status` is not recorded: pointer presence is authoritative
 * for every build-time slot, and legacy status values can collide.
 */
static void ovc_stack_build_slot_complete(int32_t status,
                                          void *result,
                                          OvStoragePlugin_Error *error,
                                          void *user_data)
{
    ovc_stack_build_slot *slot;
    ovc_stack_build_slot_discard_fn discard;
    int duplicate;

    (void)status;
    ovc_runtime_thread_enter();
    slot = (ovc_stack_build_slot *)user_data;
    ovc_stack_slot_sync_success(ovc_mutex_lock(&slot->mutex));
    duplicate = slot->fired;
    discard = slot->discard;
    if (!duplicate) {
        slot->result = result;
        slot->error = error;
        slot->fired = 1;
        ovc_stack_slot_sync_success(ovc_cond_broadcast(&slot->changed));
    }
    ovc_stack_slot_sync_success(ovc_mutex_unlock(&slot->mutex));
    if (duplicate) {
        discard(result, error);
    } else {
        ovc_stack_build_slot_release(slot, true);
    }
    ovc_runtime_thread_leave();
}

/* Wake an abandoning build thread when the build-scoped token fires. */
static void ovc_stack_build_slot_wake(void *user_data)
{
    ovc_stack_build_slot *slot;

    slot = (ovc_stack_build_slot *)user_data;
    ovc_stack_slot_sync_success(ovc_mutex_lock(&slot->mutex));
    slot->canceled = 1;
    ovc_stack_slot_sync_success(ovc_cond_broadcast(&slot->changed));
    ovc_stack_slot_sync_success(ovc_mutex_unlock(&slot->mutex));
}

/*
 * Block the build thread until the Layer completes the slot or the
 * build-scoped token fires.  Subscribing to the token is what bounds the
 * wait: a Layer is free to ignore the token clone it was handed, and the
 * build must still be abandonable — the guarantee the Rust host gets from
 * racing the whole build against the token.
 *
 * On true the outcome moved into `*out_result` / `*out_error` and the caller
 * owns it.  On false the wait was abandoned and the caller reports Cancelled
 * after handing the outstanding Layer to ovc_stack_build_slot_abandon.
 */
static bool ovc_stack_build_slot_wait(ovc_stack_build_slot *slot,
                                      const ovc_stack_build_state *build,
                                      void **out_result,
                                      OvStoragePlugin_Error **out_error)
{
    uint64_t subscription;
    bool completed;

    *out_result = NULL;
    *out_error = NULL;
    subscription = 0;
    /*
     * Both halves of the subscription are required: a token that could
     * register a wake but never retract it would leave the wake pointing at
     * a slot this thread is about to release.  Without them the wait falls
     * back to the Layer's own completion, as it does for the blocking entry.
     * An already-canceled token runs the wake inline.  Subscribers run
     * serially on the cancelling thread, so this wake is only as prompt as
     * the other callbacks registered on the same token.
     */
    if (build->cancel != NULL && build->cancel->state != NULL &&
        build->cancel->register_callback != NULL &&
        build->cancel->unregister_callback != NULL) {
        subscription = build->cancel->register_callback(
            build->cancel->state, ovc_stack_build_slot_wake, slot);
    }
    ovc_stack_slot_sync_success(ovc_mutex_lock(&slot->mutex));
    while (!slot->fired && !slot->canceled) {
        ovc_stack_slot_sync_success(
            ovc_cond_wait(&slot->changed, &slot->mutex));
    }
    /* A completion that landed alongside the cancellation is still the
     * Layer's answer; the caller re-checks the token before accepting it. */
    completed = slot->fired != 0;
    if (completed) {
        *out_result = slot->result;
        *out_error = slot->error;
        slot->result = NULL;
        slot->error = NULL;
    }
    ovc_stack_slot_sync_success(ovc_mutex_unlock(&slot->mutex));
    /* Returns only once an in-flight wake has finished touching the slot. */
    if (subscription != 0) {
        build->cancel->unregister_callback(build->cancel->state, subscription);
    }
    return completed;
}

/*
 * Hand the Layer whose call is outstanding to `slot` and release the build
 * thread's reference.
 *
 * The Layer is deliberately excluded from the partial build's unwind: the
 * plugin is still running a call against its state, and the ABI's
 * exclusive-after-drain drop contract holds only once that call's completion
 * has been delivered.  The slot drops it then.
 *
 * What moves across is a whole adopted subtree, so every factory the Stack
 * resolved is retained with it.  A quarantined wrapper or router already owns
 * child handles other plugins built, and releasing one of those factories
 * runs that plugin's `drop` — which would tear down state the quarantined
 * subtree still points at.  The retained set is the Stack's, not the
 * subtree's, for the same reason the built root handle retains the Stack's:
 * a superset needs no reachability walk to stay correct.
 */
static void ovc_stack_build_slot_abandon(ovc_stack_build_slot *slot,
                                         ovc_stack_build_state *build,
                                         size_t layer_index)
{
    size_t index;

    if (build->owned[layer_index]) {
        slot->quarantine = build->handles[layer_index];
        for (index = 0; index < build->stack->layer_count; ++index) {
            ovc_layer_factory *retained;

            retained = ovc_layer_factory_retain(
                build->stack->layers[index].factory);
            if (retained == NULL) {
                /* The build holds a live reference to each of these, so this
                 * only fails on saturation; keeping the subtree without them
                 * would let its code unload under the call it is running. */
                abort();
            }
            slot->quarantine_factories[slot->quarantine_factory_count] =
                retained;
            ++slot->quarantine_factory_count;
        }
        build->owned[layer_index] = 0;
        memset(&build->handles[layer_index],
               0,
               sizeof(build->handles[layer_index]));
    }
    ovc_stack_build_slot_release(slot, false);
}

static void ovc_stack_build_slot_discard_roots(void *result,
                                               OvStoragePlugin_Error *error)
{
    OvStoragePlugin_ListAddressRootsResult *envelope;

    envelope = (OvStoragePlugin_ListAddressRootsResult *)result;
    if (envelope != NULL) {
        ovc_stack_root_snapshot_clear(&envelope->snapshot);
        ovc_stack_root_updates_destroy(envelope->updates);
        ovc_abi_free(envelope);
    }
    ovc_stack_plugin_error_destroy(error);
}

typedef enum {
    /* `*out_result` / `*out_error` are the caller's to reclaim. */
    OVC_STACK_SLOT_TAKEN,
    /* Nothing is outstanding and nothing is left to reclaim. */
    OVC_STACK_SLOT_CANCELLED
} ovc_stack_slot_outcome;

/*
 * Drive one issued slot call to its conclusion: wait for it, abandon it if
 * the build is cancelled first, and settle ownership either way.
 *
 * A Layer may complete SUCCESSFULLY after its token fired, so a result
 * arriving does not mean cancellation lost the race; the token is re-checked
 * before the outcome is accepted, and an outcome the cancellation invalidated
 * is reclaimed here rather than handed back.  Keeping all of that behind one
 * call is what stops a third async slot from re-deriving the protocol.
 */
static ovc_stack_slot_outcome ovc_stack_build_slot_settle(
    ovc_stack_build_slot *slot,
    ovc_stack_build_state *build,
    size_t layer_index,
    void **out_result,
    OvStoragePlugin_Error **out_error)
{
    ovc_stack_build_slot_discard_fn discard;

    discard = slot->discard;
    if (!ovc_stack_build_slot_wait(slot, build, out_result, out_error)) {
        ovc_stack_build_slot_abandon(slot, build, layer_index);
        return OVC_STACK_SLOT_CANCELLED;
    }
    ovc_stack_build_slot_release(slot, false);
    if (ovc_stack_build_is_canceled(build)) {
        discard(*out_result, *out_error);
        *out_result = NULL;
        *out_error = NULL;
        return OVC_STACK_SLOT_CANCELLED;
    }
    return OVC_STACK_SLOT_TAKEN;
}

/* Validate snapshot shape only; collisions belong to the router.
 * RouteTable::build shadows seeds at construction, and
 * Router::cross_child_conflict refuses or shadows roots on add_connection. */
static ovstorage_status_t ovc_stack_validate_router_roots(
    ovc_stack_build_state *build,
    const ovc_stack_layer *router,
    ovstorage_error_t *out_error)
{
    size_t child_at;

    for (child_at = 0; child_at < router->child_count; ++child_at) {
        size_t child_index;
        OvStoragePlugin_RootInfoSnapshot snapshot;
        OvStoragePlugin_RootInfoChangeStream *updates;
        OvStoragePlugin_ListAddressRootsRequest request;
        OvStoragePlugin_CancelTokenFFI cancel;
        ovc_stack_build_slot *slot;
        void *slot_result;
        OvStoragePlugin_Error *slot_error;
        OvStoragePlugin_ListAddressRootsResult *envelope;
        size_t root_at;

        /* Poll cancellation between children. Each child's slot still gets
         * the build token and a well-behaved layer completes with Cancelled
         * on its own, but a router over slow remote children would otherwise
         * walk the whole child list before reaching the next polled boundary
         * in ovc_stack_instantiate_layer. */
        if (ovc_stack_build_is_canceled(build)) {
            return ovc_stack_error(out_error,
                                   OVSTORAGE_STATUS_CANCELLED,
                                   "stack build canceled");
        }
        child_index = ovc_stack_layer_index(build->stack,
                                            router->child_ids[child_at]);
        /* The v8 list_address_roots slot is async; block the build thread
         * on the slot (a caller or dedicated async-build thread, never a
         * runtime worker — see ovc_stack_build_run — so it cannot starve
         * the io-task pool) to keep root validation synchronous. */
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        slot = ovc_stack_build_slot_create(
            build, ovc_stack_build_slot_discard_roots);
        if (slot == NULL) {
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INTERNAL,
                "could not initialize root introspection for `%s`",
                router->child_ids[child_at]);
        }
        cancel = ovc_stack_build_mint_cancel(build);
        build->handles[child_index].vtable->list_address_roots(
            build->handles[child_index].state,
            &request,
            &cancel,
            ovc_stack_build_slot_complete,
            slot);
        if (cancel.state != NULL && cancel.drop != NULL) {
            cancel.drop(cancel.state);
        }
        /* The ABI request is moved during the vtable's synchronous prologue. */
        memset(&request, 0, sizeof(request));
        if (ovc_stack_build_slot_settle(slot, build, child_index,
                                        &slot_result, &slot_error) !=
            OVC_STACK_SLOT_TAKEN) {
            return ovc_stack_error(out_error,
                                   OVSTORAGE_STATUS_CANCELLED,
                                   "stack build canceled");
        }
        envelope = (OvStoragePlugin_ListAddressRootsResult *)slot_result;
        if (slot_error != NULL || envelope == NULL) {
            /* The error itself is consumed by ovc_stack_plugin_failure. */
            ovc_stack_build_slot_discard_roots(envelope, NULL);
            return ovc_stack_plugin_failure(out_error,
                                            slot_error,
                                            "list_address_roots",
                                            router->child_ids[child_at]);
        }
        /* Adopt the two envelope fields, then free the shell (skipping its
         * Drop) so neither buffer is released twice. */
        snapshot = envelope->snapshot;
        updates = envelope->updates;
        ovc_abi_free(envelope);
        if (snapshot.roots.len != 0 && snapshot.roots.ptr == NULL) {
            ovc_stack_root_snapshot_clear(&snapshot);
            ovc_stack_root_updates_destroy(updates);
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INTERNAL,
                "layer `%s` returned an invalid root snapshot",
                router->child_ids[child_at]);
        }
        if (snapshot.updates != (updates != NULL) ||
            (updates != NULL &&
             (updates->next_fn == NULL || updates->drop_fn == NULL))) {
            ovc_stack_root_snapshot_clear(&snapshot);
            ovc_stack_root_updates_destroy(updates);
            return ovc_stack_error(
                out_error,
                OVSTORAGE_STATUS_INTERNAL,
                "layer `%s` returned an invalid root update stream",
                router->child_ids[child_at]);
        }
        ovc_stack_root_updates_destroy(updates);
        for (root_at = 0; root_at < snapshot.roots.len; ++root_at) {
            OvStoragePlugin_Str *root;

            if (snapshot.roots.ptr[root_at].struct_size <
                sizeof(snapshot.roots.ptr[root_at])) {
                ovc_stack_root_snapshot_clear(&snapshot);
                return ovc_stack_error(
                    out_error,
                    OVSTORAGE_STATUS_INTERNAL,
                    "layer `%s` returned an invalid root record",
                    router->child_ids[child_at]);
            }
            root = &snapshot.roots.ptr[root_at].root;
            if (root->ptr == NULL) {
                ovc_stack_root_snapshot_clear(&snapshot);
                return ovc_stack_error(
                    out_error,
                    OVSTORAGE_STATUS_INTERNAL,
                    "layer `%s` returned a null address root",
                    router->child_ids[child_at]);
            }
        }
        ovc_stack_root_snapshot_clear(&snapshot);
    }
    return OVSTORAGE_STATUS_OK;
}

static void ovc_stack_abi_connection_destroy(
    OvStoragePlugin_Connection *connection)
{
    size_t index;

    if (connection == NULL) {
        return;
    }
    ovc_stack_abi_str_clear(&connection->id.id);
    ovc_stack_abi_str_clear(&connection->backend_kind);
    ovc_stack_abi_str_clear(&connection->display_name);
    if (connection->source.tag ==
        OvStoragePlugin_ConnectionSourceTag_BrokerDelivered) {
        ovc_stack_abi_str_clear(
            &connection->source.broker_delivered.broker_principal);
    }
    for (index = 0; index < connection->current_addresses.len; ++index) {
        ovc_stack_abi_str_clear(&connection->current_addresses.ptr[index]);
    }
    ovc_abi_free(connection->current_addresses.ptr);
    if (connection->auth_state.tag ==
        OvStoragePlugin_ConnectionAuthStateTag_AwaitingAuth) {
        if (connection->auth_state.awaiting_auth.reason.tag ==
            OvStoragePlugin_AuthReasonTag_Unknown) {
            ovc_stack_abi_str_clear(
                &connection->auth_state.awaiting_auth.reason.unknown_details);
        }
        if (connection->auth_state.awaiting_auth.last_attempt.present &&
            connection->auth_state.awaiting_auth.last_attempt.value.error
                .present) {
            ovc_stack_abi_str_clear(
                &connection->auth_state.awaiting_auth.last_attempt.value.error
                     .value.message);
        }
    } else if (connection->auth_state.tag ==
               OvStoragePlugin_ConnectionAuthStateTag_AuthFailed) {
        ovc_stack_abi_str_clear(
            &connection->auth_state.auth_failed.error_message);
    }
    ovc_stack_abi_key_values_clear(&connection->user_metadata);
    if (connection->owning_target.present) {
        ovc_stack_abi_str_clear(&connection->owning_target.value);
    }
    if (connection->access_mode.present) {
        ovc_stack_abi_str_clear(&connection->access_mode.value);
    }
    if (connection->realm.present) {
        ovc_stack_abi_str_clear(&connection->realm.value);
    }
    /* add_connection's result payload is a plugin-minted heap Connection. */
    ovc_abi_free(connection);
}

static void ovc_stack_build_slot_discard_connection(
    void *result,
    OvStoragePlugin_Error *error)
{
    ovc_stack_abi_connection_destroy((OvStoragePlugin_Connection *)result);
    ovc_stack_plugin_error_destroy(error);
}

static ovstorage_status_t ovc_stack_apply_connection(
    ovc_stack_build_state *build,
    size_t connection_index,
    size_t root_index,
    ovstorage_error_t *out_error)
{
    ovc_stack_connection *recorded;
    OvStoragePlugin_LayerConnectionRequest request;
    OvStoragePlugin_CancelTokenFFI cancel;
    ovc_stack_build_slot *slot;
    void *slot_result;
    OvStoragePlugin_Error *slot_error;
    ovstorage_status_t status;
    bool kind_declares;

    if (ovc_stack_build_is_canceled(build)) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_CANCELLED,
                               "stack build was cancelled");
    }
    recorded = &build->stack->connections[connection_index];
    /* Eligibility follows the requested backend kind even when the target
     * is a wrapper. Match the runtime dispatch schema lookup. */
    kind_declares = ovc_stack_kind_declares_persistence_id(
        build->stack, recorded->request->backend_kind);
    /* Never serialize a bundle that a previous failed build has wiped. */
    if (recorded->request->credentials.consumed) {
        return ovc_stack_consumed_credentials_error(out_error,
                                                    recorded->target);
    }
    memset(&request, 0, sizeof(request));
    request.struct_size = sizeof(request);
    if (!ovc_stack_abi_str_copy(&request.target,
                                recorded->target,
                                strlen(recorded->target)) ||
        !ovc_stack_abi_connection_request_copy(&request.connection,
                                               recorded->request,
                                               build->stack,
                                               kind_declares)) {
        ovc_stack_abi_str_clear(&request.target);
        ovc_stack_abi_connection_request_clear(&request.connection);
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory preparing connection for `%s`",
                               recorded->target);
    }
    slot = ovc_stack_build_slot_create(build,
                                      ovc_stack_build_slot_discard_connection);
    if (slot == NULL) {
        ovc_stack_abi_str_clear(&request.target);
        ovc_stack_abi_connection_request_clear(&request.connection);
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "could not initialize connection completion");
    }
    cancel = ovc_stack_build_mint_cancel(build);
    build->handles[root_index].vtable->add_connection(
        build->handles[root_index].state,
        &request,
        &cancel,
        ovc_stack_build_slot_complete,
        slot);
    /* Credential hygiene: the builder copy must not retain credential material after handoff. */
    ovc_stack_recorded_bundle_clear(&recorded->request->credentials);
    if (cancel.state != NULL && cancel.drop != NULL) {
        cancel.drop(cancel.state);
    }
    /* The ABI request is moved during the vtable's synchronous prologue. */
    memset(&request, 0, sizeof(request));
    /* Abandoning this slot quarantines the whole built tree held by
     * build->handles[root_index]. */
    if (ovc_stack_build_slot_settle(slot, build, root_index, &slot_result,
                                    &slot_error) != OVC_STACK_SLOT_TAKEN) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_CANCELLED,
                               "stack build canceled");
    }
    /* Pointer presence is authoritative; legacy status values can collide. */
    if (slot_error == NULL && slot_result != NULL) {
        ovc_stack_abi_connection_destroy(
            (OvStoragePlugin_Connection *)slot_result);
        return OVSTORAGE_STATUS_OK;
    }
    /* Match the startup tolerances in StackBuilder::build_with_cancel.
     * Runtime add_connection still reports these errors to its caller. */
    if (slot_error != NULL) {
        const char *warning;

        warning = NULL;
        if (slot_error->code == OvStoragePlugin_ErrorCode_RouteConflict) {
            warning = "skipping a declared connection whose route is already "
                      "served; the rest of the stack is unaffected";
        } else if (slot_error->code ==
                       OvStoragePlugin_ErrorCode_CommitAmbiguous &&
                   slot_error->next_action.present &&
                   slot_error->next_action.value.ptr != NULL &&
                   slot_error->next_action.value.len ==
                       sizeof("remove-refused-leftover") - 1 &&
                   memcmp(slot_error->next_action.value.ptr,
                          "remove-refused-leftover",
                          sizeof("remove-refused-leftover") - 1) == 0 &&
                   !ovc_stack_build_is_canceled(build)) {
            warning = "a refused declared connection remains registered because "
                      "rollback failed; it cannot route in this graph and must "
                      "be removed manually; continuing so the rest of the "
                      "stack starts";
        }
        if (warning != NULL) {
            char message[2048];

            /* Plugin error messages may contain credentials. Limit this
             * diagnostic to host-owned text and the configured layer name. */
            snprintf(message, sizeof(message),
                     "%s layer=`%s`", warning, recorded->target);
            ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_WARN,
                              "ovstorage.stack", message);
            ovc_stack_abi_connection_destroy(
                (OvStoragePlugin_Connection *)slot_result);
            ovc_stack_plugin_error_destroy(slot_error);
            return OVSTORAGE_STATUS_OK;
        }
    }
    if (slot_result != NULL) {
        ovc_stack_abi_connection_destroy(
            (OvStoragePlugin_Connection *)slot_result);
    }
    status = ovc_stack_plugin_failure(out_error,
                                      slot_error,
                                      "add_connection",
                                      recorded->target);
    return status;
}

/* Apply through the finished root in declaration order so wrappers and
 * routers enforce their policies while routing each recorded target. */
static ovstorage_status_t ovc_stack_apply_declared_connections(
    ovc_stack_build_state *build,
    size_t root_index,
    ovstorage_error_t *out_error)
{
    size_t index;

    for (index = 0; index < build->stack->connection_count; ++index) {
        ovstorage_status_t status;

        status = ovc_stack_apply_connection(build,
                                            index,
                                            root_index,
                                            out_error);
        if (status != OVSTORAGE_STATUS_OK) {
            return status;
        }
    }
    return OVSTORAGE_STATUS_OK;
}

static ovstorage_status_t ovc_stack_instantiate_layer(
    ovc_stack_build_state *build,
    size_t index,
    ovstorage_error_t *out_error)
{
    ovc_stack_layer *layer;
    OvStoragePlugin_LayerHandle out;
    OvStoragePlugin_Error *plugin_error;
    OvStoragePlugin_FfiStatus ffi_status;
    ovstorage_status_t status;

    if (build->owned[index]) {
        return OVSTORAGE_STATUS_OK;
    }
    if (ovc_stack_build_is_canceled(build)) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_CANCELLED,
                               "stack build was cancelled");
    }
    layer = &build->stack->layers[index];
    memset(&out, 0, sizeof(out));
    plugin_error = NULL;

    /* Declared connections are applied through the finished root in
     * ovc_stack_build_run. */
    if (layer->layer_type == OvStoragePlugin_LayerType_Backend) {
        OvStoragePlugin_CreateBackendRequest request;

        if (!ovc_stack_create_backend_request_init(&request, layer, build->stack)) {
            return ovc_stack_error(out_error,
                                   OVSTORAGE_STATUS_INTERNAL,
                                   "out of memory creating layer `%s`",
                                   layer->instance_id);
        }
        ffi_status = layer->factory->plugin_vtable->create_backend(
            layer->factory->plugin_state, &request, &out, &plugin_error);
        /* Factory requests are ownership-moving ABI values. */
        memset(&request, 0, sizeof(request));
    } else if (layer->layer_type == OvStoragePlugin_LayerType_Wrapper) {
        size_t inner_index;
        OvStoragePlugin_CreateWrapperRequest request;

        inner_index = ovc_stack_layer_index(build->stack, layer->inner_id);
        status = ovc_stack_instantiate_layer(build,
                                             inner_index,
                                             out_error);
        if (status != OVSTORAGE_STATUS_OK) {
            return status;
        }
        if (!ovc_stack_create_wrapper_request_init(
                &request, layer, build->stack, build->handles[inner_index])) {
            return ovc_stack_error(out_error,
                                   OVSTORAGE_STATUS_INTERNAL,
                                   "out of memory creating layer `%s`",
                                   layer->instance_id);
        }
        ffi_status = layer->factory->plugin_vtable->create_wrapper(
            layer->factory->plugin_state, &request, &out, &plugin_error);
        /* The factory owns inner on both success and failure. */
        build->owned[inner_index] = 0;
        memset(&build->handles[inner_index],
               0,
               sizeof(build->handles[inner_index]));
        memset(&request, 0, sizeof(request));
    } else {
        OvStoragePlugin_RouterChild *children;
        OvStoragePlugin_CreateRouterRequest request;
        size_t child_at;

        children = NULL;
        if (layer->child_count != 0) {
            if (layer->child_count > SIZE_MAX / sizeof(*children)) {
                return ovc_stack_error(out_error,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "router child count overflow");
            }
            children = (OvStoragePlugin_RouterChild *)calloc(
                layer->child_count, sizeof(*children));
            if (children == NULL) {
                return ovc_stack_error(out_error,
                                       OVSTORAGE_STATUS_INTERNAL,
                                       "out of memory creating router `%s`",
                                       layer->instance_id);
            }
        }
        for (child_at = 0; child_at < layer->child_count; ++child_at) {
            size_t child_index;

            child_index = ovc_stack_layer_index(
                build->stack, layer->child_ids[child_at]);
            status = ovc_stack_instantiate_layer(build,
                                                 child_index,
                                                 out_error);
            if (status != OVSTORAGE_STATUS_OK) {
                free(children);
                return status;
            }
            children[child_at].handle = build->handles[child_index];
        }
        status = ovc_stack_validate_router_roots(build, layer, out_error);
        if (status != OVSTORAGE_STATUS_OK) {
            free(children);
            return status;
        }
        memset(&request, 0, sizeof(request));
        request.struct_size = sizeof(request);
        request.children = children;
        request.child_count = layer->child_count;
        if (!ovc_stack_abi_str_copy(&request.kind,
                                    layer->factory->kind.ptr,
                                    layer->factory->kind.len) ||
            !ovc_stack_abi_str_copy(&request.instance_id,
                                    layer->instance_id,
                                    strlen(layer->instance_id)) ||
            !ovc_stack_abi_config_entries_copy(&request.config, layer->config, layer->config_len)) {
            ovc_stack_abi_str_clear(&request.kind);
            ovc_stack_abi_str_clear(&request.instance_id);
            ovc_stack_abi_config_list_clear(&request.config);
            free(children);
            return ovc_stack_error(out_error,
                                   OVSTORAGE_STATUS_INTERNAL,
                                   "out of memory creating router `%s`",
                                   layer->instance_id);
        }
        ffi_status = layer->factory->plugin_vtable->create_router(
            layer->factory->plugin_state, &request, &out, &plugin_error);
        for (child_at = 0; child_at < layer->child_count; ++child_at) {
            size_t child_index;

            child_index = ovc_stack_layer_index(
                build->stack, layer->child_ids[child_at]);
            build->owned[child_index] = 0;
            memset(&build->handles[child_index],
                   0,
                   sizeof(build->handles[child_index]));
        }
        free(children);
        memset(&request, 0, sizeof(request));
    }

    if (ffi_status != OvStoragePlugin_FFI_STATUS_OK ||
        plugin_error != NULL || !ovc_stack_layer_handle_is_valid(&out)) {
        if (ovc_stack_layer_handle_can_drop(&out)) {
            ovc_stack_layer_handle_drop(&out);
        }
        if (plugin_error != NULL ||
            ffi_status != OvStoragePlugin_FFI_STATUS_OK) {
            return ovc_stack_plugin_failure(
                out_error,
                plugin_error,
                ovc_stack_layer_config_is_reserved_only(layer,
                                                        build->stack,
                                                        plugin_error)
                    ? "factory creation with only the reserved product identity "
                      "keys ovstorage_product_name/ovstorage_product_version "
                      "the host stamps into every backend layer config"
                    : "factory creation",
                layer->instance_id);
        }
        return ovc_stack_error(
            out_error,
            OVSTORAGE_STATUS_INTERNAL,
            "factory for layer `%s` returned an invalid Layer handle",
            layer->instance_id);
    }
    if (!ovc_stack_layer_pin_factory(&out, layer->factory)) {
        ovc_stack_layer_handle_drop(&out);
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "could not retain the factory for layer `%s`",
                               layer->instance_id);
    }
    build->handles[index] = out;
    build->owned[index] = 1;
    return OVSTORAGE_STATUS_OK;
}

static void ovc_stack_build_unwind(ovc_stack_build_state *build)
{
    size_t index;

    if (build == NULL || build->stack == NULL || build->owned == NULL ||
        build->handles == NULL) {
        return;
    }
    /* Every still-owned entry is a root of a disjoint partial-build tree. */
    for (index = build->stack->layer_count; index != 0; --index) {
        size_t at;

        at = index - 1;
        if (build->owned[at]) {
            ovc_stack_layer_handle_drop(&build->handles[at]);
            build->owned[at] = 0;
        }
    }
}

/*
 * Shared build phase for the blocking and asynchronous entry points.  The
 * caller-thread prologue (argument/options validation and runtime
 * initialization) has already accepted the call, and `out_handle` is
 * non-NULL.  Apart from the layer-count overflow rejection, which returns
 * before any build work starts, every failure below reaches the `done`
 * label and wipes the recorded credentials.  `cancel` is a borrowed
 * plugin-ABI view of the async build's token, or NULL from the blocking
 * entry.  This function blocks on completion latches whose completions
 * the io-task pool dispatches (the built-in file backend submits its work
 * there), so it must run on a caller or dedicated thread — never on a
 * pool worker, which could starve the very completions it waits for.
 */
static ovstorage_status_t ovc_stack_build_run(
    ovstorage_stack_t *stack,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    ovstorage_layer_handle_t **out_handle,
    ovstorage_error_t *out_error)
{
    ovc_stack_build_state build;
    ovc_layer_factory **factories;
    ovstorage_layer_handle_t *handle;
    ovstorage_status_t status;
    size_t root_index;
    size_t index;
    size_t factory_count;

    memset(&build, 0, sizeof(build));
    factories = NULL;
    handle = NULL;
    status = OVSTORAGE_STATUS_INTERNAL;
    root_index = SIZE_MAX;

    *out_handle = NULL;
    if (stack->layer_count > SIZE_MAX / sizeof(*build.handles)) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "stack layer count overflow");
    }
    factory_count = stack->layer_count;
    if (factory_count > SIZE_MAX / sizeof(*factories)) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "stack factory count overflow");
    }
    build.stack = stack;
    build.cancel = cancel;
    build.visits = (unsigned char *)calloc(stack->layer_count == 0
                                                ? 1
                                                : stack->layer_count,
                                            sizeof(*build.visits));
    build.owned = (unsigned char *)calloc(stack->layer_count == 0
                                              ? 1
                                              : stack->layer_count,
                                          sizeof(*build.owned));
    build.handles = (OvStoragePlugin_LayerHandle *)calloc(
        stack->layer_count == 0 ? 1 : stack->layer_count,
        sizeof(*build.handles));
    factories = (ovc_layer_factory **)calloc(factory_count == 0
                                                  ? 1
                                                  : factory_count,
                                              sizeof(*factories));
    if (build.visits == NULL || build.owned == NULL ||
        build.handles == NULL || factories == NULL) {
        status = ovc_stack_error(out_error,
                                 OVSTORAGE_STATUS_INTERNAL,
                                 "out of memory building stack");
        goto done;
    }
    status = ovc_stack_validate_shape(&build, &root_index, out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        goto done;
    }
    /* A retry after a failed build must fail loudly, not apply empty bundles. */
    status = ovc_stack_reject_consumed_credentials(stack, out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        goto done;
    }
    status = ovc_stack_instantiate_layer(&build,
                                         root_index,
                                         out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        goto done;
    }
    status = ovc_stack_apply_declared_connections(&build,
                                                  root_index,
                                                  out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        goto done;
    }
    for (index = 0; index < stack->layer_count; ++index) {
        factories[index] = stack->layers[index].factory;
    }
    handle = ovc_dispatch_layer_handle_create(build.handles[root_index],
                                              factories,
                                              factory_count,
                                              stack->product_name,
                                              stack->product_version,
                                              stack->persistence_id,
                                              stack->connection_schemas,
                                              stack->connection_schema_count);
    if (handle == NULL) {
        status = ovc_stack_error(out_error,
                                 OVSTORAGE_STATUS_INTERNAL,
                                 "out of memory creating the Stack handle");
        goto done;
    }
    stack->connection_schemas = NULL;
    stack->connection_schema_count = 0;
    build.owned[root_index] = 0;
    memset(&build.handles[root_index],
           0,
           sizeof(build.handles[root_index]));

done:
    /*
     * Credential hygiene: a build that reached this label may already have handed
     * bundle copies to plugins, so wipe every recorded bundle.  The wipe
     * marks the bundles consumed, which makes a retried build fail loudly
     * in ovc_stack_reject_consumed_credentials instead of applying empty
     * credentials.  Prologue failures return before this label and leave
     * the recorded credentials intact.
     */
    ovc_stack_recorded_credentials_clear(stack);
    if (status != OVSTORAGE_STATUS_OK) {
        ovc_stack_build_unwind(&build);
    }
    free(factories);
    free(build.handles);
    free(build.owned);
    free(build.visits);
    if (status == OVSTORAGE_STATUS_OK) {
        /* Only the successful commit consumes the caller's builder. */
        ovstorage_destroy_stack(stack);
        *out_handle = handle;
        ovc_stack_success(out_error);
    }
    return status;
}

ovstorage_status_t ovstorage_build_stack_sync(
    ovstorage_stack_t *stack,
    const ovstorage_stack_build_options_t *options,
    ovstorage_layer_handle_t **out_handle,
    ovstorage_error_t *out_error)
{
    uint32_t runtime_threads;

    runtime_threads = 0;

    /*
     * Prologue rejections return before any build work starts and must not
     * touch the recorded builder state: on error the caller still owns the
     * Stack, and a retry must see its credentials intact.
     */
    if (stack == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack must not be null");
    }
    if (out_handle == NULL) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "out_handle must not be null");
    }
    *out_handle = NULL;
    if (options != NULL) {
        runtime_threads = options->runtime_threads;
    }
    if (ovc_runtime_ensure(runtime_threads) != 0) {
        return ovc_stack_error(out_error,
                               OVSTORAGE_STATUS_INTERNAL,
                               "could not initialize the process-global runtime");
    }
    /*
     * The blocking adapter drives the shared build phase to completion on
     * the caller's thread.  That thread is never an io-pool worker, so the
     * completion-latch waits inside the build cannot starve the pool.
     */
    return ovc_stack_build_run(stack, NULL, out_handle, out_error);
}

/*
 * Context for one in-flight ovstorage_build_stack call.  The build
 * thread owns it outright: `stack` stays caller-owned but must not be
 * touched until `on_complete` fires (public contract), and `cancel` holds
 * one reference to the token state minted during the public call, so the
 * caller may destroy its token wrapper as soon as that call returns.
 */
typedef struct ovc_stack_async_build {
    ovstorage_stack_t *stack;
    OvStoragePlugin_CancelTokenFFI cancel;
    ovstorage_stack_build_callback_t on_complete;
    void *user_data;
} ovc_stack_async_build;

/* Same joinable-to-detached handoff runtime.c applies to its workers. */
static int ovc_stack_thread_detach(ovc_thread *thread)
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

/*
 * Fire a prologue rejection inline on the caller's thread.  The error is
 * borrowed by the callback and released when it returns; the builder is
 * never touched (recorded credentials included), so the caller can fix
 * the rejected argument and call again.
 */
static void ovc_stack_async_reject(ovstorage_stack_build_callback_t on_complete,
                                   void *user_data,
                                   ovstorage_status_t status,
                                   const char *message)
{
    ovstorage_error_t error;

    memset(&error, 0, sizeof(error));
    (void)ovc_stack_error(&error, status, "%s", message);
    on_complete(status, NULL, &error, user_data);
    ovstorage_clear_error(&error);
}

/*
 * Dedicated per-build thread body.  The shared build phase blocks on
 * completion latches that the io-task pool completes, so it must not run
 * on a pool worker (see ovc_stack_build_run); a detached thread keeps the
 * pool non-blocking, exactly like the dedicated stream-pump threads.
 */
static void ovc_stack_async_build_main(void *argument)
{
    ovc_stack_async_build *task;
    ovstorage_layer_handle_t *handle;
    ovstorage_error_t error;
    ovstorage_status_t status;

    task = (ovc_stack_async_build *)argument;
    ovc_runtime_thread_enter();
    handle = NULL;
    memset(&error, 0, sizeof(error));
    if (task->cancel.is_canceled(task->cancel.state)) {
        /*
         * Pre-build cancellation is biased ahead of the build: no build
         * work has started, so the builder — recorded credentials
         * included — stays fully intact.
         */
        status = ovc_stack_error(&error,
                                 OVSTORAGE_STATUS_CANCELLED,
                                 "stack build was cancelled");
    } else {
        status = ovc_stack_build_run(task->stack,
                                     &task->cancel,
                                     &handle,
                                     &error);
    }
    if (status == OVSTORAGE_STATUS_OK) {
        /* The build phase consumed the builder before this fire; the
         * callback receives the owned root handle. */
        task->on_complete(OVSTORAGE_STATUS_OK,
                          handle,
                          NULL,
                          task->user_data);
    } else {
        /* The error is borrowed by the callback and released after it
         * returns; the caller still owns the (intact) builder. */
        task->on_complete(status, NULL, &error, task->user_data);
    }
    ovstorage_clear_error(&error);
    task->cancel.drop(task->cancel.state);
    free(task);
}

void ovstorage_build_stack(ovstorage_stack_t *stack,
                           const ovstorage_stack_build_options_t *options,
                           const ovstorage_cancel_token_t *cancel,
                           ovstorage_stack_build_callback_t on_complete,
                           void *user_data)
{
    ovc_stack_async_build *task;
    ovc_thread thread;
    uint32_t runtime_threads;

    if (on_complete == NULL) {
        return;
    }
    runtime_threads = 0;

    /*
     * Prologue: validate on the caller thread.  Every rejection here fires
     * the callback inline and leaves the builder untouched; ownership of
     * `stack` is only consumed by a successful build.  The root check
     * joins the prologue — unlike the blocking entry, where an unset root
     * is a build-phase failure — so the async contract's prologue-error
     * list in ovstorage.h holds and a rejected builder stays reusable.
     */
    if (stack == NULL) {
        ovc_stack_async_reject(on_complete,
                               user_data,
                               OVSTORAGE_STATUS_INVALID_ARGUMENT,
                               "stack must not be null");
        return;
    }
    if (options != NULL) {
        runtime_threads = options->runtime_threads;
    }
    if (ovc_runtime_ensure(runtime_threads) != 0) {
        ovc_stack_async_reject(
            on_complete,
            user_data,
            OVSTORAGE_STATUS_INTERNAL,
            "could not initialize the process-global runtime");
        return;
    }
    if (stack->root_id == NULL) {
        ovc_stack_async_reject(
            on_complete,
            user_data,
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            "stack root not set; call ovstorage_set_stack_root before build");
        return;
    }
    task = (ovc_stack_async_build *)malloc(sizeof(*task));
    if (task == NULL) {
        ovc_stack_async_reject(on_complete,
                               user_data,
                               OVSTORAGE_STATUS_INTERNAL,
                               "out of memory starting the stack build");
        return;
    }
    task->stack = stack;
    /* Minting retains the token state in the prologue, so the caller's
     * token only has to outlive this call, not the whole build. */
    task->cancel = ovc_cancel_token_mint(cancel);
    task->on_complete = on_complete;
    task->user_data = user_data;
    if (ovc_thread_create(&thread,
                          ovc_stack_async_build_main,
                          task) != 0) {
        task->cancel.drop(task->cancel.state);
        free(task);
        ovc_stack_async_reject(on_complete,
                               user_data,
                               OVSTORAGE_STATUS_INTERNAL,
                               "could not start the stack build thread");
        return;
    }
    if (ovc_stack_thread_detach(&thread) != 0) {
        /* A successfully-created thread is necessarily joinable here, so
         * treat this handle-state failure like runtime.c's detach. */
        abort();
    }
}

#if defined(OVC_STACK_TEST_MAIN)

#include <assert.h>

#if defined(NDEBUG)
#error "OVC_STACK_TEST_MAIN requires assertions to be enabled"
#endif

static char g_ovc_stack_test_backend_kind[] = "stack-test-backend";
static char g_ovc_stack_test_backend_name[] = "Stack test backend";
static char g_ovc_stack_test_wrapper_kind[] = "stack-test-wrapper";
static char g_ovc_stack_test_wrapper_name[] = "Stack test wrapper";
static char g_ovc_stack_test_router_kind[] = "stack-test-router";
static char g_ovc_stack_test_router_name[] = "Stack test router";

static void ovc_stack_test_factory_drop(void *plugin_state)
{
    (void)plugin_state;
}

static OvStoragePlugin_Error *ovc_stack_test_plugin_error(
    OvStoragePlugin_ErrorCode code,
    const char *message)
{
    OvStoragePlugin_Error *error;

    error = (OvStoragePlugin_Error *)ovc_abi_alloc(sizeof(*error));
    assert(error != NULL);
    memset(error, 0, sizeof(*error));
    error->code = code;
    error->message_len = strlen(message);
    error->message_ptr = (char *)ovc_abi_copy_bytes(message, error->message_len);
    assert(error->message_ptr != NULL);
    return error;
}

/* Every build against this kind fails.  A layer named `unavailable` fails
 * for a reason unrelated to its config; any other layer with a non-empty
 * config is refused the way a factory predating the reserved product
 * identity keys refuses unknown keys; an empty config fails silently. */
static OvStoragePlugin_FfiStatus ovc_stack_test_create_backend(
    void *plugin_state,
    const OvStoragePlugin_CreateBackendRequest *request,
    OvStoragePlugin_LayerHandle *out,
    OvStoragePlugin_Error **error)
{
    static const char unavailable[] = "unavailable";

    (void)plugin_state;
    (void)out;
    if (request->instance_id.len == sizeof(unavailable) - 1 &&
        memcmp(request->instance_id.ptr,
               unavailable,
               sizeof(unavailable) - 1) == 0) {
        *error = ovc_stack_test_plugin_error(
            OvStoragePlugin_ErrorCode_Internal,
            "backend library failed to load");
    } else if (request->config.len != 0) {
        *error = ovc_stack_test_plugin_error(
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "unknown config key");
    }
    return OvStoragePlugin_FFI_STATUS_ERR;
}

static OvStoragePlugin_FfiStatus ovc_stack_test_create_wrapper(
    void *plugin_state,
    const OvStoragePlugin_CreateWrapperRequest *request,
    OvStoragePlugin_LayerHandle *out,
    OvStoragePlugin_Error **error)
{
    (void)plugin_state;
    (void)request;
    (void)out;
    (void)error;
    return OvStoragePlugin_FFI_STATUS_ERR;
}

static OvStoragePlugin_FfiStatus ovc_stack_test_create_router(
    void *plugin_state,
    const OvStoragePlugin_CreateRouterRequest *request,
    OvStoragePlugin_LayerHandle *out,
    OvStoragePlugin_Error **error)
{
    (void)plugin_state;
    (void)request;
    (void)out;
    (void)error;
    return OvStoragePlugin_FFI_STATUS_ERR;
}

static const OvStoragePlugin_PluginVTableV1 g_ovc_stack_test_vtable = {
    .struct_size = sizeof(OvStoragePlugin_PluginVTableV1),
    .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
    .drop = ovc_stack_test_factory_drop,
    .create_backend = ovc_stack_test_create_backend,
    .create_wrapper = ovc_stack_test_create_wrapper,
    .create_router = ovc_stack_test_create_router,
};

static const OvStoragePlugin_LayerKindDescriptor
    g_ovc_stack_test_backend_descriptor = {
        .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
        .layer_type = OvStoragePlugin_LayerType_Backend,
        .accepts_connections = true,
        .kind = {g_ovc_stack_test_backend_kind,
                 sizeof(g_ovc_stack_test_backend_kind) - 1},
        .display_name = {g_ovc_stack_test_backend_name,
                         sizeof(g_ovc_stack_test_backend_name) - 1},
        .auth_capable = false,
};

static const OvStoragePlugin_LayerKindDescriptor
    g_ovc_stack_test_wrapper_descriptor = {
        .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
        .layer_type = OvStoragePlugin_LayerType_Wrapper,
        .accepts_connections = false,
        .kind = {g_ovc_stack_test_wrapper_kind,
                 sizeof(g_ovc_stack_test_wrapper_kind) - 1},
        .display_name = {g_ovc_stack_test_wrapper_name,
                         sizeof(g_ovc_stack_test_wrapper_name) - 1},
        .auth_capable = false,
};

static const OvStoragePlugin_LayerKindDescriptor
    g_ovc_stack_test_router_descriptor = {
        .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
        .layer_type = OvStoragePlugin_LayerType_Router,
        .accepts_connections = false,
        .kind = {g_ovc_stack_test_router_kind,
                 sizeof(g_ovc_stack_test_router_kind) - 1},
        .display_name = {g_ovc_stack_test_router_name,
                         sizeof(g_ovc_stack_test_router_name) - 1},
        .auth_capable = false,
};

/* Same kind as the backend descriptor, but a different provider/type. */
static const OvStoragePlugin_LayerKindDescriptor
    g_ovc_stack_test_replacement_descriptor = {
        .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
        .layer_type = OvStoragePlugin_LayerType_Wrapper,
        .accepts_connections = false,
        .kind = {g_ovc_stack_test_backend_kind,
                 sizeof(g_ovc_stack_test_backend_kind) - 1},
        .display_name = {g_ovc_stack_test_wrapper_name,
                         sizeof(g_ovc_stack_test_wrapper_name) - 1},
        .auth_capable = false,
};

ovstorage_status_t ovstorage_c_register_builtin_kinds(
    ovstorage_registry_t *registry,
    ovstorage_error_t *out_error)
{
    ovstorage_status_t status;

    status = ovc_registry_register_builtin_kind(
        registry,
        &g_ovc_stack_test_backend_descriptor,
        NULL,
        &g_ovc_stack_test_vtable,
        out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    status = ovc_registry_register_builtin_kind(
        registry,
        &g_ovc_stack_test_wrapper_descriptor,
        NULL,
        &g_ovc_stack_test_vtable,
        out_error);
    if (status != OVSTORAGE_STATUS_OK) {
        return status;
    }
    return ovc_registry_register_builtin_kind(
        registry,
        &g_ovc_stack_test_router_descriptor,
        NULL,
        &g_ovc_stack_test_vtable,
        out_error);
}

static void ovc_stack_test_expect_error(ovstorage_status_t actual,
                                        ovstorage_status_t expected,
                                        const ovstorage_error_t *error,
                                        const char *message_part)
{
    assert(actual == expected);
    assert(error->code == expected);
    assert(error->message != NULL);
    assert(strstr(error->message, message_part) != NULL);
}

static void ovc_stack_test_expect_success(ovstorage_status_t actual,
                                          const ovstorage_error_t *error)
{
    assert(actual == OVSTORAGE_STATUS_OK);
    assert(error->code == OVSTORAGE_STATUS_OK);
    assert(error->message == NULL);
}

static void ovc_stack_test_layers_and_edges(void)
{
    static const char invalid_utf8[] = "\xC0\xAF";
    const char *children[2];
    const char *invalid_children[1];
    const char *self_child[1];
    long retained_backend_references;
    ovc_layer_factory *backend_factory;
    ovstorage_config_value_t *config_value;
    OvStoragePlugin_List_ConnectionConfigEntry abi_config;
    ovc_stack_layer *router;
    ovc_stack_layer *wrapper;
    ovstorage_error_t error;
    ovstorage_registry_t *override_registry;
    ovstorage_registry_t *registry;
    ovstorage_stack_t *stack;
    size_t layer_count;

    memset(&error, 0, sizeof(error));
    registry = ovstorage_create_registry();
    override_registry = ovstorage_create_registry();
    stack = ovstorage_create_stack();
    assert(registry != NULL);
    assert(override_registry != NULL);
    assert(stack != NULL);

    ovc_stack_test_expect_success(
        ovstorage_set_stack_product_info(stack, "Kit", "107.0", &error), &error);
    ovc_stack_test_expect_error(
        ovstorage_set_stack_product_info(stack, invalid_utf8, "107.1", &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT, &error, "UTF-8");
    assert(strcmp(stack->product_name, "Kit") == 0);
    assert(strcmp(stack->product_version, "107.0") == 0);
    ovstorage_clear_error(&error);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_product_info(stack, NULL, NULL, &error), &error);
    assert(stack->product_name == NULL && stack->product_version == NULL);

    ovc_stack_test_expect_error(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "unknown-kind-layer",
                                  "unknown-kind",
                                  &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "no factory registered");
    ovc_stack_test_expect_error(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  invalid_utf8,
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "instance_id is not valid UTF-8");
    ovc_stack_test_expect_error(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "invalid-kind-layer",
                                  invalid_utf8,
                                  &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "kind is not valid UTF-8");

    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "backend-a",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "backend-b",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "wrapper",
                                  g_ovc_stack_test_wrapper_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "router",
                                  g_ovc_stack_test_router_kind,
                                  &error),
        &error);
    config_value = ovstorage_create_config_value_from_string("first");
    assert(config_value != NULL);
    ovc_stack_test_expect_error(
        ovstorage_add_layer_config_to_stack(stack,
                                         "missing",
                                         "mode",
                                         config_value,
                                         &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "no layer named");
    assert(strcmp(ovstorage_get_config_value_as_string(config_value),
                  "first") == 0);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_config_to_stack(stack,
                                         "wrapper",
                                         "mode",
                                         config_value,
                                         &error),
        &error);
    config_value = ovstorage_create_config_value_from_int(42);
    assert(config_value != NULL);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_config_to_stack(stack,
                                         "wrapper",
                                         "mode",
                                         config_value,
                                         &error),
        &error);
    wrapper = ovc_stack_find_layer(stack, "wrapper");
    assert(wrapper != NULL);
    assert(wrapper->config_len == 1);
    assert(strcmp(wrapper->config[0].key, "mode") == 0);
    assert(ovstorage_get_config_value_kind(wrapper->config[0].value) ==
           OVSTORAGE_CONFIG_VALUE_KIND_INT);
    assert(ovstorage_get_config_value_as_int(wrapper->config[0].value) == 42);
    assert(ovc_stack_abi_config_entries_copy(&abi_config,
                                             wrapper->config,
                                             wrapper->config_len));
    assert(abi_config.len == 1);
    assert(abi_config.ptr[0].value.tag ==
           OvStoragePlugin_ConfigValueTag_Int);
    assert(abi_config.ptr[0].value.int_value == 42);
    ovc_stack_abi_config_list_clear(&abi_config);
    ovc_stack_test_expect_success(
        ovc_registry_register_builtin_kind(
            override_registry,
            &g_ovc_stack_test_replacement_descriptor,
            NULL,
            &g_ovc_stack_test_vtable,
            &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  override_registry,
                                  "same-kind-wrapper",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovstorage_destroy_registry(override_registry);
    layer_count = stack->layer_count;
    ovc_stack_test_expect_error(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "backend-a",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        OVSTORAGE_STATUS_ALREADY_EXISTS,
        &error,
        "already declared");
    assert(stack->layer_count == layer_count);
    assert(stack->layer_count == 5);
    assert(stack->layer_capacity >= stack->layer_count);
    assert(stack->layers[0].layer_type ==
           OvStoragePlugin_LayerType_Backend);
    assert(stack->layers[2].layer_type ==
           OvStoragePlugin_LayerType_Wrapper);
    assert(stack->layers[3].layer_type ==
           OvStoragePlugin_LayerType_Router);
    assert(stack->layers[4].layer_type ==
           OvStoragePlugin_LayerType_Wrapper);

    backend_factory = stack->layers[0].factory;
    assert(stack->layers[1].factory == backend_factory);
    assert(stack->layers[4].factory == backend_factory);
    retained_backend_references = backend_factory->references.value;
    assert(retained_backend_references == 4);
    ovstorage_destroy_registry(registry);
    assert(backend_factory->references.value ==
           retained_backend_references - 1);

    ovc_stack_test_expect_error(
        ovstorage_set_stack_root(stack, "missing", &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "no layer named `missing`");
    ovc_stack_test_expect_error(
        ovstorage_set_stack_root(stack, invalid_utf8, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "instance_id is not valid UTF-8");
    ovc_stack_test_expect_success(
        ovstorage_set_stack_root(stack, "backend-a", &error),
        &error);
    assert(strcmp(stack->root_id, "backend-a") == 0);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_root(stack, "router", &error),
        &error);
    assert(strcmp(stack->root_id, "router") == 0);

    ovc_stack_test_expect_error(
        ovstorage_set_stack_inner(stack, "wrapper", "missing", &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "no layer named `missing`");
    ovc_stack_test_expect_error(
        ovstorage_set_stack_inner(stack,
                                  "backend-a",
                                  "backend-b",
                                  &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "not a Wrapper layer");
    ovc_stack_test_expect_success(
        ovstorage_set_stack_inner(stack, "wrapper", "backend-a", &error),
        &error);
    wrapper = ovc_stack_find_layer(stack, "wrapper");
    assert(wrapper != NULL);
    assert(strcmp(wrapper->inner_id, "backend-a") == 0);
    /* A self-cycle is recorded; whole-graph validation belongs to build. */
    ovc_stack_test_expect_success(
        ovstorage_set_stack_inner(stack, "wrapper", "wrapper", &error),
        &error);
    assert(strcmp(wrapper->inner_id, "wrapper") == 0);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_inner(stack, "wrapper", "backend-b", &error),
        &error);
    assert(strcmp(wrapper->inner_id, "backend-b") == 0);

    ovc_stack_test_expect_error(
        ovstorage_set_stack_children(stack,
                                     "router",
                                     NULL,
                                     1,
                                     &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "child_ids must not be null");
    children[0] = "backend-a";
    children[1] = "wrapper";
    ovc_stack_test_expect_error(
        ovstorage_set_stack_children(stack,
                                     "backend-a",
                                     children,
                                     2,
                                     &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "not a Router layer");
    ovc_stack_test_expect_success(
        ovstorage_set_stack_children(stack, "router", NULL, 0, &error),
        &error);
    router = ovc_stack_find_layer(stack, "router");
    assert(router != NULL);
    assert(router->child_ids == NULL);
    assert(router->child_count == 0);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_children(stack,
                                     "router",
                                     children,
                                     2,
                                     &error),
        &error);
    assert(router->child_count == 2);
    assert(strcmp(router->child_ids[0], "backend-a") == 0);
    assert(strcmp(router->child_ids[1], "wrapper") == 0);

    invalid_children[0] = "missing";
    ovc_stack_test_expect_error(
        ovstorage_set_stack_children(stack,
                                     "router",
                                     invalid_children,
                                     1,
                                     &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "no layer named `missing`");
    assert(router->child_count == 2);
    assert(strcmp(router->child_ids[0], "backend-a") == 0);
    invalid_children[0] = invalid_utf8;
    ovc_stack_test_expect_error(
        ovstorage_set_stack_children(stack,
                                     "router",
                                     invalid_children,
                                     1,
                                     &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "child_id is not valid UTF-8");
    assert(router->child_count == 2);

    self_child[0] = "router";
    ovc_stack_test_expect_success(
        ovstorage_set_stack_children(stack,
                                     "router",
                                     self_child,
                                     1,
                                     &error),
        &error);
    assert(router->child_count == 1);
    assert(strcmp(router->child_ids[0], "router") == 0);

    ovstorage_clear_error(&error);
    ovstorage_destroy_stack(stack);
    ovstorage_destroy_stack(NULL);
}

static void ovc_stack_test_connection_ownership(void)
{
    static const char invalid_utf8[] = "\xED\xA0\x80";
    static const uint8_t secret_bytes[] = {1, 2, 3, 4};
    ovstorage_config_value_t *config;
    ovstorage_connection_request_t *caller_owned;
    ovstorage_connection_request_t *request;
    ovstorage_error_t error;
    ovstorage_registry_t *registry;
    ovstorage_secret_value_t *secret;
    ovstorage_stack_t *stack;
    char target[] = "backend";
    size_t index;

    memset(&error, 0, sizeof(error));
    registry = ovstorage_create_registry();
    stack = ovstorage_create_stack();
    assert(registry != NULL);
    assert(stack != NULL);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "backend",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "wrapper",
                                  g_ovc_stack_test_wrapper_kind,
                                  &error),
        &error);
    ovstorage_destroy_registry(registry);

    caller_owned = ovstorage_create_connection_request("file");
    assert(caller_owned != NULL);
    ovc_stack_test_expect_error(
        ovstorage_add_connection_to_stack(NULL,
                                       "backend",
                                       &caller_owned,
                                       &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "stack must not be null");
    /* Declined: the slot still holds the request, so the caller frees it. */
    assert(caller_owned != NULL);
    assert(!caller_owned->consumed);
    ovstorage_destroy_connection_request(caller_owned);

    caller_owned = ovstorage_create_connection_request("file");
    assert(caller_owned != NULL);
    ovc_stack_test_expect_error(
        ovstorage_add_connection_to_stack(stack, NULL, &caller_owned, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "target must not be null");
    assert(caller_owned != NULL);
    assert(!caller_owned->consumed);
    ovstorage_destroy_connection_request(caller_owned);

    caller_owned = ovstorage_create_connection_request("file");
    assert(caller_owned != NULL);
    assert(ovc_connection_request_mark_consumed(caller_owned));
    ovc_stack_test_expect_error(
        ovstorage_add_connection_to_stack(stack,
                                       "backend",
                                       &caller_owned,
                                       &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "already consumed");
    assert(stack->connection_count == 0);
    assert(caller_owned != NULL);
    ovstorage_destroy_connection_request(caller_owned);

    request = ovstorage_create_connection_request("file");
    assert(request != NULL);
    config = ovstorage_create_config_value_from_string("file:/tmp");
    secret = ovstorage_create_secret_value_from_bytes(secret_bytes,
                                                  sizeof(secret_bytes));
    assert(config != NULL);
    assert(secret != NULL);
    assert(ovstorage_add_config_to_connection_request(request,
                                                   "root",
                                                   config));
    assert(ovstorage_add_credential_to_connection_request(request,
                                                       "token",
                                                       secret));
    ovc_stack_test_expect_error(
        ovstorage_add_connection_to_stack(stack,
                                       "missing",
                                       &request,
                                       &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "no layer named `missing`");
    assert(request != NULL);
    assert(!request->consumed);
    ovstorage_set_connection_request_persist(request, true);
    assert(request->persist);
    ovc_stack_test_expect_error(
        ovstorage_add_connection_to_stack(stack,
                                       invalid_utf8,
                                       &request,
                                       &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "target is not valid UTF-8");
    assert(request != NULL);
    assert(!request->consumed);
    ovc_stack_test_expect_error(
        ovstorage_add_connection_to_stack(stack, "backend", NULL, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "request must not be null");
    assert(request != NULL);
    assert(!request->consumed);

    ovc_stack_test_expect_success(
        ovstorage_add_connection_to_stack(stack,
                                       target,
                                       &request,
                                       &error),
        &error);
    assert(stack->connection_count == 1);
    assert(stack->connections[0].request != NULL);
    assert(stack->connections[0].request->consumed);
    target[0] = 'X';
    assert(strcmp(stack->connections[0].target, "backend") == 0);
    /* Taken: the slot is cleared, so the same cleanup call is a no-op. */
    assert(request == NULL);
    ovstorage_destroy_connection_request(request);

    /* accepts_connections is enforced by the Layer, not by recording. */
    request = ovstorage_create_connection_request("alias");
    assert(request != NULL);
    ovc_stack_test_expect_success(
        ovstorage_add_connection_to_stack(stack,
                                       "wrapper",
                                       &request,
                                       &error),
        &error);
    assert(stack->connection_count == 2);
    assert(stack->connections[1].request != NULL);
    assert(stack->connections[1].request->consumed);
    assert(request == NULL);

    for (index = 0; index < 3; ++index) {
        request = ovstorage_create_connection_request("file");
        assert(request != NULL);
        ovc_stack_test_expect_success(
            ovstorage_add_connection_to_stack(stack,
                                           "wrapper",
                                           &request,
                                           &error),
            &error);
        assert(request == NULL);
    }
    assert(stack->connection_count == 5);
    assert(stack->connection_capacity >= stack->connection_count);

    ovstorage_clear_error(&error);
    /* Stack destruction owns all successfully handed-off requests. */
    ovstorage_destroy_stack(stack);
}

static void ovc_stack_test_add_credentialed_connection(
    ovstorage_stack_t *stack,
    const char *target,
    ovstorage_error_t *error)
{
    static const uint8_t credential_bytes[] = {9, 8, 7, 6};
    ovstorage_connection_request_t *request;
    ovstorage_secret_value_t *credential;

    request = ovstorage_create_connection_request("file");
    credential = ovstorage_create_secret_value_from_bytes(
        credential_bytes, sizeof(credential_bytes));
    assert(request != NULL);
    assert(credential != NULL);
    assert(ovstorage_add_credential_to_connection_request(request,
                                                       "token",
                                                       credential));
    ovc_stack_test_expect_success(
        ovstorage_add_connection_to_stack(stack, target, &request, error),
        error);
}

static void ovc_stack_test_assert_credentials_intact(
    const ovstorage_stack_t *stack)
{
    assert(stack->connections[0].request != NULL);
    assert(stack->connections[0].request->credentials.entries != NULL);
    assert(stack->connections[0].request->credentials.len == 1);
    assert(!stack->connections[0].request->credentials.consumed);
    assert(strcmp(stack->connections[0].request->credentials.entries[0].key,
                  "token") == 0);
}

static void ovc_stack_test_assert_credentials_wiped(
    const ovstorage_stack_t *stack)
{
    assert(stack->connections[0].request != NULL);
    assert(stack->connections[0].request->credentials.entries == NULL);
    assert(stack->connections[0].request->credentials.len == 0);
    assert(stack->connections[0].request->credentials.capacity == 0);
    assert(stack->connections[0].request->credentials.consumed);
}

static void ovc_stack_test_failed_build_retains_and_zeros(void)
{
    ovstorage_error_t error;
    ovstorage_layer_handle_t *handle;
    ovstorage_registry_t *registry;
    ovstorage_stack_t *stack;
    ovstorage_stack_build_options_t default_options;

    memset(&error, 0, sizeof(error));
    registry = ovstorage_create_registry();
    stack = ovstorage_create_stack();
    assert(registry != NULL);
    assert(stack != NULL);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "root",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "orphan",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_root(stack, "root", &error), &error);
    ovc_stack_test_add_credentialed_connection(stack, "root", &error);

    /* Prologue failures must leave the recorded credentials untouched. */
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, NULL, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "out_handle must not be null");
    ovc_stack_test_assert_credentials_intact(stack);

    /* A build-phase failure wipes and poisons the recorded credentials. */
    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, &handle, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "unreachable");
    assert(handle == NULL);
    assert(stack->layer_count == 2);
    assert(stack->connection_count == 1);
    ovc_stack_test_assert_credentials_wiped(stack);

    /*
     * A zero-initialized options struct asks for defaults and is accepted:
     * the call clears the prologue and fails on the unreachable layer, the
     * same way `options == NULL` does.  Any prologue rejection would report
     * a different message here.
     */
    memset(&default_options, 0, sizeof(default_options));
    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, &default_options, &handle, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "unreachable");
    assert(handle == NULL);

    ovstorage_clear_error(&error);
    ovstorage_destroy_registry(registry);
    ovstorage_destroy_stack(stack);
}

static void ovc_stack_test_failed_build_retry_fails_loudly(void)
{
    ovstorage_error_t error;
    ovstorage_layer_handle_t *handle;
    ovstorage_registry_t *registry;
    ovstorage_stack_t *stack;

    memset(&error, 0, sizeof(error));
    registry = ovstorage_create_registry();
    stack = ovstorage_create_stack();
    assert(registry != NULL);
    assert(stack != NULL);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "root",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_root(stack, "root", &error), &error);
    ovc_stack_test_add_credentialed_connection(stack, "root", &error);

    /* Shape-valid build fails in the build phase (the factory errors). */
    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, &handle, &error),
        OVSTORAGE_STATUS_INTERNAL,
        &error,
        "factory creation");
    assert(handle == NULL);
    ovc_stack_test_assert_credentials_wiped(stack);

    /* The contract-permitted retry must fail loudly, not apply an empty
     * bundle. */
    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, &handle, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "consumed by a failed build");
    assert(handle == NULL);
    ovc_stack_test_assert_credentials_wiped(stack);

    ovstorage_clear_error(&error);
    ovstorage_destroy_registry(registry);
    ovstorage_destroy_stack(stack);
}

/* A backend factory that refuses a layer config holding nothing but the
 * host's product identity is reported with the reserved keys named, so a
 * plugin built against an SDK without the contract is recognizable. A layer
 * that declares settings of its own reports the plain factory failure. */
static void ovc_stack_test_reserved_only_refusal_names_the_keys(void)
{
    ovstorage_error_t error;
    ovstorage_layer_handle_t *handle;
    ovstorage_registry_t *registry;
    ovstorage_stack_t *stack;
    ovstorage_config_value_t *config_value;

    memset(&error, 0, sizeof(error));
    registry = ovstorage_create_registry();
    stack = ovstorage_create_stack();
    assert(registry != NULL);
    assert(stack != NULL);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_product_info(stack, "Kit", "107.1", &error), &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "root",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_root(stack, "root", &error), &error);

    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, &handle, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "ovstorage_product_name/ovstorage_product_version");
    assert(strstr(error.message, "unknown config key") != NULL);
    assert(handle == NULL);
    ovstorage_clear_error(&error);
    ovstorage_destroy_stack(stack);

    stack = ovstorage_create_stack();
    assert(stack != NULL);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_product_info(stack, "Kit", "107.1", &error), &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "root",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    config_value = ovstorage_create_config_value_from_string("/data");
    assert(config_value != NULL);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_config_to_stack(
            stack, "root", "root_dir", config_value, &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_root(stack, "root", &error), &error);
    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, &handle, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "factory creation for layer");
    assert(strstr(error.message, "unknown config key") != NULL);
    assert(strstr(error.message, "reserved product identity") == NULL);
    assert(handle == NULL);
    ovstorage_clear_error(&error);
    ovstorage_destroy_stack(stack);

    /* A failure unrelated to the config keeps the factory's own diagnosis
     * even though the host stamped only the reserved keys. */
    stack = ovstorage_create_stack();
    assert(stack != NULL);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_product_info(stack, "Kit", "107.1", &error), &error);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "unavailable",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_root(stack, "unavailable", &error), &error);
    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, &handle, &error),
        OVSTORAGE_STATUS_INTERNAL,
        &error,
        "backend library failed to load");
    assert(strstr(error.message, "reserved product identity") == NULL);
    assert(handle == NULL);

    ovstorage_clear_error(&error);
    ovstorage_destroy_registry(registry);
    ovstorage_destroy_stack(stack);
}

/* The key check itself, against a kind that declares two keys: a declared
 * key and the reserved product identity keys pass on a wrapper and a router,
 * an undeclared key is refused by name, and a backend table is not judged. */
static void ovc_stack_test_layer_config_keys_follow_the_schema(void)
{
    static char kind[] = "stack-test-cache";
    static char max_entries[] = "max_entries";
    static char ttl_seconds[] = "ttl_seconds";
    static char ttl_second[] = "ttl_second";
    static char max_entry[] = "max_entry";
    static char product_name[] = "ovstorage_product_name";
    static char product_version[] = "ovstorage_product_version";
    static char instance_id[] = "cache";
    OvStoragePlugin_ConfigField fields[2];
    OvStoragePlugin_LayerKindDescriptor descriptor;
    ovc_layer_factory factory;
    ovc_config_entry entries[5];
    ovc_stack_layer layer;
    ovstorage_error_t error;
    char long_keys[40][24];
    ovc_config_entry many[40];
    size_t index;

    memset(&error, 0, sizeof(error));
    memset(fields, 0, sizeof(fields));
    fields[0].key.ptr = max_entries;
    fields[0].key.len = sizeof(max_entries) - 1;
    fields[1].key.ptr = ttl_seconds;
    fields[1].key.len = sizeof(ttl_seconds) - 1;
    memset(&descriptor, 0, sizeof(descriptor));
    descriptor.config_schema.ptr = fields;
    descriptor.config_schema.len = 2;
    memset(&factory, 0, sizeof(factory));
    factory.descriptor = &descriptor;
    factory.kind.ptr = kind;
    factory.kind.len = sizeof(kind) - 1;
    memset(entries, 0, sizeof(entries));
    entries[0].key = ttl_seconds;
    entries[1].key = product_name;
    entries[2].key = product_version;
    entries[3].key = ttl_second;
    entries[4].key = max_entry;
    memset(&layer, 0, sizeof(layer));
    layer.instance_id = instance_id;
    layer.factory = &factory;
    layer.config = entries;

    /* A declared key and the two reserved keys. */
    layer.config_len = 3;
    layer.layer_type = OvStoragePlugin_LayerType_Wrapper;
    assert(ovc_stack_validate_layer_config(&layer, &error) ==
           OVSTORAGE_STATUS_OK);
    layer.layer_type = OvStoragePlugin_LayerType_Router;
    assert(ovc_stack_validate_layer_config(&layer, &error) ==
           OVSTORAGE_STATUS_OK);

    /* Every undeclared key is named, in byte order whatever order the layer
     * set them in. */
    layer.config_len = 5;
    ovc_stack_test_expect_error(
        ovc_stack_validate_layer_config(&layer, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "layer `cache` (kind `stack-test-cache`) sets unknown config key "
        "`max_entry`, `ttl_second`");
    assert(strstr(error.message, "ttl_seconds") == NULL);
    assert(strstr(error.message, "ovstorage_product") == NULL);
    layer.layer_type = OvStoragePlugin_LayerType_Wrapper;
    ovc_stack_test_expect_error(
        ovc_stack_validate_layer_config(&layer, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "sets unknown config key `max_entry`, `ttl_second`");
    ovstorage_clear_error(&error);

    /* The same table on a backend layer goes to its factory as written. */
    layer.layer_type = OvStoragePlugin_LayerType_Backend;
    assert(ovc_stack_validate_layer_config(&layer, &error) ==
           OVSTORAGE_STATUS_OK);

    /* However many keys are undeclared, the refusal names every one. */
    for (index = 0; index < 40; ++index) {
        snprintf(long_keys[index], sizeof(long_keys[index]),
                 "undeclared_key_%02u", (unsigned)index);
        many[index].key = long_keys[index];
        many[index].value = NULL;
    }
    layer.layer_type = OvStoragePlugin_LayerType_Wrapper;
    layer.config = many;
    layer.config_len = 40;
    ovc_stack_test_expect_error(
        ovc_stack_validate_layer_config(&layer, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "sets unknown config key `undeclared_key_00`, `undeclared_key_01`");
    for (index = 0; index < 40; ++index) {
        assert(strstr(error.message, long_keys[index]) != NULL);
    }
    assert(strlen(error.message) > 512);
    assert(strcmp(error.message + strlen(error.message) -
                      strlen("`undeclared_key_39`"),
                  "`undeclared_key_39`") == 0);
    ovstorage_clear_error(&error);

    /* A descriptor that claims schema fields but supplies none declares
     * nothing: the key is refused rather than read through a null list. */
    descriptor.config_schema.ptr = NULL;
    layer.config = entries;
    layer.config_len = 1;
    ovc_stack_test_expect_error(
        ovc_stack_validate_layer_config(&layer, &error),
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        &error,
        "sets unknown config key `ttl_seconds`");
    ovstorage_clear_error(&error);
}

/* The check runs in the build, before any factory: the backend kind in this
 * suite fails every build, and the refusal is the builder's own. */
static void ovc_stack_test_build_refuses_an_undeclared_layer_key(void)
{
    static const struct {
        const char *root;
        const char *kind;
    } cases[] = {
        {"wrapper", "stack-test-wrapper"},
        {"router", "stack-test-router"},
    };
    const char *children[1];
    ovstorage_config_value_t *config_value;
    ovstorage_error_t error;
    ovstorage_layer_handle_t *handle;
    ovstorage_registry_t *registry;
    ovstorage_stack_t *stack;
    char expected[128];
    size_t index;

    memset(&error, 0, sizeof(error));
    registry = ovstorage_create_registry();
    assert(registry != NULL);
    children[0] = "backend";
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        stack = ovstorage_create_stack();
        assert(stack != NULL);
        ovc_stack_test_expect_success(
            ovstorage_add_layer_to_stack(stack, registry, "backend",
                                      g_ovc_stack_test_backend_kind, &error),
            &error);
        ovc_stack_test_expect_success(
            ovstorage_add_layer_to_stack(stack, registry, cases[index].root,
                                      cases[index].kind, &error),
            &error);
        if (index == 0) {
            ovc_stack_test_expect_success(
                ovstorage_set_stack_inner(stack, "wrapper", "backend", &error),
                &error);
        } else {
            ovc_stack_test_expect_success(
                ovstorage_set_stack_children(stack, "router", children, 1,
                                             &error),
                &error);
        }
        config_value = ovstorage_create_config_value_from_int(5);
        assert(config_value != NULL);
        ovc_stack_test_expect_success(
            ovstorage_add_layer_config_to_stack(stack, cases[index].root,
                                             "ttl_second", config_value,
                                             &error),
            &error);
        ovc_stack_test_expect_success(
            ovstorage_set_stack_root(stack, cases[index].root, &error),
            &error);
        snprintf(expected, sizeof(expected),
                 "layer `%s` (kind `%s`) sets unknown config key `ttl_second`",
                 cases[index].root, cases[index].kind);
        handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
        ovc_stack_test_expect_error(
            ovstorage_build_stack_sync(stack, NULL, &handle, &error),
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            &error,
            expected);
        assert(handle == NULL);
        ovstorage_clear_error(&error);
        ovstorage_destroy_stack(stack);
    }

    /* A key longer than a fixed message buffer would hold is named whole,
     * and so is the key after it. */
    {
        char long_key[1501];

        memset(long_key, 'k', sizeof(long_key) - 1);
        long_key[sizeof(long_key) - 1] = '\0';
        stack = ovstorage_create_stack();
        assert(stack != NULL);
        ovc_stack_test_expect_success(
            ovstorage_add_layer_to_stack(stack, registry, "backend",
                                      g_ovc_stack_test_backend_kind, &error),
            &error);
        ovc_stack_test_expect_success(
            ovstorage_add_layer_to_stack(stack, registry, "wrapper",
                                      g_ovc_stack_test_wrapper_kind, &error),
            &error);
        ovc_stack_test_expect_success(
            ovstorage_set_stack_inner(stack, "wrapper", "backend", &error),
            &error);
        config_value = ovstorage_create_config_value_from_int(5);
        assert(config_value != NULL);
        ovc_stack_test_expect_success(
            ovstorage_add_layer_config_to_stack(stack, "wrapper", long_key,
                                             config_value, &error),
            &error);
        config_value = ovstorage_create_config_value_from_int(5);
        assert(config_value != NULL);
        ovc_stack_test_expect_success(
            ovstorage_add_layer_config_to_stack(stack, "wrapper", "ttl_second",
                                             config_value, &error),
            &error);
        ovc_stack_test_expect_success(
            ovstorage_set_stack_root(stack, "wrapper", &error), &error);
        handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
        ovc_stack_test_expect_error(
            ovstorage_build_stack_sync(stack, NULL, &handle, &error),
            OVSTORAGE_STATUS_INVALID_ARGUMENT,
            &error,
            "layer `wrapper` (kind `stack-test-wrapper`) sets unknown config "
            "key `kkkk");
        assert(handle == NULL);
        assert(strstr(error.message, long_key) != NULL);
        assert(strlen(error.message) > 1024);
        assert(strcmp(error.message + strlen(error.message) -
                          strlen("`, `ttl_second`"),
                      "`, `ttl_second`") == 0);
        assert(error.code_name != NULL &&
               strcmp(error.code_name, "InvalidArgument") == 0);
        ovstorage_clear_error(&error);
        ovstorage_destroy_stack(stack);
    }
    ovstorage_destroy_registry(registry);
}

/* A connection that never carried credentials must not be poisoned by a
 * failed build: its empty bundle re-serializes identically, so the retry
 * reaches the build phase again (and fails there, not with the consumed
 * rejection). */
static void ovc_stack_test_config_only_connection_survives_retry(void)
{
    ovstorage_error_t error;
    ovstorage_layer_handle_t *handle;
    ovstorage_registry_t *registry;
    ovstorage_stack_t *stack;
    ovstorage_connection_request_t *request;

    memset(&error, 0, sizeof(error));
    registry = ovstorage_create_registry();
    stack = ovstorage_create_stack();
    assert(registry != NULL);
    assert(stack != NULL);
    ovc_stack_test_expect_success(
        ovstorage_add_layer_to_stack(stack,
                                  registry,
                                  "root",
                                  g_ovc_stack_test_backend_kind,
                                  &error),
        &error);
    ovc_stack_test_expect_success(
        ovstorage_set_stack_root(stack, "root", &error), &error);
    request = ovstorage_create_connection_request(
        g_ovc_stack_test_backend_kind);
    assert(request != NULL);
    ovc_stack_test_expect_success(
        ovstorage_add_connection_to_stack(stack, "root", &request, &error),
        &error);
    request = NULL;

    /* Two consecutive build-phase failures: the second must be the same
     * factory error, proving the empty bundle was not marked consumed. */
    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, &handle, &error),
        OVSTORAGE_STATUS_INTERNAL,
        &error,
        "factory creation");
    assert(handle == NULL);
    handle = (ovstorage_layer_handle_t *)(uintptr_t)1;
    ovc_stack_test_expect_error(
        ovstorage_build_stack_sync(stack, NULL, &handle, &error),
        OVSTORAGE_STATUS_INTERNAL,
        &error,
        "factory creation");
    assert(handle == NULL);

    ovstorage_clear_error(&error);
    ovstorage_destroy_registry(registry);
    ovstorage_destroy_stack(stack);
}

static const OvStoragePlugin_ConnectionConfigEntry *ovc_stack_test_find_entry(
    const OvStoragePlugin_List_ConnectionConfigEntry *config,
    const char *key)
{
    size_t index;
    const OvStoragePlugin_ConnectionConfigEntry *found = NULL;

    for (index = 0; index < config->len; ++index) {
        if (config->ptr[index].key.len == strlen(key) &&
            memcmp(config->ptr[index].key.ptr, key, strlen(key)) == 0) {
            /* Every key crosses at most once. */
            assert(found == NULL);
            found = &config->ptr[index];
        }
    }
    return found;
}

static void ovc_stack_test_expect_string_entry(
    const OvStoragePlugin_List_ConnectionConfigEntry *config,
    const char *key,
    const char *expected)
{
    const OvStoragePlugin_ConnectionConfigEntry *entry;

    entry = ovc_stack_test_find_entry(config, key);
    assert(entry != NULL);
    assert(entry->value.tag == OvStoragePlugin_ConfigValueTag_String);
    assert(entry->value.string_value.len == strlen(expected));
    assert(memcmp(entry->value.string_value.ptr, expected, strlen(expected)) ==
           0);
}

/* A connection recorded on the builder crosses to its backend with the
 * stack's product identity in place of the reserved keys the caller set, so
 * a host cannot override or drop the declaration per connection.  Without a
 * declaration the caller's keys cross untouched. */
static void ovc_stack_test_product_identity_reaches_recorded_connections(void)
{
    ovstorage_error_t error;
    ovstorage_stack_t *stack;
    ovstorage_connection_request_t *request;
    ovstorage_config_value_t *value;
    OvStoragePlugin_ConnectionRequest abi_request;

    memset(&error, 0, sizeof(error));
    stack = ovstorage_create_stack();
    assert(stack != NULL);
    request = ovstorage_create_connection_request("http");
    assert(request != NULL);
    value = ovstorage_create_config_value_from_string("https://example.test/");
    assert(value != NULL);
    assert(ovstorage_add_config_to_connection_request(request, "root_url", value));
    value = ovstorage_create_config_value_from_string("CallerOverride");
    assert(value != NULL);
    assert(ovstorage_add_config_to_connection_request(
        request, "ovstorage_product_name", value));
    value = ovstorage_create_config_value_from_string("0");
    assert(value != NULL);
    assert(ovstorage_add_config_to_connection_request(
        request, "ovstorage_product_version", value));

    ovc_stack_test_expect_success(
        ovstorage_set_stack_product_info(stack, "Kit", "107.1", &error), &error);
    assert(ovc_stack_abi_connection_request_copy(&abi_request, request, stack, false));
    assert(abi_request.config.len == 3);
    ovc_stack_test_expect_string_entry(
        &abi_request.config, "root_url", "https://example.test/");
    ovc_stack_test_expect_string_entry(
        &abi_request.config, "ovstorage_product_name", "Kit");
    ovc_stack_test_expect_string_entry(
        &abi_request.config, "ovstorage_product_version", "107.1");
    ovc_stack_abi_connection_request_clear(&abi_request);

    /* A name-only declaration drops the caller's version outright rather
     * than pairing the stack's name with a version it did not declare. */
    ovc_stack_test_expect_success(
        ovstorage_set_stack_product_info(stack, "Kit", NULL, &error), &error);
    assert(ovc_stack_abi_connection_request_copy(&abi_request, request, stack, false));
    assert(abi_request.config.len == 2);
    ovc_stack_test_expect_string_entry(
        &abi_request.config, "ovstorage_product_name", "Kit");
    assert(ovc_stack_test_find_entry(&abi_request.config,
                                     "ovstorage_product_version") == NULL);
    ovc_stack_abi_connection_request_clear(&abi_request);

    ovc_stack_test_expect_success(
        ovstorage_set_stack_product_info(stack, NULL, NULL, &error), &error);
    assert(ovc_stack_abi_connection_request_copy(&abi_request, request, stack, false));
    assert(abi_request.config.len == 3);
    ovc_stack_test_expect_string_entry(
        &abi_request.config, "ovstorage_product_name", "CallerOverride");
    ovc_stack_test_expect_string_entry(
        &abi_request.config, "ovstorage_product_version", "0");
    ovc_stack_abi_connection_request_clear(&abi_request);

    ovstorage_destroy_connection_request(request);
    ovstorage_clear_error(&error);
    ovstorage_destroy_stack(stack);
}

static void ovc_stack_test_persistence_id_reaches_recorded_connections(void)
{
    ovstorage_error_t error = {0};
    ovstorage_stack_t *stack = ovstorage_create_stack();
    ovstorage_connection_request_t *request =
        ovstorage_create_connection_request("test");
    OvStoragePlugin_ConfigField field = {0};
    OvStoragePlugin_LayerKindDescriptor descriptor = {0};
    ovc_layer_factory factory = {0};
    OvStoragePlugin_ConnectionRequest abi_request;
    ovstorage_config_value_t *value;

    assert(stack != NULL && request != NULL);
    field.key.ptr = "persistence_id";
    field.key.len = strlen("persistence_id");
    descriptor.config_schema.ptr = &field;
    descriptor.config_schema.len = 1;
    factory.descriptor = &descriptor;
    value = ovstorage_create_config_value_from_string("CallerProduct");
    assert(value != NULL);
    assert(ovstorage_add_config_to_connection_request(
        request, "ovstorage_product_name", value));
    ovc_stack_test_expect_success(
        ovstorage_set_stack_persistence_id(stack, "tenant", &error), &error);
    assert(ovc_stack_abi_connection_request_copy(
        &abi_request, request, stack,
        ovc_factory_declares_config_key(&factory, "persistence_id")));
    assert(abi_request.config.len == 2);
    ovc_stack_test_expect_string_entry(
        &abi_request.config, "persistence_id", "tenant");
    ovc_stack_test_expect_string_entry(
        &abi_request.config, "ovstorage_product_name", "CallerProduct");
    assert(request->config_len == 1);
    ovc_stack_abi_connection_request_clear(&abi_request);

    assert(ovc_stack_abi_connection_request_copy(
        &abi_request, request, stack, false));
    assert(abi_request.config.len == 1);
    ovc_stack_abi_connection_request_clear(&abi_request);

    value = ovstorage_create_config_value_from_string("");
    assert(value != NULL);
    assert(ovstorage_add_config_to_connection_request(request, "persistence_id", value));
    assert(ovc_stack_abi_connection_request_copy(
        &abi_request, request, stack,
        ovc_factory_declares_config_key(&factory, "persistence_id")));
    assert(abi_request.config.len == 2);
    ovc_stack_test_expect_string_entry(&abi_request.config, "persistence_id", "");
    ovc_stack_abi_connection_request_clear(&abi_request);
    ovstorage_destroy_connection_request(request);
    ovstorage_destroy_stack(stack);
    ovstorage_clear_error(&error);
}

typedef struct ovc_stack_test_watch_state {
    OvStoragePlugin_LayerHandle inner;
    int pulls;
    int pushes;
    int completions;
} ovc_stack_test_watch_state;

static void ovc_stack_test_watch_complete(int32_t status, void *result,
                                         OvStoragePlugin_Error *error,
                                         void *user_data)
{
    ovc_stack_test_watch_state *state = user_data;
    assert(status == OvStoragePlugin_FFI_STATUS_ERR);
    assert(result == NULL);
    assert(error->code == OvStoragePlugin_ErrorCode_Unsupported);
    ++state->completions;
    ovstorage_plugin_error_free(error);
}

static void ovc_stack_test_watch_pull(
    void *opaque, const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    OvStoragePlugin_OnComplete on_complete, void *user_data)
{
    ovc_stack_test_watch_state *state = opaque;
    ++state->pulls;
    OVSTORAGE_UNSUPPORTED_VTABLE.watch_directory(
        NULL, request, cancel, on_complete, user_data);
}

static void ovc_stack_test_watch_push(
    const OvStoragePlugin_LayerHandle *owner,
    const OvStoragePlugin_WatchDirectoryRequest *request,
    const OvStoragePlugin_CancelTokenFFI *cancel,
    const OvStoragePlugin_ChangeSink *sink,
    OvStoragePlugin_OnComplete on_complete, void *user_data)
{
    ovc_stack_test_watch_state *state = owner->state;
    (void)sink;
    ++state->pushes;
    OVSTORAGE_UNSUPPORTED_VTABLE.watch_directory(
        NULL, request, cancel, on_complete, user_data);
}

static void ovc_stack_test_watch_event(void *context,
                                      OvStoragePlugin_BackendChangeEvent event)
{
    (void)context;
    (void)event;
    assert(!"failed open must not deliver events");
}

static void ovc_stack_test_watch_terminal(void *context,
                                         uint32_t step,
                                         OvStoragePlugin_Error *error)
{
    (void)context;
    (void)step;
    (void)error;
    assert(!"failed open must not deliver terminal");
}

static void ovc_stack_test_watch_proxy(void)
{
    OvStoragePlugin_LayerVTableV1 native = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerVTableV1 decorated = OVSTORAGE_PASSTHROUGH_VTABLE;
    ovc_stack_test_watch_state state = {0};
    ovc_layer_factory factory = {0};
    OvStoragePlugin_LayerHandle handle;
    OvStoragePlugin_WatchDirectoryRequest request = {0};
    OvStoragePlugin_ChangeSink sink = {0};

    factory.references.value = 1;
    native.watch_directory_push = ovc_stack_test_watch_push;
    state.inner.state = &state;
    state.inner.vtable = &native;
    decorated.watch_directory = ovc_stack_test_watch_pull;
    decorated.drop = OVSTORAGE_UNSUPPORTED_VTABLE.drop;
    handle.state = &state;
    handle.vtable = &decorated;
    sink.struct_size = sizeof(sink);
    sink.on_event = ovc_stack_test_watch_event;
    sink.on_terminal = ovc_stack_test_watch_terminal;
    request.struct_size = sizeof(request);
    assert(ovc_stack_layer_pin_factory(&handle, &factory));
    assert(handle.vtable->watch_directory_push ==
           ovstorage_passthrough_watch_directory_push);
    /* A foreign consumer calls only the exposed proxy's push slot. */
    handle.vtable->watch_directory_push(&handle, &request, NULL, &sink,
                                        ovc_stack_test_watch_complete, &state);
    assert(state.pulls == 1 && state.pushes == 0 && state.completions == 1);
    ovc_stack_layer_handle_drop(&handle);
    assert(factory.references.value == 1);

    handle.state = &state;
    handle.vtable = &native;
    assert(ovc_stack_layer_pin_factory(&handle, &factory));
    assert(handle.vtable->watch_directory_push ==
           ovstorage_passthrough_watch_directory_push);
    handle.vtable->watch_directory_push(&handle, &request, NULL, &sink,
                                        ovc_stack_test_watch_complete, &state);
    assert(state.pulls == 1 && state.pushes == 1 && state.completions == 2);
    ovc_stack_layer_handle_drop(&handle);
    assert(factory.references.value == 1);
}

static void ovc_stack_test_pin_preserves_sync_slot(void)
{
    OvStoragePlugin_LayerVTableV1 native = OVSTORAGE_UNSUPPORTED_VTABLE;
    ovc_layer_factory factory = {0};
    OvStoragePlugin_LayerHandle handle;

    factory.references.value = 1;
    native.drop = NULL;
    native.root_info_for_cached = NULL;
    handle.state = NULL;
    handle.vtable = &native;
    assert(ovc_stack_layer_pin_factory(&handle, &factory));
    assert(handle.vtable->root_info_for_cached == NULL);
    ovc_stack_layer_handle_drop(&handle);
    assert(factory.references.value == 1);

    native.root_info_for_cached = ovc_passthrough_root_info_for_cached;
    handle.state = NULL;
    handle.vtable = &native;
    assert(ovc_stack_layer_pin_factory(&handle, &factory));
    assert(handle.vtable->root_info_for_cached ==
           ovc_passthrough_root_info_for_cached);
    ovc_stack_layer_handle_drop(&handle);
    assert(factory.references.value == 1);
}

static void ovc_stack_test_required_replace_slot(void)
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    OvStoragePlugin_LayerHandle handle = {0};

    handle.vtable = &vtable;
    assert(ovc_stack_layer_handle_is_valid(&handle));
    vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
    assert(ovc_stack_layer_handle_is_valid(&handle));
    vtable.watch_directory_push = NULL;
    assert(!ovc_stack_layer_handle_is_valid(&handle));
    vtable = OVSTORAGE_PASSTHROUGH_VTABLE;
    vtable.replace_connection = NULL;
    assert(!ovc_stack_layer_handle_is_valid(&handle));
}

static bool g_ovc_stack_test_discard_on_runtime_thread;

static void ovc_stack_test_record_discard(void *result,
                                          OvStoragePlugin_Error *error)
{
    (void)result;
    (void)error;
    g_ovc_stack_test_discard_on_runtime_thread =
        ovstorage_is_runtime_thread();
}

/* A build-slot completion runs marked; a repeat fire's reclaimer shows it. */
static void ovc_stack_test_slot_completion_is_marked(void)
{
    ovc_stack_build_state build;
    ovstorage_stack_t *stack;
    ovc_stack_build_slot *slot;
    int repeat_payload;

    stack = ovstorage_create_stack();
    assert(stack != NULL);
    memset(&build, 0, sizeof(build));
    build.stack = stack;
    slot = ovc_stack_build_slot_create(&build, ovc_stack_test_record_discard);
    assert(slot != NULL);
    assert(!ovstorage_is_runtime_thread());
    ovc_stack_build_slot_complete(0, NULL, NULL, slot);
    ovc_stack_build_slot_complete(0, &repeat_payload, NULL, slot);
    assert(g_ovc_stack_test_discard_on_runtime_thread);
    assert(!ovstorage_is_runtime_thread());
    ovc_stack_build_slot_release(slot, false);
    ovstorage_destroy_stack(stack);
}

int main(void)
{
    ovc_stack_test_slot_completion_is_marked();
    ovc_stack_test_required_replace_slot();
    ovc_stack_test_watch_proxy();
    ovc_stack_test_pin_preserves_sync_slot();
    ovc_stack_test_layers_and_edges();
    ovc_stack_test_product_identity_reaches_recorded_connections();
    ovc_stack_test_persistence_id_reaches_recorded_connections();
    ovc_stack_test_connection_ownership();
    ovc_stack_test_failed_build_retains_and_zeros();
    ovc_stack_test_failed_build_retry_fails_loudly();
    ovc_stack_test_config_only_connection_survives_retry();
    ovc_stack_test_reserved_only_refusal_names_the_keys();
    ovc_stack_test_layer_config_keys_follow_the_schema();
    ovc_stack_test_build_refuses_an_undeclared_layer_key();
    return 0;
}

#endif /* OVC_STACK_TEST_MAIN */
