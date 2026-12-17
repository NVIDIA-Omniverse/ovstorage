/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Link-completeness test for the pure-C source distribution.
 *
 * Keep the first table in the same order as the declarations in ovstorage.h
 * and the second in the same order as the ovstorage_plugin_* declarations in
 * ovstorage_plugin.h.  tools/ovtasks/_c_source_examples.py checks that each
 * header and its table contain exactly the same API symbols.  Reading the
 * volatile tables from main prevents an optimizing compiler (and linker
 * garbage collection) from discarding the relocations that make missing
 * implementations a link error.
 */

/* Consumers can exclude aliases that collide with their own members. */
#define OVSTORAGE_NO_ORIGINAL_NAMES 1
#include "ovstorage.h"
#if defined(ovstorage_version) || defined(OvStorage_Status_Ok)
#error "The original function and constant macros must be disabled"
#endif
#include "ovstorage_defaults.h"
#include "ovstorage_plugin.h"

#include <stddef.h>

typedef void (*OvStorage_AnyFunction)(void);

#define OVSTORAGE_API_REF(function) ((OvStorage_AnyFunction) &(function))

static OvStorage_AnyFunction const volatile OVSTORAGE_API_FUNCTIONS[] = {
    OVSTORAGE_API_REF(ovstorage_clear_error),
    OVSTORAGE_API_REF(ovstorage_get_error_message),
    OVSTORAGE_API_REF(ovstorage_get_error_code_name),
    OVSTORAGE_API_REF(ovstorage_is_status_retryable),
    OVSTORAGE_API_REF(ovstorage_get_version),
    OVSTORAGE_API_REF(ovstorage_get_plugin_abi_version),
    OVSTORAGE_API_REF(ovstorage_is_runtime_thread),
    OVSTORAGE_API_REF(ovstorage_initialize_auth_substrate),
    OVSTORAGE_API_REF(ovstorage_initialize_auth_substrate_with_authority),
    OVSTORAGE_API_REF(ovstorage_set_plugin_log_options),
    OVSTORAGE_API_REF(ovstorage_set_plugin_metrics_options),
    OVSTORAGE_API_REF(ovstorage_create_cancel_token),
    OVSTORAGE_API_REF(ovstorage_destroy_cancel_token),
    OVSTORAGE_API_REF(ovstorage_request_cancellation),
    OVSTORAGE_API_REF(ovstorage_is_cancellation_requested),
    OVSTORAGE_API_REF(ovstorage_create_update_metadata_options),
    OVSTORAGE_API_REF(ovstorage_destroy_update_metadata_options),
    OVSTORAGE_API_REF(ovstorage_set_metadata_option),
    OVSTORAGE_API_REF(ovstorage_remove_metadata_option),
    OVSTORAGE_API_REF(ovstorage_clear_access_decision),
    OVSTORAGE_API_REF(ovstorage_destroy_bytes),
    OVSTORAGE_API_REF(ovstorage_destroy_write_redirect_batch),
    OVSTORAGE_API_REF(ovstorage_destroy_info),
    OVSTORAGE_API_REF(ovstorage_clone_info),
    OVSTORAGE_API_REF(ovstorage_destroy_local_delegate),
    OVSTORAGE_API_REF(ovstorage_get_local_delegate_path),
    OVSTORAGE_API_REF(ovstorage_get_local_delegate_info),
    OVSTORAGE_API_REF(ovstorage_is_local_delegate_pinned),
    OVSTORAGE_API_REF(ovstorage_create_config_value_from_string),
    OVSTORAGE_API_REF(ovstorage_create_config_value_from_int),
    OVSTORAGE_API_REF(ovstorage_create_config_value_from_bool),
    OVSTORAGE_API_REF(ovstorage_create_config_value_from_toml),
    OVSTORAGE_API_REF(ovstorage_destroy_config_value),
    OVSTORAGE_API_REF(ovstorage_get_config_value_kind),
    OVSTORAGE_API_REF(ovstorage_get_config_value_as_string),
    OVSTORAGE_API_REF(ovstorage_get_config_value_as_int),
    OVSTORAGE_API_REF(ovstorage_get_config_value_as_bool),
    OVSTORAGE_API_REF(ovstorage_get_config_value_as_toml),
    OVSTORAGE_API_REF(ovstorage_create_secret_value_from_bytes),
    OVSTORAGE_API_REF(ovstorage_create_secret_value_from_file),
    OVSTORAGE_API_REF(ovstorage_create_secret_value_from_oauth_token),
    OVSTORAGE_API_REF(ovstorage_create_secret_value_from_mtls_cert_pair),
    OVSTORAGE_API_REF(ovstorage_create_secret_value_for_system_identity),
    OVSTORAGE_API_REF(ovstorage_destroy_secret_value),
    OVSTORAGE_API_REF(ovstorage_create_connection_request),
    OVSTORAGE_API_REF(ovstorage_destroy_connection_request),
    OVSTORAGE_API_REF(ovstorage_set_connection_request_display_name),
    OVSTORAGE_API_REF(ovstorage_set_connection_request_persist),
    OVSTORAGE_API_REF(ovstorage_add_config_to_connection_request),
    OVSTORAGE_API_REF(ovstorage_add_credential_to_connection_request),
    OVSTORAGE_API_REF(ovstorage_create_secret_bundle),
    OVSTORAGE_API_REF(ovstorage_destroy_secret_bundle),
    OVSTORAGE_API_REF(ovstorage_add_secret_to_secret_bundle),
    OVSTORAGE_API_REF(ovstorage_stat),
    OVSTORAGE_API_REF(ovstorage_invalidate_cached_metadata_subtree),
    OVSTORAGE_API_REF(ovstorage_read_bytes),
    OVSTORAGE_API_REF(ovstorage_read_stream),
    OVSTORAGE_API_REF(ovstorage_read_into),
    OVSTORAGE_API_REF(ovstorage_read_local_file),
    OVSTORAGE_API_REF(ovstorage_write),
    OVSTORAGE_API_REF(ovstorage_write_stream),
    OVSTORAGE_API_REF(ovstorage_write_redirect),
    OVSTORAGE_API_REF(ovstorage_continue_write),
    OVSTORAGE_API_REF(ovstorage_delete),
    OVSTORAGE_API_REF(ovstorage_list),
    OVSTORAGE_API_REF(ovstorage_list_versions),
    OVSTORAGE_API_REF(ovstorage_get_latest_version),
    OVSTORAGE_API_REF(ovstorage_watch_directory),
    OVSTORAGE_API_REF(ovstorage_copy),
    OVSTORAGE_API_REF(ovstorage_rename),
    OVSTORAGE_API_REF(ovstorage_create_directory),
    OVSTORAGE_API_REF(ovstorage_delete_directory),
    OVSTORAGE_API_REF(ovstorage_update_metadata),
    OVSTORAGE_API_REF(ovstorage_check_access),
    OVSTORAGE_API_REF(ovstorage_load_plugin),
    OVSTORAGE_API_REF(ovstorage_destroy_plugin),
    OVSTORAGE_API_REF(ovstorage_create_registry),
    OVSTORAGE_API_REF(ovstorage_destroy_registry),
    OVSTORAGE_API_REF(ovstorage_add_plugin_to_registry),
    OVSTORAGE_API_REF(ovstorage_inspect_plugin),
    OVSTORAGE_API_REF(ovstorage_destroy_kind_descriptor_list),
    OVSTORAGE_API_REF(ovstorage_get_kind_descriptor_list_len),
    OVSTORAGE_API_REF(ovstorage_get_kind_descriptor_list_item_layer_type),
    OVSTORAGE_API_REF(ovstorage_get_kind_descriptor_list_item_kind),
    OVSTORAGE_API_REF(ovstorage_get_kind_descriptor_list_item_display_name),
    OVSTORAGE_API_REF(ovstorage_create_stack_config_from_toml_string),
    OVSTORAGE_API_REF(ovstorage_create_stack_config_from_toml_path),
    OVSTORAGE_API_REF(ovstorage_create_stack_config_from_default_path),
    OVSTORAGE_API_REF(ovstorage_destroy_stack_config),
    OVSTORAGE_API_REF(ovstorage_build_stack_from_config_sync),
    OVSTORAGE_API_REF(ovstorage_build_stack_from_config),
    OVSTORAGE_API_REF(ovstorage_create_stack),
    OVSTORAGE_API_REF(ovstorage_destroy_stack),
    OVSTORAGE_API_REF(ovstorage_add_layer_to_stack),
    OVSTORAGE_API_REF(ovstorage_add_layer_config_to_stack),
    OVSTORAGE_API_REF(ovstorage_set_stack_product_info),
    OVSTORAGE_API_REF(ovstorage_set_stack_persistence_id),
    OVSTORAGE_API_REF(ovstorage_set_stack_root),
    OVSTORAGE_API_REF(ovstorage_set_stack_inner),
    OVSTORAGE_API_REF(ovstorage_set_stack_children),
    OVSTORAGE_API_REF(ovstorage_add_connection_to_stack),
    OVSTORAGE_API_REF(ovstorage_build_stack_sync),
    OVSTORAGE_API_REF(ovstorage_build_stack),
    OVSTORAGE_API_REF(ovstorage_destroy_layer_handle),
    OVSTORAGE_API_REF(ovstorage_destroy_connection),
    OVSTORAGE_API_REF(ovstorage_destroy_connection_list),
    OVSTORAGE_API_REF(ovstorage_probe),
    OVSTORAGE_API_REF(ovstorage_add_connection),
    OVSTORAGE_API_REF(ovstorage_replace_connection),
    OVSTORAGE_API_REF(ovstorage_list_connections),
    OVSTORAGE_API_REF(ovstorage_watch_connections),
    OVSTORAGE_API_REF(ovstorage_remove_connection),
    OVSTORAGE_API_REF(ovstorage_update_connection_credentials),
    OVSTORAGE_API_REF(ovstorage_update_connection_attributes),
    OVSTORAGE_API_REF(ovstorage_update_layer_config),
    OVSTORAGE_API_REF(ovstorage_get_access_token),
    OVSTORAGE_API_REF(ovstorage_watch_tokens),
    OVSTORAGE_API_REF(ovstorage_destroy_auth_event),
    OVSTORAGE_API_REF(ovstorage_take_succeeded_credentials),
    OVSTORAGE_API_REF(ovstorage_authenticate_connection),
    OVSTORAGE_API_REF(ovstorage_destroy_root_info),
    OVSTORAGE_API_REF(ovstorage_destroy_root_info_list),
    OVSTORAGE_API_REF(ovstorage_get_root_info),
    OVSTORAGE_API_REF(ovstorage_list_address_roots),
    OVSTORAGE_API_REF(ovstorage_export_handle),
    OVSTORAGE_API_REF(ovstorage_import_handle),
};

#undef OVSTORAGE_API_REF

/*
 * The plugin/backend surface of the distribution: the host-facing
 * reclamation helpers declared by ovstorage_plugin.h and implemented in
 * src/plugin_values.c.  In the Rust distribution these live in the
 * ovstorage-plugin crate compiled into each plugin; this source set
 * must define them itself or hosts following the header docs fail to link.
 */
#define OVSTORAGE_PLUGIN_API_REF(function) \
    ((OvStorage_AnyFunction) &(function))

static OvStorage_AnyFunction const volatile OVSTORAGE_PLUGIN_API_FUNCTIONS[] = {
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_backend_change_event_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_auth_event_stream_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_backend_change_stream_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_backend_address_roots_change_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_backend_address_roots_stream_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_error_context_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_error_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_error_get_next_action),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_backend_id_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_resolved_target_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_object_info_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_body_stream_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_body_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_write_result_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_read_result_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_write_step_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_access_decision_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_str_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_bytes_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_storage_backend_kind_descriptor_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_connection_request_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_connection_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_auth_event_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_extension_entry_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_extensions_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_auth_credential_decode),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_auth_credential_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_root_info_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_root_info_snapshot_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_root_info_change_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_root_info_change_stream_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_connection_snapshot_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_connection_change_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_connection_change_stream_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_list_entry_stream_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_access_token_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_list_address_roots_result_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_list_connections_result_free),
    OVSTORAGE_PLUGIN_API_REF(ovstorage_plugin_layer_kind_descriptor_free),
};

#undef OVSTORAGE_PLUGIN_API_REF

/*
 * The request-release entry points declared by include/ovstorage_defaults.h
 * and implemented in src/plugin_values.c.  A declining slot owns the request
 * it was handed, and these are how it gives that ownership back; a third-party
 * plugin that follows the header would otherwise discover a missing definition
 * at its own link time rather than ours.
 */
#define OVSTORAGE_DEFAULTS_API_REF(function) \
    ((OvStorage_AnyFunction) &(function))

static OvStorage_AnyFunction const volatile OVSTORAGE_DEFAULTS_API_FUNCTIONS[] = {
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_watch_directory_push_bridge_over),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_watch_directory_push_bridge),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_passthrough_watch_directory_push),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_stat_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_read_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_write_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_list_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_delete_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_copy_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_rename_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_update_metadata_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_check_access_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_list_versions_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_watch_directory_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_create_directory_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_delete_directory_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_root_info_for_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_continue_write_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_layer_connection_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_remove_connection_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_update_connection_credentials_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_replace_connection_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_update_connection_attributes_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_update_layer_config_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_authenticate_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_list_address_roots_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_list_connections_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_plugin_current_access_token_request_release),
    OVSTORAGE_DEFAULTS_API_REF(ovstorage_passthrough_current_access_token),
};

#undef OVSTORAGE_DEFAULTS_API_REF

int main(void)
{
    size_t index;
    const size_t function_count =
        sizeof(OVSTORAGE_API_FUNCTIONS) / sizeof(OVSTORAGE_API_FUNCTIONS[0]);
    const size_t plugin_function_count =
        sizeof(OVSTORAGE_PLUGIN_API_FUNCTIONS) /
        sizeof(OVSTORAGE_PLUGIN_API_FUNCTIONS[0]);
    const size_t defaults_function_count =
        sizeof(OVSTORAGE_DEFAULTS_API_FUNCTIONS) /
        sizeof(OVSTORAGE_DEFAULTS_API_FUNCTIONS[0]);

    for (index = 0; index < function_count; ++index) {
        if (OVSTORAGE_API_FUNCTIONS[index] == NULL) {
            return 1;
        }
    }
    for (index = 0; index < plugin_function_count; ++index) {
        if (OVSTORAGE_PLUGIN_API_FUNCTIONS[index] == NULL) {
            return 1;
        }
    }
    for (index = 0; index < defaults_function_count; ++index) {
        if (OVSTORAGE_DEFAULTS_API_FUNCTIONS[index] == NULL) {
            return 1;
        }
    }
    return 0;
}
