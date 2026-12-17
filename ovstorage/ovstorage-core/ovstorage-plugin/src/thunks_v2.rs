// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Plugin-side projection of the Rust `ovstorage_layer` surface onto the
//! ABI-v2 C vtables. A
//! Rust plugin's factory set becomes the [`PLUGIN_VTABLE`]
//! (`create_backend` / `create_wrapper` / `create_router`); each
//! `Arc<dyn Layer>` it produces is handed back behind the generic
//! [`LAYER_VTABLE`], whose slot thunks marshal each request from FFI,
//! drive the trait method on the plugin runtime, and fire `on_complete`
//! with the heap-boxed result or error.
//!
//! Wherever a leaf type already has an FFI converter this module reuses
//! [`crate::marshal`]'s converters; only the layer-specific
//! introspection/connection shadows (`RootInfo`, snapshots, paged
//! results, `LayerKindDescriptor`) get fresh converters here.
//!
//! This module also owns the cross-language live-handoff verbs
//! ([`export_handle`] / [`import_handle`]): any
//! `Arc<dyn Layer>` mints into a movable `LayerHandle`, and importing one
//! either unwraps it (same linked image, zero FFI) or wraps it in the
//! consumer-side [`crate::consume_v2::ForeignVtableLayer`].
//!
//! # Ownership & panic safety
//!
//! Layer state is `Box<Arc<dyn Layer>>::into_raw`, reclaimed by the
//! `drop` slot; result and error payloads are heap-allocated by the
//! producer and reclaimed by the receiver. Every spawned task wraps its
//! await in `catch_unwind` via the shared `ffi_runtime` machinery,
//! so a plugin panic surfaces as `ErrorCode::Internal` rather than
//! unwinding across the C ABI frame.

use crate::ffi;
use crate::ffi::abi_alloc;
use crate::ffi_runtime::fire_complete_err;
use crate::{
    AddressVisibility, AliasSource, AliasState, AttributePatch, AuthenticateRequest,
    ConnectionChange, ConnectionId, ConnectionKey, ConnectionSnapshot, ConnectionUpdateStream,
    Error, ErrorCode, Extensions, LayerConfig, LayerConnectionRequest, LayerKindDescriptor,
    LayerType, RangeReadStrategy, ReplaceConnectionRequest, RootInfo, RootInfoChange,
    RootInfoSnapshot, RootInfoUpdateStream, RouteSource, UpdateConnectionAttributesRequest,
    UpdateConnectionCredentialsRequest, marshal,
};

// =====================================================================
// Rust -> FFI: identity / kind
// =====================================================================

pub(crate) fn layer_type_to_ffi(value: LayerType) -> u32 {
    let value = match value {
        LayerType::Backend => ffi::LayerType::Backend,
        LayerType::Wrapper => ffi::LayerType::Wrapper,
        LayerType::Router => ffi::LayerType::Router,
    };
    value.to_raw()
}

pub fn layer_type_from_ffi(value: u32) -> Result<LayerType, Error> {
    Ok(match marshal::discriminant::<ffi::LayerType>(value)? {
        ffi::LayerType::Backend => LayerType::Backend,
        ffi::LayerType::Wrapper => LayerType::Wrapper,
        ffi::LayerType::Router => LayerType::Router,
    })
}

pub(crate) fn layer_kind_descriptor_to_ffi(value: LayerKindDescriptor) -> ffi::LayerKindDescriptor {
    ffi::LayerKindDescriptor {
        struct_size: std::mem::size_of::<ffi::LayerKindDescriptor>(),
        layer_type: layer_type_to_ffi(value.layer_type),
        accepts_connections: value.accepts_connections,
        supports_user_metadata: value.supports_user_metadata,
        kind: marshal::primitive::str_to_ffi(value.kind),
        display_name: marshal::primitive::str_to_ffi(value.display_name),
        description: marshal::primitive::optional_to_ffi(
            value.description,
            marshal::primitive::str_to_ffi,
        ),
        config_schema: marshal::primitive::list_to_ffi(
            value.config_schema,
            marshal::descriptor::config_field_to_ffi,
        ),
        credential_schema: marshal::primitive::list_to_ffi(
            value.credential_schema,
            marshal::descriptor::credential_field_to_ffi,
        ),
        credential_methods: marshal::primitive::list_to_ffi(
            value.credential_methods,
            marshal::descriptor::credential_method_to_ffi,
        ),
        icon: marshal::primitive::optional_to_ffi(value.icon, marshal::primitive::bytes_to_ffi),
        auth_capable: value.auth_capable,
        _reserved: [std::ptr::null_mut(); 8],
    }
}

// =====================================================================
// Rust -> FFI: per-root introspection (RootInfo and friends)
// =====================================================================

fn range_read_strategy_to_ffi(value: RangeReadStrategy) -> u32 {
    let value = match value {
        RangeReadStrategy::Native => ffi::RangeReadStrategy::Native,
        RangeReadStrategy::CachedReadThrough => ffi::RangeReadStrategy::CachedReadThrough,
        RangeReadStrategy::MaterializeOnly => ffi::RangeReadStrategy::MaterializeOnly,
        RangeReadStrategy::Unsupported => ffi::RangeReadStrategy::Unsupported,
    };
    value.to_raw()
}

fn address_visibility_to_ffi(value: AddressVisibility) -> u32 {
    let value = match value {
        AddressVisibility::Visible => ffi::AddressVisibility::Visible,
        AddressVisibility::Hidden => ffi::AddressVisibility::Hidden,
        AddressVisibility::Suppressed => ffi::AddressVisibility::Suppressed,
    };
    value.to_raw()
}

fn alias_source_to_ffi(value: AliasSource) -> ffi::AliasSource {
    match value {
        AliasSource::Static { layer } => ffi::AliasSource {
            tag: ffi::AliasSourceTag::Static.to_raw(),
            layer: marshal::connection::config_layer_to_ffi(layer),
            persisted: false,
            broker_principal: ffi::Optional::none(),
        },
        AliasSource::Runtime { persisted } => ffi::AliasSource {
            tag: ffi::AliasSourceTag::Runtime.to_raw(),
            layer: marshal::connection::config_layer_to_ffi(crate::ConfigLayer::Programmatic),
            persisted,
            broker_principal: ffi::Optional::none(),
        },
        AliasSource::BrokerDelivered { broker_principal } => ffi::AliasSource {
            tag: ffi::AliasSourceTag::BrokerDelivered.to_raw(),
            layer: marshal::connection::config_layer_to_ffi(crate::ConfigLayer::Programmatic),
            persisted: false,
            broker_principal: ffi::Optional::some(marshal::primitive::str_to_ffi(broker_principal)),
        },
    }
}

fn alias_state_to_ffi(value: AliasState) -> ffi::AliasState {
    match value {
        AliasState::Live => ffi::AliasState {
            tag: ffi::AliasStateTag::Live.to_raw(),
            reason: ffi::Optional::none(),
        },
        AliasState::Dangling => ffi::AliasState {
            tag: ffi::AliasStateTag::Dangling.to_raw(),
            reason: ffi::Optional::none(),
        },
        AliasState::ChainTooLong { reason } => ffi::AliasState {
            tag: ffi::AliasStateTag::ChainTooLong.to_raw(),
            reason: ffi::Optional::some(marshal::primitive::str_to_ffi(reason)),
        },
    }
}

fn route_source_to_ffi(value: RouteSource) -> ffi::RouteSource {
    let mut out = ffi::RouteSource {
        tag: ffi::RouteSourceTag::Static.to_raw(),
        layer: marshal::connection::config_layer_to_ffi(crate::ConfigLayer::Programmatic),
        connection_id: ffi::Optional::none(),
        broker_principal: ffi::Optional::none(),
        alias_to: ffi::Optional::none(),
        alias_source: ffi::Optional::none(),
    };
    match value {
        RouteSource::Static { layer } => {
            out.tag = ffi::RouteSourceTag::Static.to_raw();
            out.layer = marshal::connection::config_layer_to_ffi(layer);
        }
        RouteSource::ConnectionContributed { connection_id } => {
            out.tag = ffi::RouteSourceTag::ConnectionContributed.to_raw();
            out.connection_id =
                ffi::Optional::some(marshal::connection::connection_id_to_ffi(connection_id));
        }
        RouteSource::BrokerDelivered {
            broker_principal,
            connection_id,
        } => {
            out.tag = ffi::RouteSourceTag::BrokerDelivered.to_raw();
            out.connection_id =
                ffi::Optional::some(marshal::connection::connection_id_to_ffi(connection_id));
            out.broker_principal =
                ffi::Optional::some(marshal::primitive::str_to_ffi(broker_principal));
        }
        RouteSource::Alias { to, alias_source } => {
            out.tag = ffi::RouteSourceTag::Alias.to_raw();
            out.alias_to = ffi::Optional::some(marshal::address::object_address_to_ffi(to));
            out.alias_source = ffi::Optional::some(alias_source_to_ffi(alias_source));
        }
    }
    out
}

fn transport_security_to_ffi(value: crate::TransportSecurity) -> ffi::TransportSecurity {
    match value {
        crate::TransportSecurity::Default => ffi::TransportSecurity::Default,
        crate::TransportSecurity::Required => ffi::TransportSecurity::Required,
        crate::TransportSecurity::Plaintext => ffi::TransportSecurity::Plaintext,
    }
}

fn service_source_to_ffi(value: crate::ServiceSource) -> ffi::ServiceSource {
    match value {
        crate::ServiceSource::Discovered => ffi::ServiceSource::Discovered,
        crate::ServiceSource::Declared => ffi::ServiceSource::Declared,
    }
}

/// Encode the provider-set fields of a service entry. The host-stamped
/// fields (`auth_*`, `provider`) do not cross the plugin
/// ABI: the consuming host stamps its own at its public boundary.
pub(crate) fn service_entry_to_ffi(value: crate::ServiceEntry) -> ffi::ServiceEntry {
    ffi::ServiceEntry {
        kind: marshal::primitive::str_to_ffi(value.kind),
        endpoint: marshal::primitive::str_to_ffi(value.endpoint),
        transport: marshal::primitive::str_to_ffi(value.transport),
        tls: transport_security_to_ffi(value.tls).to_raw(),
        source: service_source_to_ffi(value.source).to_raw(),
        requested_realm: marshal::primitive::optional_to_ffi(
            value.requested_realm,
            marshal::primitive::str_to_ffi,
        ),
        metadata: marshal::metadata::user_metadata_to_ffi(value.metadata),
        _reserved: [std::ptr::null_mut(); 4],
    }
}

pub(crate) fn root_info_to_ffi(value: RootInfo) -> ffi::RootInfo {
    ffi::RootInfo {
        struct_size: std::mem::size_of::<ffi::RootInfo>(),
        root: marshal::address::object_address_to_ffi(value.root),
        display_name: marshal::primitive::optional_to_ffi(
            value.display_name,
            marshal::primitive::str_to_ffi,
        ),
        layer_kind: marshal::primitive::str_to_ffi(value.layer_kind),
        connection_id: marshal::primitive::optional_to_ffi(
            value.connection_id,
            marshal::connection::connection_id_to_ffi,
        ),
        capabilities: marshal::capabilities::capabilities_to_ffi(value.capabilities),
        range_read_strategy: range_read_strategy_to_ffi(value.range_read_strategy),
        source: route_source_to_ffi(value.source),
        visible: value.visible,
        visibility: address_visibility_to_ffi(value.visibility),
        alias_state: marshal::primitive::optional_to_ffi(value.alias_state, alias_state_to_ffi),
        icon: marshal::primitive::optional_to_ffi(value.icon, marshal::primitive::bytes_to_ffi),
        user_metadata: marshal::metadata::user_metadata_to_ffi(value.user_metadata),
        // Appended at the tail (see `ffi::RootInfo`); consumes three of the
        // original eight reserved slots, so the total size is unchanged.
        owning_target: marshal::primitive::optional_to_ffi(
            value.owning_target,
            marshal::primitive::str_to_ffi,
        ),
        case_insensitive: value.case_insensitive,
        services: marshal::primitive::list_to_ffi(value.services, service_entry_to_ffi),
        services_refreshed_at_unix_nanos: value.services_refreshed_at_unix_nanos,
        // The last reserved tail slot, reinterpreted as a flag word; a route
        // that says nothing leaves it zero, which advertises no property.
        flags: if value.reads_in_place {
            ffi::RootInfo::READS_IN_PLACE
        } else {
            0
        },
    }
}

pub(crate) fn root_info_snapshot_to_ffi(value: RootInfoSnapshot) -> ffi::RootInfoSnapshot {
    ffi::RootInfoSnapshot {
        roots: marshal::primitive::list_to_ffi(value.roots, root_info_to_ffi),
        updates: value.updates,
    }
}

// =====================================================================
// Rust -> FFI: connection introspection + paged results
// =====================================================================

pub(crate) fn connection_snapshot_to_ffi(value: ConnectionSnapshot) -> ffi::ConnectionSnapshot {
    ffi::ConnectionSnapshot {
        connections: marshal::primitive::list_to_ffi(
            value.connections,
            marshal::auth::connection_to_ffi,
        ),
        updates: value.updates,
    }
}

/// Encode a [`RootInfoChange`] into its FFI shadow.
pub(crate) fn root_info_change_to_ffi(value: RootInfoChange) -> ffi::RootInfoChange {
    let (tag, roots) = match value {
        RootInfoChange::Snapshot(roots) => (ffi::RootInfoChangeTag::Snapshot, roots),
        RootInfoChange::Added(roots) => (ffi::RootInfoChangeTag::Added, roots),
        RootInfoChange::Removed(roots) => (ffi::RootInfoChangeTag::Removed, roots),
        RootInfoChange::Updated(roots) => (ffi::RootInfoChangeTag::Updated, roots),
    };
    ffi::RootInfoChange {
        tag: tag.to_raw(),
        roots: marshal::primitive::list_to_ffi(roots, root_info_to_ffi),
    }
}

/// Encode a [`ConnectionChange`] into its FFI shadow. Every field is always
/// initialized; the `tag` names which carry meaning (the host decoder reads
/// only the tagged field), so the absent payloads are an empty list / `None`.
pub(crate) fn connection_change_to_ffi(value: ConnectionChange) -> ffi::ConnectionChange {
    let mut change = ffi::ConnectionChange {
        tag: ffi::ConnectionChangeTag::Snapshot.to_raw(),
        connection: marshal::primitive::optional_to_ffi(None, marshal::auth::connection_to_ffi),
        connections: marshal::primitive::list_to_ffi(Vec::new(), marshal::auth::connection_to_ffi),
        removed_id: marshal::primitive::optional_to_ffi(
            None,
            marshal::connection::connection_id_to_ffi,
        ),
    };
    match value {
        ConnectionChange::Added(connection) => {
            change.tag = ffi::ConnectionChangeTag::Added.to_raw();
            change.connection = marshal::primitive::optional_to_ffi(
                Some(connection),
                marshal::auth::connection_to_ffi,
            );
        }
        ConnectionChange::Updated(connection) => {
            change.tag = ffi::ConnectionChangeTag::Updated.to_raw();
            change.connection = marshal::primitive::optional_to_ffi(
                Some(connection),
                marshal::auth::connection_to_ffi,
            );
        }
        ConnectionChange::Removed { id } => {
            change.tag = ffi::ConnectionChangeTag::Removed.to_raw();
            change.removed_id = marshal::primitive::optional_to_ffi(
                Some(id),
                marshal::connection::connection_id_to_ffi,
            );
        }
        ConnectionChange::Snapshot(connections) => {
            change.tag = ffi::ConnectionChangeTag::Snapshot.to_raw();
            change.connections =
                marshal::primitive::list_to_ffi(connections, marshal::auth::connection_to_ffi);
        }
    }
    change
}

// The `RootInfoChange` / `ConnectionChange` FFI encoders above are
// `pub(crate)` — they are internal ABI marshalling, not part of this crate's
// semver surface. The host crate's cross-crate round-trip tests (`loaded_v2`)
// still need to feed a plugin-encoded frame into the host decoder, so these
// thin wrappers re-export the encoders under the `test-codec` feature, which
// `ovstorage` enables only as a dev-dependency. Production builds leave the
// feature off and the encoders crate-private.
#[cfg(feature = "test-codec")]
pub fn root_info_change_to_ffi_for_test(value: RootInfoChange) -> ffi::RootInfoChange {
    root_info_change_to_ffi(value)
}

#[cfg(feature = "test-codec")]
pub fn connection_change_to_ffi_for_test(value: ConnectionChange) -> ffi::ConnectionChange {
    connection_change_to_ffi(value)
}

// =====================================================================
// FFI -> Rust: leaf + request payload decoders. The thunk `std::ptr::read`s
// the whole request and
// these consume it; the host `mem::forget`s its copy after the call).
// =====================================================================

/// Materialize the `Extensions` a request prefix borrows. NULL → empty.
/// The pointer is borrowed (host-owned) for the synchronous slot
/// prologue and never consumed: entries are copied out, so the caller's
/// buffers stay intact for it to reclaim after the slot returns.
///
/// # Safety
///
/// `ptr` must be NULL or point at a valid `ffi::Extensions` borrowed
/// for the duration of the call.
pub unsafe fn extensions_from_ffi(ptr: *const ffi::Extensions) -> Result<Extensions, Error> {
    let mut out = Extensions::new();
    if ptr.is_null() {
        return Ok(out);
    }
    let entries = unsafe { &(*ptr).entries };
    if !entries.ptr.is_null() {
        for entry in unsafe { std::slice::from_raw_parts(entries.ptr, entries.len) } {
            let key = unsafe { marshal::primitive::str_borrow(&entry.key)? };
            let value = unsafe { marshal::primitive::bytes_borrow(&entry.value) };
            out.insert(key, value.to_vec());
        }
    }
    Ok(out)
}

/// Consume an FFI URL string into a canonical `Url`.
///
/// This is the entry point every address arriving over the plugin ABI passes
/// through, under any host — so canonicalizing here is what gives a C host the
/// same normalization the Rust one gets from `address::parse`, without the C
/// side having to implement it. A request that skipped it would reach routing
/// and authorization spelled however the caller wrote it.
pub(crate) unsafe fn url_from_ffi(value: ffi::Str) -> Result<crate::Url, Error> {
    let raw = unsafe { marshal::primitive::str_from_ffi(value)? };
    url_from_raw(&raw)
}

/// Borrow and canonicalize a URL from a synchronous ABI slot. Unlike
/// [`url_from_ffi`], this leaves the producer-owned string for the caller to
/// release after the slot returns.
pub(crate) unsafe fn borrowed_url_from_ffi(value: &ffi::Str) -> Result<crate::Url, Error> {
    let raw = unsafe { marshal::primitive::str_borrow(value)? };
    url_from_raw(raw)
}

/// Parse, validate and canonicalize an address string, the rule both
/// [`url_from_ffi`] and [`borrowed_url_from_ffi`] apply.
fn url_from_raw(raw: &str) -> Result<crate::Url, Error> {
    let url = crate::Url::parse(raw).map_err(|e| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("invalid address URL: {e}"),
        )
    })?;
    if url.cannot_be_a_base() {
        // The same refusal `address::parse` makes. The path state machine
        // never runs for an authority-less URL, so `canonicalize` cannot
        // normalize one — it would manufacture a separator and leave a
        // traversal unresolved, and the request would reach routing and
        // authorization with none of the guarantees they assume.
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            // Not interpolated: for a cannot-be-a-base URL the whole
            // post-scheme payload is opaque and may carry userinfo, which the
            // error redactor cannot normalize.
            format!(
                "address must have an authority; scheme '{}' was parsed as \
                 authority-less",
                url.scheme()
            ),
        ));
    }
    ovstorage_layer::try_canonicalize_parsed(raw, url)
}

/// Consume a `List<ConnectionConfigEntry>` config payload into a
/// `LayerConfig`.
pub(crate) unsafe fn config_from_ffi(
    list: ffi::List<ffi::ConnectionConfigEntry>,
) -> Result<LayerConfig, Error> {
    let entries = unsafe {
        marshal::primitive::list_from_ffi(list, |entry: ffi::ConnectionConfigEntry| {
            let key = marshal::primitive::str_from_ffi(entry.key)?;
            let value = marshal::descriptor::config_value_from_ffi(entry.value)?;
            Ok::<_, Error>((key, value))
        })?
    };
    Ok(entries.into_iter().collect())
}

unsafe fn connection_key_from_ffi(value: ffi::ConnectionKey) -> Result<ConnectionKey, Error> {
    Ok(ConnectionKey {
        target: unsafe { marshal::primitive::str_from_ffi(value.target)? },
        id: ConnectionId(unsafe { marshal::primitive::str_from_ffi(value.id)? }),
    })
}

pub(crate) unsafe fn layer_connection_request_from_ffi(
    request: ffi::LayerConnectionRequest,
) -> Result<LayerConnectionRequest, Error> {
    let ffi::LayerConnectionRequest {
        target, connection, ..
    } = request;
    Ok(LayerConnectionRequest {
        target: unsafe { marshal::primitive::str_from_ffi(target)? },
        connection: unsafe { marshal::descriptor::connection_request_from_ffi(connection)? },
    })
}

pub(crate) unsafe fn replace_connection_request_from_ffi(
    request: ffi::ReplaceConnectionRequest,
) -> Result<ReplaceConnectionRequest, Error> {
    let ffi::ReplaceConnectionRequest {
        key, connection, ..
    } = request;
    Ok(ReplaceConnectionRequest {
        key: unsafe { connection_key_from_ffi(key)? },
        connection: unsafe { marshal::descriptor::connection_request_from_ffi(connection)? },
    })
}

pub(crate) unsafe fn authenticate_request_from_ffi(
    request: ffi::AuthenticateRequest,
) -> Result<AuthenticateRequest, Error> {
    let ffi::AuthenticateRequest {
        key,
        capability,
        auto_open_browser,
        ..
    } = request;
    Ok(AuthenticateRequest {
        key: unsafe { connection_key_from_ffi(key)? },
        capability: marshal::auth::interactive_auth_capability_from_ffi(capability),
        auto_open_browser,
    })
}

pub(crate) unsafe fn update_connection_credentials_request_from_ffi(
    request: ffi::UpdateConnectionCredentialsRequest,
) -> Result<UpdateConnectionCredentialsRequest, Error> {
    let ffi::UpdateConnectionCredentialsRequest {
        key, credentials, ..
    } = request;
    Ok(UpdateConnectionCredentialsRequest {
        key: unsafe { connection_key_from_ffi(key)? },
        credentials: unsafe { marshal::descriptor::secret_bundle_from_ffi(credentials)? },
    })
}

unsafe fn attribute_patch_from_ffi(value: ffi::AttributePatch) -> Result<AttributePatch, Error> {
    let ffi::AttributePatch {
        display_name,
        access_mode,
        visible,
        set_user_metadata,
        remove_user_metadata,
    } = value;
    let display_name = unsafe {
        marshal::primitive::optional_from_ffi(display_name, |s| {
            marshal::primitive::str_from_ffi(s)
        })?
    };
    let access_mode = unsafe {
        marshal::primitive::optional_from_ffi(access_mode, |s| marshal::primitive::str_from_ffi(s))?
    };
    let visible = unsafe { marshal::primitive::optional_from_ffi(visible, Ok::<bool, Error>)? };
    let mut user_metadata: std::collections::HashMap<String, Option<String>> =
        unsafe { marshal::primitive::key_value_list_from_ffi(set_user_metadata)? }
            .into_iter()
            .map(|(k, v)| (k, Some(v)))
            .collect();
    let removes = unsafe {
        marshal::primitive::list_from_ffi(remove_user_metadata, |s: ffi::Str| {
            marshal::primitive::str_from_ffi(s)
        })?
    };
    for key in removes {
        user_metadata.insert(key, None);
    }
    Ok(AttributePatch {
        display_name,
        access_mode,
        visible,
        user_metadata,
    })
}

pub(crate) unsafe fn update_connection_attributes_request_from_ffi(
    request: ffi::UpdateConnectionAttributesRequest,
) -> Result<UpdateConnectionAttributesRequest, Error> {
    let ffi::UpdateConnectionAttributesRequest { key, patch, .. } = request;
    Ok(UpdateConnectionAttributesRequest {
        key: unsafe { connection_key_from_ffi(key)? },
        patch: unsafe { attribute_patch_from_ffi(patch)? },
    })
}

// =====================================================================
// Object-operation request decoders (FFI request -> Rust `Request<T>`)
// =====================================================================

use crate::{
    BackendFactory, ChangeStream, ContinueWriteRequest, CopyRequest, CreateDirectoryRequest,
    DeleteDirectoryRequest, DeleteRequest, Layer, LayerConfigUpdateRequest, ListRequest,
    ListVersionsRequest, ReadRequest, RenameRequest, Request, RouterFactory, StatRequest,
    UpdateMetadataRequest, WatchDirectoryRequest, WrapperFactory, WriteRequest,
};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

unsafe fn body_request(value: ffi::WriteRequest) -> Result<Request<WriteRequest>, Error> {
    let ffi::WriteRequest {
        extensions,
        address,
        body,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: WriteRequest {
            address: unsafe { url_from_ffi(address)? },
            body: unsafe { marshal::payload::body_from_ffi(body)? },
            options: unsafe { marshal::options::write_options_from_ffi(options)? },
        },
    })
}

unsafe fn stat_request(value: ffi::StatRequest) -> Result<Request<StatRequest>, Error> {
    let ffi::StatRequest {
        extensions,
        address,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: StatRequest {
            address: unsafe { url_from_ffi(address)? },
            options: marshal::options::stat_options_from_ffi(options)?,
        },
    })
}

unsafe fn read_request(value: ffi::ReadRequest) -> Result<Request<ReadRequest>, Error> {
    let ffi::ReadRequest {
        extensions,
        address,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: ReadRequest {
            address: unsafe { url_from_ffi(address)? },
            options: unsafe { marshal::options::read_options_from_ffi(options)? },
        },
    })
}

unsafe fn continue_write_request(
    value: ffi::ContinueWriteRequest,
) -> Result<Request<ContinueWriteRequest>, Error> {
    let ffi::ContinueWriteRequest {
        extensions,
        address,
        redirects,
        results,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: ContinueWriteRequest {
            address: unsafe { url_from_ffi(address)? },
            redirects: unsafe { marshal::redirect::write_redirect_batch_from_ffi(redirects)? },
            results: unsafe { marshal::redirect::redirect_result_batch_from_ffi(results)? },
        },
    })
}

unsafe fn delete_request(value: ffi::DeleteRequest) -> Result<Request<DeleteRequest>, Error> {
    let ffi::DeleteRequest {
        extensions,
        address,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: DeleteRequest {
            address: unsafe { url_from_ffi(address)? },
            options: unsafe { marshal::options::delete_options_from_ffi(options)? },
        },
    })
}

unsafe fn copy_request(value: ffi::CopyRequest) -> Result<Request<CopyRequest>, Error> {
    let ffi::CopyRequest {
        extensions,
        source,
        destination,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: CopyRequest {
            source: unsafe { url_from_ffi(source)? },
            destination: unsafe { url_from_ffi(destination)? },
            options: unsafe { marshal::options::copy_options_from_ffi(options)? },
        },
    })
}

unsafe fn rename_request(value: ffi::RenameRequest) -> Result<Request<RenameRequest>, Error> {
    let ffi::RenameRequest {
        extensions,
        source,
        destination,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: RenameRequest {
            source: unsafe { url_from_ffi(source)? },
            destination: unsafe { url_from_ffi(destination)? },
            options: unsafe { marshal::options::rename_options_from_ffi(options)? },
        },
    })
}

unsafe fn update_metadata_request(
    value: ffi::UpdateMetadataRequest,
) -> Result<Request<UpdateMetadataRequest>, Error> {
    let ffi::UpdateMetadataRequest {
        extensions,
        address,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: UpdateMetadataRequest {
            address: unsafe { url_from_ffi(address)? },
            options: unsafe { marshal::options::update_metadata_options_from_ffi(options)? },
        },
    })
}

unsafe fn check_access_request(
    value: ffi::CheckAccessRequest,
) -> Result<Request<crate::CheckAccessRequest>, Error> {
    let ffi::CheckAccessRequest {
        extensions,
        address,
        operations,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: crate::CheckAccessRequest {
            address: unsafe { url_from_ffi(address)? },
            operations: marshal::access::access_ops_from_ffi(operations),
        },
    })
}

unsafe fn list_request(value: ffi::ListRequest) -> Result<Request<ListRequest>, Error> {
    let ffi::ListRequest {
        extensions,
        prefix,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: ListRequest {
            prefix: unsafe { url_from_ffi(prefix)? },
            options: marshal::options::list_options_from_ffi(options)?,
        },
    })
}

unsafe fn list_versions_request(
    value: ffi::ListVersionsRequest,
) -> Result<Request<ListVersionsRequest>, Error> {
    let ffi::ListVersionsRequest {
        extensions,
        address,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: ListVersionsRequest {
            address: unsafe { url_from_ffi(address)? },
            options: marshal::options::list_versions_options_from_ffi(options)?,
        },
    })
}

unsafe fn watch_directory_request(
    value: ffi::WatchDirectoryRequest,
) -> Result<Request<WatchDirectoryRequest>, Error> {
    let ffi::WatchDirectoryRequest {
        extensions,
        prefix,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: WatchDirectoryRequest {
            prefix: unsafe { url_from_ffi(prefix)? },
            options: marshal::options::watch_directory_options_from_ffi(options)?,
        },
    })
}

unsafe fn create_directory_request(
    value: ffi::CreateDirectoryRequest,
) -> Result<Request<CreateDirectoryRequest>, Error> {
    let ffi::CreateDirectoryRequest {
        extensions,
        address,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: CreateDirectoryRequest {
            address: unsafe { url_from_ffi(address)? },
            options: marshal::options::create_directory_options_from_ffi(options)?,
        },
    })
}

unsafe fn delete_directory_request(
    value: ffi::DeleteDirectoryRequest,
) -> Result<Request<DeleteDirectoryRequest>, Error> {
    let ffi::DeleteDirectoryRequest {
        extensions,
        address,
        options,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: DeleteDirectoryRequest {
            address: unsafe { url_from_ffi(address)? },
            options: unsafe { marshal::options::delete_directory_options_from_ffi(options)? },
        },
    })
}

unsafe fn update_layer_config_request(
    value: ffi::UpdateLayerConfigRequest,
) -> Result<Request<LayerConfigUpdateRequest>, Error> {
    let ffi::UpdateLayerConfigRequest {
        extensions,
        target,
        key,
        value,
        ..
    } = value;
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(extensions)? },
        input: LayerConfigUpdateRequest {
            target: unsafe { marshal::primitive::str_from_ffi(target)? },
            key: unsafe { marshal::primitive::str_from_ffi(key)? },
            value: unsafe { marshal::descriptor::config_value_from_ffi(value)? },
        },
    })
}

// =====================================================================
// Result -> FFI stream encoders for the LayerVTable streaming slots
// =====================================================================

// One queued entry lets the async producer overlap with a blocking FFI pull
// without allowing an arbitrarily large listing to accumulate at the ABI
// boundary. The producer may additionally own the entry whose send is parked,
// so peak residency is two encoded entries.
/// Rust-only producer bridge bound; not part of the generated plugin ABI.
/// cbindgen:ignore
const LIST_ENTRY_CHANNEL_CAPACITY: usize = 1;

#[cfg(test)]
pub(crate) const fn list_entry_channel_capacity_for_test() -> usize {
    LIST_ENTRY_CHANNEL_CAPACITY
}

#[cfg(test)]
struct ListEntrySendObservation {
    attempts: std::sync::atomic::AtomicUsize,
    completions: std::sync::atomic::AtomicUsize,
    changed: tokio::sync::Notify,
}

#[cfg(test)]
impl ListEntrySendObservation {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            attempts: std::sync::atomic::AtomicUsize::new(0),
            completions: std::sync::atomic::AtomicUsize::new(0),
            changed: tokio::sync::Notify::new(),
        })
    }

    fn record_attempt(&self) {
        self.attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn record_completion(&self) {
        self.completions
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    async fn wait_for(&self, attempts: usize, completions: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let notified = self.changed.notified();
                if self.attempts.load(std::sync::atomic::Ordering::SeqCst) >= attempts
                    && self.completions.load(std::sync::atomic::Ordering::SeqCst) >= completions
                {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("list-entry pump reached the expected send gate");
    }
}

enum ListEntryFrame {
    Item(ffi::ObjectInfo),
    Error(ffi::Error),
}

struct ListEntryState {
    receiver: async_channel::Receiver<ListEntryFrame>,
    producer: tokio::task::JoinHandle<()>,
    terminal: bool,
    /// Retains and observes the token passed when `list_stream` was opened.
    _cancel_guard: Option<ffi::CancelTokenLocal>,
}

impl Drop for ListEntryState {
    fn drop(&mut self) {
        // Closing first releases a producer parked in `send`; aborting also
        // tears down a producer parked while polling its source stream. The
        // receiver then drops every encoded ObjectInfo still queued in it.
        self.receiver.close();
        self.producer.abort();
    }
}

/// Encode a `ListStream` as the pull-based FFI list-entry stream while
/// retaining the open-time cancellation guard for the stream's lifetime.
///
/// The source is driven by an async task into a capacity-one channel. This is
/// intentionally a producer pump rather than `next_fn` calling `block_on` on
/// the source directly: slow foreign consumers exert backpressure at the
/// channel, while `drop_fn` can abort a producer parked in either source I/O or
/// a full-channel send.
fn list_entry_stream_to_ffi_with_cancel(
    stream: crate::ListStream,
    cancel_guard: Option<ffi::CancelTokenLocal>,
) -> ffi::ListEntryStream {
    #[cfg(test)]
    {
        list_entry_stream_to_ffi_with_cancel_inner(stream, cancel_guard, None)
    }
    #[cfg(not(test))]
    {
        list_entry_stream_to_ffi_with_cancel_inner(stream, cancel_guard)
    }
}

#[cfg(test)]
fn list_entry_stream_to_ffi_with_cancel_observed(
    stream: crate::ListStream,
    cancel_guard: Option<ffi::CancelTokenLocal>,
    send_observation: std::sync::Arc<ListEntrySendObservation>,
) -> ffi::ListEntryStream {
    list_entry_stream_to_ffi_with_cancel_inner(stream, cancel_guard, Some(send_observation))
}

fn list_entry_stream_to_ffi_with_cancel_inner(
    stream: crate::ListStream,
    cancel_guard: Option<ffi::CancelTokenLocal>,
    #[cfg(test)] send_observation: Option<std::sync::Arc<ListEntrySendObservation>>,
) -> ffi::ListEntryStream {
    use futures::{FutureExt as _, StreamExt as _};

    let cancel = cancel_guard
        .as_ref()
        .map(ffi::CancelTokenLocal::token_clone);
    let (sender, receiver) = async_channel::bounded(LIST_ENTRY_CHANNEL_CAPACITY);
    let panic_sender = sender.clone();
    let producer = crate::ffi_runtime::runtime().spawn(async move {
        let pump = AssertUnwindSafe(async move {
            let mut stream = stream;
            loop {
                let next = match cancel.as_ref() {
                    Some(token) => tokio::select! {
                        biased;
                        () = token.cancelled() => {
                            let error = Error::new(ErrorCode::Cancelled, "list_stream cancelled");
                            let _ = sender
                                .send(ListEntryFrame::Error(marshal::error::to_ffi(&error)))
                                .await;
                            return;
                        }
                        item = stream.next() => item,
                    },
                    None => stream.next().await,
                };

                let (frame, terminal) = match next {
                    Some(Ok(item)) => (
                        ListEntryFrame::Item(marshal::metadata::object_info_to_ffi(item)),
                        false,
                    ),
                    Some(Err(error)) => {
                        (ListEntryFrame::Error(marshal::error::to_ffi(&error)), true)
                    }
                    None => return,
                };

                #[cfg(test)]
                if let Some(observation) = send_observation.as_ref() {
                    observation.record_attempt();
                }
                let sent = match cancel.as_ref() {
                    Some(token) if !terminal => tokio::select! {
                        biased;
                        () = token.cancelled() => {
                            let error = Error::new(ErrorCode::Cancelled, "list_stream cancelled");
                            sender
                                .send(ListEntryFrame::Error(marshal::error::to_ffi(&error)))
                                .await
                        }
                        result = sender.send(frame) => result,
                    },
                    _ => sender.send(frame).await,
                };
                #[cfg(test)]
                if let Some(observation) = send_observation.as_ref() {
                    observation.record_completion();
                }
                if sent.is_err() || terminal {
                    return;
                }
            }
        })
        .catch_unwind()
        .await;

        if pump.is_err() {
            let error = Error::new(
                ErrorCode::Internal,
                "plugin panicked iterating or encoding a ListEntryStream",
            );
            let _ = panic_sender
                .send(ListEntryFrame::Error(marshal::error::to_ffi(&error)))
                .await;
        }
    });
    let outer = Box::new(ListEntryState {
        receiver,
        producer,
        terminal: false,
        _cancel_guard: cancel_guard,
    });
    ffi::ListEntryStream {
        state: Box::into_raw(outer) as *mut core::ffi::c_void,
        next_fn: list_entry_next_thunk,
        drop_fn: list_entry_drop_thunk,
    }
}

// `next_fn` slot of the `ffi::ListEntryStream` erased-state vtable; called
// through the stream pointer to pull the next listing entry, not by symbol.
/// cbindgen:ignore
unsafe extern "C" fn list_entry_next_thunk(
    state: *mut core::ffi::c_void,
    out_item: *mut ffi::ObjectInfo,
    out_error: *mut ffi::Error,
) -> u32 {
    unsafe {
        let state = &mut *(state as *mut ListEntryState);
        if state.terminal {
            return ffi::StreamStep::Ended.to_raw();
        }
        // `next_fn` is the blocking half of the FFI pull iterator. The async
        // producer runs independently on the plugin runtime and cannot get
        // more than one entry ahead of this receive (plus its parked send).
        let pulled = std::panic::catch_unwind(AssertUnwindSafe(|| state.receiver.recv_blocking()));
        match pulled {
            Ok(Ok(ListEntryFrame::Item(item))) => {
                std::ptr::write(out_item, item);
                ffi::StreamStep::Yielded.to_raw()
            }
            Ok(Ok(ListEntryFrame::Error(error))) => {
                std::ptr::write(out_error, error);
                state.terminal = true;
                ffi::StreamStep::Failed.to_raw()
            }
            Ok(Err(_closed)) => {
                state.terminal = true;
                ffi::StreamStep::Ended.to_raw()
            }
            Err(_) => {
                std::ptr::write(
                    out_error,
                    marshal::error::to_ffi(&Error::new(
                        ErrorCode::Internal,
                        "plugin panicked iterating a ListEntryStream",
                    )),
                );
                state.terminal = true;
                ffi::StreamStep::Failed.to_raw()
            }
        }
    }
}

// `drop_fn` slot of the `ffi::ListEntryStream` erased-state vtable; called
// through the stream pointer to free its erased state.
/// cbindgen:ignore
unsafe extern "C" fn list_entry_drop_thunk(state: *mut core::ffi::c_void) {
    crate::ffi_runtime::guard_drop("ListEntryStream", || unsafe {
        let _ = Box::from_raw(state as *mut ListEntryState);
    });
}

/// Wrap a `ChangeStream` (`watch_directory`'s result) as the pull-based
/// `ffi::BackendChangeStream`, projecting each `ChangeEvent` onto the SPI
/// change-event via the shared `marshal::change` mirror.
fn change_stream_to_ffi_with_cancel(
    stream: ChangeStream,
    cancel_guard: Option<ffi::CancelTokenLocal>,
) -> ffi::BackendChangeStream {
    let backend: crate::BackendChangeStream = Box::new(stream.filter_map(|r| {
        r.map_or_else(
            |error| Some(Err(error)),
            |event| marshal::change::change_event_to_backend(event).map(Ok),
        )
    }));
    crate::ffi_runtime::stream::change_stream_to_ffi_with_cancel(backend, cancel_guard)
}

// The `list_address_roots` / `list_connections` update streams are async
// (`futures::Stream`), unlike `watch_directory`'s sync `ChangeStream`. Each
// FFI `next_fn` drives the async stream once on the plugin runtime via
// `block_on`. The `terminal` latch
// defends the `StreamStep` contract: once `Failed`/`Ended` is returned, later
// `next_fn` calls short-circuit even if the underlying stream would yield more.

struct RootInfoChangeState {
    stream: RootInfoUpdateStream,
    terminal: bool,
    /// Retains the host cancel token for the returned stream's lifetime and,
    /// crucially, is READ by `next_fn`: a parked pull selects on this token so
    /// a host cancel unblocks it instead of leaving the caller's bridge thread
    /// wedged until the next spontaneous update. Dropped with the stream
    /// state. `None` when the async slot ran without a cancel token.
    cancel_guard: Option<ffi::CancelTokenLocal>,
}

/// Encode a host `RootInfoUpdateStream` as the pull-based
/// `ffi::RootInfoChangeStream` the host decodes in `loaded_v2`, retaining
/// the cancellation guard the async `list_address_roots` slot hands in so
/// the host token stays connected for the stream's lifetime.
fn root_info_change_stream_to_ffi_with_cancel(
    stream: RootInfoUpdateStream,
    cancel_guard: Option<ffi::CancelTokenLocal>,
) -> ffi::RootInfoChangeStream {
    let outer: Box<RootInfoChangeState> = Box::new(RootInfoChangeState {
        stream,
        terminal: false,
        cancel_guard,
    });
    ffi::RootInfoChangeStream {
        state: Box::into_raw(outer) as *mut core::ffi::c_void,
        next_fn: root_info_change_next_thunk,
        drop_fn: root_info_change_drop_thunk,
    }
}

/// Map one blocking pull of a plugin update stream onto a `StreamStep`,
/// writing the caller's `out_item` / `out_error`. `Ok(Some(Ok))` encodes and
/// yields; `Ok(Some(Err))` surfaces the plugin error as `TransientError` — the
/// update-stream contract treats a stream error as a recoverable resync signal,
/// NOT exhaustion, so the stream is left live and `terminal` is not latched;
/// `Ok(None)` ends and latches `terminal`; a caught panic (`Err`) is a genuinely
/// unrecoverable fault, so it becomes a terminal `Failed` carrying an `Internal`
/// error with `panic_msg` and latches `terminal`. Shared by the root-info and
/// connection update-stream thunks.
///
/// # Safety
///
/// `out_item` / `out_error` must be valid, writable, uninitialized caller
/// storage; only one is written per call, per the returned `StreamStep`.
unsafe fn drive_blocking_update_next<FfiItem, T, EncodeFn>(
    pulled: std::thread::Result<Option<Result<T, Error>>>,
    out_item: *mut FfiItem,
    out_error: *mut ffi::Error,
    terminal: &mut bool,
    encode: EncodeFn,
    panic_msg: &str,
) -> u32
where
    EncodeFn: FnOnce(T) -> FfiItem,
{
    match pulled {
        Ok(Some(Ok(item))) => {
            unsafe { std::ptr::write(out_item, encode(item)) };
            ffi::StreamStep::Yielded.to_raw()
        }
        Ok(Some(Err(error))) => {
            unsafe { std::ptr::write(out_error, marshal::error::to_ffi(&error)) };
            // Recoverable: the stream stays live so the host watcher resyncs
            // rather than treating this as EOF. `terminal` is NOT latched.
            ffi::StreamStep::TransientError.to_raw()
        }
        Ok(None) => {
            *terminal = true;
            ffi::StreamStep::Ended.to_raw()
        }
        Err(_) => {
            unsafe {
                std::ptr::write(
                    out_error,
                    marshal::error::to_ffi(&Error::new(ErrorCode::Internal, panic_msg)),
                )
            };
            *terminal = true;
            ffi::StreamStep::Failed.to_raw()
        }
    }
}

// `next_fn` slot of the `ffi::RootInfoChangeStream` erased-state vtable; called
// through the stream pointer to pull the next root-info change, not by symbol.
/// cbindgen:ignore
unsafe extern "C" fn root_info_change_next_thunk(
    state: *mut core::ffi::c_void,
    out_item: *mut ffi::RootInfoChange,
    out_error: *mut ffi::Error,
) -> u32 {
    unsafe {
        let s = &mut *(state as *mut RootInfoChangeState);
        if s.terminal {
            return ffi::StreamStep::Ended.to_raw();
        }
        let _marked = crate::runtime_thread::enter_runtime_thread();
        // Race the pull against the host token. Without this the guard would
        // only keep the token ALLOCATED: a cancel firing while this pull is
        // parked on a quiet stream could not be observed, and the host's
        // dedicated bridge thread would stay blocked here until an unrelated
        // update happened to arrive. `StreamExt::next` is cancel-safe, so
        // losing the race drops the pull without dropping an item.
        let cancel = s
            .cancel_guard
            .as_ref()
            .map(ffi::CancelTokenLocal::token_clone);
        let stream = &mut s.stream;
        let pulled = std::panic::catch_unwind(AssertUnwindSafe(|| {
            use futures::StreamExt as _;
            crate::ffi_runtime::runtime().block_on(async {
                match cancel {
                    // Biased: an already-fired token wins over an item that is
                    // simultaneously ready, so cancellation is deterministic.
                    // `None` latches `terminal` and reports `Ended` — the host
                    // asked for teardown, so this is a clean end, not an error.
                    Some(token) => tokio::select! {
                        biased;
                        () = token.cancelled() => None,
                        item = stream.next() => item,
                    },
                    None => stream.next().await,
                }
            })
        }));
        drive_blocking_update_next(
            pulled,
            out_item,
            out_error,
            &mut s.terminal,
            root_info_change_to_ffi,
            "plugin panicked iterating a RootInfoChangeStream",
        )
    }
}

// `drop_fn` slot of the `ffi::RootInfoChangeStream` erased-state vtable; called
// through the stream pointer to free its erased state.
/// cbindgen:ignore
unsafe extern "C" fn root_info_change_drop_thunk(state: *mut core::ffi::c_void) {
    let _marked = crate::runtime_thread::enter_runtime_thread();
    crate::ffi_runtime::guard_drop("RootInfoChangeStream", || unsafe {
        let _ = Box::from_raw(state as *mut RootInfoChangeState);
    });
}

struct ConnectionChangeState {
    stream: ConnectionUpdateStream,
    terminal: bool,
    /// Retains and observes the host cancel token, like
    /// [`RootInfoChangeState::cancel_guard`]. `None` when the async slot ran
    /// without a cancel token.
    cancel_guard: Option<ffi::CancelTokenLocal>,
}

/// Encode a host `ConnectionUpdateStream` as the pull-based
/// `ffi::ConnectionChangeStream` the host decodes in `loaded_v2`, retaining
/// the cancellation guard the async `list_connections` slot hands in so the
/// host token stays connected for the stream's lifetime.
fn connection_change_stream_to_ffi_with_cancel(
    stream: ConnectionUpdateStream,
    cancel_guard: Option<ffi::CancelTokenLocal>,
) -> ffi::ConnectionChangeStream {
    let outer: Box<ConnectionChangeState> = Box::new(ConnectionChangeState {
        stream,
        terminal: false,
        cancel_guard,
    });
    ffi::ConnectionChangeStream {
        state: Box::into_raw(outer) as *mut core::ffi::c_void,
        next_fn: connection_change_next_thunk,
        drop_fn: connection_change_drop_thunk,
    }
}

// `next_fn` slot of the `ffi::ConnectionChangeStream` erased-state vtable;
// called through the stream pointer to pull the next connection change.
/// cbindgen:ignore
unsafe extern "C" fn connection_change_next_thunk(
    state: *mut core::ffi::c_void,
    out_item: *mut ffi::ConnectionChange,
    out_error: *mut ffi::Error,
) -> u32 {
    unsafe {
        let s = &mut *(state as *mut ConnectionChangeState);
        if s.terminal {
            return ffi::StreamStep::Ended.to_raw();
        }
        let _marked = crate::runtime_thread::enter_runtime_thread();
        // Race the pull against the host token. Without this the guard would
        // only keep the token ALLOCATED: a cancel firing while this pull is
        // parked on a quiet stream could not be observed, and the host's
        // dedicated bridge thread would stay blocked here until an unrelated
        // update happened to arrive. `StreamExt::next` is cancel-safe, so
        // losing the race drops the pull without dropping an item.
        let cancel = s
            .cancel_guard
            .as_ref()
            .map(ffi::CancelTokenLocal::token_clone);
        let stream = &mut s.stream;
        let pulled = std::panic::catch_unwind(AssertUnwindSafe(|| {
            use futures::StreamExt as _;
            crate::ffi_runtime::runtime().block_on(async {
                match cancel {
                    // Biased: an already-fired token wins over an item that is
                    // simultaneously ready, so cancellation is deterministic.
                    // `None` latches `terminal` and reports `Ended` — the host
                    // asked for teardown, so this is a clean end, not an error.
                    Some(token) => tokio::select! {
                        biased;
                        () = token.cancelled() => None,
                        item = stream.next() => item,
                    },
                    None => stream.next().await,
                }
            })
        }));
        drive_blocking_update_next(
            pulled,
            out_item,
            out_error,
            &mut s.terminal,
            connection_change_to_ffi,
            "plugin panicked iterating a ConnectionChangeStream",
        )
    }
}

// `drop_fn` slot of the `ffi::ConnectionChangeStream` erased-state vtable;
// called through the stream pointer to free its erased state.
/// cbindgen:ignore
unsafe extern "C" fn connection_change_drop_thunk(state: *mut core::ffi::c_void) {
    let _marked = crate::runtime_thread::enter_runtime_thread();
    crate::ffi_runtime::guard_drop("ConnectionChangeStream", || unsafe {
        let _ = Box::from_raw(state as *mut ConnectionChangeState);
    });
}

// =====================================================================
// Layer state ownership
// =====================================================================

/// Leak an `Arc<dyn Layer>` into a `LayerHandle.state` pointer. The
/// outer `Box` keeps the canonical handle; slot thunks clone the inner
/// `Arc` into spawned tasks. Reclaimed by `layer_drop_thunk`.
pub fn leak_layer(layer: Arc<dyn Layer>) -> *mut core::ffi::c_void {
    let outer: Box<Arc<dyn Layer>> = Box::new(layer);
    Box::into_raw(outer) as *mut core::ffi::c_void
}

unsafe fn clone_layer_arc(state: *mut core::ffi::c_void) -> Arc<dyn Layer> {
    unsafe { Arc::clone(&*(state as *const Arc<dyn Layer>)) }
}

// `drop` slot of the Layer vtable; called through the `LayerHandle` to reclaim
// the leaked `Box<Arc<dyn Layer>>` state, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn layer_drop_thunk(state: *mut core::ffi::c_void) {
    if state.is_null() {
        return;
    }
    #[cfg(debug_assertions)]
    handoff_accounting::forget(state);
    // The binding ticket outlives the destructor, even when another image's
    // retirement thread calls this slot. Claim it before the allocation can
    // be freed and its address reused by a concurrent export.
    #[cfg(any(test, feature = "binding-lifecycle"))]
    let _export = crate::binding_lifecycle::take_export_for_drop(state);
    crate::ffi_runtime::guard_drop("Layer", || unsafe {
        let _ = Box::from_raw(state as *mut Arc<dyn Layer>);
    });
}

unsafe fn decode_async_request<Ffi, Request>(
    request: *const Ffi,
    ffi_name: &'static str,
    op: &'static str,
    decode: unsafe fn(Ffi) -> std::result::Result<Request, Error>,
) -> std::result::Result<Request, Error> {
    match std::panic::catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { ffi::read_options_at_ptr::<Ffi>(request, ffi_name)? };
        unsafe { decode(raw) }
    })) {
        Ok(result) => result,
        Err(_) => Err(Error::new(
            ErrorCode::Internal,
            format!("plugin panicked decoding {op} request"),
        )),
    }
}

// =====================================================================
// Async object/connection slot thunks (callback-shaped)
// =====================================================================

/// Generate an async LayerVTable slot thunk: validate + consume the
/// request, spawn the trait method on the plugin runtime, fire
/// `on_complete` with the heap-boxed FFI result (`$encode`) or error.
macro_rules! layer_async_op {
    ($thunk:ident, $ReqFfi:ty, $decode:path, $method:ident, $encode:path) => {
        unsafe extern "C" fn $thunk(
            state: *mut core::ffi::c_void,
            request: *const $ReqFfi,
            cancel: *const ffi::CancelTokenFFI,
            on_complete: ffi::OnComplete,
            user_data: *mut core::ffi::c_void,
        ) {
            let req = match unsafe {
                decode_async_request(request, stringify!($ReqFfi), stringify!($method), $decode)
            } {
                Ok(r) => r,
                Err(e) => return fire_complete_err(e, on_complete, user_data),
            };
            let layer = unsafe { clone_layer_arc(state) };
            let cancel_local = crate::ffi_runtime::local_cancel(cancel);
            crate::ffi_runtime::spawn_async_thunk(
                stringify!($method),
                cancel_local,
                on_complete,
                user_data,
                move |cancel_token| Box::pin(async move { layer.$method(req, cancel_token).await }),
                move |value| Some(abi_alloc::AbiOwned::new($encode(value))),
            );
        }
    };
}

/// Like [`layer_async_op`] but for unit-result slots (`delete`,
/// `rename`, `delete_directory`, `remove_connection`): success fires a
/// NULL result.
macro_rules! layer_async_unit_op {
    ($thunk:ident, $ReqFfi:ty, $decode:path, $method:ident) => {
        unsafe extern "C" fn $thunk(
            state: *mut core::ffi::c_void,
            request: *const $ReqFfi,
            cancel: *const ffi::CancelTokenFFI,
            on_complete: ffi::OnComplete,
            user_data: *mut core::ffi::c_void,
        ) {
            let req = match unsafe {
                decode_async_request(request, stringify!($ReqFfi), stringify!($method), $decode)
            } {
                Ok(r) => r,
                Err(e) => return fire_complete_err(e, on_complete, user_data),
            };
            let layer = unsafe { clone_layer_arc(state) };
            let cancel_local = crate::ffi_runtime::local_cancel(cancel);
            crate::ffi_runtime::spawn_async_thunk(
                stringify!($method),
                cancel_local,
                on_complete,
                user_data,
                move |cancel_token| Box::pin(async move { layer.$method(req, cancel_token).await }),
                // A unit slot completes with a NULL result rather than an
                // envelope; `None` is how the chokepoint spells that.
                move |()| None,
            );
        }
    };
}

layer_async_op!(
    stat_thunk,
    ffi::StatRequest,
    stat_request,
    stat,
    marshal::metadata::object_info_to_ffi
);
layer_async_op!(
    write_thunk,
    ffi::WriteRequest,
    body_request,
    write,
    marshal::payload::write_result_to_ffi
);
layer_async_op!(
    write_stream_thunk,
    ffi::WriteRequest,
    body_request,
    write_stream,
    marshal::payload::write_result_to_ffi
);
layer_async_op!(
    write_redirect_thunk,
    ffi::WriteRequest,
    body_request,
    write_redirect,
    marshal::redirect::write_redirect_batch_to_ffi
);
layer_async_op!(
    continue_write_thunk,
    ffi::ContinueWriteRequest,
    continue_write_request,
    continue_write,
    marshal::payload::write_step_to_ffi
);
layer_async_unit_op!(delete_thunk, ffi::DeleteRequest, delete_request, delete);
layer_async_op!(
    copy_thunk,
    ffi::CopyRequest,
    copy_request,
    copy,
    marshal::payload::write_step_to_ffi
);
layer_async_unit_op!(rename_thunk, ffi::RenameRequest, rename_request, rename);
layer_async_op!(
    update_metadata_thunk,
    ffi::UpdateMetadataRequest,
    update_metadata_request,
    update_metadata,
    marshal::payload::backend_item_info_to_ffi
);
layer_async_op!(
    check_access_thunk,
    ffi::CheckAccessRequest,
    check_access_request,
    check_access,
    marshal::payload::access_decision_to_ffi
);
layer_async_op!(
    materialize_thunk,
    ffi::ReadRequest,
    read_request,
    materialize,
    marshal::payload::local_delegate_to_ffi
);
// `read` is hand-written so a `ReadResult::Stream` keeps the open-time cancel
// guard: a host cancel after `read` returns still ends the stream.
/// cbindgen:ignore
unsafe extern "C" fn read_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::ReadRequest,
    cancel: *const ffi::CancelTokenFFI,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let req = match unsafe { decode_async_request(request, "ReadRequest", "read", read_request) } {
        Ok(request) => request,
        Err(error) => return fire_complete_err(error, on_complete, user_data),
    };
    let layer = unsafe { clone_layer_arc(state) };
    let cancel_local = crate::ffi_runtime::local_cancel(cancel);
    crate::ffi_runtime::spawn_async_stream_thunk(
        "read",
        cancel_local,
        on_complete,
        user_data,
        move |cancel_token| Box::pin(async move { layer.read(req, cancel_token).await }),
        move |result, cancel_guard| {
            Some(abi_alloc::AbiOwned::new(
                marshal::payload::read_result_to_ffi_with_cancel(result, cancel_guard),
            ))
        },
    );
}
// `list_stream` and `list_versions` are hand-written so the open-time cancel
// guard moves into the returned pull iterator rather than being dropped when
// the open completes.
/// cbindgen:ignore
unsafe extern "C" fn list_stream_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::ListRequest,
    cancel: *const ffi::CancelTokenFFI,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let req = match unsafe {
        decode_async_request(request, "ListRequest", "list_stream", list_request)
    } {
        Ok(request) => request,
        Err(error) => return fire_complete_err(error, on_complete, user_data),
    };
    let layer = unsafe { clone_layer_arc(state) };
    let cancel_local = crate::ffi_runtime::local_cancel(cancel);
    crate::ffi_runtime::spawn_async_stream_thunk(
        "list_stream",
        cancel_local,
        on_complete,
        user_data,
        move |cancel_token| Box::pin(async move { layer.list_stream(req, cancel_token).await }),
        move |stream, cancel_guard| {
            Some(abi_alloc::AbiOwned::new(
                list_entry_stream_to_ffi_with_cancel(stream, cancel_guard),
            ))
        },
    );
}
/// cbindgen:ignore
unsafe extern "C" fn list_versions_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::ListVersionsRequest,
    cancel: *const ffi::CancelTokenFFI,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let req = match unsafe {
        decode_async_request(
            request,
            "ListVersionsRequest",
            "list_versions",
            list_versions_request,
        )
    } {
        Ok(request) => request,
        Err(error) => return fire_complete_err(error, on_complete, user_data),
    };
    let layer = unsafe { clone_layer_arc(state) };
    let cancel_local = crate::ffi_runtime::local_cancel(cancel);
    crate::ffi_runtime::spawn_async_stream_thunk(
        "list_versions",
        cancel_local,
        on_complete,
        user_data,
        move |cancel_token| Box::pin(async move { layer.list_versions(req, cancel_token).await }),
        move |stream, cancel_guard| {
            Some(abi_alloc::AbiOwned::new(
                list_entry_stream_to_ffi_with_cancel(stream, cancel_guard),
            ))
        },
    );
}
layer_async_op!(
    get_latest_version_thunk,
    ffi::ReadRequest,
    read_request,
    get_latest_version,
    marshal::metadata::object_info_to_ffi
);
// `watch_directory` is hand-written rather than macro-generated: it uses
// `spawn_async_stream_thunk`
// to retain the cancel guard in the returned stream state instead of dropping
// it when the open future resolves. Body otherwise mirrors
// `layer_async_op!`.
// `watch_directory` slot of the Layer vtable; invoked through the `LayerHandle`
// to open the directory-watch stream, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn watch_directory_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::WatchDirectoryRequest,
    cancel: *const ffi::CancelTokenFFI,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let req = match unsafe {
        decode_async_request(
            request,
            "WatchDirectoryRequest",
            "watch_directory",
            watch_directory_request,
        )
    } {
        Ok(r) => r,
        Err(e) => return fire_complete_err(e, on_complete, user_data),
    };
    let layer = unsafe { clone_layer_arc(state) };
    let cancel_local = crate::ffi_runtime::local_cancel(cancel);
    crate::ffi_runtime::spawn_async_stream_thunk(
        "watch_directory",
        cancel_local,
        on_complete,
        user_data,
        move |cancel_token| Box::pin(async move { layer.watch_directory(req, cancel_token).await }),
        move |stream, cancel_guard| {
            Some(abi_alloc::AbiOwned::new(change_stream_to_ffi_with_cancel(
                stream,
                cancel_guard,
            )))
        },
    );
}

/// Own the copied sink as a unit when moving it into a task or bridge thread.
/// `ChangeSink`'s Send contract requires serialized callbacks through terminal.
#[derive(Clone, Copy)]
struct WatchChangeSink(ffi::ChangeSink);

impl WatchChangeSink {
    unsafe fn from_ptr(sink: *const ffi::ChangeSink) -> Result<Self, Error> {
        if sink.is_null() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "ChangeSink pointer must not be null",
            ));
        }
        // Validate the size before accessing fields beyond the prefix.
        let declared = unsafe { sink.cast::<usize>().read() };
        ffi::validate_struct_size::<ffi::ChangeSink>(declared, "ChangeSink")?;
        // Option<extern fn> has the same layout as extern fn and accepts NULL.
        // Read the callbacks this way before copying the sink: a NULL callback
        // cannot be represented by ChangeSink's non-nullable function pointers.
        let on_event = unsafe {
            std::ptr::addr_of!((*sink).on_event)
                .cast::<Option<ffi::ChangeSinkOnEventFn>>()
                .read()
        };
        let on_terminal = unsafe {
            std::ptr::addr_of!((*sink).on_terminal)
                .cast::<Option<ffi::ChangeSinkOnTerminalFn>>()
                .read()
        };
        if on_event.is_none() || on_terminal.is_none() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "ChangeSink on_event and on_terminal must not be null",
            ));
        }
        // SAFETY: the sink is large enough and both function pointers are valid.
        Ok(Self(unsafe { sink.read() }))
    }

    fn event(self, event: crate::ChangeEvent) {
        if let Some(event) = marshal::change::change_event_to_backend(event) {
            let event = marshal::change::backend_change_event_to_ffi(event);
            // SAFETY: delivery has one owner and begins after open completion.
            unsafe { (self.0.on_event)(self.0.context, event) };
        }
    }

    fn terminal(self, result: Result<(), Error>) {
        let (step, error) = match result {
            Ok(()) => (ffi::StreamStep::Ended.to_raw(), std::ptr::null_mut()),
            Err(error) => (
                ffi::StreamStep::Failed.to_raw(),
                abi_alloc::abi_box(marshal::error::to_ffi(&error)),
            ),
        };
        // SAFETY: the sink remains valid through this single terminal callback.
        unsafe { (self.0.on_terminal)(self.0.context, step, error) };
    }
}

#[cfg(feature = "test-codec")]
fn watch_bridge_thread_counter() -> &'static std::sync::atomic::AtomicUsize {
    use std::sync::atomic::AtomicUsize;

    static COUNT: AtomicUsize = AtomicUsize::new(0);
    &COUNT
}

fn deliver_watch_push(
    stream: ChangeStream,
    cancel_guard: Option<ffi::CancelTokenLocal>,
    sink: WatchChangeSink,
    layer: Arc<dyn Layer>,
) {
    let cancel = cancel_guard
        .as_ref()
        .map(|guard| guard.token_clone())
        .unwrap_or_default();
    if stream.is_push() {
        crate::ffi_runtime::runtime().spawn(async move {
            use futures::{FutureExt as _, StreamExt as _};
            let _layer = layer;
            let outcome = AssertUnwindSafe(async move {
                let mut stream = stream.into_stream();
                loop {
                    let event = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        event = stream.next() => event,
                    };
                    match event {
                        Some(event) => sink.event(event?),
                        None => break,
                    }
                }
                Ok(())
            })
            .catch_unwind()
            .await;
            sink.terminal(outcome.unwrap_or_else(|_| {
                Err(Error::new(
                    ErrorCode::Internal,
                    "plugin push watch panicked",
                ))
            }));
            drop(cancel_guard);
        });
    } else {
        // A pull may block independently of cancellation. Serialize delivery
        // with a runtime task that can consume the sink and end the watch while
        // next() is blocked. The bridge retains the Layer, stream and cancel
        // guard until the producer returns, and cannot deliver after terminal.
        // Cancellation waits for any callback executing under this mutex;
        // the sink contract requires consumers to return promptly.
        let delivery = Arc::new(tokio::sync::Mutex::new(Some(sink)));
        let thread_delivery = Arc::clone(&delivery);
        let cancel_delivery = Arc::clone(&delivery);
        let finished = tokio_util::sync::CancellationToken::new();
        let thread_finished = finished.clone();
        let thread_cancel = cancel.clone();
        let cancel_guard = Arc::new(cancel_guard);
        let thread_cancel_guard = Arc::clone(&cancel_guard);
        let spawned = std::thread::Builder::new()
            .name("ovs-watch-bridge".into())
            .spawn(move || {
                #[cfg(feature = "test-codec")]
                watch_bridge_thread_counter().fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                crate::runtime_thread::mark_runtime_thread();
                let _layer = layer;
                let outcome = std::panic::catch_unwind(AssertUnwindSafe(move || {
                    let mut stream = stream;
                    while !thread_cancel.is_cancelled() {
                        match stream.next() {
                            Some(event) => {
                                let sink = thread_delivery.blocking_lock();
                                if thread_cancel.is_cancelled() {
                                    break;
                                }
                                let Some(sink) = *sink else { break };
                                sink.event(event?);
                            }
                            None => break,
                        }
                    }
                    Ok(())
                }));
                if let Some(sink) = delivery.blocking_lock().take() {
                    sink.terminal(outcome.unwrap_or_else(|_| {
                        Err(Error::new(
                            ErrorCode::Internal,
                            "plugin pull watch panicked",
                        ))
                    }));
                }
                thread_finished.cancel();
                drop(thread_cancel_guard);
            });
        match spawned {
            Ok(_) => {
                crate::ffi_runtime::runtime().spawn(async move {
                    tokio::select! {
                        biased;
                        _ = finished.cancelled() => {}
                        _ = cancel.cancelled() => {
                            if let Some(sink) = cancel_delivery.lock().await.take() {
                                sink.terminal(Ok(()));
                            }
                        }
                    }
                    drop(cancel_guard);
                });
            }
            Err(error) => {
                sink.terminal(Err(Error::new(
                    ErrorCode::Internal,
                    format!("could not spawn watch bridge: {error}"),
                )));
            }
        }
    }
}

/// cbindgen:ignore
unsafe extern "C" fn watch_directory_push_thunk(
    owner: *const ffi::LayerHandle,
    request: *const ffi::WatchDirectoryRequest,
    cancel: *const ffi::CancelTokenFFI,
    sink: *const ffi::ChangeSink,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let req = match unsafe {
        decode_async_request(
            request,
            "WatchDirectoryRequest",
            "watch_directory_push",
            watch_directory_request,
        )
    } {
        Ok(req) => req,
        Err(error) => return fire_complete_err(error, on_complete, user_data),
    };
    let sink = match unsafe { WatchChangeSink::from_ptr(sink) } {
        Ok(sink) => sink,
        Err(error) => return fire_complete_err(error, on_complete, user_data),
    };
    let layer = unsafe { clone_layer_arc((*owner).state) };
    let delivery_layer = Arc::clone(&layer);
    crate::ffi_runtime::spawn_async_push_thunk(
        "watch_directory_push",
        crate::ffi_runtime::local_cancel(cancel),
        on_complete,
        user_data,
        move |cancel| Box::pin(async move { layer.watch_directory(req, cancel).await }),
        move |stream, cancel_guard| deliver_watch_push(stream, cancel_guard, sink, delivery_layer),
    );
}

layer_async_op!(
    create_directory_thunk,
    ffi::CreateDirectoryRequest,
    create_directory_request,
    create_directory,
    marshal::payload::backend_item_info_to_ffi
);
layer_async_unit_op!(
    delete_directory_thunk,
    ffi::DeleteDirectoryRequest,
    delete_directory_request,
    delete_directory
);
layer_async_unit_op!(
    update_layer_config_thunk,
    ffi::UpdateLayerConfigRequest,
    update_layer_config_request,
    update_layer_config
);

// Connection-management async slots.

unsafe fn layer_connection_request(
    value: ffi::LayerConnectionRequest,
) -> Result<Request<LayerConnectionRequest>, Error> {
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(value.extensions)? },
        input: unsafe { layer_connection_request_from_ffi(value)? },
    })
}

unsafe fn replace_connection_request(
    value: ffi::ReplaceConnectionRequest,
) -> Result<Request<ReplaceConnectionRequest>, Error> {
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(value.extensions)? },
        input: unsafe { replace_connection_request_from_ffi(value)? },
    })
}

unsafe fn remove_connection_request(
    value: ffi::RemoveConnectionRequest,
) -> Result<Request<ConnectionKey>, Error> {
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(value.extensions)? },
        input: unsafe { connection_key_from_ffi(value.key)? },
    })
}

unsafe fn update_credentials_request(
    value: ffi::UpdateConnectionCredentialsRequest,
) -> Result<Request<UpdateConnectionCredentialsRequest>, Error> {
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(value.extensions)? },
        input: unsafe { update_connection_credentials_request_from_ffi(value)? },
    })
}

unsafe fn update_attributes_request(
    value: ffi::UpdateConnectionAttributesRequest,
) -> Result<Request<UpdateConnectionAttributesRequest>, Error> {
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(value.extensions)? },
        input: unsafe { update_connection_attributes_request_from_ffi(value)? },
    })
}

unsafe fn authenticate_request(
    value: ffi::AuthenticateRequest,
) -> Result<Request<AuthenticateRequest>, Error> {
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(value.extensions)? },
        input: unsafe { authenticate_request_from_ffi(value)? },
    })
}

layer_async_op!(
    probe_thunk,
    ffi::LayerConnectionRequest,
    layer_connection_request,
    probe,
    marshal::auth::connection_to_ffi
);
layer_async_op!(
    add_connection_thunk,
    ffi::LayerConnectionRequest,
    layer_connection_request,
    add_connection,
    marshal::auth::connection_to_ffi
);
layer_async_op!(
    replace_connection_thunk,
    ffi::ReplaceConnectionRequest,
    replace_connection_request,
    replace_connection,
    marshal::auth::connection_to_ffi
);
unsafe fn current_access_token_request(
    value: ffi::CurrentAccessTokenRequest,
) -> Result<Request<ConnectionKey>, Error> {
    Ok(Request {
        extensions: unsafe { extensions_from_ffi(value.extensions)? },
        input: unsafe { connection_key_from_ffi(value.key)? },
    })
}

layer_async_op!(
    current_access_token_thunk,
    ffi::CurrentAccessTokenRequest,
    current_access_token_request,
    current_access_token,
    marshal::auth::access_token_to_ffi
);
layer_async_unit_op!(
    remove_connection_thunk,
    ffi::RemoveConnectionRequest,
    remove_connection_request,
    remove_connection
);
layer_async_op!(
    update_connection_credentials_thunk,
    ffi::UpdateConnectionCredentialsRequest,
    update_credentials_request,
    update_connection_credentials,
    marshal::auth::connection_to_ffi
);
layer_async_op!(
    update_connection_attributes_thunk,
    ffi::UpdateConnectionAttributesRequest,
    update_attributes_request,
    update_connection_attributes,
    marshal::auth::connection_to_ffi
);
// `authenticate_connection` is a streaming slot, so it is hand-written rather
// than macro-generated: `spawn_async_stream_thunk` hands the cancel guard to
// the returned auth stream's state, where it lives as long as the stream. That
// keeps the host's wake callback registered for the wait an interactive flow
// parks on, which happens inside the stream rather than in the open future.
// Body otherwise mirrors `layer_async_op!`.
// `authenticate_connection` slot of the Layer vtable; invoked through the
// `LayerHandle` to open the auth event stream, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn authenticate_connection_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::AuthenticateRequest,
    cancel: *const ffi::CancelTokenFFI,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let req = match unsafe {
        decode_async_request(
            request,
            "AuthenticateRequest",
            "authenticate_connection",
            authenticate_request,
        )
    } {
        Ok(r) => r,
        Err(e) => return fire_complete_err(e, on_complete, user_data),
    };
    let layer = unsafe { clone_layer_arc(state) };
    let cancel_local = crate::ffi_runtime::local_cancel(cancel);
    crate::ffi_runtime::spawn_async_stream_thunk(
        "authenticate_connection",
        cancel_local,
        on_complete,
        user_data,
        move |cancel_token| {
            Box::pin(async move { layer.authenticate_connection(req, cancel_token).await })
        },
        move |stream, cancel_guard| {
            Some(abi_alloc::AbiOwned::new(
                crate::ffi_runtime::stream::auth_event_stream_to_ffi_with_cancel(
                    stream,
                    cancel_guard,
                ),
            ))
        },
    );
}

// =====================================================================
// Sync identity + structural introspection slot thunks
//
// Identity getters plus `list_kinds` (fixed manifest/graph metadata under
// the no-I/O contract). The three runtime-state queries moved to the async
// section below, so `run_sync` now backs only `list_kinds`.
// =====================================================================

// `name` slot of the Layer vtable; invoked through the `LayerHandle` to read
// the layer's name, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn name_thunk(state: *mut core::ffi::c_void, out: *mut ffi::Str) {
    let value = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let layer = unsafe { &*(state as *const Arc<dyn Layer>) };
        marshal::primitive::str_ref_to_ffi(layer.name())
    }))
    .unwrap_or_else(|_| marshal::primitive::str_ref_to_ffi(""));
    unsafe { std::ptr::write(out, value) };
}

/// Minimal descriptor written to the `descriptor` out-param when the
/// plugin's `descriptor()` panics — so the host (which `assume_init`s the
/// out-param unconditionally) never reads uninitialized memory.
fn fallback_kind_descriptor() -> ffi::LayerKindDescriptor {
    layer_kind_descriptor_to_ffi(LayerKindDescriptor {
        kind: String::new(),
        layer_type: LayerType::Backend,
        display_name: String::new(),
        description: None,
        config_schema: Vec::new(),
        credential_schema: Vec::new(),
        credential_methods: Vec::new(),
        icon: None,
        accepts_connections: false,
        auth_capable: false,
        // Reached when the plugin's `descriptor()` panics, so it declared
        // nothing. Declining matches `accepts_connections` beside it: for the
        // two fields that grant a host permission, an invented descriptor
        // grants neither.
        supports_user_metadata: false,
    })
}

// `descriptor` slot of the Layer vtable; invoked through the `LayerHandle` to
// read the layer's kind descriptor, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn descriptor_thunk(
    state: *mut core::ffi::c_void,
    out: *mut ffi::LayerKindDescriptor,
) {
    // Always write `out`: `name_thunk` / `owned_targets_thunk` and the
    // host's `assume_init` rely on every infallible getter populating its
    // out-param even on a plugin panic.
    let value = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let layer = unsafe { &*(state as *const Arc<dyn Layer>) };
        layer_kind_descriptor_to_ffi(layer.descriptor())
    }))
    .unwrap_or_else(|_| fallback_kind_descriptor());
    unsafe { std::ptr::write(out, value) };
}

// `owned_targets` slot of the Layer vtable; invoked through the `LayerHandle`
// to list the targets the layer owns, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn owned_targets_thunk(
    state: *mut core::ffi::c_void,
    out: *mut ffi::List<ffi::Str>,
) {
    let value = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let layer = unsafe { &*(state as *const Arc<dyn Layer>) };
        marshal::primitive::list_to_ffi(layer.owned_targets(), marshal::primitive::str_to_ffi)
    }))
    .unwrap_or_else(|_| {
        marshal::primitive::list_to_ffi(Vec::<String>::new(), marshal::primitive::str_to_ffi)
    });
    unsafe { std::ptr::write(out, value) };
}

/// Run a sync fallible introspection slot: write the success value (if
/// any) via `write_ok` and return `*mut Error` (NULL on success).
fn run_sync<R>(
    op: &'static str,
    body: impl FnOnce() -> Result<R, Error>,
    write_ok: impl FnOnce(R),
) -> *mut ffi::Error {
    let _marked = crate::runtime_thread::enter_runtime_thread();
    match std::panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(value)) => {
            write_ok(value);
            std::ptr::null_mut()
        }
        Ok(Err(e)) => abi_alloc::abi_box(marshal::error::to_ffi(&e)),
        Err(_) => abi_alloc::abi_box(marshal::error::to_ffi(&Error::new(
            ErrorCode::Internal,
            format!("plugin panicked in {op}"),
        ))),
    }
}

// `list_kinds` slot of the Layer vtable; invoked through the `LayerHandle` to
// enumerate the layer's kind descriptors, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn list_kinds_thunk(
    state: *mut core::ffi::c_void,
    extensions: *const ffi::Extensions,
    out: *mut ffi::List<ffi::LayerKindDescriptor>,
) -> *mut ffi::Error {
    run_sync(
        "list_kinds",
        || {
            let layer = unsafe { &*(state as *const Arc<dyn Layer>) };
            let cx = unsafe { extensions_from_ffi(extensions)? };
            layer.list_kinds(&cx)
        },
        |kinds| {
            let list = marshal::primitive::list_to_ffi(kinds, layer_kind_descriptor_to_ffi);
            unsafe { std::ptr::write(out, list) };
        },
    )
}

// The byte cache's construction result is an immutable diagnostic, separate
// from an error delivering the query itself.
/// cbindgen:ignore
unsafe extern "C" fn byte_cache_failure_thunk(
    state: *mut core::ffi::c_void,
    target: *const ffi::Str,
    out: *mut *mut ffi::Error,
) -> *mut ffi::Error {
    run_sync(
        "byte_cache_failure",
        || {
            if target.is_null() || out.is_null() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "byte_cache_failure target or output is null",
                ));
            }
            let target = unsafe { marshal::primitive::str_borrow(&*target)? };
            let layer = unsafe { &*(state as *const Arc<dyn Layer>) };
            layer.byte_cache_failure(target)
        },
        |reason| {
            let reason = reason
                .map(|error| abi_alloc::abi_box(marshal::error::to_ffi(&error)))
                .unwrap_or(std::ptr::null_mut());
            unsafe { std::ptr::write(out, reason) };
        },
    )
}

// `invalidate_cached_metadata_subtree` is a synchronous cache-maintenance slot. The
// Layer hook itself is infallible; decoding the borrowed ABI URL can still
// fail and is reported through the ABI error return.
/// cbindgen:ignore
unsafe extern "C" fn invalidate_cached_metadata_subtree_thunk(
    state: *mut core::ffi::c_void,
    prefix: *const ffi::Str,
) -> *mut ffi::Error {
    run_sync(
        "invalidate_cached_metadata_subtree",
        || {
            if prefix.is_null() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "invalidate_cached_metadata_subtree prefix is null",
                ));
            }
            let prefix = unsafe { borrowed_url_from_ffi(&*prefix)? };
            let layer = unsafe { &*(state as *const Arc<dyn Layer>) };
            layer.invalidate_cached_metadata_subtree(&prefix);
            Ok(())
        },
        |_| {},
    )
}

// =====================================================================
// Async runtime-state introspection slot thunks (callback-shaped)
//
// `root_info_for` / `list_address_roots` / `list_connections` inspect live
// backend state, so their async slots are cancellable like the object ops.
// `root_info_for` can first be probed synchronously when the layer opts in.
// The two `list_*` slots retain the cancel guard in their returned change
// stream via `spawn_async_stream_thunk`, mirroring `watch_directory`.
// =====================================================================

// The request is borrowed for the entire probe, including when the caller
// needs it for the async slot. Keep conversion and marshaling inside the panic
// wall as the slot can be invoked directly by a C host.
/// cbindgen:ignore
unsafe extern "C" fn root_info_for_cached_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::RootInfoForRequest,
    out: *mut *mut ffi::RootInfo,
    out_error: *mut *mut ffi::Error,
) -> bool {
    let mut ready = true;
    let error = run_sync(
        "root_info_for_cached",
        || {
            let size = unsafe { request.cast::<usize>().as_ref() }.copied();
            if size.is_none_or(|size| size < std::mem::size_of::<ffi::RootInfoForRequest>()) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "invalid root_info_for request",
                ));
            }
            let request = unsafe { &*request };
            let url = unsafe { borrowed_url_from_ffi(&request.url)? };
            let cx = unsafe { extensions_from_ffi(request.extensions)? };
            let layer = unsafe { &*state.cast::<Arc<dyn Layer>>() };
            match layer.root_info_for_cached(&url, &cx) {
                Some(info) => info.map(|info| Some(abi_alloc::abi_box(root_info_to_ffi(info)))),
                None => Ok(None),
            }
        },
        |result| match result {
            Some(result) => unsafe { out.write(result) },
            None => ready = false,
        },
    );
    if !error.is_null() {
        unsafe { out_error.write(error) };
    }
    ready
}

/// Decode a `RootInfoForRequest` into the `root_info_for` arguments: the
/// resolved URL to introspect and the borrowed request-context extensions.
unsafe fn root_info_for_request(
    value: ffi::RootInfoForRequest,
) -> Result<(crate::Url, Extensions), Error> {
    let ffi::RootInfoForRequest {
        extensions, url, ..
    } = value;
    Ok((unsafe { url_from_ffi(url)? }, unsafe {
        extensions_from_ffi(extensions)?
    }))
}

// `root_info_for` slot of the Layer vtable; invoked through the `LayerHandle`
// to resolve a URL to its root info, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn root_info_for_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::RootInfoForRequest,
    cancel: *const ffi::CancelTokenFFI,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let decoded = std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<_, Error> {
        let raw = unsafe {
            ffi::read_options_at_ptr::<ffi::RootInfoForRequest>(request, "RootInfoForRequest")?
        };
        unsafe { root_info_for_request(raw) }
    }));
    let (url, cx) = match decoded {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return fire_complete_err(e, on_complete, user_data),
        Err(_) => {
            return fire_complete_err(
                Error::new(
                    ErrorCode::Internal,
                    "plugin panicked decoding root_info_for request",
                ),
                on_complete,
                user_data,
            );
        }
    };
    let layer = unsafe { clone_layer_arc(state) };
    let cancel_local = crate::ffi_runtime::local_cancel(cancel);
    tracing::trace!("spawning root_info_for task");
    crate::ffi_runtime::spawn_async_thunk(
        "root_info_for",
        cancel_local,
        on_complete,
        user_data,
        move |cancel_token| {
            Box::pin(async move { layer.root_info_for(&url, &cx, cancel_token).await })
        },
        move |value| Some(abi_alloc::AbiOwned::new(root_info_to_ffi(value))),
    );
}

// `list_address_roots` slot of the Layer vtable; invoked through the
// `LayerHandle` to fetch the root snapshot + update stream, never by C symbol.
/// cbindgen:ignore
unsafe extern "C" fn list_address_roots_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::ListAddressRootsRequest,
    cancel: *const ffi::CancelTokenFFI,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let decoded = std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<_, Error> {
        let raw = unsafe {
            ffi::read_options_at_ptr::<ffi::ListAddressRootsRequest>(
                request,
                "ListAddressRootsRequest",
            )?
        };
        unsafe { extensions_from_ffi(raw.extensions) }
    }));
    let cx = match decoded {
        Ok(Ok(cx)) => cx,
        Ok(Err(e)) => return fire_complete_err(e, on_complete, user_data),
        Err(_) => {
            return fire_complete_err(
                Error::new(
                    ErrorCode::Internal,
                    "plugin panicked decoding list_address_roots request",
                ),
                on_complete,
                user_data,
            );
        }
    };
    let layer = unsafe { clone_layer_arc(state) };
    let cancel_local = crate::ffi_runtime::local_cancel(cancel);
    crate::ffi_runtime::spawn_async_stream_thunk(
        "list_address_roots",
        cancel_local,
        on_complete,
        user_data,
        move |cancel_token| {
            Box::pin(async move { layer.list_address_roots(&cx, cancel_token).await })
        },
        // Emit the snapshot and, when the Layer advertises one, the
        // heap-boxed root-update stream — retaining the cancel guard so a
        // host cancel can unblock its parked pulls. The host
        // (`loaded_v2::LoadedV2Layer::list_address_roots`) bridges the stream
        // back into an async stream its Stack root watchers consume, so roots
        // discovered after the snapshot propagate live.
        move |(snapshot, updates), cancel_guard| {
            // The nested `updates` envelope is a field of the result rather
            // than the completion payload, so it stays outside the
            // `AbiOwned` chokepoint and is convention-governed.
            let updates_ptr = match updates {
                Some(stream) => abi_alloc::abi_box(root_info_change_stream_to_ffi_with_cancel(
                    stream,
                    cancel_guard,
                )),
                None => std::ptr::null_mut(),
            };
            Some(abi_alloc::AbiOwned::new(ffi::ListAddressRootsResult {
                snapshot: root_info_snapshot_to_ffi(snapshot),
                updates: updates_ptr,
            }))
        },
    );
}

// `list_connections` slot of the Layer vtable; invoked through the
// `LayerHandle` to fetch the connection snapshot + update stream, never by C symbol.
/// cbindgen:ignore
unsafe extern "C" fn list_connections_thunk(
    state: *mut core::ffi::c_void,
    request: *const ffi::ListConnectionsRequest,
    cancel: *const ffi::CancelTokenFFI,
    on_complete: ffi::OnComplete,
    user_data: *mut core::ffi::c_void,
) {
    let decoded = std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<_, Error> {
        let raw = unsafe {
            ffi::read_options_at_ptr::<ffi::ListConnectionsRequest>(
                request,
                "ListConnectionsRequest",
            )?
        };
        unsafe { extensions_from_ffi(raw.extensions) }
    }));
    let cx = match decoded {
        Ok(Ok(cx)) => cx,
        Ok(Err(e)) => return fire_complete_err(e, on_complete, user_data),
        Err(_) => {
            return fire_complete_err(
                Error::new(
                    ErrorCode::Internal,
                    "plugin panicked decoding list_connections request",
                ),
                on_complete,
                user_data,
            );
        }
    };
    let layer = unsafe { clone_layer_arc(state) };
    let cancel_local = crate::ffi_runtime::local_cancel(cancel);
    crate::ffi_runtime::spawn_async_stream_thunk(
        "list_connections",
        cancel_local,
        on_complete,
        user_data,
        move |cancel_token| {
            Box::pin(async move { layer.list_connections(&cx, cancel_token).await })
        },
        // Bridge the connection-update stream the same way as
        // `list_address_roots_thunk`, retaining the cancel guard, so a Layer
        // that mutates its connection set at runtime (e.g. a discovery-driven
        // backend) propagates live changes to the host.
        move |(snapshot, updates), cancel_guard| {
            // Nested envelope, as in `list_address_roots_thunk`.
            let updates_ptr = match updates {
                Some(stream) => abi_alloc::abi_box(connection_change_stream_to_ffi_with_cancel(
                    stream,
                    cancel_guard,
                )),
                None => std::ptr::null_mut(),
            };
            Some(abi_alloc::AbiOwned::new(ffi::ListConnectionsResult {
                snapshot: connection_snapshot_to_ffi(snapshot),
                updates: updates_ptr,
            }))
        },
    );
}

// =====================================================================
// The generic Layer vtable
// =====================================================================

/// The one [`ffi::LayerVTableV1`] value this image installs. A `const` (the
/// static below is its canonical address) so the `test-codec`
/// `layer_vtable_template_for_test` hook can hand tests a by-value copy.
// Internal const initializer for the Layer vtable (private, not `pub`); its
// slots are Rust `extern "C"` fn items, not a C ABI symbol.
/// cbindgen:ignore
const LAYER_VTABLE_INIT: ffi::LayerVTableV1 = ffi::LayerVTableV1 {
    struct_size: std::mem::size_of::<ffi::LayerVTableV1>(),
    abi_version: ffi::OVSTORAGE_PLUGIN_ABI_V2_VERSION,
    drop: layer_drop_thunk,
    name: name_thunk,
    descriptor: descriptor_thunk,
    owned_targets: owned_targets_thunk,
    root_info_for: root_info_for_thunk,
    list_kinds: list_kinds_thunk,
    list_address_roots: list_address_roots_thunk,
    stat: stat_thunk,
    read: read_thunk,
    write: write_thunk,
    write_stream: write_stream_thunk,
    write_redirect: write_redirect_thunk,
    continue_write: continue_write_thunk,
    delete: delete_thunk,
    copy: copy_thunk,
    rename: rename_thunk,
    update_metadata: update_metadata_thunk,
    check_access: check_access_thunk,
    materialize: materialize_thunk,
    list_stream: list_stream_thunk,
    list_versions: list_versions_thunk,
    get_latest_version: get_latest_version_thunk,
    watch_directory: watch_directory_thunk,
    create_directory: create_directory_thunk,
    delete_directory: delete_directory_thunk,
    probe: probe_thunk,
    add_connection: add_connection_thunk,
    remove_connection: remove_connection_thunk,
    list_connections: list_connections_thunk,
    update_connection_credentials: update_connection_credentials_thunk,
    update_connection_attributes: update_connection_attributes_thunk,
    authenticate_connection: authenticate_connection_thunk,
    update_layer_config: Some(update_layer_config_thunk),
    invalidate_cached_metadata_subtree: invalidate_cached_metadata_subtree_thunk,
    replace_connection: replace_connection_thunk,
    watch_directory_push: Some(watch_directory_push_thunk),
    current_access_token: Some(current_access_token_thunk),
    byte_cache_failure: Some(byte_cache_failure_thunk),
    root_info_for_cached: Some(root_info_for_cached_thunk),
    _reserved: [None; 10],
};

/// Process-wide Layer vtable installed in every `LayerHandle` produced
/// by a Rust v2 plugin. Each slot downcasts `state` to the canonical
/// `Arc<dyn Layer>` and drives the trait method. Its **address** doubles as
/// the same-binary identity [`import_handle`]'s fast path keys on — one per
/// linked image (host, each cdylib), so two copies of the same code
/// correctly see each other's handles as foreign.
// The Layer vtable instance; the host reaches it through the plugin
// manifest/init entry point (its address is handed over there), never by C
// symbol name, so it is not part of the generated header.
/// cbindgen:ignore
pub static LAYER_VTABLE: ffi::LayerVTableV1 = LAYER_VTABLE_INIT;

// =====================================================================
// Cross-language live handoff: export_handle / import_handle
// =====================================================================

/// Debug-build accounting for every live `LayerHandle.state` this linked
/// image has minted, keyed by state pointer and tagged with its origin. It
/// backs the producer-lifetime tripwires: [`live_export_count`] /
/// [`debug_assert_no_live_exports`] for handoff roots, and the
/// `plugin_drop_thunk` assertion that a plugin is never dropped while
/// factory-minted handles are still live. Compiled out of release builds.
/// Per-linked-image on purpose (each image's copy of this crate has its own
/// map), mirroring [`LAYER_VTABLE`] identity.
#[cfg(debug_assertions)]
mod handoff_accounting {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Origin of a live `LayerHandle.state` minted by this linked image.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum Origin {
        /// Minted by [`super::export_handle`] — a cross-language handoff
        /// root whose producer-lifetime contract is documentation, not a
        /// keep-alive pin.
        Exported,
        /// Minted by a factory thunk on behalf of the given `plugin_state`,
        /// whose drop contract is exclusive-after-drain of these handles.
        Factory(usize),
    }

    // Internal debug-only liveness map tracking minted `LayerHandle.state`
    // pointers; process-local accounting, not a C ABI symbol.
    /// cbindgen:ignore
    static LIVE: Mutex<BTreeMap<usize, Origin>> = Mutex::new(BTreeMap::new());

    pub(super) fn register(state: *mut core::ffi::c_void, origin: Origin) {
        LIVE.lock().unwrap().insert(state as usize, origin);
    }

    /// Forget `state`: it was reclaimed via the vtable `drop` slot or
    /// unwrapped by the same-binary import fast path. A no-op for states
    /// minted outside the tracked paths.
    pub(super) fn forget(state: *mut core::ffi::c_void) {
        LIVE.lock().unwrap().remove(&(state as usize));
    }

    pub(super) fn live_exports() -> usize {
        LIVE.lock()
            .unwrap()
            .values()
            .filter(|origin| **origin == Origin::Exported)
            .count()
    }

    pub(super) fn live_factory_handles(plugin_state: *mut core::ffi::c_void) -> usize {
        LIVE.lock()
            .unwrap()
            .values()
            .filter(|origin| **origin == Origin::Factory(plugin_state as usize))
            .count()
    }

    #[cfg(feature = "test-codec")]
    pub(super) fn is_live(state: usize) -> bool {
        LIVE.lock().unwrap().contains_key(&state)
    }
}

/// Mint one owned, movable [`ffi::LayerHandle`] over `layer` — the produce
/// side of the cross-language live handoff. The handle has the exact shape
/// every plugin factory returns: `state` is the canonical
/// `Box<Arc<dyn Layer>>` ([`leak_layer`]) and `vtable` this image's
/// [`LAYER_VTABLE`].
///
/// Handles are **move-only** (the frozen Layer vtable has no clone slot):
/// one call mints exactly one owned reference, consumed by
/// [`import_handle`] on the receiving side or by the vtable `drop` slot.
/// Multiple consumers ⇒ export multiple times (each call clones the Arc).
/// Re-exporting an imported foreign layer wraps the adapter behind this
/// image's vtable — correct, one extra bridge hop per boundary.
///
/// The producer — this linked image, plus whatever runtime drives `layer` —
/// must outlive every handle it exports. That is a documented ABI contract
/// (a bare handle carries no keep-alive pin); debug builds tripwire it via
/// [`live_export_count`] / [`debug_assert_no_live_exports`].
pub fn export_handle(layer: Arc<dyn Layer>) -> ffi::LayerHandle {
    let state = leak_layer(layer);
    #[cfg(debug_assertions)]
    handoff_accounting::register(state, handoff_accounting::Origin::Exported);
    #[cfg(any(test, feature = "binding-lifecycle"))]
    crate::binding_lifecycle::register_export(state);
    ffi::LayerHandle {
        state,
        vtable: &LAYER_VTABLE,
    }
}

/// Method-syntax sugar for [`export_handle`] (`layer.export_handle()`).
/// The `Layer` trait itself is frozen — the vtable slot-order gate parses
/// its method list — so this lives on an extension trait rather than a
/// trait default.
pub trait LayerExportExt {
    /// Mint one owned [`ffi::LayerHandle`] over this layer (clones the Arc;
    /// see [`export_handle`] for the move-only ownership contract).
    fn export_handle(&self) -> ffi::LayerHandle;
}

impl LayerExportExt for Arc<dyn Layer> {
    fn export_handle(&self) -> ffi::LayerHandle {
        export_handle(Arc::clone(self))
    }
}

/// Import a `LayerHandle` as an `Arc<dyn Layer>`, taking ownership — the
/// consume side of the cross-language live handoff.
///
/// A same-binary handle (its `vtable` is this image's [`LAYER_VTABLE`])
/// unwraps back to the original Arc with zero FFI, preserving Arc identity
/// (`Arc::ptr_eq` holds across an export/import round-trip). Anything else
/// is validated against the ABI handshake and wrapped in a
/// [`ForeignVtableLayer`](crate::consume_v2::ForeignVtableLayer) that
/// drives the producer's vtable slot-by-slot. The fast path is
/// per-linked-image on purpose: two copies of the same cdylib, or host vs
/// cdylib, have distinct `LAYER_VTABLE` addresses and correctly take the
/// foreign path.
///
/// Handshake failures and their disposal (see
/// `ForeignVtableLayer::from_handle_with_fallback`, the single
/// implementation):
/// - null `state`/`vtable` → `InvalidArgument`; undersized
///   `vtable.struct_size` → `IncompatibleType`. In both cases the handle
///   carries no trustworthy `drop` slot, so it **cannot be safely dropped**
///   and is returned undisposed — the error return documents that the
///   caller retains whatever it passed.
/// - `vtable.abi_version` not the exact supported Layer ABI →
///   `IncompatibleType`, and the handle **is consumed** — dropped via its
///   vtable `drop` slot (the drop slot immediately follows the stable
///   header; that is the layout convention's purpose).
///
/// # Errors
///
/// - [`ErrorCode::InvalidArgument`] — the handle has a null `state` or
///   `vtable` pointer.
/// - [`ErrorCode::IncompatibleType`] — the `vtable` is undersized (smaller
///   than required by the ABI contract) or `abi_version` does not match the
///   supported Layer ABI version.
///
/// # Safety
///
/// Trusted like a plugin load (cf. `ovstorage::load_layer_plugin`): the
/// handle must be a live Layer-ABI `{state, vtable}` pair whose producer
/// outlives every use of the imported layer, and ownership of the handle
/// must genuinely transfer to this call (it must not be driven or dropped
/// elsewhere afterwards).
pub unsafe fn import_handle(handle: ffi::LayerHandle) -> Result<Arc<dyn Layer>, Error> {
    if !handle.state.is_null() && std::ptr::eq(handle.vtable, &LAYER_VTABLE) {
        // Same-binary fast path: `state` is this image's canonical
        // `Box<Arc<dyn Layer>>` (`leak_layer`), so unwrap it directly.
        let state = handle.state;
        #[cfg(any(test, feature = "binding-lifecycle"))]
        let _export = crate::binding_lifecycle::take_export(state);
        let arc = unsafe { *Box::from_raw(state as *mut Arc<dyn Layer>) };
        #[cfg(debug_assertions)]
        handoff_accounting::forget(state);
        std::mem::forget(handle); // state consumed; don't run the drop slot
        return Ok(arc);
    }
    crate::consume_v2::ForeignVtableLayer::from_handle(handle, None)
        .map(|layer| layer as Arc<dyn Layer>)
}

/// [`import_handle`] minus the same-binary fast path: always validates and
/// wraps, so a single-process test drives the full FFI slot bridge (request
/// builders → vtable thunks → result decoders) that only a genuinely
/// cross-binary handoff would otherwise reach.
///
/// # Errors
///
/// - [`ErrorCode::InvalidArgument`] — the handle has a null `state` or
///   `vtable` pointer.
/// - [`ErrorCode::IncompatibleType`] — the `vtable` is undersized or
///   `abi_version` does not match the supported Layer ABI version.
///
/// # Safety
///
/// Same contract as [`import_handle`].
#[cfg(feature = "test-codec")]
pub unsafe fn import_handle_force_foreign(
    handle: ffi::LayerHandle,
) -> Result<Arc<dyn Layer>, Error> {
    crate::consume_v2::ForeignVtableLayer::from_handle(handle, None)
        .map(|layer| layer as Arc<dyn Layer>)
}

/// Recover a child `LayerHandle` a factory thunk received (`create_wrapper`'s
/// `inner`, `create_router`'s children) as an `Arc<dyn Layer>`. Replaces the
/// G1 `recover_same_binary_child`, which dropped-and-refused every foreign
/// child with `Unsupported`: a same-binary child still unwraps to its
/// original Arc, and a foreign child — a host-native layer or another
/// image's export — now imports through the full [`import_handle`]
/// handshake instead, unblocking cross-binary wrapper/router composition.
///
/// # Safety
///
/// Same contract as [`import_handle`].
unsafe fn import_child(handle: ffi::LayerHandle) -> Result<Arc<dyn Layer>, Error> {
    unsafe { import_handle(handle) }
}

/// Mint the `LayerHandle` a factory thunk writes to its out-param,
/// registering it (debug builds) against `plugin_state` for the
/// plugin-drop tripwire.
#[cfg_attr(not(debug_assertions), allow(unused_variables))]
fn mint_factory_handle(
    plugin_state: *mut core::ffi::c_void,
    layer: Arc<dyn Layer>,
) -> ffi::LayerHandle {
    let state = leak_layer(layer);
    #[cfg(debug_assertions)]
    handoff_accounting::register(
        state,
        handoff_accounting::Origin::Factory(plugin_state as usize),
    );
    ffi::LayerHandle {
        state,
        vtable: &LAYER_VTABLE,
    }
}

/// Number of live `LayerHandle`s minted by this linked image's
/// [`export_handle`] that have not yet been dropped (or re-imported by the
/// same-binary fast path). Debug builds only — always 0 in release builds,
/// where the accounting is compiled out. Teardown probes use it to check
/// the "producer outlives its exported handles" contract; see
/// [`debug_assert_no_live_exports`].
pub fn live_export_count() -> usize {
    #[cfg(debug_assertions)]
    {
        handoff_accounting::live_exports()
    }
    #[cfg(not(debug_assertions))]
    {
        0
    }
}

/// Debug-build tripwire for producer teardown points (e.g. the Python
/// interpreter-finalization fence): panics in debug builds when handles
/// minted by this image's [`export_handle`] are still live, i.e. the
/// producer is being torn down out from under its consumers. A no-op in
/// release builds. There is no reachable dlclose path to hook — plugin
/// cdylibs are never unloaded by design — so explicit teardown fences like
/// this are the limit of the assertion.
pub fn debug_assert_no_live_exports(context: &str) {
    let live = live_export_count();
    debug_assert!(
        live == 0,
        "{context}: {live} exported LayerHandle(s) minted by this linked image are still \
         live at producer teardown — the ABI contract requires every exported handle to \
         be dropped (or imported) before its producer goes away",
    );
}

/// Cumulative number of pull-watch bridge threads started in this linked
/// image. Tests comparing exact deltas must isolate their watches
/// from other bridge spawns in the same image.
#[cfg(feature = "test-codec")]
pub fn watch_bridge_threads_spawned_for_test() -> usize {
    watch_bridge_thread_counter().load(std::sync::atomic::Ordering::Relaxed)
}

/// `test-codec` only: a by-value copy of this image's [`LAYER_VTABLE`].
/// Tests leak a copy at a fresh address to stand in for "the same vtable in
/// a second linked image" (defeating the same-binary ptr-eq fast path with
/// real, working thunks), or tweak its header fields to drive the ABI
/// handshake negatives against a vtable whose `drop` slot is genuinely
/// callable.
#[cfg(feature = "test-codec")]
pub fn layer_vtable_template_for_test() -> ffi::LayerVTableV1 {
    LAYER_VTABLE_INIT
}

/// `test-codec` + debug builds only: whether `state` (a `LayerHandle.state`
/// captured before an import/drop) is still registered in this image's
/// debug handle accounting. Pointer-keyed so concurrently running tests
/// cannot interfere with each other's assertions.
#[cfg(all(feature = "test-codec", debug_assertions))]
pub fn is_live_handle_for_test(state: *const core::ffi::c_void) -> bool {
    handoff_accounting::is_live(state as usize)
}

// =====================================================================
// Plugin state + the three-factory PLUGIN_VTABLE
// =====================================================================

/// One Layer factory a v2 cdylib ships, tagged by construction shape.
pub enum LayerFactory {
    Backend(Arc<dyn BackendFactory>),
    Wrapper(Arc<dyn WrapperFactory>),
    Router(Arc<dyn RouterFactory>),
}

impl LayerFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        match self {
            LayerFactory::Backend(f) => f.descriptor(),
            LayerFactory::Wrapper(f) => f.descriptor(),
            LayerFactory::Router(f) => f.descriptor(),
        }
    }
}

/// Plugin-scoped state for a v2 cdylib: the set of Layer factories it
/// ships, plus the borrowed-by-the-host FFI kind descriptors. Built by
/// the `ovstorage_layer_plugin!` macro and handed back as
/// `PluginInitResultV1.plugin_state`; the host borrows
/// `ffi_kinds` for the cdylib's lifetime, and both the
/// factories and the descriptor allocations are released when
/// `plugin_drop_thunk` drops this struct.
pub struct LayerPlugin {
    factories: Vec<LayerFactory>,
    /// Cached kind string per factory (parallel to `factories`), so
    /// `find` doesn't re-run `descriptor()` (which allocates the full
    /// schema Vecs) on every `create_*`.
    kinds: Vec<String>,
    /// Owned FFI projections of each factory's kind descriptor. Pinned
    /// inside the boxed `LayerPlugin`, so `ffi_kinds()`'s pointer stays
    /// valid until drop.
    ffi_kinds: Vec<ffi::LayerKindDescriptor>,
}

impl LayerPlugin {
    pub fn new(factories: Vec<LayerFactory>) -> Self {
        // One `descriptor()` call per factory; cache the kind string and
        // the FFI projection from it.
        let mut kinds = Vec::with_capacity(factories.len());
        let mut ffi_kinds = Vec::with_capacity(factories.len());
        for factory in &factories {
            let descriptor = factory.descriptor();
            kinds.push(descriptor.kind.clone());
            ffi_kinds.push(layer_kind_descriptor_to_ffi(descriptor));
        }
        Self {
            factories,
            kinds,
            ffi_kinds,
        }
    }

    /// Borrowed `(ptr, len)` over the FFI kind descriptors. Valid for the
    /// lifetime of the boxed `LayerPlugin`.
    fn ffi_kinds(&self) -> (*const ffi::LayerKindDescriptor, usize) {
        (self.ffi_kinds.as_ptr(), self.ffi_kinds.len())
    }

    fn find(&self, kind: &str) -> Option<&LayerFactory> {
        self.kinds
            .iter()
            .position(|k| k == kind)
            .map(|i| &self.factories[i])
    }
}

/// Leak a [`LayerPlugin`] into a `PluginInitResultV1.plugin_state`
/// pointer, reclaimed by `plugin_drop_thunk`.
pub fn leak_plugin(plugin: LayerPlugin) -> *mut core::ffi::c_void {
    Box::into_raw(Box::new(plugin)) as *mut core::ffi::c_void
}

/// Bind the init table to this image's host, or return a refusal result.
/// The generated init thunk calls this before installing logging or factories.
///
/// # Safety
///
/// `host` must satisfy [`marshal::try_register_host`]'s table and lifetime contract.
pub unsafe fn bind_host_or_refuse(
    host: *const ffi::HostCallbacks,
) -> Option<ffi::PluginInitResultV1> {
    // SAFETY: the caller guarantees the table's validity and lifetime.
    if let marshal::HostRegistration::Conflict { .. } = unsafe { marshal::try_register_host(host) }
    {
        // SAFETY: the rejecting table follows the same init ABI contract.
        // Route directly to it: the registered host belongs to another runtime.
        if let Some(rejecting_host) = unsafe { marshal::HostCallbacks::from_raw(host) } {
            // Warning: the loader returns this refusal to its caller as an error.
            rejecting_host.log(
                ffi::LogLevelV1::Warn,
                "ovstorage_plugin::init",
                "plugin image is already bound to a different host identity; exactly one runtime copy loads a plugin file; other copies import",
            );
        }
        return Some(refused_plugin_init());
    }
    None
}

fn refused_plugin_init() -> ffi::PluginInitResultV1 {
    ffi::PluginInitResultV1 {
        struct_size: std::mem::size_of::<ffi::PluginInitResultV1>(),
        abi_version: ffi::OVSTORAGE_PLUGIN_ABI_V2_VERSION,
        plugin_state: std::ptr::null_mut(),
        plugin_vtable: &PLUGIN_VTABLE,
        kinds: std::ptr::null(),
        kind_count: 0,
    }
}

/// Build the complete `PluginInitResultV1` for a v2 cdylib: leak the
/// `LayerPlugin` as plugin-scoped state, borrow its FFI kind descriptors,
/// and reference the shared [`PLUGIN_VTABLE`]. The
/// `ovstorage_layer_plugin!` macro calls this from
/// `ovstorage_plugin_init_v1`, keeping all raw-pointer handling inside
/// this (tested) crate rather than in macro-expanded code.
pub fn install_plugin(plugin: LayerPlugin) -> ffi::PluginInitResultV1 {
    let state = leak_plugin(plugin);
    // SAFETY: `state` was just produced by `leak_plugin`; the boxed
    // `LayerPlugin` (and the `ffi_kinds` Vec inside it) outlive the host's
    // use of the borrowed pointer, since the host releases it only via
    // `plugin_vtable.drop`.
    let (kinds, kind_count) = unsafe { (*(state as *const LayerPlugin)).ffi_kinds() };
    ffi::PluginInitResultV1 {
        struct_size: std::mem::size_of::<ffi::PluginInitResultV1>(),
        abi_version: ffi::OVSTORAGE_PLUGIN_ABI_V2_VERSION,
        plugin_state: state,
        plugin_vtable: &PLUGIN_VTABLE,
        kinds,
        kind_count,
    }
}

unsafe fn plugin_ref<'a>(state: *mut core::ffi::c_void) -> &'a LayerPlugin {
    unsafe { &*(state as *const LayerPlugin) }
}

// `drop` slot of the Plugin vtable; invoked through the host's `HostPluginV2`
// to reclaim the leaked `LayerPlugin` state, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn plugin_drop_thunk(state: *mut core::ffi::c_void) {
    if state.is_null() {
        return;
    }
    // Producer-lifetime tripwire, reached via the host's `HostPluginV2` drop: the ABI
    // drop contract is exclusive-after-drain — every layer handle this
    // plugin's factories minted must already have been dropped when the
    // plugin itself drops. Per-plugin-instance accounting, so concurrent
    // hosts of the same mapped cdylib don't trip each other.
    #[cfg(debug_assertions)]
    debug_assert!(
        handoff_accounting::live_factory_handles(state) == 0,
        "v2 plugin dropped while {} of its factory-minted LayerHandle(s) are still live",
        handoff_accounting::live_factory_handles(state),
    );
    crate::ffi_runtime::guard_drop("LayerPlugin", || unsafe {
        let _ = Box::from_raw(state as *mut LayerPlugin);
    });
}

fn write_create_error(err: *mut *mut ffi::Error, e: Error) -> ffi::FfiStatus {
    if !err.is_null() {
        unsafe { *err = abi_alloc::abi_box(marshal::error::to_ffi(&e)) };
    }
    ffi::FFI_STATUS_ERR
}

// `create_backend` factory slot of the Plugin vtable; invoked through the
// plugin handle to mint a backend `LayerHandle`, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn plugin_create_backend(
    plugin_state: *mut core::ffi::c_void,
    request: *const ffi::CreateBackendRequest,
    out: *mut ffi::LayerHandle,
    err: *mut *mut ffi::Error,
) -> ffi::FfiStatus {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<Arc<dyn Layer>, Error> {
        let raw = unsafe {
            ffi::read_options_at_ptr::<ffi::CreateBackendRequest>(request, "CreateBackendRequest")?
        };
        let ffi::CreateBackendRequest {
            kind,
            instance_id,
            config,
            ..
        } = raw;
        let kind = unsafe { marshal::primitive::str_from_ffi(kind)? };
        let instance_id = unsafe { marshal::primitive::str_from_ffi(instance_id)? };
        let config = unsafe { config_from_ffi(config)? };
        let plugin = unsafe { plugin_ref(plugin_state) };
        match plugin.find(&kind) {
            Some(LayerFactory::Backend(factory)) => {
                let factory = factory.clone();
                crate::ffi_runtime::runtime().block_on(async move {
                    factory.create_backend(&instance_id, &config, None).await
                })
            }
            Some(_) => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("kind '{kind}' is not a backend layer"),
            )),
            None => Err(Error::new(
                ErrorCode::NotConfigured,
                format!("no backend factory for kind '{kind}'"),
            )),
        }
    }));
    match result {
        Ok(Ok(layer)) => {
            unsafe { std::ptr::write(out, mint_factory_handle(plugin_state, layer)) };
            ffi::FFI_STATUS_OK
        }
        Ok(Err(e)) => write_create_error(err, e),
        Err(_) => write_create_error(
            err,
            Error::new(ErrorCode::Internal, "plugin panicked in create_backend"),
        ),
    }
}

// `create_wrapper` factory slot of the Plugin vtable; invoked through the
// plugin handle to mint a wrapper `LayerHandle`, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn plugin_create_wrapper(
    plugin_state: *mut core::ffi::c_void,
    request: *const ffi::CreateWrapperRequest,
    out: *mut ffi::LayerHandle,
    err: *mut *mut ffi::Error,
) -> ffi::FfiStatus {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<Arc<dyn Layer>, Error> {
        let raw = unsafe {
            ffi::read_options_at_ptr::<ffi::CreateWrapperRequest>(request, "CreateWrapperRequest")?
        };
        let ffi::CreateWrapperRequest {
            inner,
            kind,
            instance_id,
            config,
            ..
        } = raw;
        let kind = unsafe { marshal::primitive::str_from_ffi(kind)? };
        let instance_id = unsafe { marshal::primitive::str_from_ffi(instance_id)? };
        let config = unsafe { config_from_ffi(config)? };
        // Same-plugin children unwrap; foreign children (host-native layers
        // or another image's exports) wrap — never drop-and-refuse.
        let inner = unsafe { import_child(inner)? };
        let plugin = unsafe { plugin_ref(plugin_state) };
        match plugin.find(&kind) {
            Some(LayerFactory::Wrapper(factory)) => {
                let factory = factory.clone();
                crate::ffi_runtime::runtime().block_on(async move {
                    factory
                        .create_wrapper(&instance_id, &config, inner, None)
                        .await
                })
            }
            Some(_) => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("kind '{kind}' is not a wrapper layer"),
            )),
            None => Err(Error::new(
                ErrorCode::NotConfigured,
                format!("no wrapper factory for kind '{kind}'"),
            )),
        }
    }));
    match result {
        Ok(Ok(layer)) => {
            unsafe { std::ptr::write(out, mint_factory_handle(plugin_state, layer)) };
            ffi::FFI_STATUS_OK
        }
        Ok(Err(e)) => write_create_error(err, e),
        Err(_) => write_create_error(
            err,
            Error::new(ErrorCode::Internal, "plugin panicked in create_wrapper"),
        ),
    }
}

// `create_router` factory slot of the Plugin vtable; invoked through the
// plugin handle to mint a router `LayerHandle`, never by C symbol name.
/// cbindgen:ignore
unsafe extern "C" fn plugin_create_router(
    plugin_state: *mut core::ffi::c_void,
    request: *const ffi::CreateRouterRequest,
    out: *mut ffi::LayerHandle,
    err: *mut *mut ffi::Error,
) -> ffi::FfiStatus {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<Arc<dyn Layer>, Error> {
        let raw = unsafe {
            ffi::read_options_at_ptr::<ffi::CreateRouterRequest>(request, "CreateRouterRequest")?
        };
        let ffi::CreateRouterRequest {
            kind,
            instance_id,
            config,
            children,
            child_count,
            ..
        } = raw;
        let kind = unsafe { marshal::primitive::str_from_ffi(kind)? };
        let instance_id = unsafe { marshal::primitive::str_from_ffi(instance_id)? };
        let config = unsafe { config_from_ffi(config)? };
        // Take ownership of every child handle up front, so an early
        // error drops the un-recovered remainder rather than leaking them.
        // The ownership split is: the host transfers every child HANDLE,
        // so this side must drop each one on any path; the array's
        // backing ALLOCATION is not transferred. `children` is a bare
        // pointer with no length-carrying owner and possibly a foreign
        // allocator — the host owns it (see the host-side owner
        // `crate::marshal::factory::RouterChildArray`) and frees it once
        // this call returns, so never free it here.
        let mut handles: Vec<ffi::LayerHandle> = (0..child_count)
            .map(|i| {
                let ffi::RouterChild { handle, .. } = unsafe { std::ptr::read(children.add(i)) };
                handle
            })
            .collect();
        let mut recovered = Vec::with_capacity(handles.len());
        for handle in handles.drain(..) {
            // Same-plugin children unwrap; foreign children wrap — never
            // drop-and-refuse. On a handshake failure `handles` still owns
            // the not-yet-drained children and drops them as it goes out of
            // scope here.
            recovered.push(unsafe { import_child(handle)? });
        }
        let plugin = unsafe { plugin_ref(plugin_state) };
        match plugin.find(&kind) {
            Some(LayerFactory::Router(factory)) => {
                let factory = factory.clone();
                crate::ffi_runtime::runtime().block_on(async move {
                    factory
                        .create_router(&instance_id, &config, recovered, None)
                        .await
                })
            }
            Some(_) => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("kind '{kind}' is not a router layer"),
            )),
            None => Err(Error::new(
                ErrorCode::NotConfigured,
                format!("no router factory for kind '{kind}'"),
            )),
        }
    }));
    match result {
        Ok(Ok(layer)) => {
            unsafe { std::ptr::write(out, mint_factory_handle(plugin_state, layer)) };
            ffi::FFI_STATUS_OK
        }
        Ok(Err(e)) => write_create_error(err, e),
        Err(_) => write_create_error(
            err,
            Error::new(ErrorCode::Internal, "plugin panicked in create_router"),
        ),
    }
}

/// Process-wide plugin vtable referenced from the macro-generated
/// `ovstorage_plugin_init_v1`.
// The Plugin vtable instance; the host reaches it through the plugin
// manifest/init entry point (its address is returned there), never by C symbol
// name, so it is not part of the generated header.
/// cbindgen:ignore
pub static PLUGIN_VTABLE: ffi::PluginVTableV1 = ffi::PluginVTableV1 {
    struct_size: std::mem::size_of::<ffi::PluginVTableV1>(),
    abi_version: ffi::OVSTORAGE_PLUGIN_ABI_V2_VERSION,
    drop: plugin_drop_thunk,
    create_backend: plugin_create_backend,
    create_wrapper: plugin_create_wrapper,
    create_router: plugin_create_router,
    _reserved: [None; 16],
};

/// `test-codec` only: a by-value copy of this image's [`PLUGIN_VTABLE`],
/// the [`layer_vtable_template_for_test`] counterpart. Tests tweak its
/// header fields to drive the loader's factory-vtable ABI handshake
/// negatives.
#[cfg(feature = "test-codec")]
pub fn plugin_vtable_template_for_test() -> ffi::PluginVTableV1 {
    ffi::PluginVTableV1 {
        struct_size: PLUGIN_VTABLE.struct_size,
        abi_version: PLUGIN_VTABLE.abi_version,
        drop: PLUGIN_VTABLE.drop,
        create_backend: PLUGIN_VTABLE.create_backend,
        create_wrapper: PLUGIN_VTABLE.create_wrapper,
        create_router: PLUGIN_VTABLE.create_router,
        _reserved: [None; 16],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

    /// The export half of the descriptor chain: every Rust plugin's declaration
    /// leaves through `layer_kind_descriptor_to_ffi`. A constant substituted
    /// here would strip the declaration off every dynamically loaded Rust
    /// backend at once, and a host would report nothing — the graph builds and
    /// the writes succeed with no attribution ever recorded.
    #[test]
    fn the_export_thunk_carries_the_user_metadata_declaration() {
        for declared in [true, false] {
            let descriptor = LayerKindDescriptor {
                kind: "export-fixture".into(),
                layer_type: LayerType::Backend,
                display_name: "Export fixture".into(),
                description: None,
                config_schema: Vec::new(),
                credential_schema: Vec::new(),
                credential_methods: Vec::new(),
                icon: None,
                accepts_connections: true,
                auth_capable: false,
                supports_user_metadata: declared,
            };
            let exported = layer_kind_descriptor_to_ffi(descriptor);
            assert_eq!(
                exported.supports_user_metadata, declared,
                "the export thunk dropped the plugin's declaration"
            );
            // Decode it back so the fixture's heap payloads are released.
            let decoded = unsafe {
                crate::consume_v2::layer_kind_descriptor_from_ffi(exported)
                    .expect("the exported descriptor decodes")
            };
            assert_eq!(decoded.supports_user_metadata, declared);
        }
    }

    use crate::{
        CancellationToken, ChangeEvent, ChangeKind, ChangeStream, Result, Url,
        WatchDirectoryOptions,
    };

    #[test]
    fn layer_vtable_is_self_consistent() {
        assert_eq!(
            LAYER_VTABLE.struct_size,
            std::mem::size_of::<ffi::LayerVTableV1>()
        );
        assert_eq!(
            LAYER_VTABLE.abi_version,
            ffi::OVSTORAGE_PLUGIN_ABI_V2_VERSION
        );
        assert_eq!(
            LAYER_VTABLE.list_stream as usize, list_stream_thunk as *const () as usize,
            "every Rust-produced Layer vtable serves list_stream"
        );
        assert!(LAYER_VTABLE._reserved.iter().all(Option::is_none));
    }

    #[test]
    fn plugin_vtable_is_self_consistent() {
        assert_eq!(
            PLUGIN_VTABLE.struct_size,
            std::mem::size_of::<ffi::PluginVTableV1>()
        );
        assert_eq!(
            PLUGIN_VTABLE.abi_version,
            ffi::OVSTORAGE_PLUGIN_ABI_V2_VERSION
        );
    }

    #[test]
    fn layer_kind_descriptor_encode_carries_auth_capable() {
        let encoded = layer_kind_descriptor_to_ffi(LayerKindDescriptor {
            kind: "auth-test".into(),
            layer_type: LayerType::Wrapper,
            display_name: "Auth test".into(),
            description: None,
            config_schema: Vec::new(),
            credential_schema: Vec::new(),
            credential_methods: Vec::new(),
            icon: None,
            accepts_connections: false,
            supports_user_metadata: false,
            auth_capable: true,
        });

        assert!(encoded.auth_capable);
    }

    #[test]
    fn drop_thunks_handle_null() {
        unsafe {
            layer_drop_thunk(std::ptr::null_mut());
            plugin_drop_thunk(std::ptr::null_mut());
        }
    }

    #[derive(Default)]
    struct DecodeCapture {
        status: AtomicI32,
        code: std::sync::Mutex<Option<ErrorCode>>,
        message: std::sync::Mutex<Option<String>>,
    }

    extern "C" fn capture_decode_error(
        status: i32,
        result: *mut core::ffi::c_void,
        error: *mut ffi::Error,
        user_data: *mut core::ffi::c_void,
    ) {
        assert!(result.is_null());
        assert!(!error.is_null());
        let capture = unsafe { &*(user_data as *const DecodeCapture) };
        capture.status.store(status, Ordering::SeqCst);
        let error = unsafe { abi_alloc::abi_unbox(error) };
        let decoded = unsafe { marshal::error::from_ffi(error) };
        *capture.code.lock().unwrap() = Some(decoded.code());
        *capture.message.lock().unwrap() = Some(decoded.to_string());
    }

    #[test]
    fn watch_directory_thunk_reports_request_decode_error() {
        let mut request = std::mem::MaybeUninit::<ffi::WatchDirectoryRequest>::zeroed();
        let request = unsafe { request.assume_init_mut() };
        request.struct_size = 0;
        let capture = DecodeCapture {
            status: AtomicI32::new(ffi::FFI_STATUS_OK),
            ..Default::default()
        };

        unsafe {
            watch_directory_thunk(
                std::ptr::null_mut(),
                request,
                std::ptr::null(),
                capture_decode_error,
                (&capture as *const DecodeCapture).cast_mut().cast(),
            )
        };
        assert_eq!(capture.status.load(Ordering::SeqCst), ffi::FFI_STATUS_ERR);
        // A zero `struct_size` is an ABI/shape violation: the typed error must be
        // `InvalidArgument`, and the message must name the offending request.
        assert_eq!(
            capture.code.lock().unwrap().unwrap(),
            ErrorCode::InvalidArgument
        );
        assert!(
            capture
                .message
                .lock()
                .unwrap()
                .as_deref()
                .unwrap()
                .contains("WatchDirectoryRequest"),
            "decode error message must name the request struct"
        );
    }

    struct PushWatchTestLayer {
        calls: Arc<AtomicUsize>,
        push: bool,
        park: bool,
        open_error: bool,
        stream_error: bool,
    }

    #[async_trait::async_trait]
    impl Layer for PushWatchTestLayer {
        fn name(&self) -> &str {
            "push-watch-test"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            test_layer_descriptor(self.name())
        }

        async fn watch_directory(
            &self,
            _request: Request<WatchDirectoryRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ChangeStream> {
            use futures::StreamExt as _;
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.open_error {
                return Err(Error::new(ErrorCode::PermissionDenied, "watch denied"));
            }
            let mut events = vec![
                Ok(ChangeEvent::Opened),
                Ok(ChangeEvent::Object {
                    address: Url::parse("test://root/a.bin").unwrap(),
                    kind: ChangeKind::Created,
                    etag: Some("etag".into()),
                    version: Some("version".into()),
                    size: Some(42),
                    mtime: Some(std::time::SystemTime::UNIX_EPOCH),
                    at: std::time::SystemTime::UNIX_EPOCH,
                }),
                Ok(ChangeEvent::Lapsed { since: None }),
            ];
            if self.stream_error {
                events.push(Err(Error::new(ErrorCode::Transient, "watch failed")));
                // A terminal error must stop delivery even if the source has more.
                events.push(Ok(ChangeEvent::Lapsed { since: None }));
            }
            if self.push {
                let tail = if self.park {
                    futures::stream::pending().boxed()
                } else {
                    futures::stream::empty().boxed()
                };
                Ok(ChangeStream::from_stream(
                    futures::stream::iter(events).chain(tail),
                ))
            } else {
                let mut events = events.into_iter();
                let park = self.park;
                let cancel = cancel.unwrap_or_default();
                Ok(ChangeStream::from_iter(std::iter::from_fn(move || {
                    if let Some(event) = events.next() {
                        return Some(event);
                    }
                    while park && !cancel.is_cancelled() {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    None
                })))
            }
        }
    }

    #[derive(Debug)]
    enum PushWatchMessage {
        Event(
            Box<crate::BackendChangeEvent>,
            std::thread::ThreadId,
            String,
            bool,
        ),
        Terminal(u32, Option<ErrorCode>),
    }

    struct PushWatchCapture {
        sender: std::sync::mpsc::Sender<PushWatchMessage>,
        completed: AtomicBool,
    }

    unsafe extern "C" fn capture_push_event(
        context: *mut core::ffi::c_void,
        event: ffi::BackendChangeEvent,
    ) {
        let capture = unsafe { &*context.cast::<PushWatchCapture>() };
        assert!(capture.completed.load(Ordering::SeqCst));
        let event = unsafe { marshal::change::backend_change_event_from_ffi(event) }.unwrap();
        let thread = std::thread::current();
        capture
            .sender
            .send(PushWatchMessage::Event(
                Box::new(event),
                thread.id(),
                thread.name().unwrap_or_default().to_owned(),
                crate::runtime_thread::is_runtime_thread(),
            ))
            .unwrap();
    }

    unsafe extern "C" fn capture_push_terminal(
        context: *mut core::ffi::c_void,
        step: u32,
        error: *mut ffi::Error,
    ) {
        // Terminal consumes the sink's retained reference, disconnecting its
        // channel when this callback returns. Admission failure reclaims it
        // in the test because that path must never invoke either sink callback.
        let capture = unsafe { Arc::from_raw(context.cast::<PushWatchCapture>()) };
        assert!(capture.completed.load(Ordering::SeqCst));
        let error = if error.is_null() {
            None
        } else {
            Some(unsafe { marshal::error::from_ffi(abi_alloc::abi_unbox(error)) }.code())
        };
        capture
            .sender
            .send(PushWatchMessage::Terminal(step, error))
            .unwrap();
    }

    struct PushOpenCapture {
        sink: Arc<PushWatchCapture>,
        entered: std::sync::mpsc::Sender<Result<()>>,
        release: std::sync::mpsc::Receiver<()>,
    }

    extern "C" fn capture_push_open(
        status: i32,
        result: *mut core::ffi::c_void,
        error: *mut ffi::Error,
        context: *mut core::ffi::c_void,
    ) {
        let capture = unsafe { Box::from_raw(context.cast::<PushOpenCapture>()) };
        assert!(result.is_null(), "push open carries no stream payload");
        let result = if status == ffi::FFI_STATUS_OK {
            assert!(error.is_null());
            Ok(())
        } else {
            Err(unsafe { marshal::error::from_ffi(abi_alloc::abi_unbox(error)) })
        };
        capture.entered.send(result).unwrap();
        capture
            .release
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        capture.sink.completed.store(true, Ordering::SeqCst);
    }

    fn exercise_push_watch(push: bool, park: bool, open_error: bool, stream_error: bool) {
        let calls = Arc::new(AtomicUsize::new(0));
        let handle = export_handle(Arc::new(PushWatchTestLayer {
            calls: Arc::clone(&calls),
            push,
            park,
            open_error,
            stream_error,
        }));
        let token = CancellationToken::new();
        let cancel = {
            let _enter = crate::ffi_runtime::runtime().enter();
            ffi::cancel_token_to_ffi(token.clone())
        };
        let (sender, events) = std::sync::mpsc::channel();
        let capture = Arc::new(PushWatchCapture {
            sender,
            completed: AtomicBool::new(false),
        });
        let context = Arc::into_raw(Arc::clone(&capture)).cast_mut().cast();
        let (entered, opening) = std::sync::mpsc::channel();
        let (release, gate) = std::sync::mpsc::channel();
        let completion = Box::new(PushOpenCapture {
            sink: capture,
            entered,
            release: gate,
        });
        let request =
            crate::consume_v2::build_watch_directory(Request::new(WatchDirectoryRequest {
                prefix: Url::parse("test://root/").unwrap(),
                options: WatchDirectoryOptions::default(),
            }));
        {
            let sink = ffi::ChangeSink {
                struct_size: std::mem::size_of::<ffi::ChangeSink>(),
                context,
                on_event: capture_push_event,
                on_terminal: capture_push_terminal,
                _reserved: [std::ptr::null_mut(); 4],
            };
            unsafe {
                ((*handle.vtable).watch_directory_push.unwrap())(
                    &handle,
                    &request,
                    cancel.as_ffi_ptr(),
                    &sink,
                    capture_push_open,
                    Box::into_raw(completion).cast(),
                );
            }
        } // The sink itself is borrowed only for the synchronous prologue.
        std::mem::forget(request);
        let timeout = std::time::Duration::from_secs(5);
        let opened = opening.recv_timeout(timeout).unwrap();
        let before_return = events.recv_timeout(std::time::Duration::from_millis(20));
        release.send(()).unwrap();
        assert!(matches!(
            before_return,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        if open_error {
            assert_eq!(opened.unwrap_err().code(), ErrorCode::PermissionDenied);
            unsafe { drop(Arc::from_raw(context.cast::<PushWatchCapture>())) };
        } else {
            opened.unwrap();
            let PushWatchMessage::Event(event, first_thread, name, marked) =
                events.recv_timeout(timeout).unwrap()
            else {
                panic!("expected object event");
            };
            assert!(marked, "push delivery runs on a marked {name} thread");
            assert_eq!(
                name,
                if push {
                    "ovs-plugin-rt"
                } else {
                    "ovs-watch-bridge"
                }
            );
            match *event {
                crate::BackendChangeEvent::Object {
                    address,
                    kind,
                    etag,
                    version,
                    size,
                    mtime,
                    at,
                } => {
                    assert_eq!(address.as_str(), "test://root/a.bin");
                    assert_eq!(kind, ChangeKind::Created);
                    assert_eq!(etag.as_deref(), Some("etag"));
                    assert_eq!(version.as_deref(), Some("version"));
                    assert_eq!(size, Some(42));
                    assert_eq!(mtime, Some(std::time::SystemTime::UNIX_EPOCH));
                    assert_eq!(at, std::time::SystemTime::UNIX_EPOCH);
                }
                _ => panic!("expected object payload"),
            }
            let PushWatchMessage::Event(event, thread, _, _) =
                events.recv_timeout(timeout).unwrap()
            else {
                panic!("expected gap event");
            };
            assert!(
                matches!(*event, crate::BackendChangeEvent::Lapsed { since: None }),
                "expected gap event"
            );
            assert_eq!(thread, first_thread, "one delivery thread per subscription");
            if park {
                token.cancel();
            }
            let PushWatchMessage::Terminal(step, error) = events.recv_timeout(timeout).unwrap()
            else {
                panic!("expected terminal after final event");
            };
            assert_eq!(
                step,
                if stream_error {
                    ffi::StreamStep::Failed.to_raw()
                } else {
                    ffi::StreamStep::Ended.to_raw()
                }
            );
            assert_eq!(error, stream_error.then_some(ErrorCode::Transient));
        }
        assert!(
            matches!(
                events.recv_timeout(timeout),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
            ),
            "no extra events or terminals, and sink context released"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn watch_directory_push_thunk_bridges_pull_layer_once() {
        exercise_push_watch(false, true, false, false);
    }

    struct BlockedPullWatchStream {
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
        dropped: std::sync::mpsc::Sender<()>,
    }

    impl Iterator for BlockedPullWatchStream {
        type Item = Result<ChangeEvent>;

        fn next(&mut self) -> Option<Self::Item> {
            self.entered.send(()).unwrap();
            self.release
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            Some(Ok(ChangeEvent::Lapsed { since: None }))
        }
    }

    impl Drop for BlockedPullWatchStream {
        fn drop(&mut self) {
            self.dropped.send(()).unwrap();
        }
    }

    struct BlockedPullWatchLayer {
        stream: std::sync::Mutex<Option<BlockedPullWatchStream>>,
        dropped: std::sync::mpsc::Sender<()>,
    }

    impl Drop for BlockedPullWatchLayer {
        fn drop(&mut self) {
            self.dropped.send(()).unwrap();
        }
    }

    #[async_trait::async_trait]
    impl Layer for BlockedPullWatchLayer {
        fn name(&self) -> &str {
            "blocked-pull-watch"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            test_layer_descriptor(self.name())
        }

        async fn watch_directory(
            &self,
            _request: Request<WatchDirectoryRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ChangeStream> {
            Ok(ChangeStream::from_iter(
                self.stream.lock().unwrap().take().unwrap(),
            ))
        }
    }

    #[test]
    fn watch_directory_push_thunk_cancels_while_pull_is_blocked() {
        #[cfg(feature = "test-codec")]
        let bridges_before = crate::watch_bridge_threads_spawned_for_test();
        let timeout = std::time::Duration::from_secs(5);
        let (entered, pulling) = std::sync::mpsc::channel();
        let (resume, release) = std::sync::mpsc::channel();
        let (stream_dropped, stream_drops) = std::sync::mpsc::channel();
        let (layer_dropped, layer_drops) = std::sync::mpsc::channel();
        let handle = export_handle(Arc::new(BlockedPullWatchLayer {
            stream: std::sync::Mutex::new(Some(BlockedPullWatchStream {
                entered,
                release,
                dropped: stream_dropped,
            })),
            dropped: layer_dropped,
        }));
        let cancel = {
            let _enter = crate::ffi_runtime::runtime().enter();
            ffi::cancel_token_to_ffi(CancellationToken::new())
        };
        let (sender, events) = std::sync::mpsc::channel();
        let capture = Arc::new(PushWatchCapture {
            sender,
            completed: AtomicBool::new(false),
        });
        let context = Arc::into_raw(Arc::clone(&capture)).cast_mut().cast();
        let (entered, opening) = std::sync::mpsc::channel();
        let (release, gate) = std::sync::mpsc::channel();
        let completion = Box::new(PushOpenCapture {
            sink: capture,
            entered,
            release: gate,
        });
        let request =
            crate::consume_v2::build_watch_directory(Request::new(WatchDirectoryRequest {
                prefix: Url::parse("test://root/").unwrap(),
                options: WatchDirectoryOptions::default(),
            }));
        let sink = ffi::ChangeSink {
            struct_size: std::mem::size_of::<ffi::ChangeSink>(),
            context,
            on_event: capture_push_event,
            on_terminal: capture_push_terminal,
            _reserved: [std::ptr::null_mut(); 4],
        };
        unsafe {
            ((*handle.vtable).watch_directory_push.unwrap())(
                &handle,
                &request,
                cancel.as_ffi_ptr(),
                &sink,
                capture_push_open,
                Box::into_raw(completion).cast(),
            );
        }
        std::mem::forget(request);
        opening.recv_timeout(timeout).unwrap().unwrap();
        release.send(()).unwrap();
        pulling.recv_timeout(timeout).unwrap();
        // The bridge counts itself before entering the pull. Other tests in
        // this image can start bridges concurrently.
        #[cfg(feature = "test-codec")]
        assert!(crate::watch_bridge_threads_spawned_for_test() > bridges_before);
        cancel.cancel_producer();
        assert!(matches!(
            events.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(PushWatchMessage::Terminal(step, None)) if step == ffi::StreamStep::Ended.to_raw()
        ));
        assert!(matches!(
            events.recv_timeout(timeout),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ));
        drop(handle);
        assert!(matches!(
            stream_drops.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        assert!(matches!(
            layer_drops.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        // Release a late event only after terminal has freed the sink context.
        // The bridge must discard it and retain the producer through this wait.
        resume.send(()).unwrap();
        stream_drops.recv_timeout(timeout).unwrap();
        layer_drops.recv_timeout(timeout).unwrap();
        assert!(matches!(
            pulling.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn watch_directory_push_thunk_drives_push_stream() {
        exercise_push_watch(true, false, false, false);
        exercise_push_watch(true, true, false, false);
    }

    #[test]
    fn watch_directory_push_thunk_reports_open_error_without_sink_calls() {
        exercise_push_watch(false, false, true, false);
    }

    #[test]
    fn watch_directory_push_thunk_reports_terminal_error() {
        exercise_push_watch(false, false, false, true);
        exercise_push_watch(true, false, false, true);
    }

    #[test]
    fn watch_directory_push_thunk_rejects_invalid_sink() {
        // A prefix-only allocation proves validation does not read the tail.
        let size = std::mem::size_of::<ffi::ChangeSink>() - 1;
        let valid_sink = ffi::ChangeSink {
            struct_size: std::mem::size_of::<ffi::ChangeSink>(),
            context: std::ptr::null_mut(),
            on_event: capture_push_event,
            on_terminal: capture_push_terminal,
            _reserved: [std::ptr::null_mut(); 4],
        };
        let mut null_event = std::mem::MaybeUninit::new(valid_sink);
        let mut null_terminal = std::mem::MaybeUninit::new(valid_sink);
        let mut null_callbacks = std::mem::MaybeUninit::new(valid_sink);
        // Keep malformed C inputs in MaybeUninit so the test never constructs
        // a Rust ChangeSink containing invalid non-nullable function pointers.
        unsafe {
            for sink in [null_event.as_mut_ptr(), null_callbacks.as_mut_ptr()] {
                std::ptr::addr_of_mut!((*sink).on_event)
                    .cast::<Option<ffi::ChangeSinkOnEventFn>>()
                    .write(None);
            }
            for sink in [null_terminal.as_mut_ptr(), null_callbacks.as_mut_ptr()] {
                std::ptr::addr_of_mut!((*sink).on_terminal)
                    .cast::<Option<ffi::ChangeSinkOnTerminalFn>>()
                    .write(None);
            }
        }
        for sink in [
            std::ptr::null(),
            (&size as *const usize).cast(),
            null_event.as_ptr(),
            null_terminal.as_ptr(),
            null_callbacks.as_ptr(),
        ] {
            let request =
                crate::consume_v2::build_watch_directory(Request::new(WatchDirectoryRequest {
                    prefix: Url::parse("test://root/").unwrap(),
                    options: WatchDirectoryOptions::default(),
                }));
            let capture = DecodeCapture::default();
            unsafe {
                watch_directory_push_thunk(
                    std::ptr::null_mut(),
                    &request,
                    std::ptr::null(),
                    sink,
                    capture_decode_error,
                    (&capture as *const DecodeCapture).cast_mut().cast(),
                );
            }
            std::mem::forget(request);
            assert_eq!(capture.status.load(Ordering::SeqCst), ffi::FFI_STATUS_ERR);
            assert_eq!(
                *capture.code.lock().unwrap(),
                Some(ErrorCode::InvalidArgument)
            );
        }
    }

    struct ParkedWatchLayer {
        dropped: Arc<AtomicBool>,
    }

    struct ParkedWatchStream {
        yielded: bool,
        dropped: Arc<AtomicBool>,
    }

    impl Iterator for ParkedWatchStream {
        type Item = Result<ChangeEvent>;

        fn next(&mut self) -> Option<Self::Item> {
            if self.yielded {
                std::thread::park();
                return None;
            }
            self.yielded = true;
            Some(Ok(ChangeEvent::Object {
                address: Url::parse("test://root/a.bin").unwrap(),
                kind: ChangeKind::Created,
                etag: None,
                version: None,
                size: None,
                mtime: None,
                at: std::time::SystemTime::UNIX_EPOCH,
            }))
        }
    }

    impl Drop for ParkedWatchStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl Layer for ParkedWatchLayer {
        fn name(&self) -> &str {
            "parked-watch"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            LayerKindDescriptor {
                kind: "parked-watch".into(),
                layer_type: LayerType::Backend,
                display_name: "Parked watch test layer".into(),
                description: None,
                config_schema: Vec::new(),
                credential_schema: Vec::new(),
                credential_methods: Vec::new(),
                icon: None,
                accepts_connections: false,
                auth_capable: false,
                supports_user_metadata: true,
            }
        }

        async fn watch_directory(
            &self,
            _request: Request<WatchDirectoryRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ChangeStream> {
            Ok(ChangeStream::from_iter(ParkedWatchStream {
                yielded: false,
                dropped: self.dropped.clone(),
            }))
        }
    }

    extern "C" fn capture_watch_stream(
        status: i32,
        result: *mut core::ffi::c_void,
        error: *mut ffi::Error,
        user_data: *mut core::ffi::c_void,
    ) {
        let sender = unsafe {
            Box::from_raw(
                user_data as *mut std::sync::mpsc::Sender<Result<ffi::BackendChangeStream>>,
            )
        };
        let value = if status == ffi::FFI_STATUS_OK {
            assert!(error.is_null());
            Ok(unsafe { abi_alloc::abi_unbox(result.cast::<ffi::BackendChangeStream>()) })
        } else {
            assert!(result.is_null());
            let error = unsafe { abi_alloc::abi_unbox(error) };
            Err(unsafe { marshal::error::from_ffi(error) })
        };
        sender.send(value).unwrap();
    }

    extern "C" fn capture_list_stream(
        status: i32,
        result: *mut core::ffi::c_void,
        error: *mut ffi::Error,
        user_data: *mut core::ffi::c_void,
    ) {
        let sender = unsafe {
            Box::from_raw(user_data as *mut std::sync::mpsc::Sender<Result<ffi::ListEntryStream>>)
        };
        let value = if status == ffi::FFI_STATUS_OK {
            assert!(error.is_null());
            Ok(unsafe { abi_alloc::abi_unbox(result.cast::<ffi::ListEntryStream>()) })
        } else {
            assert!(result.is_null());
            let error = unsafe { abi_alloc::abi_unbox(error) };
            Err(unsafe { marshal::error::from_ffi(error) })
        };
        sender.send(value).unwrap();
    }

    fn test_layer_descriptor(kind: &str) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: kind.into(),
            layer_type: LayerType::Backend,
            display_name: format!("{kind} test layer"),
            description: None,
            config_schema: Vec::new(),
            credential_schema: Vec::new(),
            credential_methods: Vec::new(),
            icon: None,
            accepts_connections: false,
            auth_capable: false,
            supports_user_metadata: false,
        }
    }

    fn list_entry(index: usize) -> crate::ObjectInfo {
        crate::ObjectInfo {
            etag_strength: crate::EtagStrength::Strong,
            address: Url::parse(&format!("test://root/{index:03}.bin")).unwrap(),
            kind: crate::ObjectKind::File,
            etag: Some(format!("etag-{index}")),
            version: None,
            size: Some(index as u64),
            mtime: None,
            checksums: crate::ChecksumSet::new(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        }
    }

    fn open_list_stream(layer: Arc<dyn Layer>) -> (*mut core::ffi::c_void, ffi::ListEntryStream) {
        open_list_stream_with_cancel(layer, std::ptr::null())
    }

    fn open_list_stream_with_cancel(
        layer: Arc<dyn Layer>,
        cancel: *const ffi::CancelTokenFFI,
    ) -> (*mut core::ffi::c_void, ffi::ListEntryStream) {
        let state = leak_layer(layer);
        let request = crate::consume_v2::build_list(Request::new(ListRequest {
            prefix: Url::parse("test://root/").unwrap(),
            options: crate::ListOptions::default(),
        }));
        let (sender, receiver) = std::sync::mpsc::channel::<Result<ffi::ListEntryStream>>();

        unsafe {
            (LAYER_VTABLE.list_stream)(
                state,
                &request,
                cancel,
                capture_list_stream,
                Box::into_raw(Box::new(sender)).cast(),
            )
        };
        std::mem::forget(request);
        let stream = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap();
        (state, stream)
    }

    struct TwoEntryListLayer;

    #[async_trait::async_trait]
    impl Layer for TwoEntryListLayer {
        fn name(&self) -> &str {
            "two-entry-list"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            test_layer_descriptor(self.name())
        }

        async fn list_stream(
            &self,
            _request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<crate::ListStream> {
            Ok(Box::pin(futures::stream::iter([
                Ok(list_entry(0)),
                Ok(list_entry(1)),
            ])))
        }

        async fn list_versions(
            &self,
            _request: Request<ListVersionsRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<crate::ListStream> {
            Ok(Box::pin(futures::stream::iter([
                Ok(list_entry(0)),
                Ok(list_entry(1)),
            ])))
        }
    }

    fn drain_two_entries(state: *mut core::ffi::c_void, stream: ffi::ListEntryStream) {
        let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();

        for expected in ["test://root/000.bin", "test://root/001.bin"] {
            let mut item = std::mem::MaybeUninit::<ffi::ObjectInfo>::uninit();
            let step =
                unsafe { (stream.next_fn)(stream.state, item.as_mut_ptr(), error.as_mut_ptr()) };
            assert_eq!(step, ffi::StreamStep::Yielded.to_raw());
            let decoded = unsafe {
                marshal::metadata::object_info_from_ffi(item.assume_init())
                    .expect("thunk-emitted ObjectInfo decodes")
            };
            assert_eq!(decoded.address.as_str(), expected);
        }
        let mut item = std::mem::MaybeUninit::<ffi::ObjectInfo>::uninit();
        assert_eq!(
            unsafe { (stream.next_fn)(stream.state, item.as_mut_ptr(), error.as_mut_ptr()) },
            ffi::StreamStep::Ended.to_raw()
        );

        drop(stream);
        unsafe { layer_drop_thunk(state) };
    }

    #[test]
    fn list_versions_thunk_streams_entries_then_ends() {
        let state = leak_layer(Arc::new(TwoEntryListLayer));
        let request = crate::consume_v2::build_list_versions(Request::new(ListVersionsRequest {
            address: Url::parse("test://root/a.bin").unwrap(),
            options: crate::ListVersionsOptions::default(),
        }));
        let (sender, receiver) = std::sync::mpsc::channel::<Result<ffi::ListEntryStream>>();
        unsafe {
            (LAYER_VTABLE.list_versions)(
                state,
                &request,
                std::ptr::null(),
                capture_list_stream,
                Box::into_raw(Box::new(sender)).cast(),
            )
        };
        std::mem::forget(request);
        let stream = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .expect("list_versions completes with a stream");
        drain_two_entries(state, stream);
    }

    #[test]
    fn list_stream_thunk_streams_entries_then_ends() {
        let (state, stream) = open_list_stream(Arc::new(TwoEntryListLayer));
        drain_two_entries(state, stream);
    }

    type MarkerLog = Arc<std::sync::Mutex<Vec<(&'static str, bool)>>>;

    /// Records the marker when the host stream holding it is released.
    struct ReleaseProbe(MarkerLog);

    impl Drop for ReleaseProbe {
        fn drop(&mut self) {
            self.0
                .lock()
                .unwrap()
                .push(("drop", crate::runtime_thread::is_runtime_thread()));
        }
    }

    /// An empty host update stream that records the marker on every poll and
    /// on drop.
    fn marker_probe_stream<T>(
        log: &MarkerLog,
    ) -> std::pin::Pin<Box<dyn futures::Stream<Item = Result<T>> + Send>>
    where
        T: Send + 'static,
    {
        let probe = ReleaseProbe(Arc::clone(log));
        let seen = Arc::clone(log);
        Box::pin(futures::stream::poll_fn(move |_| {
            let _held = &probe;
            seen.lock()
                .unwrap()
                .push(("next", crate::runtime_thread::is_runtime_thread()));
            std::task::Poll::Ready(None)
        }))
    }

    #[test]
    fn foreign_pulls_and_releases_of_host_update_streams_run_marked() {
        let log = MarkerLog::default();
        let roots = root_info_change_stream_to_ffi_with_cancel(marker_probe_stream(&log), None);
        let mut item = std::mem::MaybeUninit::<ffi::RootInfoChange>::uninit();
        let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();
        // SAFETY: the handle was just minted; dropping it runs `drop_fn` once.
        let step = unsafe { (roots.next_fn)(roots.state, item.as_mut_ptr(), error.as_mut_ptr()) };
        assert_eq!(step, ffi::StreamStep::Ended.to_raw());
        drop(roots);
        assert_eq!(*log.lock().unwrap(), [("next", true), ("drop", true)]);

        let log = MarkerLog::default();
        let connections =
            connection_change_stream_to_ffi_with_cancel(marker_probe_stream(&log), None);
        let mut item = std::mem::MaybeUninit::<ffi::ConnectionChange>::uninit();
        // SAFETY: as above.
        let step = unsafe {
            (connections.next_fn)(connections.state, item.as_mut_ptr(), error.as_mut_ptr())
        };
        assert_eq!(step, ffi::StreamStep::Ended.to_raw());
        drop(connections);
        assert_eq!(*log.lock().unwrap(), [("next", true), ("drop", true)]);
        assert!(!crate::runtime_thread::is_runtime_thread());
    }

    struct InvalidationProbeLayer(std::sync::Mutex<Option<bool>>);

    #[async_trait::async_trait]
    impl Layer for InvalidationProbeLayer {
        fn name(&self) -> &str {
            "invalidation-probe"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            test_layer_descriptor(self.name())
        }

        fn invalidate_cached_metadata_subtree(&self, _prefix: &Url) {
            *self.0.lock().unwrap() = Some(crate::runtime_thread::is_runtime_thread());
        }
    }

    #[test]
    fn a_synchronous_slot_runs_marked_as_a_runtime_thread() {
        let layer = Arc::new(InvalidationProbeLayer(std::sync::Mutex::new(None)));
        let state = leak_layer(layer.clone());
        let prefix = marshal::primitive::str_ref_to_ffi("test://root/");
        let error = unsafe { (LAYER_VTABLE.invalidate_cached_metadata_subtree)(state, &prefix) };
        assert!(error.is_null());
        drop(prefix);
        assert_eq!(*layer.0.lock().unwrap(), Some(true));
        assert!(!crate::runtime_thread::is_runtime_thread());
        unsafe { layer_drop_thunk(state) };
    }

    struct ErrorListLayer;

    #[async_trait::async_trait]
    impl Layer for ErrorListLayer {
        fn name(&self) -> &str {
            "error-list"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            test_layer_descriptor(self.name())
        }

        async fn list_stream(
            &self,
            _request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<crate::ListStream> {
            Ok(Box::pin(futures::stream::iter([Err(Error::new(
                ErrorCode::Transient,
                "scripted listing failure",
            ))])))
        }
    }

    #[test]
    fn list_stream_item_errors_are_terminal_failed_steps() {
        let (state, stream) = open_list_stream(Arc::new(ErrorListLayer));
        let mut item = std::mem::MaybeUninit::<ffi::ObjectInfo>::uninit();
        let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();

        assert_eq!(
            unsafe { (stream.next_fn)(stream.state, item.as_mut_ptr(), error.as_mut_ptr()) },
            ffi::StreamStep::Failed.to_raw()
        );
        let error = unsafe { marshal::error::from_ffi(error.assume_init()) };
        assert_eq!(error.code(), ErrorCode::Transient);
        assert_eq!(
            unsafe { (stream.next_fn)(stream.state, item.as_mut_ptr(), std::ptr::null_mut()) },
            ffi::StreamStep::Ended.to_raw(),
            "a list entry error is terminal, unlike an update-stream resync frame"
        );

        drop(stream);
        unsafe { layer_drop_thunk(state) };
    }

    struct PumpedListLayer {
        observation: Arc<ListPumpObservation>,
        dropped: Arc<AtomicBool>,
    }

    struct ListPumpObservation {
        polls: AtomicUsize,
    }

    impl ListPumpObservation {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                polls: AtomicUsize::new(0),
            })
        }
    }

    struct StreamDropFlag(Arc<AtomicBool>);

    impl Drop for StreamDropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl Layer for PumpedListLayer {
        fn name(&self) -> &str {
            "pumped-list"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            test_layer_descriptor(self.name())
        }

        async fn list_stream(
            &self,
            _request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<crate::ListStream> {
            let state = (
                0_usize,
                self.observation.clone(),
                StreamDropFlag(self.dropped.clone()),
            );
            Ok(Box::pin(futures::stream::unfold(
                state,
                |(index, observation, drop_flag)| async move {
                    observation.polls.fetch_add(1, Ordering::SeqCst);
                    Some((Ok(list_entry(index)), (index + 1, observation, drop_flag)))
                },
            )))
        }
    }

    fn wait_until(mut predicate: impl FnMut() -> bool, message: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !predicate() {
            assert!(std::time::Instant::now() < deadline, "{message}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn list_stream_thunk_backpressures_and_drop_aborts_the_producer() {
        let observation = ListPumpObservation::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let source = PumpedListLayer {
            observation: observation.clone(),
            dropped: dropped.clone(),
        }
        .list_stream(
            Request::new(ListRequest {
                prefix: Url::parse("test://root/").unwrap(),
                options: crate::ListOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
        let sends = ListEntrySendObservation::new();
        let stream = list_entry_stream_to_ffi_with_cancel_observed(source, None, sends.clone());

        sends.wait_for(2, 1).await;
        assert_eq!(
            observation.polls.load(Ordering::SeqCst),
            2,
            "capacity-one bridge may own only one queued and one sending entry"
        );
        assert_eq!(sends.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            sends.completions.load(Ordering::SeqCst),
            1,
            "the second send remains parked until the consumer pulls"
        );

        // Pulling the queued entry releases the parked second send and permits
        // exactly one more source poll and send attempt. The attempted/completed
        // send gates prove this from bridge state rather than elapsed time.
        let mut item = std::mem::MaybeUninit::<ffi::ObjectInfo>::uninit();
        let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();
        assert_eq!(
            unsafe { (stream.next_fn)(stream.state, item.as_mut_ptr(), error.as_mut_ptr()) },
            ffi::StreamStep::Yielded.to_raw()
        );
        let item = unsafe {
            marshal::metadata::object_info_from_ffi(item.assume_init())
                .expect("thunk-emitted ObjectInfo decodes")
        };
        assert_eq!(item, list_entry(0));

        sends.wait_for(3, 2).await;
        assert_eq!(
            observation.polls.load(Ordering::SeqCst),
            3,
            "one consumer pull releases one parked send and one source poll"
        );
        assert_eq!(sends.attempts.load(Ordering::SeqCst), 3);
        assert_eq!(
            sends.completions.load(Ordering::SeqCst),
            2,
            "the third send is parked behind the second queued entry"
        );

        // Dropping must discard the queued frame and abort the producer whose
        // third send is now backpressured.
        drop(stream);
        wait_until(
            || dropped.load(Ordering::SeqCst),
            "dropping the FFI stream did not reclaim its async producer",
        );
    }

    struct ParkedListLayer {
        dropped: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl Layer for ParkedListLayer {
        fn name(&self) -> &str {
            "parked-list"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            test_layer_descriptor(self.name())
        }

        async fn list_stream(
            &self,
            _request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<crate::ListStream> {
            let drop_flag = StreamDropFlag(self.dropped.clone());
            Ok(Box::pin(futures::stream::poll_fn(move |_cx| {
                let _guard = &drop_flag;
                std::task::Poll::Pending
            })))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn list_stream_open_token_cancels_a_parked_producer() {
        let host_token = CancellationToken::new();
        let handle = ffi::cancel_token_to_ffi(host_token.clone());
        let dropped = Arc::new(AtomicBool::new(false));
        let (state, stream) = open_list_stream_with_cancel(
            Arc::new(ParkedListLayer {
                dropped: dropped.clone(),
            }),
            handle.as_ffi_ptr(),
        );
        host_token.cancel();

        let mut item = std::mem::MaybeUninit::<ffi::ObjectInfo>::uninit();
        let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();
        assert_eq!(
            unsafe { (stream.next_fn)(stream.state, item.as_mut_ptr(), error.as_mut_ptr()) },
            ffi::StreamStep::Failed.to_raw()
        );
        let error = unsafe { marshal::error::from_ffi(error.assume_init()) };
        assert_eq!(error.code(), ErrorCode::Cancelled);

        drop(stream);
        wait_until(
            || dropped.load(Ordering::SeqCst),
            "cancelled list producer did not release its source stream",
        );
        drop(handle);
        unsafe { layer_drop_thunk(state) };
    }

    #[test]
    fn watch_directory_thunk_round_trips_stream_and_drop() {
        let dropped = Arc::new(AtomicBool::new(false));
        let layer: Arc<dyn Layer> = Arc::new(ParkedWatchLayer {
            dropped: dropped.clone(),
        });
        let state = leak_layer(layer);
        let request =
            crate::consume_v2::build_watch_directory(Request::new(WatchDirectoryRequest {
                prefix: Url::parse("test://root/").unwrap(),
                options: WatchDirectoryOptions::default(),
            }));
        let (sender, receiver) = std::sync::mpsc::channel::<Result<ffi::BackendChangeStream>>();

        unsafe {
            watch_directory_thunk(
                state,
                &request,
                std::ptr::null(),
                capture_watch_stream,
                Box::into_raw(Box::new(sender)).cast(),
            )
        };
        std::mem::forget(request);
        let ffi_stream = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap();
        let mut stream = crate::consume_v2::change_stream_from_ffi(ffi_stream);
        assert!(matches!(
            stream.next(),
            Some(Ok(ChangeEvent::Object { .. }))
        ));
        drop(stream);
        assert!(dropped.load(Ordering::SeqCst));
        unsafe { layer_drop_thunk(state) };
    }
    /// A decode failure releases the fields the decoder never reached.
    ///
    /// The host `mem::forget`s the request before the slot runs, so the callee
    /// owns every field. What discharges that ownership on an early return is
    /// ordinary `Drop`: the decoder destructures the request by value, so the
    /// fields it never converts are owning locals, and `Str`, `Bytes` and
    /// `Body` each free their buffer when dropped — `Body`'s `Stream` arm by
    /// running the host's `drop_fn`.
    ///
    /// That is worth pinning because it is what makes releasing the request at
    /// the macro's error arm a DOUBLE free rather than a leak fix, which is
    /// the shape a reader coming from the C side will expect to need.
    ///
    /// `"not a url"` is the realistic trigger: it is valid UTF-8, so
    /// `str_from_ffi` succeeds and consumes the buffer, and only then does
    /// `Url::parse` reject it — so the failure lands with `body` and `options`
    /// still un-converted.
    ///
    /// What this observes is the BODY specifically, via the stream's drop
    /// flag. `WriteOptions::default()` carries no heap, so the un-converted
    /// options are not measured here and this test would not notice a decoder
    /// that released the body and forgot them. Covering that needs an
    /// allocation oracle rather than a drop flag; the C contract carries that
    /// dimension instead.
    ///
    /// The observable is the stream's drop rather than a sanitizer, so this
    /// fails deterministically on an ordinary test run. The mutant is
    /// `std::mem::forget` on any un-converted field; reordering the `?`s is
    /// NOT one, since every order leaves the remainder owned by a local.
    #[test]
    fn a_decode_failure_releases_the_fields_it_did_not_reach() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(dropped.clone());
        // The flag lives in the iterator's closure, so it drops exactly when
        // the stream does — which is what releasing the body means.
        let stream = crate::BodyStream::from_iter(std::iter::from_fn(move || {
            let _held = &flag;
            None
        }));
        let request = ffi::WriteRequest {
            struct_size: std::mem::size_of::<ffi::WriteRequest>(),
            extensions: std::ptr::null(),
            address: crate::marshal::primitive::str_to_ffi("not a url".to_owned()),
            body: crate::marshal::payload::body_to_ffi(crate::Body::Stream(stream)),
            options: crate::marshal::options::write_options_to_ffi(crate::WriteOptions::default()),
            _reserved: Default::default(),
        };

        // Before the decode, so the assertion after it means "the decoder
        // released the body" rather than "the body was already gone". Without
        // this, a `body_to_ffi` that DROPPED the Rust `Body` instead of
        // forgetting it -- a use-after-free, not a leak -- would set the flag
        // early and the test would certify the opposite contract.
        assert!(
            !dropped.load(Ordering::SeqCst),
            "the body was released before the decode ran, so this test cannot \
             attribute a later release to the decoder"
        );

        let error = unsafe { body_request(request) }.expect_err("the address is not a URL");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(
            dropped.load(Ordering::SeqCst),
            "the body outlived a failed decode, so the request leaked the fields \
             the decoder never reached"
        );
    }

    /// A stream a completed op handed back stays usable after the host drops
    /// the Layer that produced it.
    ///
    /// This is the order a real host uses, not a contrived one:
    /// `notification_drain` upgrades its `Weak`, opens the watch, drops its
    /// only strong Layer reference, and then pulls the stream for the whole
    /// subscription — with the pull inside `spawn_blocking`, which `abort`
    /// cannot interrupt. The sibling test above drops the stream FIRST, so it
    /// says nothing about this direction.
    ///
    /// What this pins is that the stream keeps yielding, and still reclaims its
    /// producer, when the host has already released its Layer reference. It
    /// does NOT reproduce a producer that frees state `drop(state)` owns and
    /// leaves the stream pointing into it: `ParkedWatchStream` holds only a
    /// `bool` and an `Arc<AtomicBool>`, so it has nothing to dangle. That class
    /// is barely representable here at all, since `ChangeStream` is `'static`
    /// and a `Layer` impl cannot hand back a stream borrowing its own state.
    /// The C producer can express it, and `ovc_file_test_watch_outlives_layer`
    /// pins it there by counting layer destruction.
    ///
    /// Reversing the last two statements of this test is the mutant.
    #[test]
    fn a_stream_outlives_the_layer_that_produced_it() {
        let dropped = Arc::new(AtomicBool::new(false));
        let layer: Arc<dyn Layer> = Arc::new(ParkedWatchLayer {
            dropped: dropped.clone(),
        });
        let state = leak_layer(layer);
        let request =
            crate::consume_v2::build_watch_directory(Request::new(WatchDirectoryRequest {
                prefix: Url::parse("test://root/").unwrap(),
                options: WatchDirectoryOptions::default(),
            }));
        let (sender, receiver) = std::sync::mpsc::channel::<Result<ffi::BackendChangeStream>>();

        unsafe {
            watch_directory_thunk(
                state,
                &request,
                std::ptr::null(),
                capture_watch_stream,
                Box::into_raw(Box::new(sender)).cast(),
            )
        };
        std::mem::forget(request);
        let ffi_stream = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap();
        let mut stream = crate::consume_v2::change_stream_from_ffi(ffi_stream);

        // The host relinquishes its Layer reference while the derived handle is
        // still live. Per the contract on `LayerHandle`, this may free layer
        // state but must not invalidate the stream.
        unsafe { layer_drop_thunk(state) };

        // ... and the stream still yields, and still tears down cleanly.
        assert!(
            matches!(stream.next(), Some(Ok(ChangeEvent::Object { .. }))),
            "the stream stopped yielding once its Layer reference was dropped"
        );
        drop(stream);
        assert!(
            dropped.load(Ordering::SeqCst),
            "the producer was never reclaimed"
        );
    }

    #[test]
    fn binding_exports_remain_pending_until_producer_drop_finishes() {
        // The lifecycle account is image-wide. An isolated child keeps other
        // tests' exports from changing the counts asserted here.
        const CHILD: &str = "OVSTORAGE_BINDING_EXPORT_LIFETIME_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "thunks_v2::tests::binding_exports_remain_pending_until_producer_drop_finishes",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "export lifecycle child failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }

        use std::sync::{Mutex, mpsc};
        use std::time::Duration;

        const BUDGET: Duration = Duration::from_secs(5);
        struct BlockedDropLayer {
            entered: mpsc::Sender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }

        #[async_trait::async_trait]
        impl Layer for BlockedDropLayer {
            fn name(&self) -> &str {
                "blocked-export-drop"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                test_layer_descriptor(self.name())
            }
        }

        impl Drop for BlockedDropLayer {
            fn drop(&mut self) {
                self.entered.send(()).unwrap();
                self.release.lock().unwrap().recv_timeout(BUDGET).unwrap();
            }
        }

        assert_eq!(crate::binding_lifecycle::pending_exports(), 0);
        assert_eq!(crate::binding_lifecycle::exports_dropping(), 0);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let handle = export_handle(Arc::new(BlockedDropLayer {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        }));
        assert_eq!(crate::binding_lifecycle::pending_exports(), 1);
        assert_eq!(crate::binding_lifecycle::exports_dropping(), 0);
        #[cfg(not(debug_assertions))]
        assert_eq!(live_export_count(), 0);

        // A foreign image calls this drop slot without minting a host CallPin.
        // Its retained export must remain observable through producer teardown,
        // even after the debug handle map has removed the state pointer.
        let dropping = std::thread::spawn(move || drop(handle));
        entered_rx.recv_timeout(BUDGET).unwrap();
        assert!(crate::consume_v2::foreign_teardown_pending().is_settled());
        assert_eq!(live_export_count(), 0);
        assert_eq!(crate::binding_lifecycle::pending_exports(), 1);
        assert_eq!(crate::binding_lifecycle::exports_dropping(), 1);
        release_tx.send(()).unwrap();
        dropping.join().unwrap();
        assert_eq!(crate::binding_lifecycle::pending_exports(), 0);
        assert_eq!(crate::binding_lifecycle::exports_dropping(), 0);

        // A same-image import transfers the Arc back without any foreign owner.
        let original: Arc<dyn Layer> = Arc::new(TwoEntryListLayer);
        let handle = export_handle(Arc::clone(&original));
        assert_eq!(crate::binding_lifecycle::pending_exports(), 1);
        assert_eq!(crate::binding_lifecycle::exports_dropping(), 0);
        let imported = unsafe { import_handle(handle) }.unwrap();
        assert!(Arc::ptr_eq(&original, &imported));
        assert_eq!(crate::binding_lifecycle::pending_exports(), 0);
        assert_eq!(crate::binding_lifecycle::exports_dropping(), 0);
        drop(imported);
        drop(original);

        // Ordinary and factory handles use the same drop slot without having
        // registered a binding export, so neither decrements this account.
        let state = leak_layer(Arc::new(TwoEntryListLayer));
        unsafe { layer_drop_thunk(state) };
        drop(mint_factory_handle(
            std::ptr::null_mut(),
            Arc::new(TwoEntryListLayer),
        ));
        assert_eq!(crate::binding_lifecycle::pending_exports(), 0);
        assert_eq!(crate::binding_lifecycle::exports_dropping(), 0);
    }

    #[test]
    fn url_from_raw_normalizes_dot_segments_and_refuses_root_escapes() {
        for (raw, expected) in [
            ("s3://b/a//../b", "s3://b/a/b"),
            ("s3://b/a%2F..%2Fb", "s3://b/b"),
            (
                "omniverse://server/root/private//../public/x",
                "omniverse://server/root/private/public/x",
            ),
            (
                "omniverse://server/root/private%2F..%2Fpublic/x",
                "omniverse://server/root/public/x",
            ),
        ] {
            assert_eq!(url_from_raw(raw).unwrap().as_str(), expected, "{raw}");
        }
        for refused in ["s3://b/a/../../b", "s3://b/a%2F..%2F..%2Fb"] {
            let error = url_from_raw(refused).expect_err(refused);
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{refused}");
        }

        assert_eq!(
            url_from_raw("omniverse://server//path").unwrap().as_str(),
            "omniverse://server/path"
        );
        assert_eq!(url_from_raw("s3://b/a%2Fb").unwrap().as_str(), "s3://b/a/b");
    }
}
