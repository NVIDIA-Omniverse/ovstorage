// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The Rust side of the root-info conformance test
//! (`ovstorage-core/ovstorage-python/tests/test_root_info_conformance.py`).
//!
//! The test asks every surface the same root-info questions about one stack
//! configuration and requires the same answers. This process gives it two
//! things it cannot have in the Python process:
//!
//! - a loopback Storage Service deployment whose roots carry services: a
//!   `wiremock` discovery root (auth-config, OIDC, a token endpoint and a
//!   schema-version 2 services document) and a TCP-bound
//!   `CapabilitiesService`;
//! - a Rust `Stack` built by the Rust host from the test's configuration and
//!   the staged plugin libraries, answering through its asynchronous and its
//!   in-memory lookup.
//!
//! It speaks JSON lines: one request object per line on stdin, one reply
//! object per line on stdout. The first line it writes, unasked, names the
//! deployment's discovery URL.

use std::collections::HashMap;
use std::io::{BufRead as _, Write as _};
use std::sync::Arc;

use ovstorage::{
    Capabilities, ConfigValue, ConnectionId, ConnectionRequest, Extensions, Layer,
    LayerConnectionRequest, Request, RootInfo, SecretBundle, SecretBytes, SecretValue, Stack,
    StackConfig,
};
use ovstorage_services_protos::nvidia::omniverse::storage::capabilities::v1alpha as cap;
use serde_json::{Value, json};
use tonic::{Request as GrpcRequest, Response, Status};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The root the deployment publishes.
const SERVICE_ROOT: &str = "omni://conformance/data/";

/// A `CapabilitiesService` publishing [`SERVICE_ROOT`].
#[derive(Clone)]
struct Roots;

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for Roots {
    async fn list_top_level_addresses(
        &self,
        _request: GrpcRequest<cap::ListTopLevelAddressesRequest>,
    ) -> Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        Ok(Response::new(cap::ListTopLevelAddressesResponse {
            items: vec![cap::TopLevelAddressEntry {
                top_level_address: SERVICE_ROOT.into(),
            }],
        }))
    }

    async fn list_routes(
        &self,
        _request: GrpcRequest<cap::ListRoutesRequest>,
    ) -> Result<Response<cap::ListRoutesResponse>, Status> {
        Ok(Response::new(cap::ListRoutesResponse::default()))
    }

    async fn list_services(
        &self,
        _request: GrpcRequest<cap::ListServicesRequest>,
    ) -> Result<Response<cap::ListServicesResponse>, Status> {
        Ok(Response::new(cap::ListServicesResponse::default()))
    }
}

/// Serve the deployment and return its discovery URL. The servers live as
/// long as the process.
async fn spawn_deployment() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let storage = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(cap::capabilities_service_server::CapabilitiesServiceServer::new(Roots))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .ok();
    });

    let server = MockServer::start().await;
    let base = server.uri();
    for (route, body) in [
        (
            "/api/v1/auth-config",
            json!({
                "openid_configuration": format!("{base}/oidc"),
                "clients": { "default": { "client_id": "svc-client", "scope": "openid" } }
            }),
        ),
        (
            "/oidc",
            json!({ "issuer": base, "token_endpoint": format!("{base}/token") }),
        ),
        (
            "/api/v2/services",
            json!({ "schema-version": 2, "services": [
                { "name": "storage-service", "grpc": {
                    "url": format!("grpc://{storage}"),
                    "endpoints": [
                        { "service": "nvidia.omniverse.storage.capabilities.v1beta.CapabilitiesService" },
                        { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" },
                        { "service": "nvidia.omniverse.storage.filefolder.v1beta.FileFolderService" },
                        { "service": "nvidia.omniverse.storage.metadata.v1alpha.MetadataService" },
                        { "service": "nvidia.omniverse.storage.versioning.v1beta.VersioningService" } ] } },
                { "name": "live-edit-service", "grpc": {
                    "url": "grpcs://live.example:443",
                    "endpoints": [ { "service": "nvidia.omniverse.live.v1alpha.LiveService" } ] } },
                { "name": "thumbnail-service", "rest": { "url": "https://thumbs.example/api" } }
            ] }),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "m2m-bearer",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    // The mock server stops when dropped; this process serves it until exit.
    std::mem::forget(server);
    base
}

/// The capability fields the C header publishes, which are the ones every
/// surface can be asked for.
fn capabilities(caps: &Capabilities) -> Value {
    json!({
        "supports_if_match_write": caps.supports_if_match_write,
        "supports_no_overwrite_write": caps.supports_no_overwrite_write,
        "supports_native_metadata_patch": caps.supports_native_metadata_patch,
        "supports_metadata_rewrite_emulation": caps.supports_metadata_rewrite_emulation,
        "writes_are_atomic": caps.writes_are_atomic,
        "supports_copy": caps.supports_copy,
        "supports_rename": caps.supports_rename,
        "supports_server_side_copy": caps.supports_server_side_copy,
        "supports_server_side_rename": caps.supports_server_side_rename,
        "supports_atomic_rename": caps.supports_atomic_rename,
        "has_real_directories": caps.has_real_directories,
        "supports_write": caps.supports_write,
        "supports_write_stream": caps.supports_write_stream,
        "supports_write_redirect": caps.supports_write_redirect,
        "supports_delete": caps.supports_delete,
        "supports_if_match_delete": caps.supports_if_match_delete,
        "supports_list": caps.supports_list,
        "wants_list_backed_stat": caps.wants_list_backed_stat,
        "supports_recursive_list": caps.supports_recursive_list,
        "populates_subdirectory_metadata": caps.populates_subdirectory_metadata,
        "supports_create_directory": caps.supports_create_directory,
        "supports_delete_directory": caps.supports_delete_directory,
        "supports_version_listing": caps.supports_version_listing,
        "populates_effective_permissions_on_stat": caps.populates_effective_permissions_on_stat,
        "supports_access_check": caps.supports_access_check,
        "supports_watch_directory": caps.supports_watch_directory,
        "watch_created": caps.watch_directory_kinds.created,
        "watch_modified": caps.watch_directory_kinds.modified,
        "watch_deleted": caps.watch_directory_kinds.deleted,
        "watch_metadata_changed": caps.watch_directory_kinds.metadata_changed,
        "version_list_order": caps.version_list_order.as_ref().map(|order| match order {
            ovstorage::VersionListOrder::Newest => "Newest",
            ovstorage::VersionListOrder::Oldest => "Oldest",
            ovstorage::VersionListOrder::Unordered => "Unordered",
        }),
        "watch_directory_max_lag_nanos": caps
            .watch_directory_max_lag
            .map(|lag| u64::try_from(lag.as_nanos()).unwrap_or(u64::MAX)),
        "redirect_size_threshold": caps.redirect_size_threshold,
    })
}

fn connection_id(id: &Option<ConnectionId>) -> Value {
    id.as_ref().map_or(Value::Null, |id| json!(id.0))
}

/// Where a route comes from, with each variant's payload under the name the
/// C struct and the Python binding give it; a field of another variant is
/// null.
fn route_source(source: &ovstorage::RouteSource) -> Value {
    use ovstorage::{AliasSource, RouteSource};

    let mut fields = json!({
        "kind": null,
        "static_layer": null,
        "connection_id": null,
        "broker_principal": null,
        "alias_to": null,
        "alias_source_kind": null,
        "alias_source_static_layer": null,
        "alias_source_runtime_persisted": null,
        "alias_source_broker_principal": null,
    });
    match source {
        RouteSource::Static { layer } => {
            fields["kind"] = json!("Static");
            fields["static_layer"] = json!(format!("{layer:?}"));
        }
        RouteSource::ConnectionContributed { connection_id } => {
            fields["kind"] = json!("ConnectionContributed");
            fields["connection_id"] = json!(connection_id.0);
        }
        RouteSource::BrokerDelivered {
            broker_principal,
            connection_id,
        } => {
            fields["kind"] = json!("BrokerDelivered");
            fields["connection_id"] = json!(connection_id.0);
            fields["broker_principal"] = json!(broker_principal);
        }
        RouteSource::Alias { to, alias_source } => {
            fields["kind"] = json!("Alias");
            fields["alias_to"] = json!(to.as_str());
            match alias_source {
                AliasSource::Static { layer } => {
                    fields["alias_source_kind"] = json!("Static");
                    fields["alias_source_static_layer"] = json!(format!("{layer:?}"));
                }
                AliasSource::Runtime { persisted } => {
                    fields["alias_source_kind"] = json!("Runtime");
                    fields["alias_source_runtime_persisted"] = json!(persisted);
                }
                AliasSource::BrokerDelivered { broker_principal } => {
                    fields["alias_source_kind"] = json!("BrokerDelivered");
                    fields["alias_source_broker_principal"] = json!(broker_principal);
                }
            }
        }
    }
    fields
}

fn alias_state(state: &Option<ovstorage::AliasState>) -> Value {
    use ovstorage::AliasState;

    match state {
        None => Value::Null,
        Some(AliasState::Live) => json!({ "kind": "Live", "chain_too_long_reason": null }),
        Some(AliasState::Dangling) => {
            json!({ "kind": "Dangling", "chain_too_long_reason": null })
        }
        Some(AliasState::ChainTooLong { reason }) => {
            json!({ "kind": "ChainTooLong", "chain_too_long_reason": reason })
        }
    }
}

/// One lookup's answer in the shape every surface of the test reports.
fn answer(result: ovstorage::Result<RootInfo>) -> Value {
    let info = match result {
        Ok(info) => info,
        Err(error) => return json!({ "error": format!("{:?}", error.code()) }),
    };
    let services: Vec<Value> = info
        .services
        .iter()
        .map(|entry| {
            let mut metadata: Vec<(&String, &String)> = entry.metadata.iter().collect();
            metadata.sort();
            json!({
                "kind": entry.kind,
                "endpoint": entry.endpoint,
                "transport": entry.transport,
                "tls": format!("{:?}", entry.tls),
                "source": format!("{:?}", entry.source),
                "auth_realm": entry.auth_realm,
                "auth_owning_target": entry.auth_owning_target,
                "auth_connection_id": connection_id(&entry.auth_connection_id),
                "provider": entry.provider,
                "metadata": metadata,
            })
        })
        .collect();
    let mut user_metadata: Vec<(&String, &String)> = info.user_metadata.iter().collect();
    user_metadata.sort();
    json!({
        "root": info.root.as_str(),
        "layer_kind": info.layer_kind,
        "display_name": info.display_name,
        "visible": info.visible,
        "visibility": format!("{:?}", info.visibility),
        "icon": info.icon.as_ref().map(|icon| {
            icon.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
        }),
        "user_metadata": user_metadata,
        "services_refreshed": info.services_refreshed_at_unix_nanos != 0,
        "services_refreshed_at_unix_nanos": info.services_refreshed_at_unix_nanos,
        "info_fields": {
            "list_entry": info.capabilities.list_entry_fields.bits(),
            "stat": info.capabilities.stat_fields.bits(),
        },
        "connection_id": connection_id(&info.connection_id),
        "owning_target": info.owning_target,
        "reads_in_place": info.reads_in_place,
        "case_insensitive": info.case_insensitive,
        "range_read_strategy": format!("{:?}", info.range_read_strategy),
        "source": route_source(&info.source),
        "alias_state": alias_state(&info.alias_state),
        "capabilities": capabilities(&info.capabilities),
        "services": services,
    })
}

/// Ask `stack` about `address` through the asynchronous lookup, or through
/// the in-memory one with the asynchronous lookup behind it when it declines,
/// as a caller of the in-memory lookup does. `inline` says the in-memory
/// lookup answered.
async fn lookup(stack: &Stack, address: &str, sync: bool) -> Value {
    let cx = Extensions::new();
    if sync && let Some(result) = stack.root_info_for_address_cached(address, &cx) {
        let mut reply = answer(result);
        reply["inline"] = json!(true);
        return reply;
    }
    let mut reply = answer(stack.root_info_for_address(address, &cx, None).await);
    reply["inline"] = json!(false);
    reply
}

fn string_field<'a>(request: &'a Value, key: &str) -> &'a str {
    request[key]
        .as_str()
        .unwrap_or_else(|| panic!("request field `{key}` is a string: {request}"))
}

async fn build(request: &Value) -> ovstorage::Result<Arc<Stack>> {
    ovstorage::init_auth_substrate(None)?;
    let mut factories = Vec::new();
    for plugin in request["plugins"].as_array().expect("plugins is an array") {
        let plugin = plugin.as_str().expect("a plugin path is a string");
        // SAFETY: the test names plugin libraries this workspace built.
        factories.extend(unsafe { ovstorage::load_layer_plugin(plugin, true) }?);
    }
    let config = StackConfig::from_toml_str(string_field(request, "toml"))?;
    ovstorage::host::build_stack(&config, factories).await
}

async fn add_connection(stack: &Stack, request: &Value) -> ovstorage::Result<Value> {
    let mut config = HashMap::new();
    for (key, value) in request["config"].as_object().expect("config is an object") {
        let value = match value {
            Value::Bool(flag) => ConfigValue::Bool(*flag),
            Value::String(text) => ConfigValue::String(text.clone()),
            other => panic!("unsupported config value {other}"),
        };
        config.insert(key.clone(), value);
    }
    let mut credentials = SecretBundle::default();
    for (key, value) in request["credentials"]
        .as_object()
        .expect("credentials is an object")
    {
        let secret = value.as_str().expect("a credential is a string");
        credentials.fields.insert(
            key.clone(),
            SecretValue::Bytes(SecretBytes(secret.as_bytes().to_vec())),
        );
    }
    let connection = stack
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: string_field(request, "target").into(),
                connection: ConnectionRequest {
                    backend_kind: string_field(request, "backend_kind").into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: Some(string_field(request, "display_name").into()),
                },
            }),
            None,
        )
        .await?;
    Ok(json!({ "id": connection.id.0 }))
}

async fn connections(stack: &Stack) -> ovstorage::Result<Value> {
    let (snapshot, _updates) = stack.list_connections(&Extensions::new(), None).await?;
    let rows: Vec<Value> = snapshot
        .connections
        .iter()
        .map(|connection| {
            json!({
                "id": connection.id.0,
                "owning_target": connection.owning_target,
                "display_name": connection.display_name,
            })
        })
        .collect();
    Ok(json!({ "connections": rows }))
}

async fn serve(stack: &mut Option<Arc<Stack>>, request: &Value) -> ovstorage::Result<Value> {
    let op = string_field(request, "op");
    if op == "build" {
        *stack = Some(build(request).await?);
        return Ok(json!({}));
    }
    let stack = stack.as_ref().expect("`build` comes first");
    match op {
        "add_connection" => add_connection(stack, request).await,
        "connections" => connections(stack).await,
        "lookup" => {
            let sync = string_field(request, "variant") == "sync";
            let addresses: Vec<String> = request["addresses"]
                .as_array()
                .expect("addresses is an array")
                .iter()
                .map(|address| address.as_str().expect("an address is a string").to_owned())
                .collect();
            // The caller is its own OS thread, so the in-memory lookup runs
            // off the runtime as an application thread would run it.
            let handle = tokio::runtime::Handle::current();
            let stack = Arc::clone(stack);
            let answers: Vec<Value> = tokio::task::spawn_blocking(move || {
                addresses
                    .iter()
                    .map(|address| handle.block_on(lookup(&stack, address, sync)))
                    .collect()
            })
            .await
            .expect("the lookup thread is joined");
            Ok(json!({ "answers": answers }))
        }
        other => panic!("unknown op `{other}`"),
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let discovery = spawn_deployment().await;
    let mut out = std::io::stdout();
    writeln!(out, "{}", json!({ "discovery": discovery })).unwrap();
    out.flush().unwrap();

    let mut stack = None;
    let (lines, mut requests) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    while let Some(line) = requests.recv().await {
        let request: Value = serde_json::from_str(&line).expect("a request is a JSON object");
        let reply = match serve(&mut stack, &request).await {
            Ok(reply) => reply,
            Err(error) => json!({
                "failed": format!("{:?}", error.code()),
                "message": error.message(),
            }),
        };
        writeln!(out, "{reply}").unwrap();
        out.flush().unwrap();
    }
}
