// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end coverage for [`ovstorage::host::build_stack`] —
//! the generic `StackConfig` → `Arc<Stack>` builder CLI/MCP compose their
//! stack with. Drives the built Stack through the ergonomic [`LayerExt`] verbs.
//! Also covers `StackBuilder::build_with_cancel` aborting a router whose
//! child parks during initial root discovery.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::sync::Notify;

use ovstorage::ext::LayerExt;
use ovstorage::host::{build_stack, stamp_content_cache};
use ovstorage::layers::{RETRY_KIND, ROUTER_KIND};
use ovstorage_plugin_core::{
    AliasWrapperFactory, CopyRenameFallbackWrapperFactory, HideWrapperFactory, RetryWrapperFactory,
    RouterFactoryImpl,
};
// NOTE: the `Layer` trait itself is deliberately NOT imported at file scope —
// its inherent-signature `stat`/`read`/`list_address_roots` would make the
// `LayerExt` calls in the tests above ambiguous. The parking double below
// implements it by path.
use ovstorage::{
    AddressVisibility, BackendFactory, Body, CancellationToken, Capabilities, ConfigValue,
    Connection, ConnectionAuthState, ConnectionConfig, ConnectionId, ConnectionSource, Error,
    ErrorCode, Extensions, LayerConfig, LayerConnectionRequest, LayerHandle, LayerKindDescriptor,
    LayerSpec, LayerTable, LayerType, LoadedLayerFactory, ReadOptions, Request, Result,
    RootInfoSnapshot, RootInfoUpdateStream, Stack, StackConfig, StatOptions, Url, UserMetadata,
    WriteOptions,
};

fn core_plugin_factories() -> Vec<LoadedLayerFactory> {
    vec![
        LoadedLayerFactory::Router(Arc::new(RouterFactoryImpl)),
        LoadedLayerFactory::Wrapper(Arc::new(AliasWrapperFactory::default())),
        LoadedLayerFactory::Wrapper(Arc::new(HideWrapperFactory)),
        LoadedLayerFactory::Wrapper(Arc::new(CopyRenameFallbackWrapperFactory)),
    ]
}

/// (a) A four-layer declared stack — `alias → copy_rename_fallback →
/// router[file] → file` — plus one `file` connection builds a Stack that
/// round-trips a write through `read_bytes`.
#[tokio::test]
async fn declared_stack_round_trips_write_then_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(tmp.path()).unwrap();

    let mut layers = HashMap::new();
    layers.insert(
        "alias".to_string(),
        LayerTable {
            inner: Some("copy_rename_fallback".into()),
            ..Default::default()
        },
    );
    layers.insert(
        "copy_rename_fallback".to_string(),
        LayerTable {
            inner: Some("router".into()),
            ..Default::default()
        },
    );
    layers.insert(
        "router".to_string(),
        LayerTable {
            children: vec!["files".into()],
            ..Default::default()
        },
    );
    layers.insert(
        "files".to_string(),
        LayerTable {
            kind: Some("file".into()),
            ..Default::default()
        },
    );

    let config = StackConfig {
        product_name: None,
        product_version: None,
        root: Some("alias".into()),
        layers,
        connections: vec![ConnectionConfig {
            backend_kind: "file".into(),
            target: Some("files".into()),
            display_name: Some("workspace".into()),
            config: HashMap::from([("root".into(), toml::Value::String(root.to_string()))]),
            credentials: HashMap::new(),
        }],
        ..Default::default()
    };

    let stack = build_stack(&config, core_plugin_factories()).await.unwrap();

    let addr = root.join("hello.txt").unwrap();
    stack
        .write(
            addr.clone(),
            Body::Bytes(b"round-trip".to_vec()),
            WriteOptions::default(),
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        ovstorage::Layer::owning_target_for(stack.as_ref(), &addr, &Extensions::new(), None).await,
        Some("files".into()),
        "router resolution returns the backend instance name, not its `file` kind"
    );
    assert_eq!(
        ovstorage::Layer::owning_target_for(
            stack.as_ref(),
            &Url::parse("https://example.com/unrouted").unwrap(),
            &Extensions::new(),
            None,
        )
        .await,
        None
    );

    let (bytes, _info) = stack
        .read_bytes(addr, ReadOptions::default(), None)
        .await
        .unwrap();
    assert_eq!(bytes, b"round-trip");
}

/// (a2) Operator-authored alias and hide rules take effect end-to-end.
#[tokio::test]
async fn operator_alias_and_hide_toml_take_effect() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(tmp.path()).unwrap();
    // A physical object the virtual prefix resolves onto.
    std::fs::write(tmp.path().join("hello.txt"), b"aliased").unwrap();

    // The operator config: an `alias` wrapper over the `file` backend, with the
    // rules authored as ordinary nested TOML (no factory injection).
    let toml = format!(
        r#"
[ovstorage]
root = "hide"

[ovstorage.layers.hide]
kind = "hide"
inner = "alias"

[[ovstorage.layers.hide.rules]]
address = "{root}"

[ovstorage.layers.alias]
kind = "alias"
inner = "file"

[[ovstorage.layers.alias.aliases]]
from = "ov:///pub/"
to = "{root}"

[ovstorage.layers.file]
kind = "file"

[[ovstorage.connections]]
backend_kind = "file"

[ovstorage.connections.config]
root = "{root}"
"#
    );

    let config = StackConfig::from_toml_str(&toml).unwrap();
    let stack = build_stack(&config, core_plugin_factories()).await.unwrap();

    // (1) The virtual prefix resolves onto the physical target: statting through
    // `ov:///pub/…` reaches the file written under the real root, and the result
    // is projected back into the caller's virtual address space.
    let virt = Url::parse("ov:///pub/hello.txt").unwrap();
    let info = stack
        .stat(virt.clone(), StatOptions::default(), None)
        .await
        .expect("operator alias rule did not resolve virtual → physical");
    assert_eq!(info.address.as_str(), "ov:///pub/hello.txt");
    assert_eq!(info.size, Some(b"aliased".len() as u64));

    // (2) The physical root remains advertised but is marked hidden.
    let roots = stack.list_address_roots(None).await.unwrap();
    let root_strs: Vec<&str> = roots.iter().map(|r| r.root.as_str()).collect();
    assert!(
        root_strs.contains(&"ov:///pub/"),
        "alias root should be advertised: {root_strs:?}"
    );
    let physical = roots
        .iter()
        .find(|r| r.root.as_str().starts_with("file:"))
        .expect("physical root remains addressable");
    assert_eq!(physical.visibility, AddressVisibility::Hidden);

    // (3) Hiding is presentation only: the hidden root is still fully
    // reachable, so a data op named directly at a physical address beneath it
    // succeeds and is answered in that same address space.
    let hidden = Url::parse(physical.root.as_str())
        .unwrap()
        .join("hello.txt")
        .unwrap();
    let info = stack
        .stat(hidden.clone(), StatOptions::default(), None)
        .await
        .expect("hide rule must not change dispatch beneath the hidden root");
    assert_eq!(info.address.as_str(), hidden.as_str());
    let (bytes, _info) = stack
        .read_bytes(hidden, ReadOptions::default(), None)
        .await
        .expect("hide rule must not change dispatch beneath the hidden root");
    assert_eq!(bytes, b"aliased");
}

/// (b) An empty config (no layers) builds an `EmptyLayer`-rooted Stack whose
/// operations return `Unsupported`.
#[tokio::test]
async fn empty_stack_is_unsupported() {
    let config = StackConfig::default();
    let stack = build_stack(&config, Vec::new()).await.unwrap();

    let addr = Url::parse("file:///nowhere/obj").unwrap();
    let err = stack
        .stat(addr, StatOptions::default(), None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);
}

/// (c) A config that declares `[[ovstorage.connections]]` but no
/// `[ovstorage.layers]` is a mistake, not the empty stack: those connections
/// have no backend layer to attach to. `build_stack` errors rather than
/// silently dropping them.
#[tokio::test]
async fn connections_without_layers_is_an_error() {
    let config = StackConfig {
        product_name: None,
        product_version: None,
        root: None,
        layers: HashMap::new(),
        connections: vec![ConnectionConfig {
            backend_kind: "file".into(),
            target: None,
            display_name: None,
            config: HashMap::from([("root".into(), toml::Value::String("/data".into()))]),
            credentials: HashMap::new(),
        }],
        ..Default::default()
    };

    // `Arc<Stack>` is not `Debug`, so `unwrap_err` can't be used directly.
    let err = match build_stack(&config, Vec::new()).await {
        Ok(_) => panic!("expected build_stack to reject connections without layers"),
        Err(err) => err,
    };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(
        err.message().contains("no [ovstorage.layers]"),
        "unexpected message: {}",
        err.message()
    );
}

const PARKING_KIND: &str = "parking";

/// A backend Layer whose `list_address_roots` parks at a gate until released
/// or cancelled — the seam the core plugin Router's initial root-discovery
/// fan-out awaits during `StackBuilder::build_with_cancel`.
///
/// `entered` is the RV1 rendezvous (signaled at the gate, so the test knows
/// the build is provably parked, no sleeps or timing assumptions — the style
/// of `cross_binary_cancel_mid_flight_via_gate` in `handoff_cross_binary.rs`);
/// the query then races gate release against the token with `tokio::select!`,
/// mirroring the first-party cancel race (see `body_stream_from_read_stream`
/// in `src/wrappers/copy_rename_fallback.rs`), so the cancel arm's code is exactly
/// `ErrorCode::Cancelled`.
struct ParkingBackend {
    gate: Notify,
    entered: Notify,
}

impl ParkingBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            gate: Notify::new(),
            entered: Notify::new(),
        })
    }
}

fn parking_descriptor() -> LayerKindDescriptor {
    LayerKindDescriptor {
        display_name: PARKING_KIND.to_string(),
        kind: PARKING_KIND.to_string(),
        layer_type: LayerType::Backend,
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

#[async_trait]
impl ovstorage::Layer for ParkingBackend {
    fn name(&self) -> &str {
        "parked"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        parking_descriptor()
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        self.entered.notify_one();
        match cancel {
            Some(token) => tokio::select! {
                _ = token.cancelled() => {
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        "root discovery cancelled while parked",
                    ));
                }
                _ = self.gate.notified() => {}
            },
            None => self.gate.notified().await,
        }
        Ok((
            RootInfoSnapshot {
                roots: Vec::new(),
                updates: false,
            },
            None,
        ))
    }
}

/// Hands out the one shared [`ParkingBackend`] so the test keeps a typed
/// handle to its gate (the `SharedBackendFactory` idiom from
/// `tests/wrappers/common.rs`).
struct SharedParkingBackendFactory {
    backend: LayerHandle,
}

#[async_trait]
impl BackendFactory for SharedParkingBackendFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        parking_descriptor()
    }

    async fn create_backend(
        &self,
        _name: &str,
        _config: &LayerConfig,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        Ok(self.backend.clone())
    }
}

/// (d) `StackBuilder::build_with_cancel`: a Stack whose router child parks
/// during the Router's initial `list_address_roots` fan-out keeps the build
/// future pending WITHOUT blocking an executor thread (an unrelated spawned
/// task completes on this current-thread runtime while the build is parked),
/// and firing the token resolves the build with `ErrorCode::Cancelled`.
#[tokio::test(flavor = "current_thread")]
async fn build_with_cancel_cancels_parked_router_root_discovery() {
    let backend = ParkingBackend::new();
    let cancel = CancellationToken::new();
    let builder = Stack::builder("router")
        .router_factory(Arc::new(RouterFactoryImpl))
        .backend_factory(Arc::new(SharedParkingBackendFactory {
            backend: backend.clone(),
        }))
        .layer(LayerSpec::router(
            "router",
            ROUTER_KIND,
            vec!["parked".into()],
        ))
        .layer(LayerSpec::backend("parked", PARKING_KIND));
    let build = tokio::spawn({
        let cancel = cancel.clone();
        async move { builder.build_with_cancel(Some(cancel)).await }
    });

    // RV1: the Router's initial root-discovery fan-out has reached the
    // child's gate — the build is provably parked there.
    backend.entered.notified().await;

    // Concurrent progress while parked: with a single executor thread, the
    // unrelated task can only complete if the parked build future yielded
    // rather than blocking the thread.
    let unrelated = tokio::spawn(async { "unrelated progress" });
    assert_eq!(
        unrelated.await.expect("unrelated task panicked"),
        "unrelated progress",
        "an unrelated task must complete while the build is parked"
    );
    assert!(
        !build.is_finished(),
        "the build must still be parked at the child's gate (nothing released it)"
    );

    // RV2: fire the token — the parked discovery resolves and the build
    // surfaces the cancellation. (`Stack` is not `Debug`, so `expect_err`
    // can't be used directly.)
    cancel.cancel();
    let err = match build.await.expect("build task panicked") {
        Ok(_) => panic!("expected build_with_cancel to surface cancellation"),
        Err(err) => err,
    };
    assert_eq!(err.code(), ErrorCode::Cancelled, "got {err}");
}

/// An empty backend table is not a static connection, and both management
/// paths inherit the same immutable product declaration.
#[tokio::test]
async fn product_identity_reaches_declared_runtime_and_probe_http_connections() {
    use ovstorage::{Layer, LayerConnectionRequest, Request};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let config = StackConfig::from_toml_str(&format!(
        r#"
[ovstorage]
root = "http"
product_name = "Kit"
product_version = "107.1"
[ovstorage.layers.http]
[[ovstorage.connections]]
backend_kind = "http"
[ovstorage.connections.config]
root_url = "{}/declared/"
"#,
        server.uri()
    ))
    .unwrap();
    let stack = build_stack(
        &config,
        vec![LoadedLayerFactory::Backend(Arc::new(
            ovstorage_plugin_http::HttpBackendLayerFactory::default(),
        ))],
    )
    .await
    .unwrap();
    let connections = Layer::list_connections(stack.as_ref(), &Extensions::default(), None)
        .await
        .unwrap();
    assert_eq!(connections.0.connections.len(), 1);
    for path in ["runtime", "probe"] {
        let connection = ovstorage::ConnectionRequest {
            backend_kind: "http".into(),
            config: [
                (
                    "root_url".into(),
                    ovstorage::ConfigValue::String(format!("{}/{path}/", server.uri())),
                ),
                (
                    "default_headers".into(),
                    ovstorage::ConfigValue::String("User-Agent=legacy".into()),
                ),
                (
                    "ovstorage_product_name".into(),
                    ovstorage::ConfigValue::String("CallerOverride".into()),
                ),
            ]
            .into(),
            credentials: ovstorage::SecretBundle {
                fields: [(
                    "bearer_token".into(),
                    ovstorage::SecretValue::Bytes(ovstorage::SecretBytes(
                        b"synthetic-token".to_vec(),
                    )),
                )]
                .into(),
            },
            persist: false,
            display_name: None,
        };
        let request = Request::new(LayerConnectionRequest {
            target: "http".into(),
            connection,
        });
        if path == "runtime" {
            Layer::add_connection(stack.as_ref(), request, None)
                .await
                .unwrap();
        } else {
            Layer::probe(stack.as_ref(), request, None).await.unwrap();
        }
    }
    for path in ["declared", "runtime"] {
        LayerExt::stat(
            stack.as_ref(),
            Url::parse(&format!("{}/{path}/object", server.uri())).unwrap(),
            StatOptions::default(),
            None,
        )
        .await
        .unwrap();
    }
    let requests = server.received_requests().await.unwrap();
    assert!(requests.len() >= 4);
    for request in requests {
        // Runtime and probe connections pin `User-Agent=legacy`; the stack's
        // token leads it rather than replacing it.
        let expected = if request.url.path().starts_with("/declared/") {
            "Kit/107.1"
        } else {
            "Kit/107.1 legacy"
        };
        assert_eq!(request.headers.get("user-agent").unwrap(), expected);
    }
}

fn cache_table() -> ovstorage::ContentCacheTable {
    ovstorage::ContentCacheTable {
        url: "http://cache.example:8080".into(),
        tls_verify: true,
    }
}

/// `copy_rename_fallback → retry → file`: a cache reader over a retry layer
/// whose kind resolves from its name and whose config is `retry_config`.
fn reader_over_retry_config(
    retry_config: HashMap<String, toml::Value>,
    content_cache: Option<ovstorage::ContentCacheTable>,
) -> StackConfig {
    let mut layers = HashMap::new();
    layers.insert(
        "reader".to_string(),
        LayerTable {
            kind: Some(READER_KIND.into()),
            inner: Some("retry".into()),
            ..Default::default()
        },
    );
    layers.insert(
        "retry".to_string(),
        LayerTable {
            inner: Some("files".into()),
            config: retry_config,
            ..Default::default()
        },
    );
    layers.insert(
        "files".to_string(),
        LayerTable {
            kind: Some("file".into()),
            ..Default::default()
        },
    );
    StackConfig {
        product_name: None,
        product_version: None,
        root: Some("reader".into()),
        content_cache,
        layers,
        connections: Vec::new(),
    }
}

/// A layer kind the host stamps `[ovstorage.content_cache]` onto.
const READER_KIND: &str = ovstorage_plugin_core::COPY_RENAME_FALLBACK_KIND;

fn cache_factories() -> Vec<LoadedLayerFactory> {
    vec![
        LoadedLayerFactory::Wrapper(Arc::new(RetryWrapperFactory)),
        LoadedLayerFactory::Wrapper(Arc::new(CopyRenameFallbackWrapperFactory)),
    ]
}

fn layer_spec<'a>(stack: &'a Stack, kind: &str) -> &'a LayerSpec {
    stack
        .spec()
        .layers
        .iter()
        .find(|layer| layer.kind == kind)
        .unwrap_or_else(|| panic!("the built spec carries the {kind} layer"))
}

/// (e) `[ovstorage.content_cache]` leaves the `retry` layer's config as the
/// operator wrote it through the generic builder: bounds left unset stay
/// unset, so the wrapper keeps its own defaults, and hand-set bounds are not
/// changed, while the cache reader in the same graph is stamped.
#[tokio::test]
async fn content_cache_table_leaves_retry_layers_untouched_through_build_stack() {
    let hand_set = HashMap::from([
        ("max_attempts".to_string(), toml::Value::Integer(3)),
        ("max_delay_ms".to_string(), toml::Value::Integer(60_000)),
    ]);
    for (retry_config, expected) in [
        (HashMap::new(), HashMap::new()),
        (
            hand_set,
            HashMap::from([
                ("max_attempts".to_string(), ConfigValue::Int(3)),
                ("max_delay_ms".to_string(), ConfigValue::Int(60_000)),
            ]),
        ),
    ] {
        let cached = reader_over_retry_config(retry_config, Some(cache_table()));
        let stack = build_stack(&cached, cache_factories()).await.unwrap();
        assert!(
            layer_spec(&stack, READER_KIND)
                .config
                .contains_key(ovstorage::content_cache::URL_KEY),
            "the premise: the table reached the cache reader"
        );
        assert_eq!(layer_spec(&stack, RETRY_KIND).config, expected);
    }
}

/// (f) `build_stack` stamps for itself. A raw config and one a host already
/// stamped build the same cache reader, and stamping a stamped config changes
/// nothing — so a host that stamps during its own graph normalization and a
/// host that leaves it to the build cannot diverge.
#[tokio::test]
async fn build_stack_stamps_a_raw_config_and_is_idempotent() {
    let raw = reader_over_retry_config(HashMap::new(), Some(cache_table()));
    let stamped = stamp_content_cache(raw.clone()).unwrap();
    assert_ne!(raw, stamped, "the raw config is not yet stamped");
    assert_eq!(
        stamp_content_cache(stamped.clone()).unwrap(),
        stamped,
        "stamping a stamped config is a no-op"
    );

    let from_raw = build_stack(&raw, cache_factories()).await.unwrap();
    let from_stamped = build_stack(&stamped, cache_factories()).await.unwrap();

    let reader = layer_spec(&from_raw, READER_KIND);
    assert_eq!(
        reader.config.get(ovstorage::content_cache::URL_KEY),
        Some(&ConfigValue::String("http://cache.example:8080".into())),
        "a raw config is stamped by the build itself"
    );
    assert_eq!(reader, layer_spec(&from_stamped, READER_KIND));
    assert_eq!(
        layer_spec(&from_raw, RETRY_KIND),
        layer_spec(&from_stamped, RETRY_KIND)
    );
    assert_eq!(from_raw.spec().root, from_stamped.spec().root);
}

const CACHE_RECORDER_KIND: &str = "cache_recorder";

/// The connection config each request reached the backend with.
type SeenConnections = Arc<Mutex<Vec<HashMap<String, ConfigValue>>>>;

/// A backend whose descriptor declares the host-owned content-cache fields, so
/// the Stack gives its connections the cache defaults, and which records the
/// config of every connection it is handed.
struct CacheRecorder {
    name: String,
    seen: SeenConnections,
}

fn cache_recorder_descriptor() -> LayerKindDescriptor {
    LayerKindDescriptor {
        display_name: CACHE_RECORDER_KIND.to_string(),
        kind: CACHE_RECORDER_KIND.to_string(),
        layer_type: LayerType::Backend,
        description: None,
        config_schema: ovstorage::content_cache::config_fields(),
        credential_schema: Vec::new(),
        credential_methods: Vec::new(),
        icon: None,
        accepts_connections: true,
        auth_capable: false,
        supports_user_metadata: false,
    }
}

#[async_trait]
impl ovstorage::Layer for CacheRecorder {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        cache_recorder_descriptor()
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let connection = request.input.connection;
        self.seen.lock().unwrap().push(connection.config);
        Ok(Connection {
            id: ConnectionId(CACHE_RECORDER_KIND.to_string()),
            backend_kind: connection.backend_kind,
            display_name: CACHE_RECORDER_KIND.to_string(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        })
    }
}

struct CacheRecorderFactory {
    seen: SeenConnections,
}

#[async_trait]
impl BackendFactory for CacheRecorderFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        cache_recorder_descriptor()
    }

    async fn create_backend(
        &self,
        name: &str,
        _config: &LayerConfig,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        Ok(Arc::new(CacheRecorder {
            name: name.to_string(),
            seen: self.seen.clone(),
        }))
    }
}

/// (g) Readers and backend connections get one cache route. `build_stack`
/// derives the connection defaults from the same validated
/// `[ovstorage.content_cache]` table it stamps the readers from, and takes no
/// second set from the host, so the declared connection and a runtime one
/// carry exactly the values the reader was stamped with — whether the host
/// stamped the config first or left that to the build.
#[tokio::test]
async fn readers_and_connections_get_one_content_cache_route() {
    use ovstorage::content_cache::{TLS_VERIFY_KEY, URL_KEY};

    let layers = HashMap::from([
        (
            "reader".to_string(),
            LayerTable {
                kind: Some(READER_KIND.into()),
                inner: Some("recorder".into()),
                ..Default::default()
            },
        ),
        (
            "recorder".to_string(),
            LayerTable {
                kind: Some(CACHE_RECORDER_KIND.into()),
                ..Default::default()
            },
        ),
    ]);
    let raw = StackConfig {
        root: Some("reader".into()),
        content_cache: Some(cache_table()),
        layers,
        connections: vec![ConnectionConfig {
            backend_kind: CACHE_RECORDER_KIND.into(),
            target: Some("recorder".into()),
            display_name: None,
            config: HashMap::new(),
            credentials: HashMap::new(),
        }],
        ..Default::default()
    };
    let stamped = stamp_content_cache(raw.clone()).unwrap();
    let route = [
        (
            URL_KEY,
            ConfigValue::String("http://cache.example:8080".into()),
        ),
        (TLS_VERIFY_KEY, ConfigValue::Bool(true)),
    ];

    for config in [raw, stamped] {
        let seen = SeenConnections::default();
        let factories = vec![
            LoadedLayerFactory::Wrapper(Arc::new(CopyRenameFallbackWrapperFactory)),
            LoadedLayerFactory::Backend(Arc::new(CacheRecorderFactory { seen: seen.clone() })),
        ];
        let stack = build_stack(&config, factories).await.unwrap();
        ovstorage::Layer::add_connection(
            stack.as_ref(),
            Request::new(LayerConnectionRequest {
                target: "recorder".into(),
                connection: ovstorage::ConnectionRequest {
                    backend_kind: CACHE_RECORDER_KIND.into(),
                    config: HashMap::new(),
                    credentials: ovstorage::SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .unwrap();

        let reader = layer_spec(&stack, READER_KIND);
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen.len(),
            2,
            "the declared connection, then the runtime one"
        );
        for (key, value) in &route {
            assert_eq!(reader.config.get(*key), Some(value), "reader `{key}`");
            for (index, connection) in seen.iter().enumerate() {
                assert_eq!(
                    connection.get(*key),
                    Some(value),
                    "connection #{index} `{key}`"
                );
            }
        }
    }
}
