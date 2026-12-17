// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Stack-native ABI-v2 connection lifecycle coverage.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;

use async_trait::async_trait;
use futures::{FutureExt as _, StreamExt as _};
use ovstorage::ext::LayerExt;
use ovstorage::{
    BackendFactory, Body, CancellationToken, Capabilities, ConfigValue, Connection,
    ConnectionAuthState, ConnectionChange, ConnectionConfig, ConnectionId, ConnectionKey,
    ConnectionRequest, ConnectionSource, ErrorCode, Layer, LayerConfig, LayerConnectionRequest,
    LayerHandle, LayerKindDescriptor, LayerSpec, LayerType, LoadedLayerFactory, ReadOptions,
    ReplaceConnectionRequest, Request, Result, SecretBundle, Stack, StackConfig, StatOptions,
    UpdateConnectionCredentialsRequest, Url, UserMetadata, WriteOptions,
};
use ovstorage_plugin_test::TestLayerFactory;

mod support;

async fn empty_file_stack() -> Arc<Stack> {
    ovstorage::host::build_stack(
        &StackConfig {
            product_name: None,
            product_version: None,
            root: Some("file".into()),
            layers: support::linear_stack_config("file", &[]).layers,
            connections: Vec::new(),
            ..Default::default()
        },
        Vec::new(),
    )
    .await
    .expect("build file Stack")
}

fn file_connection_request(root: &Url) -> ConnectionRequest {
    ConnectionRequest {
        backend_kind: "file".into(),
        config: HashMap::from([("root".into(), ConfigValue::String(root.to_string()))]),
        credentials: SecretBundle::default(),
        persist: false,
        display_name: Some("workspace".into()),
    }
}

async fn add_file_connection(stack: &Stack, root: &Url) -> ovstorage::Connection {
    stack
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "file".into(),
                connection: file_connection_request(root),
            }),
            None,
        )
        .await
        .expect("add native file connection")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_add_connection_resolves_native_file_backend_without_cdylib() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(tmp.path()).unwrap();
    let file = root.join("obj.txt").unwrap();
    let stack = empty_file_stack().await;

    let connection = add_file_connection(&stack, &root).await;
    assert_eq!(connection.backend_kind, "file");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Anonymous
    ));
    assert!(
        connection
            .current_addresses
            .iter()
            .any(|address| address == &root)
    );

    let (connections, _) = Layer::list_connections(&*stack, &ovstorage::Extensions::new(), None)
        .await
        .expect("list connections");
    assert!(
        connections
            .connections
            .iter()
            .any(|item| item.id == connection.id)
    );
    let (roots, _) = Layer::list_address_roots(&*stack, &ovstorage::Extensions::new(), None)
        .await
        .expect("list roots");
    assert!(roots.roots.iter().any(|item| item.root == root));
    assert!(
        stack
            .root_info_for(&file, &ovstorage::Extensions::new(), None)
            .await
            .expect("root info")
            .capabilities
            .supports_write
    );

    LayerExt::write(
        &*stack,
        file.clone(),
        Body::Bytes(b"stack-file".to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
    .expect("write through Stack");
    let (bytes, info) = stack
        .read_bytes(file.clone(), ReadOptions::default(), None)
        .await
        .expect("read through Stack");
    assert_eq!(bytes, b"stack-file");
    assert_eq!(info.address, file);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_config_loader_resolves_native_file_backend() {
    let data = tempfile::tempdir().unwrap();
    let cfg_dir = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(data.path()).unwrap();
    let file = root.join("cfg.txt").unwrap();
    let config_path = cfg_dir.path().join("ovstorage.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"[ovstorage]
root = "file"

[ovstorage.layers.file]

[[ovstorage.connections]]
backend_kind = "file"
config = {{ root = "{root}" }}
"#,
        ),
    )
    .unwrap();

    let config = StackConfig::from_toml_path(&config_path).expect("parse Stack config");
    let stack = ovstorage::host::build_stack(&config, Vec::new())
        .await
        .expect("build configured Stack");
    let (connections, _) = Layer::list_connections(&*stack, &ovstorage::Extensions::new(), None)
        .await
        .expect("list connections");
    assert_eq!(connections.connections.len(), 1);

    LayerExt::write(
        &*stack,
        file.clone(),
        Body::Bytes(b"from-config".to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
    .expect("write via configured connection");
    let (bytes, _) = stack
        .read_bytes(file, ReadOptions::default(), None)
        .await
        .unwrap();
    assert_eq!(bytes, b"from-config");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_update_credentials_reports_file_backend_limitations() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(tmp.path()).unwrap();
    let stack = empty_file_stack().await;
    let connection = add_file_connection(&stack, &root).await;

    let error = stack
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "file".into(),
                    id: connection.id.clone(),
                },
                credentials: SecretBundle::default(),
            }),
            None,
        )
        .await
        .expect_err("the file backend does not support credential updates");
    assert_eq!(error.code(), ErrorCode::Unsupported);
}

#[tokio::test]
async fn stack_replace_connection_reports_file_backend_unsupported() {
    let incumbent_dir = tempfile::tempdir().unwrap();
    let successor_dir = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(incumbent_dir.path()).unwrap();
    let successor_root = Url::from_directory_path(successor_dir.path()).unwrap();
    let stack = empty_file_stack().await;
    let incumbent = add_file_connection(&stack, &root).await;

    let error = stack
        .replace_connection(
            Request::new(ReplaceConnectionRequest {
                key: ConnectionKey {
                    target: "file".into(),
                    id: incumbent.id.clone(),
                },
                connection: file_connection_request(&successor_root),
            }),
            None,
        )
        .await
        .expect_err("file backend rejects replacement");
    assert_eq!(error.code(), ErrorCode::Unsupported);
    let (snapshot, _) = Layer::list_connections(&*stack, &ovstorage::Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(snapshot.connections, vec![incumbent]);
}

async fn empty_test_stack() -> Arc<Stack> {
    Arc::new(
        Stack::builder("test")
            .backend_factory(Arc::new(TestLayerFactory::default()))
            .layer(LayerSpec::backend("test", "test"))
            .build()
            .await
            .expect("build test Stack"),
    )
}

async fn add_test_connection(stack: &Stack, root: &str) -> ovstorage::Connection {
    stack
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "test".into(),
                connection: ConnectionRequest {
                    backend_kind: "test".into(),
                    config: HashMap::from([("test_root".into(), ConfigValue::String(root.into()))]),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("add test connection")
}

#[tokio::test]
async fn stack_replace_connection_swaps_test_backend_without_a_gap() {
    let stack = empty_test_stack().await;
    let incumbent = add_test_connection(&stack, "test://replace-a/").await;
    let (before, updates) = Layer::list_connections(&*stack, &ovstorage::Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(before.connections, vec![incumbent.clone()]);
    let mut updates = updates.expect("test backend publishes connection updates");

    let successor = stack
        .replace_connection(
            Request::new(ReplaceConnectionRequest {
                key: ConnectionKey {
                    target: "test".into(),
                    id: incumbent.id.clone(),
                },
                connection: ConnectionRequest {
                    backend_kind: "test".into(),
                    config: HashMap::from([(
                        "test_root".into(),
                        ConfigValue::String("test://replace-b/".into()),
                    )]),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("replace through Stack");
    assert_ne!(successor.id, incumbent.id);
    assert_eq!(
        successor.current_addresses,
        vec![Url::parse("test://replace-b/").unwrap()]
    );
    let (after, _) = Layer::list_connections(&*stack, &ovstorage::Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(after.connections, vec![successor.clone()]);

    let added = updates.next().now_or_never().flatten();
    assert!(
        matches!(&added, Some(Ok(ConnectionChange::Added(row))) if row == &successor),
        "successor is announced first: {added:?}"
    );
    let removed = updates.next().now_or_never().flatten();
    assert!(
        matches!(&removed, Some(Ok(ConnectionChange::Removed { id })) if id == &incumbent.id),
        "incumbent is retired second: {removed:?}"
    );

    let object = Url::parse("test://replace-b/object").unwrap();
    LayerExt::write(
        &*stack,
        object.clone(),
        Body::Bytes(b"successor".to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();
    let (bytes, _) = stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect("successor root serves reads");
    assert_eq!(bytes, b"successor");
    let error = stack
        .read_bytes(
            Url::parse("test://replace-a/object").unwrap(),
            ReadOptions::default(),
            None,
        )
        .await
        .expect_err("incumbent root is withdrawn");
    assert_eq!(error.code(), ErrorCode::NoRoute);
}

#[tokio::test]
async fn stack_test_connections_isolate_state_by_root() {
    let stack = empty_test_stack().await;
    add_test_connection(&stack, "test://isolation-a/").await;
    add_test_connection(&stack, "test://isolation-b/").await;
    let a_only = Url::parse("test://isolation-a/a-only.txt").unwrap();
    let b_view_of_a = Url::parse("test://isolation-b/a-only.txt").unwrap();
    let b_only = Url::parse("test://isolation-b/b-only.txt").unwrap();
    let a_view_of_b = Url::parse("test://isolation-a/b-only.txt").unwrap();

    LayerExt::write(
        &*stack,
        a_only,
        Body::Bytes(b"alpha".to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();
    let error = stack
        .read_bytes(b_view_of_a, ReadOptions::default(), None)
        .await
        .expect_err("root B must not see root A state");
    assert_eq!(error.code(), ErrorCode::NotFound);

    LayerExt::write(
        &*stack,
        b_only,
        Body::Bytes(b"beta".to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();
    let error = stack
        .read_bytes(a_view_of_b, ReadOptions::default(), None)
        .await
        .expect_err("root A must not see root B state");
    assert_eq!(error.code(), ErrorCode::NotFound);
}

#[tokio::test]
async fn stack_test_connection_remove_then_readd_preserves_factory_store() {
    let stack = empty_test_stack().await;
    let first = add_test_connection(&stack, "test://readd/").await;
    let object = Url::parse("test://readd/preserved.txt").unwrap();
    LayerExt::write(
        &*stack,
        object.clone(),
        Body::Bytes(b"survives".to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();
    stack
        .remove_connection(
            Request::new(ConnectionKey {
                target: "test".into(),
                id: first.id.clone(),
            }),
            None,
        )
        .await
        .expect("remove test connection");

    let second = add_test_connection(&stack, "test://readd/").await;
    assert_ne!(first.id, second.id);
    let (bytes, _) = stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect("re-added root must retain factory-owned bytes");
    assert_eq!(bytes, b"survives");
}

fn spawn_http_object(body: &'static [u8]) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let mut stream = stream.unwrap();
            let mut buf = [0u8; 1024];
            let len = stream.read(&mut buf).unwrap();
            let payload = if buf[..len].starts_with(b"HEAD ") {
                &b""[..]
            } else {
                body
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v2http\"\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(payload).unwrap();
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_loads_real_http_cdylib_and_round_trips() {
    let Some(path) = std::env::var_os("OVSTORAGE_HTTP_PLUGIN_SO_OVERRIDE") else {
        assert!(std::env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() != Ok("1"));
        eprintln!("skipping: OVSTORAGE_HTTP_PLUGIN_SO_OVERRIDE unset");
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let factories =
        unsafe { ovstorage::load_layer_plugin(path, true) }.expect("load ABI-v2 http cdylib");
    let port = spawn_http_object(b"hello-v2-http");
    let root = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    let object = root.join("obj.txt").unwrap();
    let config = StackConfig {
        product_name: None,
        product_version: None,
        root: Some("redirect_follower".into()),
        layers: support::linear_stack_config("http", &["redirect_follower"]).layers,
        connections: vec![ConnectionConfig {
            backend_kind: "http".into(),
            target: Some("http".into()),
            display_name: Some("cdn".into()),
            config: HashMap::from([("root_url".into(), toml::Value::String(root.to_string()))]),
            credentials: HashMap::new(),
        }],
        ..Default::default()
    };
    let stack = ovstorage::host::build_stack(&config, factories)
        .await
        .expect("build loaded HTTP Stack");

    let stat = LayerExt::stat(&*stack, object.clone(), StatOptions::default(), None)
        .await
        .expect("stat through loaded HTTP cdylib");
    assert_eq!(stat.etag.as_deref(), Some("v2http"));
    let (bytes, _) = stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect("read through loaded HTTP cdylib");
    assert_eq!(bytes, b"hello-v2-http");
}

/// `[ovstorage.content_cache]` must reach a *dlopen'd* backend, not only the
/// in-process factories the unit tests use. The host gates the connection
/// defaults on the loaded descriptor's `config_schema`, which the FFI manifest
/// clone once dropped: every cloud connection then silently went direct while
/// the follower alone used the proxy. This drives the real http cdylib through
/// `host::build_stack` and asserts both the stat and the read arrived at the
/// forward proxy in absolute form.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_routes_loaded_http_cdylib_reads_through_the_content_cache() {
    use ovstorage_plugin_test::{ProxyMode, ScriptedForwardProxy};

    let Some(path) = std::env::var_os("OVSTORAGE_HTTP_PLUGIN_SO_OVERRIDE") else {
        assert!(std::env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() != Ok("1"));
        eprintln!("skipping: OVSTORAGE_HTTP_PLUGIN_SO_OVERRIDE unset");
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let factories =
        unsafe { ovstorage::load_layer_plugin(path, true) }.expect("load ABI-v2 http cdylib");
    let port = spawn_http_object(b"hello-via-cache");
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: format!("http://127.0.0.1:{port}"),
    });
    // The https spelling: only an https origin takes the cache route, and the
    // relay serves it from the plain object server whatever its scheme.
    let root = Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
    let object = root.join("obj.txt").unwrap();
    let config = StackConfig {
        root: Some("redirect_follower".into()),
        product_name: None,
        product_version: None,
        content_cache: Some(ovstorage::ContentCacheTable {
            url: proxy.endpoint().to_string(),
            tls_verify: true,
        }),
        layers: support::linear_stack_config("http", &["redirect_follower"]).layers,
        connections: vec![ConnectionConfig {
            backend_kind: "http".into(),
            target: Some("http".into()),
            display_name: Some("cdn".into()),
            config: HashMap::from([("root_url".into(), toml::Value::String(root.to_string()))]),
            credentials: HashMap::new(),
        }],
    };
    let stack = ovstorage::host::build_stack(&config, factories)
        .await
        .expect("build loaded HTTP Stack with a content cache");

    let stat = LayerExt::stat(&*stack, object.clone(), StatOptions::default(), None)
        .await
        .expect("stat through loaded HTTP cdylib via the content cache");
    assert_eq!(stat.etag.as_deref(), Some("v2http"));
    let (bytes, _) = stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect("read through loaded HTTP cdylib via the content cache");
    assert_eq!(bytes, b"hello-via-cache");

    let requests = proxy.requests();
    assert!(
        requests.len() >= 2,
        "the stat and the read must both traverse the proxy: {requests:?}"
    );
    let target = format!("http://127.0.0.1:{port}/obj.txt");
    for request in &requests {
        let request_line = request.lines().next().unwrap_or_default();
        assert!(
            request_line.starts_with(&format!("HEAD {target} HTTP/1.1"))
                || request_line.starts_with(&format!("GET {target} HTTP/1.1")),
            "loaded plugin must send absolute-form requests to the proxy: {request_line}"
        );
    }
    assert!(
        requests.iter().any(|request| request.starts_with("HEAD ")),
        "the stat (metadata class) must be cache-routed: {requests:?}"
    );
    assert!(
        requests.iter().any(|request| request.starts_with("GET ")),
        "the read (data class) must be cache-routed: {requests:?}"
    );
}

/// A backend whose descriptor declares none of the content-cache keys — the
/// same shape as the built-in `file` backend — recording every connection
/// request it receives, so a test can see exactly what the host handed it.
const PLAIN_KIND: &str = "plain";

fn plain_descriptor() -> LayerKindDescriptor {
    LayerKindDescriptor {
        display_name: PLAIN_KIND.to_string(),
        kind: PLAIN_KIND.to_string(),
        layer_type: LayerType::Backend,
        description: None,
        config_schema: Vec::new(),
        credential_schema: Vec::new(),
        credential_methods: Vec::new(),
        icon: None,
        accepts_connections: true,
        auth_capable: false,
        supports_user_metadata: false,
    }
}

#[derive(Default)]
struct PlainBackend {
    observed: std::sync::Mutex<Vec<LayerConnectionRequest>>,
}

#[async_trait]
impl Layer for PlainBackend {
    fn name(&self) -> &str {
        PLAIN_KIND
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        plain_descriptor()
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let mut observed = self.observed.lock().unwrap();
        observed.push(request.input.clone());
        Ok(Connection {
            id: ConnectionId(format!("plain-{}", observed.len())),
            backend_kind: request.input.connection.backend_kind,
            display_name: "plain".into(),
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

/// Hands out the one shared [`PlainBackend`] so the test keeps a typed handle
/// to its recorder.
struct SharedPlainBackendFactory {
    backend: Arc<PlainBackend>,
}

#[async_trait]
impl BackendFactory for SharedPlainBackendFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        plain_descriptor()
    }

    async fn create_backend(
        &self,
        _name: &str,
        _config: &LayerConfig,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let handle: LayerHandle = self.backend.clone();
        Ok(handle)
    }
}

fn plain_cache_table() -> ovstorage::ContentCacheTable {
    ovstorage::ContentCacheTable {
        url: "http://cache.example:8080".into(),
        tls_verify: false,
    }
}

/// The negative twin of the cdylib test above, and independent of any plugin:
/// `[ovstorage.content_cache]` reaches only backends whose descriptor declares
/// the keys. The built-in `file` backend declares neither, so a `file`
/// connection never sees them — asserted on the descriptor the gate reads, on
/// the request a recording backend of the same non-declaring shape actually
/// receives through `host::build_stack` (declared and runtime alike), and on a
/// real `file` connection serving beside the table as if it were absent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_cache_defaults_never_reach_a_backend_that_does_not_declare_them() {
    use ovstorage::content_cache::{TLS_VERIFY_KEY, URL_KEY};

    let file = ovstorage::layers::default_layer_factories()
        .into_iter()
        .map(|factory| factory.descriptor())
        .find(|descriptor| descriptor.kind == "file")
        .expect("the built-in file backend");
    assert!(
        !file
            .config_schema
            .iter()
            .any(|field| field.key == URL_KEY || field.key == TLS_VERIFY_KEY),
        "the file backend must not declare the content-cache keys: {:?}",
        file.config_schema
    );

    let backend = Arc::new(PlainBackend::default());
    let config = StackConfig {
        root: Some(PLAIN_KIND.into()),
        product_name: None,
        product_version: None,
        content_cache: Some(plain_cache_table()),
        layers: support::linear_stack_config(PLAIN_KIND, &[]).layers,
        connections: vec![ConnectionConfig {
            backend_kind: PLAIN_KIND.into(),
            target: None,
            display_name: Some("declared".into()),
            config: HashMap::from([(
                "root".into(),
                toml::Value::String("plain://declared/".into()),
            )]),
            credentials: HashMap::new(),
        }],
    };
    let stack = ovstorage::host::build_stack(
        &config,
        vec![LoadedLayerFactory::Backend(Arc::new(
            SharedPlainBackendFactory {
                backend: backend.clone(),
            },
        ))],
    )
    .await
    .expect("build a Stack whose backend declares no content-cache keys");

    stack
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: PLAIN_KIND.into(),
                connection: ConnectionRequest {
                    backend_kind: PLAIN_KIND.into(),
                    config: HashMap::from([(
                        "root".into(),
                        ConfigValue::String("plain://runtime/".into()),
                    )]),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("add a runtime connection to a non-declaring backend");

    {
        let observed = backend.observed.lock().unwrap();
        assert_eq!(observed.len(), 2, "one declared and one runtime connection");
        for request in observed.iter() {
            let config = &request.connection.config;
            assert!(
                !config.contains_key(URL_KEY) && !config.contains_key(TLS_VERIFY_KEY),
                "a non-declaring backend must never receive the content-cache keys: {config:?}"
            );
            assert_eq!(
                config.len(),
                1,
                "only the connection's own `root`: {config:?}"
            );
        }
    }

    // And the real thing: a `file` connection beside the table builds and
    // serves exactly as it does without one.
    let tmp = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(tmp.path()).unwrap();
    let file_stack = ovstorage::host::build_stack(
        &StackConfig {
            root: Some("file".into()),
            product_name: None,
            product_version: None,
            content_cache: Some(plain_cache_table()),
            layers: support::linear_stack_config("file", &[]).layers,
            connections: vec![ConnectionConfig {
                backend_kind: "file".into(),
                target: None,
                display_name: None,
                config: HashMap::from([("root".into(), toml::Value::String(root.to_string()))]),
                credentials: HashMap::new(),
            }],
        },
        Vec::new(),
    )
    .await
    .expect("a file connection builds beside the content-cache table");
    let object = root.join("direct.txt").unwrap();
    LayerExt::write(
        &*file_stack,
        object.clone(),
        Body::Bytes(b"direct".to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
    .expect("write through a file connection beside the table");
    let (bytes, _) = file_stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect("read through a file connection beside the table");
    assert_eq!(bytes, b"direct");
}
