// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Connection-lifecycle contract for the Hugging Face layer: verify verdicts
//! at add time, the probe-vs-add split (probe reports, add records), the
//! capability set a root is given at add time and keeps, routing across
//! connections and teardown, credential rotation through the live cell, the
//! promotion of a parked connection on a write, a copy or a rename the Hub
//! serves, where a streamed repository write on a connection without a live
//! token is refused, and the layer-side list fold/pagination conventions.

use std::collections::HashMap;

use futures::StreamExt;
use ovstorage_plugin::{
    BackendFactory, Body, BodyStream, CancellationToken, Capabilities, ConfigValue, Connection,
    ConnectionAuthState, ConnectionKey, ConnectionRequest, CopyOptions, CopyRequest, ErrorCode,
    Extensions, LayerConfig, LayerConnectionRequest, LayerHandle, ListOptions, ListRequest,
    ObjectKind, RenameOptions, RenameRequest, Request, SecretBundle, SecretBytes, SecretValue,
    StatOptions, StatRequest, UpdateConnectionCredentialsRequest, WriteOptions, WriteRequest,
    WriteResult, WriteStep, address,
};
use ovstorage_plugin_huggingface::{
    __test_only_parse_config, HfLayerFactory, capabilities_for, hf_capabilities,
    repository_write_capabilities,
};
use ovstorage_plugin_test::{
    CannedHttpResponse, ScriptedHttpServer, request_has_header, request_header_names,
};

use crate::support;

const WHOAMI_OK: &str = r#"{"name":"tester"}"#;
const PATHS_INFO_FILE: &str = r#"[{"type":"file","oid":"f1","size":5,"path":"obj.txt"}]"#;
/// The commit a served write of `docs/a.txt` lands, and the three answers
/// the Hub gives that write: `preupload`, `commit`, `paths-info` at the new
/// commit.
const LANDED_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PREUPLOAD_REGULAR: &str =
    r#"{"files":[{"path":"docs/a.txt","uploadMode":"regular","shouldIgnore":false}]}"#;
const COMMIT_LANDED: &str = r#"{"commitOid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
const PATHS_INFO_WRITTEN: &str = r#"[{"type":"file","path":"docs/a.txt","oid":"ce013625030ba8dba906f756967f9e9ca394464a","size":6}]"#;
const TREE_THREE_ENTRIES: &str = r#"[
    {"type":"directory","oid":"d1","size":0,"path":"team"},
    {"type":"file","oid":"a1","size":3,"path":"a.txt"},
    {"type":"file","oid":"b1","size":4,"path":"b.txt"}
]"#;

async fn empty_layer() -> LayerHandle {
    HfLayerFactory::default()
        .create_backend("huggingface", &LayerConfig::new(), None)
        .await
        .unwrap()
}

fn token_bundle(token: &str) -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "token".into(),
        SecretValue::Bytes(SecretBytes(token.as_bytes().to_vec())),
    );
    bundle
}

fn connection_request(
    repo_id: &str,
    repo_type: Option<&str>,
    endpoint: &str,
    credentials: SecretBundle,
) -> ConnectionRequest {
    let mut config = HashMap::new();
    config.insert("repo_id".to_string(), ConfigValue::String(repo_id.into()));
    if let Some(repo_type) = repo_type {
        config.insert(
            "repo_type".to_string(),
            ConfigValue::String(repo_type.into()),
        );
    }
    config.insert("endpoint".to_string(), ConfigValue::String(endpoint.into()));
    ConnectionRequest {
        backend_kind: "huggingface".into(),
        config,
        credentials,
        persist: false,
        display_name: None,
    }
}

async fn add(
    layer: &LayerHandle,
    request: ConnectionRequest,
) -> ovstorage_plugin::Result<Connection> {
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: request,
            }),
            None,
        )
        .await
}

async fn connection_count(layer: &LayerHandle) -> usize {
    let (snapshot, _) = layer
        .list_connections(&Extensions::default(), None)
        .await
        .unwrap();
    snapshot.connections.len()
}

/// The answers a served write spends on the wire, in order.
fn served_write_answers() -> Vec<Option<CannedHttpResponse>> {
    vec![
        Some(CannedHttpResponse::json("200 OK", PREUPLOAD_REGULAR)),
        Some(CannedHttpResponse::json("200 OK", COMMIT_LANDED)),
        Some(CannedHttpResponse::json("200 OK", PATHS_INFO_WRITTEN)),
    ]
}

/// One `Body::Bytes` write of `docs/a.txt` through `layer`.
async fn write_bytes(layer: &LayerHandle) -> ovstorage_plugin::Result<WriteResult> {
    layer
        .write(
            Request::new(WriteRequest {
                address: address::parse("hf://models/acme/demo/docs/a.txt").unwrap(),
                body: Body::Bytes(b"hello\n".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
}

/// The branch head a served copy or rename of `docs/a.txt` to `docs/b.txt`
/// is judged at, and the answers the Hub gives its head read, its
/// destination lookup, its classification and, for a copy, the read-back at
/// [`LANDED_COMMIT`].
const HEAD_READ: &str = r#"{"sha":"1111111111111111111111111111111111111111"}"#;
const PATHS_INFO_DESTINATION_PARENT: &str = r#"[{"type":"directory","oid":"70e422190005b9cde9552025bbce3d5701b0cb0e","size":0,"path":"docs"}]"#;
const PREUPLOAD_DESTINATION: &str = r#"{"files":[{"path":"docs/b.txt","uploadMode":"regular","shouldIgnore":false}],"commitOid":"1111111111111111111111111111111111111111"}"#;
/// The source as paths-info answers a regular file, which a rename moves,
/// and an LFS file, which a copy names by its object.
const PATHS_INFO_REGULAR_SOURCE: &str = r#"[{"type":"file","oid":"ce013625030ba8dba906f756967f9e9ca394464a","size":6,"path":"docs/a.txt"}]"#;
const PATHS_INFO_LFS_SOURCE: &str = r#"[{"type":"file","oid":"a90a93e23653a7daa1ca077d0ec2c86e551dfef8","size":204800,"lfs":{"oid":"bdbaf41c85703a8fb6f254bf5b580d8472612a16a2c99123a02ac4be764984db","size":204800,"pointerSize":131},"path":"docs/a.txt"}]"#;
const PATHS_INFO_COPIED: &str = r#"[{"type":"file","oid":"a90a93e23653a7daa1ca077d0ec2c86e551dfef8","size":204800,"lfs":{"oid":"bdbaf41c85703a8fb6f254bf5b580d8472612a16a2c99123a02ac4be764984db","size":204800,"pointerSize":131},"path":"docs/b.txt"}]"#;

/// The two operations a repository performs as one commit between two of
/// its paths.
#[derive(Clone, Copy, Debug)]
enum Transfer {
    Copy,
    Rename,
}

impl Transfer {
    const BOTH: [Self; 2] = [Self::Rename, Self::Copy];

    /// The request lines a served transfer spends on the wire, in order,
    /// each with the answer the Hub gives it: the head read, the source
    /// lookup, the destination lookup, the classification and the commit,
    /// then a copy's read-back at the commit.
    fn served(self) -> Vec<(&'static str, &'static str)> {
        let mut exchanges = vec![
            ("GET /api/models/acme/demo/revision/main ", HEAD_READ),
            (
                "POST /api/models/acme/demo/paths-info/1111111111111111111111111111111111111111 ",
                match self {
                    Self::Copy => PATHS_INFO_LFS_SOURCE,
                    Self::Rename => PATHS_INFO_REGULAR_SOURCE,
                },
            ),
            (
                "POST /api/models/acme/demo/paths-info/1111111111111111111111111111111111111111 ",
                PATHS_INFO_DESTINATION_PARENT,
            ),
            (
                "POST /api/models/acme/demo/preupload/main ",
                PREUPLOAD_DESTINATION,
            ),
            ("POST /api/models/acme/demo/commit/main ", COMMIT_LANDED),
        ];
        if matches!(self, Self::Copy) {
            exchanges.push((
                "POST /api/models/acme/demo/paths-info/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ",
                PATHS_INFO_COPIED,
            ));
        }
        exchanges
    }

    /// The answers of [`Self::served`], as a scripted server gives them.
    fn served_answers(self) -> Vec<Option<CannedHttpResponse>> {
        self.served()
            .into_iter()
            .map(|(_, answer)| Some(CannedHttpResponse::json("200 OK", answer)))
            .collect()
    }

    /// One transfer of `docs/a.txt` to `docs/b.txt` through `layer`.
    async fn run(self, layer: &LayerHandle) -> ovstorage_plugin::Result<()> {
        let source = address::parse("hf://models/acme/demo/docs/a.txt").unwrap();
        let destination = address::parse("hf://models/acme/demo/docs/b.txt").unwrap();
        match self {
            Self::Copy => {
                let step = layer
                    .copy(
                        Request::new(CopyRequest {
                            source,
                            destination,
                            options: CopyOptions::default(),
                        }),
                        None,
                    )
                    .await?;
                let WriteStep::Done(result) = step else {
                    panic!("a repository copy completes in one step: {step:?}");
                };
                assert_eq!(result.info.version.as_deref(), Some(LANDED_COMMIT));
                Ok(())
            }
            Self::Rename => {
                layer
                    .rename(
                        Request::new(RenameRequest {
                            source,
                            destination,
                            options: RenameOptions::default(),
                        }),
                        None,
                    )
                    .await
            }
        }
    }
}

/// `requests` are exactly the requests `transfer` spends when the Hub
/// serves it, in order.
fn assert_served_wire(transfer: Transfer, requests: &[String]) {
    let expected = transfer.served();
    assert_eq!(requests.len(), expected.len(), "{transfer:?}: {requests:?}");
    for (request, (request_line, _)) in requests.iter().zip(expected) {
        assert!(
            request.starts_with(request_line),
            "{transfer:?}: expected {request_line}, got {request}"
        );
    }
}

/// The auth state the connection list reports for `connection` now.
async fn listed_auth_state(layer: &LayerHandle, connection: &Connection) -> ConnectionAuthState {
    let (snapshot, _) = layer
        .list_connections(&Extensions::default(), None)
        .await
        .unwrap();
    snapshot
        .connections
        .iter()
        .find(|row| row.id == connection.id)
        .expect("the connection is listed")
        .auth_state
        .clone()
}

/// Whether a raw captured request carries an `Authorization` header at all.
fn carries_authorization(raw: &str) -> bool {
    request_header_names(raw)
        .iter()
        .any(|name| name.eq_ignore_ascii_case("authorization"))
}

/// Add a tokened connection whose whoami `server` answers 401: parked, with
/// the rejected token never activated into the live cell.
async fn add_parked(layer: &LayerHandle, server: &ScriptedHttpServer) -> Connection {
    let connection = add(
        layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            token_bundle("hf_expired"),
        ),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "a rejected token parks the connection: {:?}",
        connection.auth_state
    );
    connection
}

/// Add a tokened connection whose whoami answers 200, then rotate it to a
/// token whose whoami answers 401: the rotation is refused, the connection
/// parks, and its live cell keeps the token it proved at add time, since
/// `activate` runs only after `verify`.
async fn add_then_park_by_rotation(layer: &LayerHandle, server: &ScriptedHttpServer) -> Connection {
    let connection = add(
        layer,
        connection_request("acme/demo", None, server.endpoint(), token_bundle("hf_A")),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "{:?}",
        connection.auth_state
    );
    let err = layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: connection.id.clone(),
                },
                credentials: token_bundle("hf_B"),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        ErrorCode::AuthRequired,
        "a rejected rotation is reported"
    );
    assert!(
        matches!(
            listed_auth_state(layer, &connection).await,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "a rejected rotation parks the connection"
    );
    connection
}

#[tokio::test]
async fn add_connection_anonymous_skips_verify() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Anonymous
    ));
    assert_eq!(server.hits(), 0, "anonymous add must not reach the wire");
    assert_eq!(
        connection.current_addresses[0].as_str(),
        "hf://models/acme/demo/"
    );
}

/// Add must never stop a host from starting: a rejected token PARKS the
/// connection (`AwaitingAuth` with the attempt recorded) instead of erroring,
/// and the config-derived root is still published so callers can locate and
/// re-credential it.
#[tokio::test]
async fn add_connection_records_a_credential_rejection() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("401 Unauthorized", ""));
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            token_bundle("hf_expired"),
        ),
    )
    .await
    .unwrap();
    match &connection.auth_state {
        ConnectionAuthState::AwaitingAuth { last_attempt, .. } => {
            let error = last_attempt
                .as_ref()
                .and_then(|attempt| attempt.error.as_ref())
                .expect("the rejection is recorded on the attempt");
            assert_eq!(error.code(), ErrorCode::AuthRequired);
        }
        other => panic!("a rejected token must park, got {other:?}"),
    }
    assert_eq!(server.hits(), 1, "one whoami verify was spent");
    assert_eq!(
        connection_count(&layer).await,
        1,
        "the connection is listed"
    );
    let root = layer
        .root_info_for(
            &address::parse("hf://models/acme/demo/x").unwrap(),
            &Extensions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(root.root.as_str(), "hf://models/acme/demo/");
}

/// A probe is transient and side-effect-free: it reports the verdict view
/// (including the config-derived root) but registers nothing.
#[tokio::test]
async fn probe_reports_verdict_without_registering() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", WHOAMI_OK));
    let layer = empty_layer().await;
    let view = layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: connection_request(
                    "acme/demo",
                    None,
                    server.endpoint(),
                    token_bundle("hf_good"),
                ),
            }),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        view.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    assert!(view.last_probed.is_some());
    assert_eq!(view.current_addresses[0].as_str(), "hf://models/acme/demo/");
    assert_eq!(connection_count(&layer).await, 0, "probe registers nothing");
}

/// Probe reports a delivered 401 as a rejection verdict on the view — the
/// same evidence add records, surfaced instead of persisted.
#[tokio::test]
async fn probe_surfaces_credential_rejection() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("401 Unauthorized", ""));
    let layer = empty_layer().await;
    let view = layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: connection_request(
                    "acme/demo",
                    None,
                    server.endpoint(),
                    token_bundle("hf_bad"),
                ),
            }),
            None,
        )
        .await
        .unwrap();
    match &view.auth_state {
        ConnectionAuthState::AwaitingAuth { last_attempt, .. } => {
            let error = last_attempt
                .as_ref()
                .and_then(|attempt| attempt.error.as_ref())
                .expect("the rejection rides on the attempt");
            assert_eq!(error.code(), ErrorCode::AuthRequired);
        }
        other => panic!("a rejected probe must report AwaitingAuth, got {other:?}"),
    }
    assert_eq!(connection_count(&layer).await, 0);
}

/// Verify is LENIENT: only a definitive 401 rejects the credential itself.
/// A 5xx (or any transport blip) is not a refutation — with `refresh`
/// unsupported, parking on a transient would strand a valid token until
/// manual remove/re-add. Pinned so a future strictening is deliberate.
#[tokio::test]
async fn probe_verify_is_lenient_on_transient_failures() {
    let server =
        ScriptedHttpServer::spawn(CannedHttpResponse::new("500 Internal Server Error", ""));
    let layer = empty_layer().await;
    let view = layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: connection_request(
                    "acme/demo",
                    None,
                    server.endpoint(),
                    token_bundle("hf_unproven"),
                ),
            }),
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(view.auth_state, ConnectionAuthState::Authenticated { .. }),
        "a non-credential failure must not refute the token, got {:?}",
        view.auth_state
    );
}

#[tokio::test]
async fn routes_across_two_connections_and_removes() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let layer = empty_layer().await;
    let model = add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let dataset = add(
        &layer,
        connection_request(
            "acme/data",
            Some("dataset"),
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        model.current_addresses[0].as_str(),
        "hf://models/acme/demo/"
    );
    assert_eq!(
        dataset.current_addresses[0].as_str(),
        "hf://datasets/acme/data/"
    );
    let cx = Extensions::default();
    for (probe, root) in [
        (
            "hf://models/acme/demo/weights.bin",
            "hf://models/acme/demo/",
        ),
        (
            "hf://datasets/acme/data/rows.csv",
            "hf://datasets/acme/data/",
        ),
    ] {
        let info = layer
            .root_info_for(&address::parse(probe).unwrap(), &cx, None)
            .await
            .unwrap();
        assert_eq!(info.root.as_str(), root);
    }
    layer
        .remove_connection(
            Request::new(ConnectionKey {
                target: "huggingface".into(),
                id: dataset.id.clone(),
            }),
            None,
        )
        .await
        .unwrap();
    let err = layer
        .root_info_for(
            &address::parse("hf://datasets/acme/data/rows.csv").unwrap(),
            &cx,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NoRoute);
    assert_eq!(connection_count(&layer).await, 1);
}

/// A Storage Bucket and a repository may share an id: they root on different
/// `hf://` hosts, so one layer serves both, each root reports its own
/// capability set, and tearing the bucket down leaves the repository
/// routable while the bucket address loses its route.
#[tokio::test]
async fn a_bucket_and_a_repository_with_the_same_id_route_independently() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let layer = empty_layer().await;
    let model = add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let bucket_request = connection_request(
        "acme/demo",
        Some("bucket"),
        server.endpoint(),
        SecretBundle::default(),
    );
    let bucket_config = __test_only_parse_config(&bucket_request.config).unwrap();
    let bucket = add(&layer, bucket_request).await.unwrap();
    assert_eq!(
        model.current_addresses[0].as_str(),
        "hf://models/acme/demo/"
    );
    assert_eq!(
        bucket.current_addresses[0].as_str(),
        "hf://buckets/acme/demo/"
    );
    assert_eq!(connection_count(&layer).await, 2);

    let cx = Extensions::default();
    let model_address = address::parse("hf://models/acme/demo/x").unwrap();
    let bucket_address = address::parse("hf://buckets/acme/demo/x").unwrap();
    let model_root = layer
        .root_info_for(&model_address, &cx, None)
        .await
        .unwrap();
    assert_eq!(model_root.root.as_str(), "hf://models/acme/demo/");
    assert_eq!(
        model_root.capabilities,
        hf_capabilities(),
        "the repository root advertises the pinned read set"
    );
    let bucket_root = layer
        .root_info_for(&bucket_address, &cx, None)
        .await
        .unwrap();
    assert_eq!(bucket_root.root.as_str(), "hf://buckets/acme/demo/");
    let mut list_only = Capabilities::empty();
    list_only.supports_list = true;
    list_only.supports_recursive_list = true;
    assert_eq!(
        bucket_root.capabilities, list_only,
        "a bucket root advertises exactly the two list bits"
    );
    assert_eq!(
        bucket_root.capabilities,
        capabilities_for(&bucket_config, true),
        "the installed bucket root carries the set derived for its connection"
    );

    layer
        .remove_connection(
            Request::new(ConnectionKey {
                target: "huggingface".into(),
                id: bucket.id.clone(),
            }),
            None,
        )
        .await
        .unwrap();
    let still_routed = layer
        .root_info_for(&model_address, &cx, None)
        .await
        .unwrap();
    assert_eq!(still_routed.root.as_str(), "hf://models/acme/demo/");
    let err = layer
        .root_info_for(&bucket_address, &cx, None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NoRoute);
    assert_eq!(connection_count(&layer).await, 1);
    assert_eq!(
        server.hits(),
        0,
        "anonymous adds, routing and removal spend no wire hit"
    );
}

/// The capability set installed on a connection's root is the one
/// `capabilities_for` derives for that connection, for an anonymous add and
/// a tokened one alike: one source, reported through `root_info_for`.
#[tokio::test]
async fn root_info_for_reports_the_connection_capabilities() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", WHOAMI_OK));
    let layer = empty_layer().await;
    let anonymous = connection_request(
        "acme/demo",
        None,
        server.endpoint(),
        SecretBundle::default(),
    );
    let anonymous_config = __test_only_parse_config(&anonymous.config).unwrap();
    add(&layer, anonymous).await.unwrap();
    let tokened = connection_request(
        "acme/data",
        Some("dataset"),
        server.endpoint(),
        token_bundle("hf_tok"),
    );
    let tokened_config = __test_only_parse_config(&tokened.config).unwrap();
    add(&layer, tokened).await.unwrap();
    let cx = Extensions::default();
    for (root, config, is_anonymous) in [
        ("hf://models/acme/demo/", &anonymous_config, true),
        ("hf://datasets/acme/data/", &tokened_config, false),
    ] {
        let info = layer
            .root_info_for(&address::parse(root).unwrap(), &cx, None)
            .await
            .unwrap();
        assert_eq!(
            info.capabilities,
            capabilities_for(config, is_anonymous),
            "{root}"
        );
    }
    assert_eq!(
        capabilities_for(&anonymous_config, true),
        hf_capabilities(),
        "an anonymous repository root advertises the pinned read set"
    );
}

/// A tokened repository connection on a branch advertises the write set;
/// an anonymous one, a `read_only` one, one serving a 40-hex commit sha and
/// one serving a `refs/` name advertise the read set. The probe preview row,
/// the registered row and the installed root all report the same set, the
/// one `capabilities_for` derives from the request shape alone.
#[tokio::test]
async fn only_a_tokened_branch_repository_root_advertises_the_write_set() {
    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", WHOAMI_OK));
    let layer = empty_layer().await;
    let cx = Extensions::default();
    let shapes = [
        ("acme/anonymous", None, None, hf_capabilities()),
        (
            "acme/tokened",
            Some("hf_tok"),
            None,
            repository_write_capabilities(),
        ),
        (
            "acme/pinned-read-only",
            Some("hf_tok"),
            Some(("read_only", ConfigValue::Bool(true))),
            hf_capabilities(),
        ),
        (
            "acme/at-a-commit",
            Some("hf_tok"),
            Some(("revision", ConfigValue::String(SHA.into()))),
            hf_capabilities(),
        ),
        (
            "acme/converted",
            Some("hf_tok"),
            Some((
                "revision",
                ConfigValue::String("refs/convert/parquet".into()),
            )),
            hf_capabilities(),
        ),
    ];
    for (repo_id, token, extra, expected) in shapes {
        let credentials = token.map(token_bundle).unwrap_or_default();
        let mut request = connection_request(repo_id, None, server.endpoint(), credentials);
        let pinned_off_the_write_set = extra.is_some();
        if let Some((key, value)) = extra {
            request.config.insert(key.to_string(), value);
        }
        let config = __test_only_parse_config(&request.config).unwrap();
        assert_eq!(
            capabilities_for(&config, token.is_none()),
            expected,
            "{repo_id}: the derivation"
        );
        let preview = layer
            .probe(
                Request::new(LayerConnectionRequest {
                    target: "huggingface".into(),
                    connection: request.clone(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            preview.capabilities, expected,
            "{repo_id}: the probe preview"
        );
        let connection = add(&layer, request).await.unwrap();
        assert_eq!(
            connection.capabilities, expected,
            "{repo_id}: the registered row"
        );
        let root = layer
            .root_info_for(&connection.current_addresses[0], &cx, None)
            .await
            .unwrap();
        assert_eq!(root.capabilities, expected, "{repo_id}: the installed root");
        assert_eq!(
            root.capabilities.supports_write,
            token.is_some() && !pinned_off_the_write_set,
            "{repo_id}: only the tokened branch connection writes"
        );
    }
    assert_eq!(connection_count(&layer).await, 5);
    assert_eq!(
        server.hits(),
        8,
        "each tokened probe and add spends one whoami verify; the anonymous ones none"
    );
}

/// A root's bits are decided once, at add time, from the request shape:
/// rotating the token re-verifies it and leaves the installed set exactly as
/// it was, on a connection that writes and on one pinned `read_only` alike.
#[tokio::test]
async fn update_connection_credentials_does_not_change_the_root_capabilities() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", WHOAMI_OK));
    let layer = empty_layer().await;
    let cx = Extensions::default();
    let writable = connection_request("acme/demo", None, server.endpoint(), token_bundle("hf_A"));
    let mut read_only = connection_request(
        "acme/data",
        Some("dataset"),
        server.endpoint(),
        token_bundle("hf_A"),
    );
    read_only
        .config
        .insert("read_only".to_string(), ConfigValue::Bool(true));
    for (request, expected) in [
        (writable, repository_write_capabilities()),
        (read_only, hf_capabilities()),
    ] {
        let connection = add(&layer, request).await.unwrap();
        let root = connection.current_addresses[0].clone();
        let before = layer
            .root_info_for(&root, &cx, None)
            .await
            .unwrap()
            .capabilities;
        assert_eq!(before, expected, "{root}");

        let updated = layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: ConnectionKey {
                        target: "huggingface".into(),
                        id: connection.id.clone(),
                    },
                    credentials: token_bundle("hf_B"),
                }),
                None,
            )
            .await
            .unwrap();
        assert!(
            matches!(
                updated.auth_state,
                ConnectionAuthState::Authenticated { .. }
            ),
            "the new token verified: {:?}",
            updated.auth_state
        );
        assert_eq!(
            updated.capabilities, before,
            "{root}: the row keeps its bits"
        );
        let after = layer
            .root_info_for(&root, &cx, None)
            .await
            .unwrap()
            .capabilities;
        assert_eq!(after, before, "{root}: the root keeps its bits");
    }
    assert_eq!(
        server.hits(),
        4,
        "two adds and two rotations, one verify each"
    );
}

/// The bits are frozen from the request shape, not from the verify verdict:
/// a tokened add whose whoami answers 401 parks the connection, and its row
/// and root still advertise the write set, as the probe preview of the same
/// shape does. A write on the parked connection is then the Hub's call, not
/// a refusal the advertised set contradicts.
#[tokio::test]
async fn a_parked_tokened_add_still_advertises_the_write_set() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("401 Unauthorized", ""));
    let layer = empty_layer().await;
    let request = connection_request(
        "acme/demo",
        None,
        server.endpoint(),
        token_bundle("hf_expired"),
    );
    let preview = layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: request.clone(),
            }),
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(preview.auth_state, ConnectionAuthState::AwaitingAuth { .. }),
        "{:?}",
        preview.auth_state
    );
    assert_eq!(preview.capabilities, repository_write_capabilities());

    let connection = add(&layer, request).await.unwrap();
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "a rejected token parks the connection: {:?}",
        connection.auth_state
    );
    assert_eq!(connection.capabilities, repository_write_capabilities());
    let root = layer
        .root_info_for(
            &address::parse("hf://models/acme/demo/weights.bin").unwrap(),
            &Extensions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(root.root.as_str(), "hf://models/acme/demo/");
    assert_eq!(
        root.capabilities,
        repository_write_capabilities(),
        "the parked root advertises the set its shape earns"
    );
    assert_eq!(
        server.hits(),
        2,
        "one verify for the probe, one for the add"
    );
}

/// The registered row and the probe preview row both carry the
/// accepted-URL-spellings contract the alias wrapper consumes, and they agree
/// — so a host can show "these URLs will also resolve" before the caller
/// commits. The fixture endpoint is loopback, whose one spelling is exact; a
/// dataset carries the Hub's `datasets/` web prefix.
#[tokio::test]
async fn connection_and_probe_rows_carry_the_accepted_url_spellings() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let layer = empty_layer().await;
    let request = connection_request(
        "acme/demo",
        None,
        server.endpoint(),
        SecretBundle::default(),
    );
    let connection = add(&layer, request.clone()).await.unwrap();
    let expected = format!("{}/acme/demo/", server.endpoint());
    assert_eq!(
        connection
            .user_metadata
            .get(ovstorage_plugin::ACCEPTED_URL_SPELLINGS_METADATA_KEY)
            .map(String::as_str),
        Some(expected.as_str())
    );
    assert_eq!(
        connection.current_addresses[0].as_str(),
        "hf://models/acme/demo/"
    );
    let preview = layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: request,
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        preview
            .user_metadata
            .get(ovstorage_plugin::ACCEPTED_URL_SPELLINGS_METADATA_KEY),
        connection
            .user_metadata
            .get(ovstorage_plugin::ACCEPTED_URL_SPELLINGS_METADATA_KEY),
        "the probe preview row carries the same contract as the registered row"
    );

    let dataset = add(
        &layer,
        connection_request(
            "acme/demo",
            Some("dataset"),
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        dataset
            .user_metadata
            .get(ovstorage_plugin::ACCEPTED_URL_SPELLINGS_METADATA_KEY)
            .map(String::as_str),
        Some(format!("{}/datasets/acme/demo/", server.endpoint()).as_str())
    );
    assert_eq!(
        dataset.current_addresses[0].as_str(),
        "hf://datasets/acme/demo/"
    );

    // A model whose namespace is a Hub route root would spell itself on top
    // of the dataset URL space, so its row carries no spellings at all — the
    // alias wrapper derives nothing and the URLs under that prefix keep
    // routing to whatever else serves them.
    let reserved = add(
        &layer,
        connection_request(
            "datasets/acme",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        reserved
            .user_metadata
            .get(ovstorage_plugin::ACCEPTED_URL_SPELLINGS_METADATA_KEY),
        None,
        "a model in a reserved Hub namespace advertises no web spelling"
    );
    assert_eq!(
        reserved.current_addresses[0].as_str(),
        "hf://models/datasets/acme/"
    );
    assert_eq!(
        server.hits(),
        0,
        "anonymous adds and probes spend no verify"
    );
}

/// The registered row and the probe preview row for a Storage Bucket agree on
/// the accepted-URL spellings, as they do for a repository: on the default
/// endpoint the bucket's web URL on each of the six public Hub origins, the
/// canonical one first; on the loopback fixture endpoint exactly its own
/// shape. Every add and probe here is anonymous, so none reaches the wire —
/// the default-endpoint rows are derived without contacting the Hub.
#[tokio::test]
async fn probe_and_add_rows_agree_on_a_bucket_connection() {
    let key = ovstorage_plugin::ACCEPTED_URL_SPELLINGS_METADATA_KEY;
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));

    let fixture_layer = empty_layer().await;
    let fixture_request = connection_request(
        "acme/demo",
        Some("bucket"),
        server.endpoint(),
        SecretBundle::default(),
    );
    let fixture = add(&fixture_layer, fixture_request.clone()).await.unwrap();
    assert_eq!(
        fixture.current_addresses[0].as_str(),
        "hf://buckets/acme/demo/"
    );
    assert_eq!(
        fixture.user_metadata.get(key).map(String::as_str),
        Some(format!("{}/buckets/acme/demo/", server.endpoint()).as_str()),
        "a loopback endpoint spells exactly its own shape"
    );
    let fixture_preview = fixture_layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: fixture_request,
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        fixture_preview.user_metadata.get(key),
        fixture.user_metadata.get(key),
        "the probe preview row carries the same contract as the registered row"
    );
    assert_eq!(fixture_preview.current_addresses, fixture.current_addresses);

    // A second layer, so the default-endpoint bucket does not collide with
    // the fixture's route on the same `hf://buckets/acme/demo/` root.
    let default_layer = empty_layer().await;
    let mut default_request = connection_request(
        "acme/demo",
        Some("bucket"),
        server.endpoint(),
        SecretBundle::default(),
    );
    default_request.config.remove("endpoint");
    let default = add(&default_layer, default_request.clone()).await.unwrap();
    let six_origins = [
        "https://huggingface.co/buckets/acme/demo/",
        "http://huggingface.co/buckets/acme/demo/",
        "https://www.huggingface.co/buckets/acme/demo/",
        "http://www.huggingface.co/buckets/acme/demo/",
        "https://hf.co/buckets/acme/demo/",
        "http://hf.co/buckets/acme/demo/",
    ]
    .join("\n");
    assert_eq!(
        default.user_metadata.get(key).map(String::as_str),
        Some(six_origins.as_str()),
        "the default endpoint spells the bucket on the six public Hub origins"
    );
    let default_preview = default_layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: default_request,
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        default_preview.user_metadata.get(key),
        default.user_metadata.get(key),
        "the probe preview row carries the same contract as the registered row"
    );

    assert_eq!(
        connection_count(&fixture_layer).await,
        1,
        "probes register nothing"
    );
    assert_eq!(connection_count(&default_layer).await, 1);
    assert_eq!(
        server.hits(),
        0,
        "anonymous adds and probes spend no verify"
    );
}

/// A bucket connection names itself after the bucket, `buckets/` host
/// included, so a host's connection list tells it from a repository that
/// shares its id; the probe preview row says the same.
#[tokio::test]
async fn a_bucket_connection_display_name_names_the_bucket() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let layer = empty_layer().await;
    let request = connection_request(
        "acme/demo",
        Some("bucket"),
        server.endpoint(),
        SecretBundle::default(),
    );
    let connection = add(&layer, request.clone()).await.unwrap();
    assert_eq!(connection.display_name, "Hugging Face: buckets/acme/demo");
    let preview = layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: request,
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(preview.display_name, connection.display_name);
    assert_eq!(server.hits(), 0, "the name is derived from config alone");
}

/// One connection per repository: a second connection to the same repo —
/// even with a different default revision — is refused with `RouteConflict`
/// (alternate revisions ride as `?revision=` pins), and the refused add
/// leaves no orphan row behind.
#[tokio::test]
async fn a_duplicate_repo_connection_is_refused_with_route_conflict() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let layer = empty_layer().await;
    add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let mut request = connection_request(
        "acme/demo",
        None,
        server.endpoint(),
        token_bundle("hf_secret-token"),
    );
    request.config.insert(
        "revision".to_string(),
        ConfigValue::String("refs/pr/1".into()),
    );
    // The duplicate's verify still runs (lenient against the canned 200);
    // the refusal comes from route installation.
    let err = add(&layer, request).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::RouteConflict);
    assert!(
        err.message().contains("hf://models"),
        "the refusal names the origin: {}",
        err.message()
    );
    assert!(
        !err.message().contains("hf_secret-token"),
        "the refusal must not carry the credential"
    );
    assert_eq!(
        connection_count(&layer).await,
        1,
        "the refused add must roll its registration back"
    );
}

/// Credential rotation flows obtain → verify → activate into the live cell
/// the backend reads, so the very next request carries the new bearer.
#[tokio::test]
async fn update_credentials_swaps_the_bearer() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        // add-time verify of token A
        Some(CannedHttpResponse::json("200 OK", WHOAMI_OK)),
        // update-time verify of token B
        Some(CannedHttpResponse::json("200 OK", WHOAMI_OK)),
        // the stat that must carry B
        Some(CannedHttpResponse::json("200 OK", PATHS_INFO_FILE)),
    ]);
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request("acme/demo", None, server.endpoint(), token_bundle("hf_A")),
    )
    .await
    .unwrap();
    layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: connection.id.clone(),
                },
                credentials: token_bundle("hf_B"),
            }),
            None,
        )
        .await
        .unwrap();
    layer
        .stat(
            Request::new(StatRequest {
                address: address::parse("hf://models/acme/demo/obj.txt").unwrap(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    let raw = server.requests();
    assert_eq!(raw.len(), 3, "verify, verify, stat: {raw:?}");
    assert!(
        request_has_header(&raw[2], "authorization", "Bearer hf_B"),
        "the post-rotation request must carry the new bearer: {}",
        raw[2]
    );
}

/// A tokened add whose whoami answers 401 parks the connection with its
/// live cell empty: the rejected token is never activated. A write the Hub
/// then serves goes out without a bearer, so its answers are no evidence
/// about the credential and the row stays parked: the promotion witness
/// counts answers to bearer-carrying requests only.
#[tokio::test]
async fn a_served_write_on_a_never_authenticated_connection_carries_no_bearer_and_stays_parked() {
    let mut script = vec![Some(CannedHttpResponse::new("401 Unauthorized", ""))];
    script.extend(served_write_answers());
    let server = ScriptedHttpServer::spawn_sequence(script);
    let layer = empty_layer().await;
    let connection = add_parked(&layer, &server).await;

    let info = write_bytes(&layer).await.unwrap().info;
    assert_eq!(info.version.as_deref(), Some(LANDED_COMMIT));
    let raw = server.requests();
    assert_eq!(
        raw.len(),
        4,
        "verify, preupload, commit, paths-info: {raw:?}"
    );
    for request in &raw[1..] {
        assert!(
            !carries_authorization(request),
            "a parked connection has no live token to carry: {request}"
        );
    }
    assert!(
        matches!(
            listed_auth_state(&layer, &connection).await,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "answers to requests without a bearer prove nothing about the credential"
    );
}

/// A connection parked by a rejected rotation still carries the token it
/// proved at add time, so a write the Hub then serves is the evidence the
/// promotion witness asks for: the row returns to `Authenticated` without
/// another verify, and every request of the write carried that bearer.
#[tokio::test]
async fn a_served_write_promotes_a_connection_parked_by_a_rejected_rotation() {
    let mut script = vec![
        // add-time verify of token A
        Some(CannedHttpResponse::json("200 OK", WHOAMI_OK)),
        // update-time verify of token B: rejected
        Some(CannedHttpResponse::new("401 Unauthorized", "")),
    ];
    script.extend(served_write_answers());
    let server = ScriptedHttpServer::spawn_sequence(script);
    let layer = empty_layer().await;
    let connection = add_then_park_by_rotation(&layer, &server).await;

    let info = write_bytes(&layer).await.unwrap().info;
    assert_eq!(info.version.as_deref(), Some(LANDED_COMMIT));
    assert!(
        matches!(
            listed_auth_state(&layer, &connection).await,
            ConnectionAuthState::Authenticated { .. }
        ),
        "the served write promotes the parked connection"
    );
    let raw = server.requests();
    assert_eq!(
        raw.len(),
        5,
        "verify, verify, preupload, commit, paths-info: {raw:?}"
    );
    for request in &raw[2..] {
        assert!(
            request_has_header(request, "authorization", "Bearer hf_A"),
            "the write carries the proven token, never the rejected one: {request}"
        );
    }
}

/// A repository copy or rename has no live-token gate, as a write has none:
/// on a connection whose token the Hub rejected at add time it sends its
/// requests, each without a bearer, and succeeds when the Hub serves them.
/// Answers to requests without a bearer are no evidence about the
/// credential, so the row stays parked.
#[tokio::test]
async fn a_served_copy_or_rename_on_a_never_authenticated_connection_carries_no_bearer_and_stays_parked()
 {
    for transfer in Transfer::BOTH {
        let mut script = vec![Some(CannedHttpResponse::new("401 Unauthorized", ""))];
        script.extend(transfer.served_answers());
        let server = ScriptedHttpServer::spawn_sequence(script);
        let layer = empty_layer().await;
        let connection = add_parked(&layer, &server).await;

        transfer
            .run(&layer)
            .await
            .unwrap_or_else(|err| panic!("{transfer:?}: {err}"));
        let raw = server.requests();
        assert_served_wire(transfer, &raw[1..]);
        for request in &raw[1..] {
            assert!(
                !carries_authorization(request),
                "{transfer:?}: a parked connection has no live token to carry: {request}"
            );
        }
        assert!(
            matches!(
                listed_auth_state(&layer, &connection).await,
                ConnectionAuthState::AwaitingAuth { .. }
            ),
            "{transfer:?}: answers to requests without a bearer prove nothing about the \
             credential"
        );
    }
}

/// A connection parked by a rejected rotation still carries the token it
/// proved at add time, so a copy or a rename the Hub then serves is the
/// evidence the promotion witness asks for: the row returns to
/// `Authenticated` without another verify, and every request of the
/// operation carried that bearer.
#[tokio::test]
async fn a_served_copy_or_rename_promotes_a_connection_parked_by_a_rejected_rotation() {
    for transfer in Transfer::BOTH {
        let mut script = vec![
            // add-time verify of token A
            Some(CannedHttpResponse::json("200 OK", WHOAMI_OK)),
            // update-time verify of token B: rejected
            Some(CannedHttpResponse::new("401 Unauthorized", "")),
        ];
        script.extend(transfer.served_answers());
        let server = ScriptedHttpServer::spawn_sequence(script);
        let layer = empty_layer().await;
        let connection = add_then_park_by_rotation(&layer, &server).await;

        transfer
            .run(&layer)
            .await
            .unwrap_or_else(|err| panic!("{transfer:?}: {err}"));
        assert!(
            matches!(
                listed_auth_state(&layer, &connection).await,
                ConnectionAuthState::Authenticated { .. }
            ),
            "{transfer:?}: the served operation promotes the parked connection"
        );
        let raw = server.requests();
        assert_served_wire(transfer, &raw[2..]);
        for request in &raw[2..] {
            assert!(
                request_has_header(request, "authorization", "Bearer hf_A"),
                "{transfer:?}: the operation carries the proven token, never the rejected one: \
                 {request}"
            );
        }
    }
}

/// A bearer the Hub accepts on one request of a write and rejects on the
/// next proves nothing: the witness tallies rejections beside acceptances,
/// and a rejection anywhere in the operation vetoes the promotion. A
/// connection parked by a rejected rotation, whose write has its preupload
/// served and its commit answered 401, reports `AuthRequired` and stays
/// parked although the preupload was accepted.
#[tokio::test]
async fn a_bearer_rejected_mid_write_vetoes_the_promotion() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        // add-time verify of token A
        Some(CannedHttpResponse::json("200 OK", WHOAMI_OK)),
        // update-time verify of token B: rejected
        Some(CannedHttpResponse::new("401 Unauthorized", "")),
        // the write: preupload accepted, commit rejected
        Some(CannedHttpResponse::json("200 OK", PREUPLOAD_REGULAR)),
        Some(CannedHttpResponse::new("401 Unauthorized", "")),
    ]);
    let layer = empty_layer().await;
    let connection = add_then_park_by_rotation(&layer, &server).await;

    let err = write_bytes(&layer).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthRequired);
    let raw = server.requests();
    assert_eq!(raw.len(), 4, "verify, verify, preupload, commit: {raw:?}");
    for request in &raw[2..] {
        assert!(
            request_has_header(request, "authorization", "Bearer hf_A"),
            "the write carries the proven token on every request: {request}"
        );
    }
    assert!(
        matches!(
            listed_auth_state(&layer, &connection).await,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "an accepted preupload does not outweigh the rejected commit"
    );
}

/// A write the Hub answers 401 on a parked connection is `AuthRequired`,
/// and the row stays parked: a refusal is not acceptance.
#[tokio::test]
async fn a_write_the_hub_rejects_with_401_leaves_the_connection_parked() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("401 Unauthorized", ""));
    let layer = empty_layer().await;
    let connection = add_parked(&layer, &server).await;

    let err = write_bytes(&layer).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthRequired);
    assert_eq!(
        server.hits(),
        2,
        "the verify, then the preupload the Hub refused"
    );
    assert!(matches!(
        listed_auth_state(&layer, &connection).await,
        ConnectionAuthState::AwaitingAuth { .. }
    ));
}

/// A stream past the read-ahead on a connection without a live token is
/// refused at the token step, not before it. The parked connection sends
/// `preupload` and the two reads of the destination without a bearer, as a
/// bytes write does, and the Hub answers them; the write token is what
/// needs a bearer in hand, so the write is `AuthRequired` there, naming
/// what the repository would have used the token for. No token is asked
/// for, nothing is uploaded, and the row stays parked.
#[tokio::test]
async fn a_large_stream_on_a_connection_without_a_live_token_is_auth_required_at_the_token_step() {
    const MIB: usize = 1024 * 1024;
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("401 Unauthorized", "")),
        Some(CannedHttpResponse::json(
            "200 OK",
            r#"{"files":[{"path":"docs/a.txt","uploadMode":"lfs","shouldIgnore":false}]}"#,
        )),
        Some(CannedHttpResponse::json(
            "200 OK",
            r#"{"sha":"1111111111111111111111111111111111111111"}"#,
        )),
        Some(CannedHttpResponse::json("200 OK", "[]")),
    ]);
    let layer = empty_layer().await;
    let connection = add_parked(&layer, &server).await;

    // Eleven mebibytes: one chunk past the read-ahead.
    let body = Body::Stream(BodyStream::from_iter(
        (0..11u8).map(|index| Ok(vec![index; MIB])),
    ));
    let err = layer
        .write_stream(
            Request::new(WriteRequest {
                address: address::parse("hf://models/acme/demo/docs/a.txt").unwrap(),
                body,
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::AuthRequired, "{err:?}");
    assert_eq!(
        err.message(),
        "this huggingface connection holds no live token to authorise a streamed repository \
         write with"
    );
    let raw = server.requests();
    assert_eq!(
        raw.len(),
        4,
        "verify, preupload, the head read, the lookup, and no token fetch: {:?}",
        raw.iter()
            .map(|request| request.lines().next().unwrap_or_default())
            .collect::<Vec<_>>()
    );
    for (request, route) in raw[1..].iter().zip([
        "POST /api/models/acme/demo/preupload/main ",
        "GET /api/models/acme/demo/revision/main ",
        "POST /api/models/acme/demo/paths-info/1111111111111111111111111111111111111111 ",
    ]) {
        assert!(request.starts_with(route), "{route}: {request}");
        assert!(
            !carries_authorization(request),
            "a parked connection has no live token to carry: {request}"
        );
    }
    assert!(
        raw.iter()
            .all(|request| !request.contains("xet-write-token")),
        "no write token is asked for without a bearer to ask with"
    );
    assert!(
        matches!(
            listed_auth_state(&layer, &connection).await,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "answers to requests without a bearer prove nothing about the credential"
    );
}

/// An edge `429` on a write is `ResourceExhausted` and says nothing about
/// the credential: the row stays parked.
#[tokio::test]
async fn an_edge_429_on_a_write_is_not_credential_evidence() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("401 Unauthorized", "")),
        Some(CannedHttpResponse::new("429 Too Many Requests", "")),
    ]);
    let layer = empty_layer().await;
    let connection = add_parked(&layer, &server).await;

    let err = write_bytes(&layer).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceExhausted);
    assert_eq!(server.hits(), 2);
    assert!(matches!(
        listed_auth_state(&layer, &connection).await,
        ConnectionAuthState::AwaitingAuth { .. }
    ));
}

/// The witness admits only the shared allowlist, judged on requests that
/// did carry the bearer: a `401`, a `404`, an edge `429` and a `5xx`
/// answered to a bearer-carrying write each leave a connection parked by a
/// rejected rotation exactly where it was.
#[tokio::test]
async fn refusals_and_edge_answers_on_a_bearer_carrying_write_do_not_promote() {
    for (status_line, code) in [
        ("401 Unauthorized", ErrorCode::AuthRequired),
        ("404 Not Found", ErrorCode::NotFound),
        ("429 Too Many Requests", ErrorCode::ResourceExhausted),
        ("500 Internal Server Error", ErrorCode::Transient),
        ("503 Service Unavailable", ErrorCode::ResourceExhausted),
    ] {
        let server = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::json("200 OK", WHOAMI_OK)),
            Some(CannedHttpResponse::new("401 Unauthorized", "")),
            Some(CannedHttpResponse::new(status_line, "")),
        ]);
        let layer = empty_layer().await;
        let connection = add_then_park_by_rotation(&layer, &server).await;

        let err = write_bytes(&layer).await.unwrap_err();
        assert_eq!(err.code(), code, "{status_line}");
        let raw = server.requests();
        assert_eq!(
            raw.len(),
            3,
            "{status_line}: verify, verify, preupload: {raw:?}"
        );
        assert!(
            request_has_header(&raw[2], "authorization", "Bearer hf_A"),
            "{status_line}: {}",
            raw[2]
        );
        assert!(
            matches!(
                listed_auth_state(&layer, &connection).await,
                ConnectionAuthState::AwaitingAuth { .. }
            ),
            "{status_line}: no routed verdict, no promotion"
        );
    }
}

/// The anonymous/tokened distinction is frozen at add time (`activate` only
/// ever installs a token; an empty bundle never clears the cell), so both
/// shape changes are refused with remove-and-re-add guidance.
#[tokio::test]
async fn update_credentials_shape_changes_are_refused() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", WHOAMI_OK));
    let layer = empty_layer().await;
    let anonymous = add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let err = layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: anonymous.id.clone(),
                },
                credentials: token_bundle("hf_late"),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);

    let tokened = add(
        &layer,
        connection_request(
            "acme/data",
            Some("dataset"),
            server.endpoint(),
            token_bundle("hf_A"),
        ),
    )
    .await
    .unwrap();
    let err = layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: tokened.id.clone(),
                },
                credentials: SecretBundle::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);
}

#[tokio::test]
async fn update_connection_attributes_is_local() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let updated = layer
        .update_connection_attributes(
            Request::new(ovstorage_plugin::UpdateConnectionAttributesRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: connection.id.clone(),
                },
                patch: ovstorage_plugin::AttributePatch {
                    display_name: Some("Weights mirror".into()),
                    ..Default::default()
                },
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(updated.display_name, "Weights mirror");
    assert_eq!(server.hits(), 0, "attribute updates are local");
}

#[tokio::test]
async fn attribute_patch_restriction_fields_fail_closed() {
    use ovstorage_plugin::{AttributePatch, UpdateConnectionAttributesRequest};

    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let key = || ConnectionKey {
        target: "huggingface".into(),
        id: connection.id.clone(),
    };

    for restriction in [
        AttributePatch {
            access_mode: Some("read-only".into()),
            ..Default::default()
        },
        AttributePatch {
            visible: Some(false),
            ..Default::default()
        },
        AttributePatch {
            visible: Some(true),
            ..Default::default()
        },
    ] {
        let patch = AttributePatch {
            display_name: Some("renamed".into()),
            user_metadata: [("label".into(), Some("changed".into()))]
                .into_iter()
                .collect(),
            ..restriction
        };
        let err = layer
            .update_connection_attributes(
                Request::new(UpdateConnectionAttributesRequest { key: key(), patch }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        let stored = snapshot
            .connections
            .iter()
            .find(|row| row.id == connection.id)
            .unwrap();
        assert_eq!(stored.display_name, connection.display_name);
        assert_eq!(stored.user_metadata, connection.user_metadata);
        assert_eq!(stored.access_mode, None);
        assert_eq!(stored.visible, None);
    }

    let updated = layer
        .update_connection_attributes(
            Request::new(UpdateConnectionAttributesRequest {
                key: key(),
                patch: AttributePatch {
                    display_name: Some("renamed".into()),
                    ..Default::default()
                },
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(updated.display_name, "renamed");
    assert_eq!(server.hits(), 0, "attribute updates are local");
}

/// There is no interactive flow: the slot keeps the trait default and
/// answers `Unsupported` without opening a stream or touching state.
#[tokio::test]
async fn authenticate_connection_is_unsupported() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("401 Unauthorized", ""));
    let layer = empty_layer().await;
    let parked = add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            token_bundle("hf_expired"),
        ),
    )
    .await
    .unwrap();
    let err = layer
        .authenticate_connection(
            Request::new(ovstorage_plugin::AuthenticateRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: parked.id.clone(),
                },
                capability: ovstorage_plugin::InteractiveAuthCapability::Browser,
                auto_open_browser: false,
            }),
            None,
        )
        .await
        .err()
        .expect("no interactive flow exists");
    assert_eq!(err.code(), ErrorCode::Unsupported);
    let (snapshot, _) = layer
        .list_connections(&Extensions::default(), None)
        .await
        .unwrap();
    assert!(
        matches!(
            snapshot.connections[0].auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "the parked state is untouched"
    );
}

/// A real-directory listing keeps directory kinds, gains the trailing slash
/// on directory addresses, and streams the whole folded tree.
#[tokio::test]
async fn list_stream_keeps_real_directories_and_delivers_the_whole_tree() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", TREE_THREE_ENTRIES));
    let layer = empty_layer().await;
    add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let root = address::parse("hf://models/acme/demo/").unwrap();
    let listed = layer_list(&layer, root, ListOptions::default())
        .await
        .unwrap();
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].kind, ObjectKind::Directory);
    assert_eq!(
        listed[0].address.as_str(),
        "hf://models/acme/demo/team/",
        "real directories keep their kind and gain the trailing slash"
    );
    assert_eq!(listed[2].address.as_str(), "hf://models/acme/demo/b.txt");
}

/// Upstream Link-header pagination is followed inside one logical list: the
/// cursor rides in the server's own next URL, and the pages concatenate.
/// (`LinkedHubServer` because the `Link` target must reference the live
/// origin — the plugin refuses to follow it anywhere else.)
#[tokio::test]
async fn list_follows_link_header_pagination_upstream() {
    let server_with_link = support::LinkedHubServer::spawn(vec![
        support::LinkedPage {
            body: r#"[{"type":"file","oid":"a1","size":3,"path":"a.txt"}]"#.into(),
            next_path: Some("/api/models/acme/demo/tree/main?cursor=abc".into()),
        },
        support::LinkedPage {
            body: r#"[{"type":"file","oid":"b1","size":4,"path":"b.txt"}]"#.into(),
            next_path: None,
        },
    ]);
    let layer = empty_layer().await;
    add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server_with_link.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let page = layer_list(
        &layer,
        address::parse("hf://models/acme/demo/").unwrap(),
        ListOptions::default(),
    )
    .await
    .unwrap();
    let addresses: Vec<&str> = page.iter().map(|item| item.address.as_str()).collect();
    assert_eq!(
        addresses,
        vec!["hf://models/acme/demo/a.txt", "hf://models/acme/demo/b.txt"],
        "one logical list concatenates both upstream pages"
    );
    assert_eq!(server_with_link.hits(), 2);
    let raw = server_with_link.requests();
    assert!(
        raw[1].contains("cursor=abc"),
        "the second wire request follows the server's cursor URL: {}",
        raw[1]
    );
}

#[tokio::test]
async fn list_stream_is_repeatable_across_link_pages() {
    fn pages() -> Vec<support::LinkedPage> {
        vec![
            support::LinkedPage {
                body: r#"[
                    {"type":"directory","oid":"d1","size":0,"path":"team"},
                    {"type":"file","oid":"a1","size":3,"path":"a.txt"}
                ]"#
                .into(),
                next_path: Some("/api/models/acme/demo/tree/main?cursor=abc".into()),
            },
            support::LinkedPage {
                body: r#"[{"type":"file","oid":"b1","size":4,"path":"b.txt"}]"#.into(),
                next_path: None,
            },
        ]
    }

    let buffered_server = support::LinkedHubServer::spawn(pages());
    let buffered_layer = empty_layer().await;
    add(
        &buffered_layer,
        connection_request(
            "acme/demo",
            None,
            buffered_server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let prefix = address::parse("hf://models/acme/demo/").unwrap();
    let buffered = layer_list(&buffered_layer, prefix.clone(), ListOptions::default())
        .await
        .unwrap();

    let streamed_server = support::LinkedHubServer::spawn(pages());
    let streamed_layer = empty_layer().await;
    add(
        &streamed_layer,
        connection_request(
            "acme/demo",
            None,
            streamed_server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let mut stream = streamed_layer
        .list_stream(
            Request::new(ListRequest {
                prefix,
                options: ListOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    let mut streamed = Vec::new();
    while let Some(item) = stream.next().await {
        streamed.push(item.unwrap());
    }

    assert_eq!(streamed, buffered);
    assert_eq!(buffered_server.hits(), 2);
    assert_eq!(streamed_server.hits(), 2);
}

#[tokio::test]
async fn list_stream_rejects_a_self_link_without_refetching_the_page() {
    let page = || support::LinkedPage {
        body: r#"[
            {"type":"file","oid":"a1","size":1,"path":"a.txt"},
            {"type":"file","oid":"b1","size":1,"path":"b.txt"}
        ]"#
        .into(),
        next_path: Some("/api/models/acme/demo/tree/main".into()),
    };
    // The second response exists only to catch a regression that follows the
    // self-link. A correct stream leaves it untouched.
    let server = support::LinkedHubServer::spawn(vec![page(), page()]);
    let layer = empty_layer().await;
    add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let mut stream = layer
        .list_stream(
            Request::new(ListRequest {
                prefix: address::parse("hf://models/acme/demo/").unwrap(),
                options: ListOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        stream.next().await.unwrap().unwrap().address.as_str(),
        "hf://models/acme/demo/a.txt"
    );
    assert_eq!(
        stream.next().await.unwrap().unwrap().address.as_str(),
        "hf://models/acme/demo/b.txt"
    );
    let error = stream.next().await.unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(stream.next().await.is_none());
    assert_eq!(
        server.hits(),
        1,
        "a self-referential next link must fail before the page is requested again"
    );
}

#[tokio::test]
async fn list_stream_is_pull_driven_between_link_pages() {
    let server = support::LinkedHubServer::spawn(vec![
        support::LinkedPage {
            body: r#"[
                {"type":"file","oid":"a1","size":1,"path":"a.txt"},
                {"type":"file","oid":"b1","size":1,"path":"b.txt"},
                {"type":"file","oid":"c1","size":1,"path":"c.txt"}
            ]"#
            .into(),
            next_path: Some("/api/models/acme/demo/tree/main?cursor=abc".into()),
        },
        support::LinkedPage {
            body: r#"[{"type":"file","oid":"d1","size":1,"path":"d.txt"}]"#.into(),
            next_path: None,
        },
    ]);
    let layer = empty_layer().await;
    add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let mut stream = layer
        .list_stream(
            Request::new(ListRequest {
                prefix: address::parse("hf://models/acme/demo/").unwrap(),
                options: ListOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(server.hits(), 0, "opening the stream must not fetch a page");
    assert_eq!(
        stream.next().await.unwrap().unwrap().address.as_str(),
        "hf://models/acme/demo/a.txt"
    );
    assert_eq!(server.hits(), 1);
    assert_eq!(
        stream.next().await.unwrap().unwrap().address.as_str(),
        "hf://models/acme/demo/b.txt"
    );
    assert_eq!(
        server.hits(),
        1,
        "the second Hub page stays unfetched while entries remain in the first"
    );

    let mut tail = Vec::new();
    while let Some(item) = stream.next().await {
        tail.push(item.unwrap().address.to_string());
    }
    assert_eq!(
        tail,
        vec!["hf://models/acme/demo/c.txt", "hf://models/acme/demo/d.txt"]
    );
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn list_stream_cancellation_stops_before_the_next_link_page() {
    let server = support::LinkedHubServer::spawn(vec![
        support::LinkedPage {
            body: r#"[
                {"type":"file","oid":"a1","size":1,"path":"a.txt"},
                {"type":"file","oid":"b1","size":1,"path":"b.txt"},
                {"type":"file","oid":"c1","size":1,"path":"c.txt"}
            ]"#
            .into(),
            next_path: Some("/api/models/acme/demo/tree/main?cursor=abc".into()),
        },
        support::LinkedPage {
            body: r#"[{"type":"file","oid":"d1","size":1,"path":"d.txt"}]"#.into(),
            next_path: None,
        },
    ]);
    let layer = empty_layer().await;
    add(
        &layer,
        connection_request(
            "acme/demo",
            None,
            server.endpoint(),
            SecretBundle::default(),
        ),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let mut stream = layer
        .list_stream(
            Request::new(ListRequest {
                prefix: address::parse("hf://models/acme/demo/").unwrap(),
                options: ListOptions::default(),
            }),
            Some(cancel.clone()),
        )
        .await
        .unwrap();

    assert!(stream.next().await.unwrap().is_ok());
    assert_eq!(server.hits(), 1);
    cancel.cancel();
    let error = stream.next().await.unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Cancelled);
    assert!(stream.next().await.is_none());
    assert_eq!(
        server.hits(),
        1,
        "cancellation must prevent the next Link page from being requested"
    );
}

/// Open the listing stream through `layer` and drain it, so a refusal at open
/// and a refusal on the first entry surface the same way.
async fn layer_list(
    layer: &LayerHandle,
    prefix: ovstorage_plugin::Url,
    options: ListOptions,
) -> ovstorage_plugin::Result<Vec<ovstorage_plugin::ObjectInfo>> {
    let stream = layer
        .list_stream(Request::new(ListRequest { prefix, options }), None)
        .await?;
    ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX).await
}

#[tokio::test]
async fn product_identity_covers_runtime_and_probe_requests() {
    use ovstorage_plugin::product_identity::{PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY};
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", WHOAMI_OK));
    let identity: LayerConfig = [
        (PRODUCT_NAME_KEY.into(), ConfigValue::String("Kit".into())),
        (
            PRODUCT_VERSION_KEY.into(),
            ConfigValue::String("107.1".into()),
        ),
    ]
    .into();
    let layer = HfLayerFactory::default()
        .create_backend("huggingface", &identity, None)
        .await
        .unwrap();
    assert_eq!(connection_count(&layer).await, 0);
    let mut request = connection_request(
        "acme/demo",
        None,
        server.endpoint(),
        token_bundle("hf_fixture"),
    );
    request.config.insert(
        PRODUCT_NAME_KEY.into(),
        ConfigValue::String("CallerOverride".into()),
    );
    layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: request.clone(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(connection_count(&layer).await, 0);
    add(&layer, request).await.unwrap();
    let expected = format!(
        "Kit/107.1 ovstorage-plugin-huggingface/{}",
        env!("CARGO_PKG_VERSION")
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert!(
            request_has_header(&request, "user-agent", &expected),
            "{request}"
        );
    }
}
