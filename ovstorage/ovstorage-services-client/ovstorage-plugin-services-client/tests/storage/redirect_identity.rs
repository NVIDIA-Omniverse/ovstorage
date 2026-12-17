// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::support;

use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::StreamExt as _;
use ovstorage::layers::{BYTE_CACHE_KIND, REDIRECT_FOLLOWER_KIND};
use ovstorage::{
    BackendFactory, CancellationToken, ConfigValue, ErrorCode, EtagStrength, Layer, LayerConfig,
    LayerHandle, LayerKindDescriptor, LayerSpec, ReadOptions, ReadRequest, ReadResult, Request,
    Result, Stack, Url,
};
use ovstorage_plugin_cache::ByteCacheWrapperFactory;
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_services_client::{config, layer::OmniverseStorageLayerFactory};
use ovstorage_plugin_test::HANG_GUARD;
use ovstorage_plugin_test::scripted_http::{
    CannedHttpResponse, ScriptedHttpServer, request_header_names, request_target,
};
use support::{FakeStorageObjects, connected_layer, deployment_with_objects};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

const BODY: &str = "redirected Storage API object bytes";

struct SharedBackendFactory {
    backend: LayerHandle,
}

#[async_trait]
impl BackendFactory for SharedBackendFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        OmniverseStorageLayerFactory::default().descriptor()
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

async fn cached_stack(backend: LayerHandle, cache_root: &Path) -> Stack {
    let mut cache = LayerSpec::wrapper("cache", BYTE_CACHE_KIND, "follower");
    cache.config.insert(
        "cache_root".into(),
        ConfigValue::String(cache_root.to_string_lossy().into_owned()),
    );
    Stack::builder("cache")
        .wrapper_factory(Arc::new(ByteCacheWrapperFactory::default()))
        .wrapper_factory(Arc::new(RedirectFollowerWrapperFactory))
        .backend_factory(Arc::new(SharedBackendFactory { backend }))
        .layer(cache)
        .layer(LayerSpec::wrapper(
            "follower",
            REDIRECT_FOLLOWER_KIND,
            "backend",
        ))
        .layer(LayerSpec::backend("backend", config::KIND))
        .build()
        .await
        .expect("build byte cache over redirect follower and services client")
}

async fn follower_stack(backend: LayerHandle) -> Stack {
    Stack::builder("follower")
        .wrapper_factory(Arc::new(RedirectFollowerWrapperFactory))
        .backend_factory(Arc::new(SharedBackendFactory { backend }))
        .layer(LayerSpec::wrapper(
            "follower",
            REDIRECT_FOLLOWER_KIND,
            "backend",
        ))
        .layer(LayerSpec::backend("backend", config::KIND))
        .build()
        .await
        .expect("build redirect follower over services client")
}

async fn redirected_backend(
    stat_identity: &str,
    read_identity: &str,
) -> (LayerHandle, FakeStorageObjects, ScriptedHttpServer) {
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", BODY).with_header("ETag", "\"cloud-tag\""),
    );
    let objects = FakeStorageObjects::new(
        stat_identity,
        read_identity,
        origin.endpoint(),
        BODY.len() as u64,
    );
    let deployment = deployment_with_objects(objects.clone()).await;
    let (backend, _) = connected_layer("backend", deployment, "fixture-token").await;
    (backend, objects, origin)
}

fn read_request(if_match: Option<String>) -> Request<ReadRequest> {
    Request::new(ReadRequest {
        address: Url::parse(&format!("{}big.bin", support::ROOT)).unwrap(),
        options: ReadOptions {
            if_match,
            ..Default::default()
        },
    })
}

async fn assert_stream(result: ReadResult, expected_etag: &str) {
    let ReadResult::Stream { info, mut stream } = result else {
        panic!("expected an origin stream, got {result:?}");
    };
    assert_eq!(info.etag.as_deref(), Some(expected_etag));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    let mut bytes = Vec::new();
    // The tee awaits its commit before yielding EOF; draining also waits for
    // cache publication, so the next read can assert exact RPC counts.
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.expect("read stream chunk"));
    }
    assert_eq!(bytes, BODY.as_bytes());
}

async fn assert_cache_hit(result: ReadResult, expected_etag: &str) {
    let ReadResult::LocalDelegate(local) = result else {
        panic!("expected a cached local delegate, got {result:?}");
    };
    assert_eq!(local.info.etag.as_deref(), Some(expected_etag));
    assert_eq!(local.info.etag_strength, EtagStrength::Strong);
    assert_eq!(tokio::fs::read(&local.path).await.unwrap(), BODY.as_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirected_storage_api_read_is_stored_by_byte_cache_and_served_without_inner_reads() {
    tokio::time::timeout(HANG_GUARD, async {
        for identity in ["id-1", " id-1 ", "\"id-1\""] {
            let (backend, objects, origin) = redirected_backend(identity, identity).await;
            let cache_root = tempfile::tempdir().unwrap();
            let stack = cached_stack(backend, cache_root.path()).await;

            let first = stack.read(read_request(None), None).await.unwrap();
            assert_stream(first, identity).await;
            let second = stack.read(read_request(None), None).await.unwrap();
            assert_cache_hit(second, identity).await;

            assert_eq!(objects.snapshot().read_from_address_calls, 1);
            assert_eq!(objects.snapshot().read_calls, 1);
            assert_eq!(objects.snapshot().read_identities, [identity]);
            assert_eq!(origin.hits(), 1);
        }
    })
    .await
    .expect("redirected read and cache hit complete within the hang guard");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn object_replaced_between_stat_and_fetch_is_not_stored_under_the_stat_identity() {
    tokio::time::timeout(HANG_GUARD, async {
        let (backend, objects, origin) = redirected_backend("id-A", "id-B").await;
        let cache_root = tempfile::tempdir().unwrap();
        let stack = cached_stack(backend, cache_root.path()).await;

        let first = stack.read(read_request(None), None).await.unwrap();
        assert_stream(first, "id-B").await;
        assert!(objects.snapshot().stat_calls > 0);
        assert_eq!(objects.snapshot().stat_identity, "id-A");

        // Stat still reports A. Caching the fetched bytes under A would make
        // this a hit and incorrectly skip the second origin read.
        let second = stack.read(read_request(None), None).await.unwrap();
        assert_stream(second, "id-B").await;
        assert_eq!(objects.snapshot().read_from_address_calls, 2);
        assert_eq!(origin.hits(), 2);

        objects.set_stat_identity("id-B");
        let third = stack.read(read_request(None), None).await.unwrap();
        assert_cache_hit(third, "id-B").await;
        assert_eq!(objects.snapshot().read_from_address_calls, 2);
        assert_eq!(objects.snapshot().read_calls, 2);
        assert_eq!(objects.snapshot().read_identities, ["id-B", "id-B"]);
        assert_eq!(origin.hits(), 2);
    })
    .await
    .expect("replacement identity and cache lookups complete within the hang guard");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn object_replaced_after_redirect_issuance_is_fetched_and_cached_by_identity() {
    tokio::time::timeout(HANG_GUARD, async {
        let origin = MockServer::start().await;
        let objects = FakeStorageObjects::new(
            "id-A",
            "id-A",
            format!("{}/current", origin.uri()),
            BODY.len() as u64,
        );
        objects.set_identity_origin_url(format!("{}/versions/id-A", origin.uri()));
        let before_fetch = Arc::new(Mutex::new(None));
        let observed_before_fetch = before_fetch.clone();
        let origin_objects = objects.clone();
        Mock::given(method("GET"))
            .respond_with(move |request: &wiremock::Request| {
                // The gRPC redirect has already reached the follower. Replace
                // the address's current version before returning HTTP bytes;
                // only the identity-pinned URL still names the original bytes.
                *observed_before_fetch.lock().unwrap() = Some(origin_objects.snapshot());
                origin_objects.set_read_identity("id-B");
                let body = if request.url.path() == "/versions/id-A" {
                    BODY
                } else {
                    "replacement bytes from version B"
                };
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"cloud-tag\"")
                    .set_body_string(body)
            })
            .mount(&origin)
            .await;
        let deployment = deployment_with_objects(objects.clone()).await;
        let (backend, _) = connected_layer("backend", deployment, "fixture-token").await;
        let cache_root = tempfile::tempdir().unwrap();
        let stack = cached_stack(backend, cache_root.path()).await;

        let first = stack.read(read_request(None), None).await.unwrap();
        assert_stream(first, "id-A").await;
        let issued = before_fetch.lock().unwrap().clone().unwrap();
        assert_eq!(issued.read_identity, "id-A");
        assert_eq!(issued.read_from_address_calls, 1);
        assert_eq!(issued.read_calls, 1);
        assert_eq!(issued.read_identities, ["id-A"]);
        assert_eq!(objects.snapshot().read_identity, "id-B");

        let second = stack.read(read_request(None), None).await.unwrap();
        assert_cache_hit(second, "id-A").await;
        assert_eq!(objects.snapshot().read_from_address_calls, 1);
        assert_eq!(objects.snapshot().read_calls, 1);
        let requests = origin.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.path(), "/versions/id-A");
    })
    .await
    .expect("replacement after redirect issuance completes within the hang guard");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirected_read_without_identity_or_mtime_stays_uncached_and_logs_the_reason() {
    tokio::time::timeout(HANG_GUARD, async {
        let (backend, objects, origin) = redirected_backend("id-1", "").await;
        let cache_root = tempfile::tempdir().unwrap();
        let stack = cached_stack(backend, cache_root.path()).await;
        let address = Url::parse(&format!("{}missing-identity.bin", support::ROOT)).unwrap();

        for _ in 0..2 {
            let result = stack
                .read(
                    Request::new(ReadRequest {
                        address: address.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            let ReadResult::Stream { info, mut stream } = result else {
                panic!("expected an uncached stream, got {result:?}");
            };
            assert_eq!(info.etag, None);
            assert_eq!(
                info.mtime, None,
                "no size/mtime fallback without Last-Modified"
            );
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(bytes, BODY.as_bytes());
        }

        assert_eq!(objects.snapshot().read_from_address_calls, 2);
        assert_eq!(objects.snapshot().read_calls, 0);
        assert_eq!(origin.hits(), 2);
        let events: Vec<_> = support::captured_events()
            .events_at(tracing::Level::DEBUG)
            .into_iter()
            .filter(|event| {
                event.field_text("message")
                    == Some("byte cache skipped the fill: the read reported no usable validator")
                    && event.field_text("address") == Some(address.as_str())
            })
            .collect();
        assert_eq!(events.len(), 2);
        for event in events {
            assert_eq!(event.field_text("reason"), Some("no_etag"));
        }
    })
    .await
    .expect("uncacheable redirected reads complete within the hang guard");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discarded_redirect_identity_falls_back_only_for_unconditional_reads() {
    tokio::time::timeout(HANG_GUARD, async {
        for code in [tonic::Code::NotFound, tonic::Code::FailedPrecondition] {
            let (backend, objects, origin) = redirected_backend("id-A", "id-A").await;
            objects.set_identity_read_error(code);
            let cache_root = tempfile::tempdir().unwrap();
            let stack = cached_stack(backend, cache_root.path()).await;
            let address = Url::parse(&format!(
                "{}discarded-identity-{}.bin",
                support::ROOT,
                code as i32
            ))
            .unwrap();
            for _ in 0..2 {
                let result = stack
                    .read(
                        Request::new(ReadRequest {
                            address: address.clone(),
                            options: Default::default(),
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                let ReadResult::Stream { info, mut stream } = result else {
                    panic!("expected an uncached stream, got {result:?}");
                };
                assert_eq!(info.etag, None);
                assert_eq!(
                    info.mtime, None,
                    "no size/mtime fallback without Last-Modified"
                );
                assert_eq!(info.etag_strength, EtagStrength::Unspecified);
                let mut bytes = Vec::new();
                while let Some(chunk) = stream.next().await {
                    bytes.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(bytes, BODY.as_bytes());
            }
            assert_eq!(objects.snapshot().read_from_address_calls, 2);
            assert_eq!(objects.snapshot().read_calls, 2);
            assert_eq!(origin.hits(), 2);
            let events = support::captured_events().events_at(tracing::Level::DEBUG);
            let skipped = events.iter().filter(|event| {
                event.field_text("message")
                    == Some("byte cache skipped the fill: the read reported no usable validator")
                    && event.field_text("address") == Some(address.as_str())
                    && event.field_text("reason") == Some("no_etag")
            });
            assert_eq!(skipped.count(), 2);

            let error = stack
                .read(read_request(Some("id-A".into())), None)
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::PreconditionFailed);
            assert_eq!(objects.snapshot().read_from_address_calls, 3);
            assert_eq!(objects.snapshot().read_calls, 3);
            assert_eq!(origin.hits(), 2);
        }
    })
    .await
    .expect("discarded-identity fallback completes within the hang guard");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn etag_reported_on_a_redirected_read_is_accepted_as_if_match() {
    tokio::time::timeout(HANG_GUARD, async {
        for identity in ["id-1", " id-1 ", "\"id-1\""] {
            let (backend, objects, origin) = redirected_backend(identity, identity).await;
            let stack = follower_stack(backend).await;

            let first = stack.read(read_request(None), None).await.unwrap();
            let ReadResult::Stream { ref info, .. } = first else {
                panic!("expected a redirected stream, got {first:?}");
            };
            let pin = info.etag.clone().expect("redirected read supplies a pin");
            assert_stream(first, identity).await;

            let pinned = stack
                .read(read_request(Some(pin.clone())), None)
                .await
                .expect("the read's identity is accepted as if_match");
            assert_stream(pinned, &pin).await;
            assert_eq!(objects.snapshot().read_identities, [identity, identity]);
            assert_eq!(objects.snapshot().read_from_address_calls, 2);
            assert_eq!(objects.snapshot().read_calls, 2);
            assert_eq!(origin.hits(), 2);

            let error = stack
                .read(read_request(Some("other".into())), None)
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::PreconditionFailed);
            assert_eq!(
                error.context(),
                Some(&ovstorage_plugin::ErrorContext::Identity {
                    new_etag: Some(identity.into()),
                })
            );
            assert_eq!(objects.snapshot().read_identities, [identity, identity]);
            assert_eq!(objects.snapshot().read_from_address_calls, 3);
            assert_eq!(objects.snapshot().read_calls, 2);
            assert_eq!(origin.hits(), 2, "a rejected pin never reaches the origin");
        }
    })
    .await
    .expect("redirected pin validation completes within the hang guard");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn matching_pin_on_a_redirected_read_fetches_the_identity_bound_url() {
    tokio::time::timeout(HANG_GUARD, async {
        let origin = MockServer::start().await;
        let objects = FakeStorageObjects::new(
            "id-A",
            "id-A",
            format!("{}/current", origin.uri()),
            BODY.len() as u64,
        );
        // The address redirect names whatever the address serves now; only the
        // identity-bound redirect names the version the pin was compared with.
        objects.set_identity_origin_url(format!("{}/versions/id-A", origin.uri()));
        Mock::given(method("GET"))
            .respond_with(|request: &wiremock::Request| {
                let body = if request.url.path() == "/versions/id-A" {
                    BODY
                } else {
                    "bytes the address serves now"
                };
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"cloud-tag\"")
                    .set_body_string(body)
            })
            .mount(&origin)
            .await;
        let deployment = deployment_with_objects(objects.clone()).await;
        let (backend, _) = connected_layer("backend", deployment, "fixture-token").await;
        let stack = follower_stack(backend).await;

        let pinned = stack
            .read(read_request(Some("id-A".into())), None)
            .await
            .expect("a matching pin is accepted");
        assert_stream(pinned, "id-A").await;

        let requests = origin.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.path(), "/versions/id-A");
        let snapshot = objects.snapshot();
        assert_eq!(snapshot.read_from_address_calls, 1);
        assert_eq!(snapshot.read_identities, ["id-A"]);
    })
    .await
    .expect("matching pin on a redirected read completes within the hang guard");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_read_of_an_answer_without_identity_returns_the_data_unenforced() {
    for redirected in [false, true] {
        tokio::time::timeout(HANG_GUARD, async {
            let objects = FakeStorageObjects::identity_fixture(redirected);
            // The origin's HTTP ETag is unrelated to any Storage API identity:
            // a follower that enforced the pin against it would refuse the read.
            let source = objects.clone();
            let origin = ScriptedHttpServer::spawn_handler(move |raw| {
                let path = request_target(raw).unwrap().trim_start_matches('/');
                match source.identity_bytes(path) {
                    Some(bytes) => {
                        CannedHttpResponse::object(raw, std::str::from_utf8(&bytes).unwrap())
                            .with_header("ETag", "\"unrelated-cloud-tag\"")
                    }
                    None => CannedHttpResponse::new("404 Not Found", ""),
                }
            });
            objects.set_origin_url(origin.endpoint().to_owned());
            let deployment = deployment_with_objects(objects.clone()).await;
            let (backend, _) =
                connected_layer("pin-without-identity", deployment, "fixture-token").await;
            let address = Url::parse(&format!("{}anonymous", support::ROOT)).unwrap();
            backend
                .write(
                    Request::new(ovstorage::WriteRequest {
                        address: address.clone(),
                        body: ovstorage::Body::Bytes(b"anonymous".to_vec()),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            objects.set_omit_identity(true);
            let stat_calls_before = objects.snapshot().stat_calls;
            let stack = follower_stack(backend).await;

            // Nothing in the answer names a version, so no pin can be compared:
            // the read returns what the address serves and declares no etag,
            // whatever the pin and whatever the origin's HTTP ETag says. The
            // stored identity is version-1, so the pin differs from it too.
            let result = stack
                .read(
                    Request::new(ReadRequest {
                        address: address.clone(),
                        options: ReadOptions {
                            if_match: Some("not-version-1".into()),
                            ..Default::default()
                        },
                    }),
                    None,
                )
                .await
                .unwrap_or_else(|error| panic!("redirected={redirected}: {error:?}"));
            let (info, bytes) = match result {
                ReadResult::Stream { mut stream, info } => {
                    let mut bytes = Vec::new();
                    while let Some(chunk) = stream.next().await {
                        bytes.extend_from_slice(&chunk.unwrap());
                    }
                    (info, bytes)
                }
                ReadResult::Bytes { bytes, info } => (info, bytes),
                other => panic!("redirected={redirected}: unexpected {other:?}"),
            };
            assert_eq!(bytes, b"anonymous", "redirected={redirected}");
            assert_eq!(info.etag, None, "redirected={redirected}");
            assert_eq!(origin.hits(), usize::from(redirected));
            // The pin has nothing to name at the origin either: an origin that
            // enforced a forwarded If-Match would refuse this read.
            for request in origin.requests() {
                assert!(
                    !request_header_names(&request)
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case("if-match")),
                    "the caller's pin reached the origin: {request}"
                );
            }

            // No identity was observed, so neither an identity-bound Read nor
            // a Stat fallback was issued.
            let snapshot = objects.snapshot();
            assert_eq!(snapshot.read_calls, 0, "redirected={redirected}");
            assert_eq!(
                snapshot.stat_calls, stat_calls_before,
                "redirected={redirected}"
            );
            assert_eq!(
                snapshot.read_from_address_calls, 1,
                "redirected={redirected}"
            );
        })
        .await
        .expect("the identity-less pinned read completes within the hang guard");
    }
}
