// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Memory-boundedness invariants through the broker.
//!
//! The broker may carry a large object between client and plugin, but it
//! must never hold the whole object in memory. Three load-bearing invariants:
//!
//! 1. A gRPC write body larger than the old 64 MiB ingress cap streams to a
//!    `file` root, which has no write redirects, and lands byte for byte
//!    (`grpc_write_body_above_64_mib_streams_to_a_file_root`). The broker holds
//!    a bounded window of it, never the whole body; the window and the
//!    back-pressure it applies are pinned in `grpc_streaming_seam` and in the
//!    `windowed_body_stream_tests` unit tests.
//! 2. A gRPC write to an Azure route whose `size_hint` is understated (`0`)
//!    streams past Azure's 4 MiB single-put threshold and begins staging blocks
//!    before the client finishes sending its withheld tail, landing byte for
//!    byte (`grpc_write_to_azure_with_understated_size_hint_stages_before_client_finishes`).
//! 3. A cross-root copy streams instead of buffering the whole object, so at a
//!    modest size it completes cleanly and bounded rather
//!    than OOM (`copy_rename_fallback_copy_is_bounded_at_modest_size`).

use super::*;

/// One byte of a deterministic, non-repeating-per-frame upload pattern, so a
/// dropped, duplicated, or reordered frame shows up as a byte mismatch.
fn large_write_pattern_byte(offset: usize) -> u8 {
    let frame = offset / (1024 * 1024);
    (offset.wrapping_mul(31) ^ frame.wrapping_mul(131)) as u8
}

/// A gRPC write of more than 64 MiB to a `file` root completes. The `file`
/// backend has no write redirects, so every byte passes through the broker,
/// which streams it to the backend through its bounded window instead of
/// refusing the write at a cumulative cap.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_write_body_above_64_mib_streams_to_a_file_root() {
    let root = unique_temp_dir();
    std::fs::create_dir_all(&root).unwrap();
    let prefix = address_for_path(&root);
    let broker = Arc::new(Broker::new(file_broker_stack(&root).await));
    let server = spawn_broker_grpc_tcp_listener(broker, "127.0.0.1:0".parse().unwrap()).unwrap();
    let channel =
        tonic::transport::Endpoint::from_shared(format!("http://{}", server.local_addr()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut client = pb::broker_service_client::BrokerServiceClient::new(channel)
        .max_decoding_message_size(protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE);

    let object = address::join_relative(&prefix, "large.bin").unwrap();
    let open = pb::WriteRequest {
        step: Some(pb::write_request::Step::Open(pb::WriteOpen {
            address: ovstorage_broker_protocol::object_address_to_proto(&object),
            options: None,
        })),
    };
    // 72 × 1 MiB = 72 MiB, past the former 64 MiB cap. The frames are built
    // lazily, so the test itself never holds the whole body either.
    const FRAME: usize = 1024 * 1024;
    const FRAMES: usize = 72;
    const TOTAL: usize = FRAME * FRAMES;
    let chunks = (0..FRAMES).map(|frame| pb::WriteRequest {
        step: Some(pb::write_request::Step::Chunk(
            (frame * FRAME..(frame + 1) * FRAME)
                .map(large_write_pattern_byte)
                .collect(),
        )),
    });
    let stream = tokio_stream::iter(std::iter::once(open).chain(chunks));
    let mut responses = client
        .write(tonic::Request::new(stream))
        .await
        .expect("a body past 64 MiB must stream to a redirect-less plugin")
        .into_inner();
    let response = responses
        .message()
        .await
        .expect("write response stream")
        .expect("a write response frame");
    let Some(pb::write_response::Step::Done(done)) = response.step else {
        panic!("expected a terminal Done write response, got {response:?}");
    };
    let result = protocol::write_result_from_proto(Some(done)).unwrap();
    assert_eq!(result.info.size, Some(TOTAL as u64));

    let written = std::fs::read(root.join("large.bin")).expect("read the written object");
    assert_eq!(written.len(), TOTAL, "every streamed byte must land");
    if let Some(offset) = written
        .iter()
        .enumerate()
        .position(|(offset, byte)| *byte != large_write_pattern_byte(offset))
    {
        panic!("written object differs from the upload at byte {offset}");
    }

    shutdown_test_server(server).await;
    let _ = std::fs::remove_dir_all(root);
}

/// A cross-root copy (source and destination in different `file` roots) streams
/// the object rather than buffering it whole. At a modest
/// size it completes cleanly — bounded, not an OOM — with the destination
/// carrying the bytes.
#[tokio::test(flavor = "multi_thread")]
async fn copy_rename_fallback_copy_is_bounded_at_modest_size() {
    let source_root = unique_temp_dir();
    let dest_root = unique_temp_dir();
    std::fs::create_dir_all(&source_root).unwrap();
    std::fs::create_dir_all(&dest_root).unwrap();
    let source_prefix = address_for_path(&source_root);
    let dest_prefix = address_for_path(&dest_root);

    // Two `file` connections at distinct roots — a genuine cross-root pair.
    let stack = BrokerStackFixture::new()
        .file(&source_root)
        .file(&dest_root)
        .build_stack()
        .await;
    let broker = Broker::new(stack);

    let source = address::join_relative(&source_prefix, "src.bin").unwrap();
    let destination = address::join_relative(&dest_prefix, "dst.bin").unwrap();
    let payload = vec![7u8; 256 * 1024]; // modest: bounded buffering, no OOM.
    broker
        .write(
            &default_context(),
            source.clone(),
            Body::Bytes(payload.clone()),
            WriteOptions::default(),
        )
        .await
        .unwrap();

    let result = broker
        .copy(
            &default_context(),
            source,
            destination.clone(),
            ovstorage::CopyOptions::default(),
        )
        .await
        .expect("a modest cross-root copy must complete cleanly (bounded, not OOM)");
    // The whole object is accounted for at the destination.
    assert_eq!(result.info.size, Some(payload.len() as u64));

    // Read the destination back to confirm the bytes landed. The `file`
    // backend answers reads with a `LocalDelegate` (direct disk access), so
    // materialize whichever form comes back.
    let bytes = {
        use futures::StreamExt;
        use ovstorage::{Layer, ReadRequest, ReadResult, Request};
        let read = broker
            .stack()
            .read(
                Request::new(ReadRequest {
                    address: destination,
                    options: Default::default(),
                }),
                None,
            )
            .await
            .unwrap();
        match read {
            ReadResult::Bytes { bytes, .. } => bytes,
            ReadResult::LocalDelegate(local) => tokio::fs::read(&local.path).await.unwrap(),
            ReadResult::Stream { mut stream, .. } => {
                let mut buf = Vec::new();
                while let Some(chunk) = stream.next().await {
                    buf.extend_from_slice(&chunk.unwrap());
                }
                buf
            }
            other => panic!("unexpected read result for the copied object: {other:?}"),
        }
    };
    assert_eq!(bytes, payload);

    drop(broker);
    let _ = std::fs::remove_dir_all(source_root);
    let _ = std::fs::remove_dir_all(dest_root);
}

/// A brokered gRPC write to an Azure route whose `WriteOpen.options.size_hint`
/// is `0` skips redirects at the in-stack follower and streams to Azure's
/// `write_stream`. Neither the broker nor Azure may buffer the whole body:
/// with the unread tail withheld by the client, the mock Azure endpoint must
/// receive a staged `Put Block` before that tail is released, and the
/// committed blob bytes must match what the client sent.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_write_to_azure_with_understated_size_hint_stages_before_client_finishes() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::{DefaultBodyLimit, Path, Query, State};
    use axum::http::header;
    use axum::response::IntoResponse;
    use axum::routing::{get, put};
    use base64::Engine as _;
    use ovstorage::{
        ConnectionRequest, LoadedLayerFactory, SecretBundle, SecretBytes, SecretValue,
    };
    use tokio::sync::Notify;

    const EMPTY_LIST_XML: &str = concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
        "<EnumerationResults><Blobs></Blobs><NextMarker /></EnumerationResults>",
    );
    const AZURE_REQUEST_ID: &str = "5e4d6c0e-201e-0042-3a1f-1f0b7c000000";

    #[derive(Default)]
    struct MockAzureState {
        uncommitted: HashMap<(String, String), Vec<u8>>,
        committed: HashMap<String, Vec<u8>>,
        staged_blocks: usize,
        block_lists: usize,
        single_puts: usize,
    }

    #[derive(Clone)]
    struct MockAzure {
        state: Arc<Mutex<MockAzureState>>,
        first_block_staged: Arc<Notify>,
    }

    fn parse_latest_block_ids(xml: &str) -> Vec<String> {
        let mut ids = Vec::new();
        let mut rest = xml;
        while let Some(start) = rest.find("<Latest>") {
            let after_start = &rest[start + "<Latest>".len()..];
            let end = after_start
                .find("</Latest>")
                .expect("well-formed <Latest> element");
            ids.push(after_start[..end].to_string());
            rest = &after_start[end + "</Latest>".len()..];
        }
        ids
    }

    async fn list_container() -> impl IntoResponse {
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/xml"),
                (
                    header::HeaderName::from_static("x-ms-request-id"),
                    AZURE_REQUEST_ID,
                ),
            ],
            EMPTY_LIST_XML,
        )
    }

    async fn put_blob(
        State(mock): State<MockAzure>,
        Path(blob): Path<String>,
        Query(params): Query<HashMap<String, String>>,
        body: bytes::Bytes,
    ) -> impl IntoResponse {
        match params.get("comp").map(String::as_str) {
            Some("block") => {
                let id = params
                    .get("blockid")
                    .expect("Put Block must carry blockid")
                    .clone();
                {
                    let mut guard = mock.state.lock().expect("mock azure state");
                    guard.uncommitted.insert((blob, id), body.to_vec());
                    guard.staged_blocks += 1;
                }
                mock.first_block_staged.notify_waiters();
            }
            Some("blocklist") => {
                let xml = std::str::from_utf8(&body).expect("UTF-8 blocklist XML");
                let ids = parse_latest_block_ids(xml);
                let mut guard = mock.state.lock().expect("mock azure state");
                let mut assembled = Vec::new();
                for id in &ids {
                    let block = guard
                        .uncommitted
                        .get(&(blob.clone(), id.clone()))
                        .unwrap_or_else(|| panic!("blocklist referenced missing block id {id}"));
                    assembled.extend_from_slice(block);
                }
                guard.committed.insert(blob, assembled);
                guard.block_lists += 1;
            }
            _ => {
                mock.state.lock().expect("mock azure state").single_puts += 1;
            }
        }
        (
            StatusCode::CREATED,
            [
                (header::ETAG, "\"azure-staged-etag\""),
                (header::LAST_MODIFIED, "Wed, 01 Jan 2026 00:00:00 GMT"),
                (
                    header::HeaderName::from_static("x-ms-request-id"),
                    AZURE_REQUEST_ID,
                ),
            ],
            "",
        )
    }

    let mock = MockAzure {
        state: Arc::new(Mutex::new(MockAzureState::default())),
        first_block_staged: Arc::new(Notify::new()),
    };
    let app = Router::new()
        .route("/bkt", get(list_container))
        .route("/bkt/{*blob}", put(put_blob))
        .layer(DefaultBodyLimit::disable())
        .with_state(mock.clone());
    let azure_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock azure endpoint");
    let azure_endpoint = format!("http://{}", azure_listener.local_addr().unwrap());
    let azure_server = tokio::spawn(async move {
        let _ = axum::serve(azure_listener, app).await;
    });

    let mut config = HashMap::new();
    config.insert("account".into(), ConfigValue::String("acct".into()));
    config.insert("container".into(), ConfigValue::String("bkt".into()));
    config.insert("blob_endpoint".into(), ConfigValue::String(azure_endpoint));
    let mut credentials = SecretBundle::default();
    let encoded_key = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
    credentials.fields.insert(
        "account_key".into(),
        SecretValue::Bytes(SecretBytes(encoded_key.into_bytes())),
    );
    let broker_stack = BrokerStackFixture::new()
        .extra_factory(LoadedLayerFactory::Backend(Arc::new(
            ovstorage_plugin_azure::AzureLayerFactory::default(),
        )))
        .connection(ConnectionRequest {
            backend_kind: "azure".into(),
            config,
            credentials,
            persist: false,
            display_name: None,
        })
        .build_stack()
        .await;
    let broker = Arc::new(Broker::new(broker_stack));
    let server = spawn_broker_grpc_tcp_listener(broker, "127.0.0.1:0".parse().unwrap()).unwrap();
    let channel =
        tonic::transport::Endpoint::from_shared(format!("http://{}", server.local_addr()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut client = pb::broker_service_client::BrokerServiceClient::new(channel)
        .max_decoding_message_size(protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE);

    const FRAME: usize = 1024 * 1024;
    const PREFIX_FRAMES: usize = 5;
    const TOTAL_FRAMES: usize = 12;
    const TOTAL: usize = FRAME * TOTAL_FRAMES;

    let (tx, rx) = tokio::sync::mpsc::channel::<pb::WriteRequest>(16);
    let write_task = tokio::spawn(async move {
        let mut responses = client
            .write(tonic::Request::new(
                tokio_stream::wrappers::ReceiverStream::new(rx),
            ))
            .await
            .expect("brokered Azure write with size_hint=0 must succeed")
            .into_inner();
        responses
            .message()
            .await
            .expect("write response stream")
            .expect("terminal write response frame")
    });

    let object = address::parse("azure://acct/bkt/understated.bin").unwrap();
    tx.send(pb::WriteRequest {
        step: Some(pb::write_request::Step::Open(pb::WriteOpen {
            address: ovstorage_broker_protocol::object_address_to_proto(&object),
            options: Some(ovstorage_broker_protocol::write_options_to_proto(
                &WriteOptions {
                    size_hint: Some(0),
                    ..Default::default()
                },
            )),
        })),
    })
    .await
    .unwrap();

    // Send 5 × 1 MiB (past the broker's 1 MiB stream threshold and Azure's
    // 4 MiB single-put threshold), while withholding frames 5..12.
    for frame in 0..PREFIX_FRAMES {
        tx.send(pb::WriteRequest {
            step: Some(pb::write_request::Step::Chunk(
                (frame * FRAME..(frame + 1) * FRAME)
                    .map(large_write_pattern_byte)
                    .collect(),
            )),
        })
        .await
        .unwrap();
    }

    // Require the mock Azure endpoint to receive a staged block BEFORE the
    // withheld tail is released. If either the broker or Azure buffered the
    // whole stream, this wait would time out.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let notified = mock.first_block_staged.notified();
            if mock.state.lock().expect("mock azure state").staged_blocks >= 1 {
                return;
            }
            notified.await;
        }
    })
    .await
    .expect("mock Azure endpoint must receive a staged block before the client releases the tail");

    {
        let guard = mock.state.lock().expect("mock azure state");
        assert!(guard.staged_blocks >= 1);
        assert_eq!(
            guard.single_puts, 0,
            "an understated hint must not trigger single Put Blob"
        );
    }

    // Release the withheld tail and finish the gRPC request stream.
    for frame in PREFIX_FRAMES..TOTAL_FRAMES {
        tx.send(pb::WriteRequest {
            step: Some(pb::write_request::Step::Chunk(
                (frame * FRAME..(frame + 1) * FRAME)
                    .map(large_write_pattern_byte)
                    .collect(),
            )),
        })
        .await
        .unwrap();
    }
    drop(tx);

    let response = tokio::time::timeout(Duration::from_secs(30), write_task)
        .await
        .expect("brokered Azure write completes once tail is released")
        .unwrap();
    let Some(pb::write_response::Step::Done(done)) = response.step else {
        panic!("expected a terminal Done write response, got {response:?}");
    };
    let _ = protocol::write_result_from_proto(Some(done)).unwrap();

    {
        let guard = mock.state.lock().expect("mock azure state");
        assert_eq!(guard.single_puts, 0, "no single Put Blob may be sent");
        assert_eq!(
            guard.staged_blocks, 3,
            "12 MiB must stage three 4 MiB blocks"
        );
        assert_eq!(guard.block_lists, 1, "staged blocks must commit once");
        let committed = guard
            .committed
            .get("understated.bin")
            .expect("committed blob bytes present");
        assert_eq!(committed.len(), TOTAL, "every streamed byte must commit");
        if let Some(offset) = committed
            .iter()
            .enumerate()
            .position(|(offset, byte)| *byte != large_write_pattern_byte(offset))
        {
            panic!("committed Azure blob differs from the upload at byte {offset}");
        }
    }

    shutdown_test_server(server).await;
    azure_server.abort();
}
