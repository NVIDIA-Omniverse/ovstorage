// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Composed S3 transfers use native copy to preserve object metadata and checksums.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ovstorage_plugin::{
    BackendFactory, ConfigValue, ConnectionAuthState, ConnectionRequest, CopyOptions, CopyRequest,
    ErrorCode, IfDestExists, LayerConfig, LayerConnectionRequest, LayerHandle, RenameOptions,
    RenameRequest, Request, SecretBundle, SecretBytes, SecretValue, StatOptions, StatRequest,
    WrapperFactory, address,
};
use ovstorage_plugin_core::CopyRenameFallbackWrapperFactory;
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_s3::S3LayerFactory;
use ovstorage_plugin_test::{CapturedRequest, PollingListener};
use sha2::{Digest, Sha256};

const SOURCE: &[u8] = b"source payload";

#[derive(Clone, Debug, PartialEq, Eq)]
struct Object {
    bytes: Vec<u8>,
    etag: String,
    headers: Vec<(String, String)>,
}

impl Object {
    fn new(bytes: &[u8], etag: &str) -> Self {
        Self {
            bytes: bytes.to_vec(),
            etag: etag.into(),
            headers: Vec::new(),
        }
    }

    fn with_metadata(bytes: &[u8], etag: &str) -> Self {
        let mut object = Self::new(bytes, etag);
        object.headers = [
            ("x-amz-meta-owner", "fixture-owner"),
            ("Content-Type", "application/octet-stream"),
            ("Cache-Control", "max-age=3600"),
            ("Content-Disposition", "attachment; filename=asset.bin"),
            ("Content-Language", "en"),
            ("Expires", "Thu, 01 Jan 2026 00:00:00 GMT"),
        ]
        .into_iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
        object.headers.push((
            "x-amz-checksum-sha256".into(),
            aws_smithy_types::base64::encode(Sha256::digest(bytes)),
        ));
        object
    }
}

struct StoreState {
    objects: HashMap<String, Object>,
    requests: Vec<CapturedRequest>,
}

/// CopyObject ignores destination conditions and PutObject replaces metadata.
struct Store {
    endpoint: String,
    state: Arc<Mutex<StoreState>>,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Store {
    fn spawn(existing_destination: bool) -> Self {
        let mut objects =
            HashMap::from([("source.txt".into(), Object::with_metadata(SOURCE, "source"))]);
        if existing_destination {
            objects.insert(
                "dest.txt".into(),
                Object::with_metadata(b"original", "current"),
            );
        }
        let state = Arc::new(Mutex::new(StoreState {
            objects,
            requests: Vec::new(),
        }));
        let listener = PollingListener::bind_loopback().expect("bind store");
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_state = state.clone();
        let worker_shutdown = shutdown.clone();
        let worker = thread::spawn(move || {
            while let Some((mut stream, _)) = listener
                .accept_while(|| !worker_shutdown.load(Ordering::Acquire))
                .expect("accept store request")
            {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                if let Some(request) = read_request(&mut stream) {
                    let response = dispatch(&mut worker_state.lock().unwrap(), &request);
                    let _ = stream.write_all(&response);
                }
            }
        });
        Self {
            endpoint,
            state,
            shutdown,
            worker: Some(worker),
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().expect("store worker");
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Option<CapturedRequest> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    loop {
        line.clear();
        reader.read_line(&mut line).ok()?;
        if line.trim().is_empty() {
            break;
        }
        let (name, value) = line.trim().split_once(':')?;
        headers.push((name.to_string(), value.trim().to_string()));
    }
    let mut request = CapturedRequest {
        method,
        path,
        headers,
        body: Vec::new(),
    };
    let size = request
        .header("content-length")
        .unwrap_or("0")
        .parse()
        .ok()?;
    request.body.resize(size, 0);
    reader.read_exact(&mut request.body).ok()?;
    Some(request)
}

fn response(status: &str, body: &[u8], etag: Option<&str>, head_size: Option<usize>) -> Vec<u8> {
    response_with_headers(status, body, etag, head_size, &[])
}

fn response_with_headers(
    status: &str,
    body: &[u8],
    etag: Option<&str>,
    head_size: Option<usize>,
    headers: &[(String, String)],
) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
        head_size.unwrap_or(body.len())
    );
    if let Some(etag) = etag {
        result.push_str(&format!("ETag: \"{etag}\"\r\n"));
    }
    for (name, value) in headers {
        result.push_str(&format!("{name}: {value}\r\n"));
    }
    result.push_str("\r\n");
    let mut result = result.into_bytes();
    result.extend_from_slice(body);
    result
}

fn dispatch(state: &mut StoreState, request: &CapturedRequest) -> Vec<u8> {
    state.requests.push(request.clone());
    let path = request.path.split('?').next().unwrap();
    let key = path.strip_prefix("/bkt/").unwrap_or("");
    if key.is_empty() && request.method == "GET" {
        return response(
            "200 OK",
            b"<ListBucketResult><Name>bkt</Name><IsTruncated>false</IsTruncated></ListBucketResult>",
            None,
            None,
        );
    }
    match request.method.as_str() {
        "HEAD" | "GET" => match state.objects.get(key) {
            Some(object) if request.method == "HEAD" => response_with_headers(
                "200 OK",
                b"",
                Some(&object.etag),
                Some(object.bytes.len()),
                &object.headers,
            ),
            Some(object) => response_with_headers(
                "200 OK",
                &object.bytes,
                Some(&object.etag),
                None,
                &object.headers,
            ),
            None => response("404 Not Found", b"", None, None),
        },
        "PUT" if request.header("x-amz-copy-source").is_some() => {
            // A server-side copy accepts even false destination conditions.
            let mut object = state
                .objects
                .get("source.txt")
                .expect("copy source")
                .clone();
            object.etag = "copied".into();
            state.objects.insert(key.into(), object);
            response(
                "200 OK",
                b"<CopyObjectResult><ETag>\"copied\"</ETag><LastModified>2026-01-01T00:00:00.000Z</LastModified></CopyObjectResult>",
                None,
                None,
            )
        }
        "PUT" => {
            let current = state.objects.get(key);
            let fail_existing = request.header("if-none-match") == Some("*") && current.is_some();
            let fail_match = request.header("if-match").is_some_and(|expected| {
                current.is_none_or(|object| expected != format!("\"{}\"", object.etag))
            });
            if fail_existing || fail_match {
                return response(
                    "412 Precondition Failed",
                    b"<Error><Code>PreconditionFailed</Code></Error>",
                    current.map(|object| object.etag.as_str()),
                    None,
                );
            }
            let mut object = Object::new(&request.body, "copied");
            // The generic fallback carries only the headers it can express;
            // omitted native metadata and checksums are lost on this write.
            object.headers = request
                .headers
                .iter()
                .filter(|(name, _)| {
                    let name = name.to_ascii_lowercase();
                    name.starts_with("x-amz-meta-")
                        || name.starts_with("x-amz-checksum-")
                        || matches!(
                            name.as_str(),
                            "content-type"
                                | "cache-control"
                                | "content-disposition"
                                | "content-language"
                                | "expires"
                        )
                })
                .cloned()
                .collect();
            state.objects.insert(key.into(), object);
            response("200 OK", b"", Some("copied"), None)
        }
        "DELETE" => {
            state.objects.remove(key);
            response("204 No Content", b"", None, None)
        }
        _ => response("400 Bad Request", b"unexpected request", None, None),
    }
}

async fn fallback_stack(store: &Store) -> LayerHandle {
    let layer = S3LayerFactory::default()
        .create_backend("s3", &LayerConfig::new(), None)
        .await
        .expect("S3 layer");
    let mut credentials = SecretBundle::default();
    for (key, value) in [
        ("aws_access_key_id", "AKIATESTFIXTURE"),
        ("aws_secret_access_key", "synthetic-secret"),
    ] {
        credentials.fields.insert(
            key.into(),
            SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
        );
    }
    let config = HashMap::from([
        ("bucket".into(), ConfigValue::String("bkt".into())),
        ("region".into(), ConfigValue::String("us-east-1".into())),
        (
            "endpoint".into(),
            ConfigValue::String(store.endpoint.clone()),
        ),
        (
            "compatibility_profile".into(),
            ConfigValue::String("custom".into()),
        ),
        ("force_path_style".into(), ConfigValue::Bool(true)),
    ]);
    let connection = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "s3".into(),
                connection: ConnectionRequest {
                    backend_kind: "s3".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("add S3 connection");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    let follower = RedirectFollowerWrapperFactory
        .create_wrapper("follower", &LayerConfig::new(), layer, None)
        .await
        .expect("redirect follower");
    CopyRenameFallbackWrapperFactory
        .create_wrapper("fallback", &LayerConfig::new(), follower, None)
        .await
        .expect("copy/rename fallback")
}

async fn transfer(
    stack: &LayerHandle,
    rename: bool,
    if_dest: IfDestExists,
) -> ovstorage_plugin::Result<()> {
    let source = address::parse("s3://bkt/source.txt").unwrap();
    let destination = address::parse("s3://bkt/dest.txt").unwrap();
    if rename {
        stack
            .rename(
                Request::new(RenameRequest {
                    source,
                    destination,
                    options: RenameOptions {
                        if_dest,
                        ..Default::default()
                    },
                }),
                None,
            )
            .await
    } else {
        stack
            .copy(
                Request::new(CopyRequest {
                    source,
                    destination,
                    options: CopyOptions {
                        if_dest,
                        ..Default::default()
                    },
                }),
                None,
            )
            .await
            .map(|_| ())
    }
}

/// The fallback wrapper asks the plugin first and checks object identity only
/// when emulating rename, so the plugin must refuse a self-rename. The store
/// accepts a self-copy and removes the object on DELETE.
#[tokio::test]
async fn self_rename_is_refused_and_the_object_remains_available() {
    let store = Store::spawn(false);
    let stack = fallback_stack(&store).await;
    let expected = store.state.lock().unwrap().objects.clone();
    store.state.lock().unwrap().requests.clear();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: address::parse("s3://bkt/source.txt").unwrap(),
                destination: address::parse("s3://bkt/source.txt").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("the stack must refuse a self-rename");
    assert_eq!(error.code(), ErrorCode::InvalidArgument);

    {
        let state = store.state.lock().unwrap();
        assert!(
            state.requests.is_empty(),
            "self-rename sent requests to the store: {:?}",
            state.requests
        );
        assert_eq!(state.objects, expected);
    }

    let info = stack
        .stat(
            Request::new(StatRequest {
                address: address::parse("s3://bkt/source.txt").unwrap(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .expect("the object must survive a refused self-rename");
    assert_eq!(info.size, Some(SOURCE.len() as u64));
}

#[tokio::test]
async fn conditional_copy_and_rename_preserve_native_metadata() {
    for rename in [false, true] {
        for match_etag in [false, true] {
            let store = Store::spawn(match_etag);
            let stack = fallback_stack(&store).await;
            let mut expected = store.state.lock().unwrap().objects.clone();
            let mut copied = expected.get("source.txt").unwrap().clone();
            copied.etag = "copied".into();
            expected.insert("dest.txt".into(), copied);
            if rename {
                expected.remove("source.txt");
            }
            store.state.lock().unwrap().requests.clear();
            let if_dest = if match_etag {
                IfDestExists::MatchEtag("current".into())
            } else {
                IfDestExists::Fail
            };
            transfer(&stack, rename, if_dest)
                .await
                .expect("native conditional transfer preserves metadata");
            let state = store.state.lock().unwrap();
            assert_eq!(
                state.objects, expected,
                "native metadata and checksums are preserved"
            );
            assert_eq!(state.requests.len(), 2 + usize::from(rename));
            assert_eq!(state.requests[0].method, "HEAD");
            assert_eq!(
                state.requests[0].path.split('?').next(),
                Some("/bkt/dest.txt")
            );
            let copy = &state.requests[1];
            assert_eq!(copy.method, "PUT");
            assert_eq!(copy.path.split('?').next(), Some("/bkt/dest.txt"));
            assert_eq!(copy.header("x-amz-copy-source"), Some("/bkt/source.txt"));
            if match_etag {
                assert_eq!(copy.header("if-match"), Some("\"current\""));
                assert_eq!(copy.header("if-none-match"), None);
            } else {
                assert_eq!(copy.header("if-none-match"), Some("*"));
                assert_eq!(copy.header("if-match"), None);
            }
            if rename {
                assert_eq!(state.requests[2].method, "DELETE");
                assert_eq!(
                    state.requests[2].path.split('?').next(),
                    Some("/bkt/source.txt")
                );
            }
        }
    }
}

#[tokio::test]
async fn conditional_conflicts_preserve_source_and_destination() {
    for rename in [false, true] {
        for (if_dest, expected_code) in [
            (IfDestExists::Fail, ErrorCode::AlreadyExists),
            (
                IfDestExists::MatchEtag("stale".into()),
                ErrorCode::PreconditionFailed,
            ),
        ] {
            let store = Store::spawn(true);
            let stack = fallback_stack(&store).await;
            let expected = store.state.lock().unwrap().objects.clone();
            store.state.lock().unwrap().requests.clear();
            let error = transfer(&stack, rename, if_dest)
                .await
                .expect_err("HEAD conflict stops native copy and fallback");
            assert_eq!(error.code(), expected_code);
            let state = store.state.lock().unwrap();
            assert_eq!(
                state.objects, expected,
                "source and destination bytes, metadata and checksums are preserved"
            );
            assert_only_destination_head(&state.requests);
        }
    }
}

#[tokio::test]
async fn unconditional_copy_and_rename_preserve_native_metadata() {
    for rename in [false, true] {
        let store = Store::spawn(true);
        let stack = fallback_stack(&store).await;
        let mut expected = store.state.lock().unwrap().objects.clone();
        let mut copied = expected.get("source.txt").unwrap().clone();
        copied.etag = "copied".into();
        expected.insert("dest.txt".into(), copied);
        if rename {
            expected.remove("source.txt");
        }
        store.state.lock().unwrap().requests.clear();
        transfer(&stack, rename, IfDestExists::Overwrite)
            .await
            .expect("native unconditional transfer preserves metadata");
        let state = store.state.lock().unwrap();
        assert_eq!(state.objects, expected);
        assert_eq!(state.requests.len(), 1 + usize::from(rename));
        let copy = &state.requests[0];
        assert_eq!(copy.method, "PUT");
        assert_eq!(copy.path.split('?').next(), Some("/bkt/dest.txt"));
        assert_eq!(copy.header("x-amz-copy-source"), Some("/bkt/source.txt"));
        if rename {
            assert_eq!(state.requests[1].method, "DELETE");
            assert_eq!(
                state.requests[1].path.split('?').next(),
                Some("/bkt/source.txt")
            );
        }
    }
}

fn assert_only_destination_head(requests: &[CapturedRequest]) {
    assert_eq!(
        requests.len(),
        1,
        "no fallback reads or writes: {requests:?}"
    );
    assert_eq!(requests[0].method, "HEAD");
    assert_eq!(requests[0].path.split('?').next(), Some("/bkt/dest.txt"));
}
