// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Multipart write state-machine fixture; `Initiate`/`Complete` served by an in-process listener.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ovstorage_plugin::{
    BackendId, ConfigValue, ErrorCode, IfDestExists, RedirectResult, RedirectResultBatch,
    UserMetadata, WriteOptions, address,
};
use ovstorage_plugin::{ResolvedTarget, WriteStep};
use ovstorage_plugin_s3::{AwsCredentials, S3Backend};
use ovstorage_plugin_test::{CapturedRequest, Responder, Route, ScriptedResponse};

const INITIATE_PATH: &str = "/bkt/big.bin?uploads";
const UPLOAD_ID_QUERY: &str = "uploadId=UPLOAD-FIXTURE";
const INITIATE_BODY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
    <InitiateMultipartUploadResult>\
        <Bucket>bkt</Bucket><Key>big.bin</Key>\
        <UploadId>UPLOAD-FIXTURE</UploadId>\
    </InitiateMultipartUploadResult>";

fn xml_response(status: u16, body: &str) -> ScriptedResponse {
    ScriptedResponse {
        status,
        headers: vec![("content-type".into(), "application/xml".into())],
        body: body.as_bytes().to_vec(),
    }
}

fn empty_response(status: u16) -> ScriptedResponse {
    ScriptedResponse {
        status,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

fn spawn_s3_fixture(complete_response: Option<ScriptedResponse>, serve_abort: bool) -> Responder {
    let mut routes = vec![Route::new(
        "POST",
        INITIATE_PATH,
        xml_response(200, INITIATE_BODY),
    )];
    if let Some(response) = complete_response {
        // The SDK prepends `x-id=CompleteMultipartUpload` before `uploadId`.
        // The Initiate route above wins first-match for its `?uploads` path.
        routes.push(Route::new("POST", "/bkt/big.bin?", response));
    }
    if serve_abort {
        // The SDK prepends `x-id=AbortMultipartUpload` before `uploadId`.
        routes.push(Route::new("DELETE", "/bkt/big.bin?", empty_response(204)));
    }
    Responder::start(routes).expect("start S3 fixture")
}

async fn wait_for_request(
    fixture: &Responder,
    predicate: impl Fn(&CapturedRequest) -> bool,
) -> bool {
    for _ in 0..100 {
        if fixture.captures().iter().any(&predicate) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test]
async fn write_returns_redirect_batch_then_continue_write_completes() {
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <CompleteMultipartUploadResult>\
            <Bucket>bkt</Bucket><Key>big.bin</Key>\
            <ETag>\"final-etag\"</ETag>\
        </CompleteMultipartUploadResult>";
    let fixture = spawn_s3_fixture(Some(xml_response(200, body)), false);
    let endpoint = format!("http://{}", fixture.addr());

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));

    let target = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin").unwrap(),
    };

    // Above the 100 MiB multipart-redirect threshold; size_hint drives part planning.
    let body_bytes_len = 128 * 1024 * 1024_u64;
    let body_bytes = vec![0xABu8; body_bytes_len as usize];
    let opts = WriteOptions {
        size_hint: Some(body_bytes.len() as u64),
        ..WriteOptions::default()
    };
    let batch = backend
        .write_redirect(target.clone(), opts, None)
        .await
        .expect("write_redirect should return a multipart batch");
    assert!(batch.redirects.len() >= 2, "expected multiple parts");
    assert!(
        !batch.continuation.is_empty(),
        "continuation must be non-empty"
    );

    let results: Vec<RedirectResult> = batch
        .redirects
        .iter()
        .enumerate()
        .map(|(idx, _)| RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), format!("\"part-etag-{}\"", idx + 1))],
            captured_body: Vec::new(),
        })
        .collect();
    let result_batch = RedirectResultBatch { results };

    let next = backend
        .continue_write(target, batch, result_batch, None)
        .await
        .expect("continue_write should return Done");
    let result = match next {
        WriteStep::Done(result) => result,
        WriteStep::Redirects(_) => panic!("expected Done after final part batch"),
    };
    assert_eq!(result.info.etag.as_deref(), Some("final-etag"));
    assert_eq!(result.info.size, Some(body_bytes.len() as u64));
}

#[tokio::test]
async fn single_put_continue_write_returns_version_size_and_metadata() {
    let fixture = spawn_s3_fixture(None, false);
    let endpoint = format!("http://{}", fixture.addr());
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));
    let target = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/small.bin").unwrap(),
    };
    let mut metadata = UserMetadata::new();
    metadata.insert("owner".into(), "test".into());
    let batch = backend
        .write_redirect(
            target.clone(),
            WriteOptions {
                size_hint: Some(17),
                user_metadata: Some(metadata.clone()),
                ..WriteOptions::default()
            },
            None,
        )
        .await
        .expect("single PUT redirect");
    assert_eq!(batch.redirects.len(), 1);
    assert_eq!(
        batch.redirects[0].body_source,
        ovstorage_plugin::RedirectBodySource::UserBytes { offset: 0, len: 17 }
    );
    let step = backend
        .continue_write(
            target,
            batch,
            RedirectResultBatch {
                results: vec![RedirectResult {
                    status_code: 200,
                    captured_headers: vec![
                        ("ETag".into(), "\"put-etag\"".into()),
                        ("x-amz-version-id".into(), "version-42".into()),
                    ],
                    captured_body: Vec::new(),
                }],
            },
            None,
        )
        .await
        .expect("single PUT completion");
    let WriteStep::Done(result) = step else {
        panic!("expected completed write");
    };
    assert_eq!(result.info.etag.as_deref(), Some("put-etag"));
    assert_eq!(result.info.version.as_deref(), Some("version-42"));
    assert_eq!(result.info.size, Some(17));
    assert_eq!(result.info.user_metadata, Some(metadata));
}

#[tokio::test]
async fn write_arms_return_consistent_no_overwrite_and_object_info() {
    let complete_body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <CompleteMultipartUploadResult>\
            <Bucket>bkt</Bucket><Key>multipart.bin</Key>\
            <ETag>\"multipart-etag\"</ETag>\
        </CompleteMultipartUploadResult>";
    let fixture = Responder::start(vec![
        Route::new(
            "POST",
            "/bkt/multipart.bin?uploads",
            xml_response(200, INITIATE_BODY),
        ),
        Route::sequence(
            "POST",
            "/bkt/multipart.bin?",
            vec![
                ScriptedResponse {
                    status: 200,
                    headers: vec![
                        ("content-type".into(), "application/xml".into()),
                        ("x-amz-version-id".into(), "version-42".into()),
                    ],
                    body: complete_body.as_bytes().to_vec(),
                },
                empty_response(412),
            ],
        ),
        Route::sequence(
            "PUT",
            "/bkt/inline.bin",
            vec![
                ScriptedResponse {
                    status: 200,
                    headers: vec![
                        ("ETag".into(), "\"inline-etag\"".into()),
                        ("x-amz-version-id".into(), "version-42".into()),
                    ],
                    body: Vec::new(),
                },
                empty_response(412),
            ],
        ),
    ])
    .expect("start conformance fixture");
    let endpoint = format!("http://{}", fixture.addr());
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = S3Backend::with_credentials(parsed, credentials).expect("backend init");
    let make_target = |key: &str| ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse(&format!("s3://bkt/{key}")).unwrap(),
    };
    let mut metadata = UserMetadata::new();
    metadata.insert("owner".into(), "test".into());
    let options = |size| WriteOptions {
        size_hint: Some(size),
        if_dest: IfDestExists::Fail,
        user_metadata: Some(metadata.clone()),
        ..WriteOptions::default()
    };

    // Inline PutObject: compare both the successful ObjectInfo and 412 mapping.
    let inline_target = make_target("inline.bin");
    let inline = backend
        .write(inline_target.clone(), vec![0; 17], options(17), None)
        .await
        .expect("inline write");
    assert_eq!(inline.info.version.as_deref(), Some("version-42"));
    assert_eq!(inline.info.size, Some(17));
    assert_eq!(inline.info.user_metadata, Some(metadata.clone()));
    let inline_error = backend
        .write(inline_target, vec![0; 17], options(17), None)
        .await
        .expect_err("inline no-overwrite refusal");

    // Single presigned PutObject: identical size, metadata, and no-overwrite input.
    let single_target = make_target("single.bin");
    let single_batch = backend
        .write_redirect(single_target.clone(), options(17), None)
        .await
        .expect("single PUT redirect");
    let single_success = RedirectResultBatch {
        results: vec![RedirectResult {
            status_code: 200,
            captured_headers: vec![
                ("ETag".into(), "\"single-etag\"".into()),
                ("x-amz-version-id".into(), "version-42".into()),
            ],
            captured_body: Vec::new(),
        }],
    };
    let WriteStep::Done(single) = backend
        .continue_write(single_target.clone(), single_batch, single_success, None)
        .await
        .expect("single PUT completion")
    else {
        panic!("expected completed single PUT");
    };
    assert_eq!(single.info.version.as_deref(), Some("version-42"));
    assert_eq!(single.info.size, Some(17));
    assert_eq!(single.info.user_metadata, Some(metadata.clone()));
    let single_batch = backend
        .write_redirect(single_target.clone(), options(17), None)
        .await
        .expect("single PUT redirect for refusal");
    let single_error = backend
        .continue_write(
            single_target,
            single_batch,
            RedirectResultBatch {
                results: vec![RedirectResult {
                    status_code: 412,
                    captured_headers: Vec::new(),
                    captured_body: Vec::new(),
                }],
            },
            None,
        )
        .await
        .expect_err("single PUT no-overwrite refusal");

    // Multipart uses the same options; its larger size selects this arm.
    let multipart_size = 128 * 1024 * 1024_u64;
    let multipart_target = make_target("multipart.bin");
    let multipart_batch = backend
        .write_redirect(multipart_target.clone(), options(multipart_size), None)
        .await
        .expect("multipart redirect");
    let multipart_results = RedirectResultBatch {
        results: multipart_batch
            .redirects
            .iter()
            .enumerate()
            .map(|(index, _)| RedirectResult {
                status_code: 200,
                captured_headers: vec![("ETag".into(), format!("\"part-{index}\""))],
                captured_body: Vec::new(),
            })
            .collect(),
    };
    let WriteStep::Done(multipart) = backend
        .continue_write(
            multipart_target.clone(),
            multipart_batch,
            multipart_results,
            None,
        )
        .await
        .expect("multipart completion")
    else {
        panic!("expected completed multipart write");
    };
    assert_eq!(multipart.info.version.as_deref(), Some("version-42"));
    assert_eq!(multipart.info.size, Some(multipart_size));
    assert_eq!(multipart.info.user_metadata, Some(metadata.clone()));
    let multipart_batch = backend
        .write_redirect(multipart_target.clone(), options(multipart_size), None)
        .await
        .expect("multipart redirect for refusal");
    let multipart_results = RedirectResultBatch {
        results: multipart_batch
            .redirects
            .iter()
            .map(|_| RedirectResult {
                status_code: 200,
                captured_headers: vec![("ETag".into(), "\"part-etag\"".into())],
                captured_body: Vec::new(),
            })
            .collect(),
    };
    let multipart_error = backend
        .continue_write(multipart_target, multipart_batch, multipart_results, None)
        .await
        .expect_err("multipart no-overwrite refusal");

    // All arms use IfDestExists::Fail and the same metadata. Assert the
    // returned version and metadata agree across them; sizes reflect each
    // arm's actual input length (multipart necessarily crosses the threshold).
    assert_eq!(single.info.version, inline.info.version);
    assert_eq!(multipart.info.version, inline.info.version);
    assert_eq!(single.info.user_metadata, inline.info.user_metadata);
    assert_eq!(multipart.info.user_metadata, inline.info.user_metadata);
    assert_eq!(single.info.size, inline.info.size);
    assert_eq!(inline.info.size, Some(17));
    assert_eq!(single.info.size, Some(17));
    assert_eq!(multipart.info.size, Some(multipart_size));

    assert_eq!(inline_error.code(), ErrorCode::AlreadyExists);
    assert_eq!(single_error.code(), inline_error.code());
    assert_eq!(multipart_error.code(), inline_error.code());
}

#[tokio::test]
async fn single_put_no_overwrite_412_maps_already_exists() {
    let fixture = spawn_s3_fixture(None, false);
    let endpoint = format!("http://{}", fixture.addr());
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));
    let target = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/small.bin").unwrap(),
    };
    let batch = backend
        .write_redirect(
            target.clone(),
            WriteOptions {
                size_hint: Some(17),
                if_dest: IfDestExists::Fail,
                ..WriteOptions::default()
            },
            None,
        )
        .await
        .expect("single PUT redirect");
    let err = backend
        .continue_write(
            target,
            batch,
            RedirectResultBatch {
                results: vec![RedirectResult {
                    status_code: 412,
                    captured_headers: Vec::new(),
                    captured_body: Vec::new(),
                }],
            },
            None,
        )
        .await
        .expect_err("no-overwrite must refuse existing object");
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
}

#[tokio::test]
async fn continue_write_aborts_multipart_when_part_etag_is_missing() {
    let fixture = spawn_s3_fixture(None, true);
    let endpoint = format!("http://{}", fixture.addr());

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));

    let target = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin").unwrap(),
    };

    let body_bytes_len = 128 * 1024 * 1024_u64;
    let opts = WriteOptions {
        size_hint: Some(body_bytes_len),
        ..WriteOptions::default()
    };
    let batch = backend
        .write_redirect(target.clone(), opts, None)
        .await
        .expect("write_redirect should return a multipart batch");
    assert!(batch.redirects.len() >= 2);

    // Second result missing ETag header simulates a proxy race; the orphan upload must be aborted.
    let results: Vec<RedirectResult> = batch
        .redirects
        .iter()
        .enumerate()
        .map(|(idx, _)| RedirectResult {
            status_code: 200,
            captured_headers: if idx == 0 {
                vec![("etag".into(), "\"part-etag-1\"".into())]
            } else {
                Vec::new()
            },
            captured_body: Vec::new(),
        })
        .collect();
    let result_batch = RedirectResultBatch { results };

    let err = backend
        .continue_write(target, batch, result_batch, None)
        .await
        .expect_err("missing ETag must surface as an error");
    assert!(
        err.to_string().contains("ETag"),
        "expected ETag error, got: {err}"
    );

    assert!(
        wait_for_request(&fixture, |request| {
            request.method == "DELETE" && request.path.contains(UPLOAD_ID_QUERY)
        })
        .await,
        "AbortMultipartUpload (DELETE ?uploadId=) must fire when a part is missing an ETag; \
         captures: {:?}",
        fixture.captures(),
    );
}

#[tokio::test]
async fn continue_write_maps_captured_part_error_and_aborts_multipart() {
    const SIGNING_MATERIAL: &str =
        "StringToSign=FAKE-STRING-TO-SIGN; AWSAccessKeyId=AKIAFAKESIGNINGKEY";

    let fixture = spawn_s3_fixture(None, true);
    let endpoint = format!("http://{}", fixture.addr());

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));

    let target = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin").unwrap(),
    };
    let opts = WriteOptions {
        size_hint: Some(128 * 1024 * 1024_u64),
        ..WriteOptions::default()
    };
    let batch = backend
        .write_redirect(target.clone(), opts, None)
        .await
        .expect("write_redirect should return a multipart batch");
    assert!(batch.redirects.len() >= 2, "expected multiple parts");
    assert!(
        batch
            .redirects
            .iter()
            .all(|redirect| redirect.result_capture.body_max_bytes > 0),
        "every UploadPart redirect must capture a bounded error body"
    );

    let error_body = format!(
        "<Error><Code>SignatureDoesNotMatch</Code><Message>{SIGNING_MATERIAL}</Message></Error>"
    );
    let results: Vec<RedirectResult> = batch
        .redirects
        .iter()
        .enumerate()
        .map(|(idx, _)| {
            if idx == 0 {
                RedirectResult {
                    status_code: 403,
                    captured_headers: Vec::new(),
                    captured_body: error_body.as_bytes().to_vec(),
                }
            } else {
                RedirectResult {
                    status_code: 200,
                    captured_headers: vec![("etag".into(), format!("\"part-etag-{}\"", idx + 1))],
                    captured_body: Vec::new(),
                }
            }
        })
        .collect();

    let err = backend
        .continue_write(target, batch, RedirectResultBatch { results }, None)
        .await
        .expect_err("a failed UploadPart must surface as an error");
    assert_eq!(err.code(), ErrorCode::PermissionDenied);
    assert!(
        err.message().contains("SignatureDoesNotMatch"),
        "the provider error code must be preserved; got: {err}"
    );
    assert!(
        !err.message().contains(SIGNING_MATERIAL),
        "the provider Message must not escape; got: {err}"
    );

    assert!(
        wait_for_request(&fixture, |request| {
            request.method == "DELETE" && request.path.contains(UPLOAD_ID_QUERY)
        })
        .await,
        "AbortMultipartUpload (DELETE ?uploadId=) must fire after a failed part; captures: {:?}",
        fixture.captures(),
    );
}

/// S3 can answer `CompleteMultipartUpload` with HTTP 200 carrying an embedded
/// `<Error>` envelope. `InvalidPart` is a terminal commit failure, so it must
/// surface as `ObjectModified` — not a retryable `Transient` (the regression
/// that arose from mapping the raw 200 status). The orphaned upload is aborted.
#[tokio::test]
async fn complete_multipart_upload_200_error_envelope_maps_object_modified() {
    // HTTP 200 with an `<Error>` body — the S3 "200 OK error" quirk.
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <Error>\
            <Code>InvalidPart</Code>\
            <Message>One or more of the specified parts could not be found</Message>\
            <RequestId>fixture-req</RequestId>\
            <HostId>fixture-host</HostId>\
        </Error>";
    let fixture = spawn_s3_fixture(Some(xml_response(200, body)), true);
    let endpoint = format!("http://{}", fixture.addr());

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));

    let target = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin").unwrap(),
    };

    let body_bytes_len = 128 * 1024 * 1024_u64;
    let opts = WriteOptions {
        size_hint: Some(body_bytes_len),
        ..WriteOptions::default()
    };
    let batch = backend
        .write_redirect(target.clone(), opts, None)
        .await
        .expect("write_redirect should return a multipart batch");
    assert!(batch.redirects.len() >= 2);

    // All parts report success with an ETag, so the flow reaches Complete.
    let results: Vec<RedirectResult> = batch
        .redirects
        .iter()
        .enumerate()
        .map(|(idx, _)| RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), format!("\"part-etag-{}\"", idx + 1))],
            captured_body: Vec::new(),
        })
        .collect();
    let result_batch = RedirectResultBatch { results };

    let err = backend
        .continue_write(target, batch, result_batch, None)
        .await
        .expect_err("CompleteMultipartUpload 200 <Error> must surface as an error");
    assert_eq!(
        err.code(),
        ErrorCode::ObjectModified,
        "InvalidPart must map to ObjectModified (terminal), not Transient; got: {err}"
    );

    assert!(
        wait_for_request(&fixture, |request| {
            request.method == "DELETE" && request.path.contains(UPLOAD_ID_QUERY)
        })
        .await,
        "the orphaned upload must be aborted after a failed Complete; captures: {:?}",
        fixture.captures(),
    );
}

/// No-overwrite on the multipart path: a large no-overwrite write hits the
/// `IfDestExists::Fail` contract at CompleteMultipartUpload time — the 412
/// on the `If-None-Match: *` complete must surface the documented
/// `AlreadyExists` (not `PreconditionFailed`), and the conditional must
/// actually ride the Complete request on the wire.
#[tokio::test]
async fn no_overwrite_complete_multipart_412_maps_already_exists() {
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <Error>\
            <Code>PreconditionFailed</Code>\
            <Message>At least one of the pre-conditions you specified did not hold</Message>\
            <RequestId>fixture-req</RequestId>\
        </Error>";
    let fixture = spawn_s3_fixture(Some(xml_response(412, body)), true);
    let endpoint = format!("http://{}", fixture.addr());

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));

    let target = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin").unwrap(),
    };

    let body_bytes_len = 128 * 1024 * 1024_u64;
    let opts = WriteOptions {
        size_hint: Some(body_bytes_len),
        if_dest: IfDestExists::Fail,
        ..WriteOptions::default()
    };
    let batch = backend
        .write_redirect(target.clone(), opts, None)
        .await
        .expect("write_redirect should return a multipart batch");
    assert!(batch.redirects.len() >= 2);

    // All parts report success, so the flow reaches the conditional Complete.
    let results: Vec<RedirectResult> = batch
        .redirects
        .iter()
        .enumerate()
        .map(|(idx, _)| RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), format!("\"part-etag-{}\"", idx + 1))],
            captured_body: Vec::new(),
        })
        .collect();
    let result_batch = RedirectResultBatch { results };

    let err = backend
        .continue_write(target, batch, result_batch, None)
        .await
        .expect_err("the no-overwrite Complete must refuse");
    assert_eq!(
        err.code(),
        ErrorCode::AlreadyExists,
        "the If-None-Match: * 412 at Complete is the exists-refusal; got: {err}"
    );
    assert!(
        fixture.captures().iter().any(|request| {
            request.method == "POST"
                && request.path.contains(UPLOAD_ID_QUERY)
                && request.header("if-none-match") == Some("*")
        }),
        "the Complete request must carry If-None-Match: * on the wire",
    );
}

/// Substitution, not modification: a caller holding a *genuine* multipart
/// continuation minted for `big.bin` presents it against the request address
/// `victim.bin`. This direct-plugin test represents an SPI caller or unsealed
/// host; the broker's client-driven RPC rejects the address substitution at its
/// seal boundary. `CompleteMultipartUpload` must still name the authorized key
/// and never the one recorded in the blob on every supported route.
#[tokio::test]
async fn continue_write_commits_to_the_authorized_key_not_the_continuations() {
    let complete_body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <CompleteMultipartUploadResult>\
            <Bucket>bkt</Bucket><Key>victim.bin</Key>\
            <ETag>\"final-etag\"</ETag>\
        </CompleteMultipartUploadResult>";
    // Both completion paths are served, so the test distinguishes *which* the
    // plugin chose rather than passing because one of them 404s.
    let routes = vec![
        Route::new("POST", INITIATE_PATH, xml_response(200, INITIATE_BODY)),
        Route::new("POST", "/bkt/victim.bin?", xml_response(200, complete_body)),
        Route::new("POST", "/bkt/big.bin?", xml_response(200, complete_body)),
        Route::new("DELETE", "/bkt/", empty_response(204)),
    ];
    let fixture = Responder::start(routes).expect("start S3 fixture");
    let endpoint = format!("http://{}", fixture.addr());

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));

    let minted_for = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin").unwrap(),
    };
    let authorized = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/victim.bin").unwrap(),
    };

    let opts = WriteOptions {
        size_hint: Some(128 * 1024 * 1024_u64),
        ..WriteOptions::default()
    };
    let batch = backend
        .write_redirect(minted_for, opts, None)
        .await
        .expect("write_redirect should return a multipart batch");
    assert!(batch.redirects.len() >= 2, "expected multiple parts");

    let results: Vec<RedirectResult> = batch
        .redirects
        .iter()
        .enumerate()
        .map(|(idx, _)| RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), format!("\"part-etag-{}\"", idx + 1))],
            captured_body: Vec::new(),
        })
        .collect();
    let result_batch = RedirectResultBatch { results };

    let step = backend
        .continue_write(authorized, batch, result_batch, None)
        .await
        .expect("continue_write should complete against the authorized key");
    let result = match step {
        WriteStep::Done(result) => result,
        WriteStep::Redirects(_) => panic!("expected Done after the final part batch"),
    };
    assert_eq!(result.info.address.as_str(), "s3://bkt/victim.bin");

    let completes: Vec<String> = fixture
        .captures()
        .iter()
        .filter(|request| request.method == "POST" && request.path.contains(UPLOAD_ID_QUERY))
        .map(|request| request.path.clone())
        .collect();
    assert!(
        !completes.is_empty(),
        "CompleteMultipartUpload must have been sent; captures: {:?}",
        fixture.captures()
    );
    assert!(
        completes
            .iter()
            .all(|path| path.starts_with("/bkt/victim.bin")),
        "CompleteMultipartUpload must name the authorized key, not the continuation's; got {completes:?}"
    );
}

/// `?versionId=` is dropped when the key is derived, so a continuation
/// presented against a version-pinned address would commit to the head while
/// authorization was decided on the frozen-version URL. `write`,
/// `write_stream` and `write_redirect` all refuse such an address; so must
/// `continue_write`.
#[tokio::test]
async fn continue_write_refuses_a_version_pinned_address() {
    let fixture = spawn_s3_fixture(None, false);
    let endpoint = format!("http://{}", fixture.addr());

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));

    let target = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin").unwrap(),
    };
    let opts = WriteOptions {
        size_hint: Some(128 * 1024 * 1024_u64),
        ..WriteOptions::default()
    };
    let batch = backend
        .write_redirect(target, opts, None)
        .await
        .expect("write_redirect should return a multipart batch");
    let results = RedirectResultBatch {
        results: batch
            .redirects
            .iter()
            .enumerate()
            .map(|(idx, _)| RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), format!("\"part-etag-{}\"", idx + 1))],
                captured_body: Vec::new(),
            })
            .collect(),
    };

    let pinned = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin?versionId=frozen").unwrap(),
    };
    let err = backend
        .continue_write(pinned, batch, results, None)
        .await
        .expect_err("a version-pinned address must be refused");
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
}

/// The commit is not the only thing derivation has to move. Mint for `big.bin`,
/// continue against `victim.bin`, and force a part failure: the `DELETE` must
/// name the authorized key.
///
/// The negative half — that no `DELETE` names `big.bin` — is belt and braces
/// rather than the mechanism. `MultipartContinuation::key` is
/// `#[serde(skip_deserializing)]`, so an abort that read the continuation would
/// send an *empty* key, not the minted one. What the positive assertion pins is
/// that the derived key reaches the abort at all.
#[tokio::test]
async fn continue_write_aborts_against_the_authorized_key_not_the_continuations() {
    let routes = vec![
        Route::new("POST", INITIATE_PATH, xml_response(200, INITIATE_BODY)),
        Route::new("DELETE", "/bkt/", empty_response(204)),
    ];
    let fixture = Responder::start(routes).expect("start S3 fixture");
    let endpoint = format!("http://{}", fixture.addr());

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    let backend = Arc::new(S3Backend::with_credentials(parsed, credentials).expect("backend init"));

    let minted_for = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/big.bin").unwrap(),
    };
    let authorized = ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/victim.bin").unwrap(),
    };
    let opts = WriteOptions {
        size_hint: Some(128 * 1024 * 1024_u64),
        ..WriteOptions::default()
    };
    let batch = backend
        .write_redirect(minted_for, opts, None)
        .await
        .expect("write_redirect should return a multipart batch");

    // Second part reports no ETag, which drives the abort path.
    let results: Vec<RedirectResult> = batch
        .redirects
        .iter()
        .enumerate()
        .map(|(idx, _)| RedirectResult {
            status_code: 200,
            captured_headers: if idx == 0 {
                vec![("etag".into(), "\"part-etag-1\"".into())]
            } else {
                Vec::new()
            },
            captured_body: Vec::new(),
        })
        .collect();

    backend
        .continue_write(authorized, batch, RedirectResultBatch { results }, None)
        .await
        .expect_err("missing ETag must surface as an error");

    assert!(
        wait_for_request(&fixture, |request| {
            request.method == "DELETE" && request.path.starts_with("/bkt/victim.bin")
        })
        .await,
        "the abort must target the authorized key; captures: {:?}",
        fixture.captures(),
    );
    assert!(
        !fixture
            .captures()
            .iter()
            .any(|request| request.method == "DELETE" && request.path.starts_with("/bkt/big.bin")),
        "no abort may target the continuation's key; captures: {:?}",
        fixture.captures(),
    );
}
