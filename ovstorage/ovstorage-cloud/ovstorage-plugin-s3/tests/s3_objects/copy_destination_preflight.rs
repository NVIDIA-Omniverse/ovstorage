// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Copy/rename destination preconditions against scripted S3-compatible stores.

use std::collections::HashMap;

use ovstorage_plugin::connection::{AuthErrorClass, default_classify};
use ovstorage_plugin::{
    BackendId, ConfigValue, CopyOptions, ErrorCode, ErrorContext, IfDestExists, RenameOptions,
    ResolvedTarget, WriteStep, address,
};
use ovstorage_plugin_s3::{AwsCredentials, S3Backend};
use ovstorage_plugin_test::{
    CannedHttpResponse, ScriptedHttpServer, request_has_header, request_target,
};

fn build_backend(endpoint: &str, profile: &str) -> S3Backend {
    let config = HashMap::from([
        ("bucket".into(), ConfigValue::String("bkt".into())),
        ("region".into(), ConfigValue::String("us-east-1".into())),
        ("endpoint".into(), ConfigValue::String(endpoint.into())),
        (
            "compatibility_profile".into(),
            ConfigValue::String(profile.into()),
        ),
        ("force_path_style".into(), ConfigValue::Bool(true)),
    ]);
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    S3Backend::with_credentials(
        parsed,
        AwsCredentials {
            access_key_id: "AKIATESTFIXTURE".into(),
            secret_access_key: "synthetic-secret".into(),
            session_token: None,
        },
    )
    .expect("backend init")
}

fn target(key: &str) -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse(&format!("s3://bkt/{key}")).unwrap(),
    }
}

fn existing_destination() -> CannedHttpResponse {
    CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"current\"")
}

fn copy_success() -> CannedHttpResponse {
    CannedHttpResponse::xml(
        "200 OK",
        "<CopyObjectResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <ETag>\"copied\"</ETag>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified>\
         </CopyObjectResult>",
    )
}

fn assert_destination_request(request: &str, method: &str) {
    assert_eq!(request.split_whitespace().next(), Some(method));
    assert_eq!(
        request_target(request).unwrap().split('?').next(),
        Some("/bkt/dest.txt")
    );
}

fn assert_only_destination_head(server: &ScriptedHttpServer) {
    let requests = server.requests();
    assert_eq!(requests.len(), 1, "no PUT or DELETE: {requests:?}");
    assert_destination_request(&requests[0], "HEAD");
}

fn assert_copy_request(request: &str) {
    assert_destination_request(request, "PUT");
    assert!(request_has_header(
        request,
        "x-amz-copy-source",
        "/bkt/source.txt"
    ));
}

fn assert_copy_completed(result: WriteStep) {
    let WriteStep::Done(result) = result else {
        panic!("CopyObject must complete inline");
    };
    assert_eq!(result.info.etag.as_deref(), Some("copied"));
}

#[tokio::test]
async fn custom_fail_existing_destination_refuses_before_copy() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(existing_destination()),
        Some(copy_success()),
    ]);
    let backend = build_backend(server.endpoint(), "custom");
    let err = backend
        .copy(
            target("source.txt"),
            target("dest.txt"),
            CopyOptions {
                if_dest: IfDestExists::Fail,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("existing destination must be preserved");
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    assert_only_destination_head(&server);
}

#[tokio::test]
async fn aws_fail_copies_with_if_none_match_without_head() {
    let server = ScriptedHttpServer::spawn(copy_success());
    let backend = build_backend(server.endpoint(), "aws");
    let result = backend
        .copy(
            target("source.txt"),
            target("dest.txt"),
            CopyOptions {
                if_dest: IfDestExists::Fail,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("AWS uses the native create-only condition");
    assert_copy_completed(result);
    let requests = server.requests();
    assert_eq!(requests.len(), 1, "AWS uses the native conditional PUT");
    assert_copy_request(&requests[0]);
    assert!(request_has_header(&requests[0], "if-none-match", "*"));
}

#[tokio::test]
async fn custom_match_etag_mismatch_reports_current_identity_without_copy() {
    for etag in [Some("\"current\""), Some("W/\"current\""), None] {
        let mut head = CannedHttpResponse::new("200 OK", "");
        if let Some(etag) = etag {
            head = head.with_header("ETag", etag);
        }
        let server = ScriptedHttpServer::spawn_sequence(vec![Some(head), Some(copy_success())]);
        let backend = build_backend(server.endpoint(), "custom");
        let err = backend
            .copy(
                target("source.txt"),
                target("dest.txt"),
                CopyOptions {
                    if_dest: IfDestExists::MatchEtag("stale".into()),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect_err("mismatched destination ETag must refuse");
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.context(),
            Some(&ErrorContext::Identity {
                new_etag: etag.map(|_| "current".into()),
            })
        );
        assert_only_destination_head(&server);
    }
}

#[tokio::test]
async fn custom_passing_preflight_copies_or_renames_with_destination_headers() {
    for rename in [false, true] {
        for (if_dest, head, header, value) in [
            (
                IfDestExists::Fail,
                CannedHttpResponse::new("404 Not Found", ""),
                "if-none-match",
                "*",
            ),
            (
                IfDestExists::MatchEtag("current".into()),
                existing_destination(),
                "if-match",
                "\"current\"",
            ),
            (
                IfDestExists::MatchEtag("\"current\"".into()),
                CannedHttpResponse::new("200 OK", "").with_header("ETag", "W/\"current\""),
                "if-match",
                "\"current\"",
            ),
            (
                IfDestExists::MatchEtag("W/\"current\"".into()),
                CannedHttpResponse::new("200 OK", "").with_header("ETag", "current"),
                "if-match",
                "\"current\"",
            ),
        ] {
            let server = ScriptedHttpServer::spawn_sequence(vec![
                Some(head),
                Some(copy_success()),
                Some(CannedHttpResponse::new("204 No Content", "")),
            ]);
            let backend = build_backend(server.endpoint(), "custom");
            let result = if rename {
                backend
                    .rename(
                        target("source.txt"),
                        target("dest.txt"),
                        RenameOptions {
                            if_source: Some("source-etag".into()),
                            if_dest,
                            ..Default::default()
                        },
                        None,
                    )
                    .await
            } else {
                backend
                    .copy(
                        target("source.txt"),
                        target("dest.txt"),
                        CopyOptions {
                            if_source: Some("source-etag".into()),
                            if_dest,
                            ..Default::default()
                        },
                        None,
                    )
                    .await
                    .map(assert_copy_completed)
            };
            result.expect("a satisfied destination condition permits native copy");
            let requests = server.requests();
            assert_eq!(requests.len(), 2 + usize::from(rename));
            assert_destination_request(&requests[0], "HEAD");
            assert_copy_request(&requests[1]);
            assert!(request_has_header(&requests[1], header, value));
            assert!(request_has_header(
                &requests[1],
                "x-amz-copy-source-if-match",
                "\"source-etag\""
            ));
            if rename {
                assert_eq!(requests[2].split_whitespace().next(), Some("DELETE"));
                assert_eq!(
                    request_target(&requests[2]),
                    Some("/bkt/source.txt?x-id=DeleteObject")
                );
                assert!(request_has_header(
                    &requests[2],
                    "if-match",
                    "\"source-etag\""
                ));
            }
        }
    }
}

#[tokio::test]
async fn custom_preflight_propagates_head_errors_without_copy() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("403 Forbidden", "")),
        Some(copy_success()),
    ]);
    let backend = build_backend(server.endpoint(), "custom");
    let err = backend
        .copy(
            target("source.txt"),
            target("dest.txt"),
            CopyOptions {
                if_dest: IfDestExists::Fail,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("HEAD error must stop copy");
    assert_eq!(err.code(), ErrorCode::PermissionDenied);
    assert_eq!(default_classify(&err), AuthErrorClass::PermissionDenied);
    assert_eq!(err.context(), None);
    assert_eq!(err.next_action(), None);
    assert_only_destination_head(&server);
}

#[tokio::test]
async fn custom_match_etag_missing_destination_returns_not_found_without_copy() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("404 Not Found", "")),
        Some(copy_success()),
    ]);
    let backend = build_backend(server.endpoint(), "custom");
    let err = backend
        .copy(
            target("source.txt"),
            target("dest.txt"),
            CopyOptions {
                if_dest: IfDestExists::MatchEtag("current".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("missing destination cannot match an ETag");
    assert_eq!(err.code(), ErrorCode::NotFound);
    assert_only_destination_head(&server);
}

#[tokio::test]
async fn custom_overwrite_copies_without_head() {
    let server = ScriptedHttpServer::spawn_sequence(vec![Some(copy_success())]);
    let backend = build_backend(server.endpoint(), "custom");
    let result = backend
        .copy(
            target("source.txt"),
            target("dest.txt"),
            CopyOptions {
                if_dest: IfDestExists::Overwrite,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("unconditional copy succeeds");
    assert_copy_completed(result);
    let requests = server.requests();
    assert_eq!(requests.len(), 1, "overwrite skips HEAD");
    assert_copy_request(&requests[0]);
    for line in requests[0].lines() {
        let line = line.to_ascii_lowercase();
        assert!(!line.starts_with("if-match:") && !line.starts_with("if-none-match:"));
    }
}

#[tokio::test]
async fn copy_wire_refusals_keep_destination_and_source_attribution() {
    for profile in ["aws", "custom"] {
        for if_source in [None, Some("source-etag".to_string())] {
            let mut responses = Vec::new();
            if profile == "custom" {
                responses.push(Some(CannedHttpResponse::new("404 Not Found", "")));
            }
            responses.push(Some(CannedHttpResponse::xml(
                "412 Precondition Failed",
                "<Error><Code>PreconditionFailed</Code></Error>",
            )));
            let server = ScriptedHttpServer::spawn_sequence(responses);
            let backend = build_backend(server.endpoint(), profile);
            let expected = if if_source.is_some() {
                ErrorCode::PreconditionFailed
            } else {
                ErrorCode::AlreadyExists
            };
            let err = backend
                .copy(
                    target("source.txt"),
                    target("dest.txt"),
                    CopyOptions {
                        if_source,
                        if_dest: IfDestExists::Fail,
                        ..Default::default()
                    },
                    None,
                )
                .await
                .expect_err("native precondition refusal must propagate");
            assert_eq!(err.code(), expected);
            let requests = server.requests();
            assert_eq!(requests.len(), if profile == "aws" { 1 } else { 2 });
            if profile == "custom" {
                assert_destination_request(&requests[0], "HEAD");
            }
            let copy = requests.last().unwrap();
            assert_copy_request(copy);
            assert!(request_has_header(copy, "if-none-match", "*"));
        }
    }
}

#[tokio::test]
async fn aws_match_etag_copies_without_head() {
    for condition in ["current", "\"current\"", "W/\"current\""] {
        let server = ScriptedHttpServer::spawn(copy_success());
        let backend = build_backend(server.endpoint(), "aws");
        let result = backend
            .copy(
                target("source.txt?versionId=source-version"),
                target("dest.txt"),
                CopyOptions {
                    if_source: Some("source-etag".into()),
                    if_dest: IfDestExists::MatchEtag(condition.into()),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("AWS uses the native destination condition");
        assert_copy_completed(result);
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "AWS uses the native conditional PUT");
        assert_destination_request(&requests[0], "PUT");
        assert!(request_has_header(&requests[0], "if-match", "\"current\""));
        assert!(request_has_header(
            &requests[0],
            "x-amz-copy-source-if-match",
            "\"source-etag\""
        ));
        assert!(request_has_header(
            &requests[0],
            "x-amz-copy-source",
            "/bkt/source.txt?versionId=source-version"
        ));
    }
}

#[tokio::test]
async fn custom_rename_fail_existing_destination_refuses_before_copy_or_delete() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(existing_destination()),
        Some(copy_success()),
    ]);
    let backend = build_backend(server.endpoint(), "custom");
    let err = backend
        .rename(
            target("source.txt"),
            target("dest.txt"),
            RenameOptions {
                if_dest: IfDestExists::Fail,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("rename must preserve both existing objects");
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    assert_only_destination_head(&server);
}
