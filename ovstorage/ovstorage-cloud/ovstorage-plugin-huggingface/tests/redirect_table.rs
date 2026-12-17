// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The redirect table (`ovstorage_plugin_test::redirect_table`), run for the
//! Hugging Face plugin's `resolve` read, anonymous and with a token.
//!
//! Every hop of every chain must be followed, a hop from `https` to
//! cleartext `http` included. The Hub's origin receives the bearer on each
//! request, a return hop included, and any other origin receives no
//! `Authorization` and nothing outside the credential-free header list; the
//! caller's `Range` rides every hop.
//!
//! The TLS origins are trusted through `SSL_CERT_FILE`, which is process
//! environment: the test holds `SSL_ENV_LOCK` for its whole body, and this
//! binary holds nothing else.

use std::collections::HashMap;

use futures::StreamExt as _;
use ovstorage_plugin::{
    BackendFactory, ByteRange, ConfigValue, ConnectionRequest, LayerConfig, LayerConnectionRequest,
    LayerHandle, ReadOptions, ReadRequest, ReadResult, Request, SecretBundle, SecretBytes,
    SecretValue, address,
};
use ovstorage_plugin_huggingface::HfLayerFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, Carried, REDIRECT_CASES, RedirectRun, SSL_ENV_LOCK, SslCertFileGuard,
    certificate_pem_file,
};

const RANGE: (&str, &str) = ("range", "bytes=0-3");

async fn connected_layer(endpoint: &str, credentials: SecretBundle) -> LayerHandle {
    let layer = HfLayerFactory::default()
        .create_backend("huggingface", &LayerConfig::new(), None)
        .await
        .expect("the Hugging Face layer factory builds an empty layer");
    let mut config = HashMap::new();
    config.insert(
        "repo_id".to_string(),
        ConfigValue::String("acme/demo".into()),
    );
    config.insert("endpoint".to_string(), ConfigValue::String(endpoint.into()));
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: ConnectionRequest {
                    backend_kind: "huggingface".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("the connection is added");
    layer
}

fn token_bundle(token: &str) -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "token".into(),
        SecretValue::Bytes(SecretBytes(token.as_bytes().to_vec())),
    );
    bundle
}

async fn read_range(layer: &LayerHandle) -> ovstorage_plugin::Result<Vec<u8>> {
    let result = layer
        .read(
            Request::new(ReadRequest {
                address: address::parse("hf://models/acme/demo/weights/model.bin")?,
                options: ReadOptions {
                    range: Some(ByteRange {
                        start: 0,
                        end_inclusive: Some(3),
                    }),
                    ..ReadOptions::default()
                },
            }),
            None,
        )
        .await?;
    match result {
        ReadResult::Bytes { bytes, .. } => Ok(bytes),
        ReadResult::Stream { mut stream, .. } => {
            let mut out = Vec::new();
            while let Some(chunk) = stream.next().await {
                out.extend_from_slice(&chunk?);
            }
            Ok(out)
        }
        other => panic!("a read returns bytes or a stream, got {other:?}"),
    }
}

#[tokio::test]
async fn a_resolve_read_follows_every_chain_and_keeps_its_bearer_on_the_hub() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());

    for case in REDIRECT_CASES {
        for (name, credentials, carried) in [
            (
                "anonymous",
                SecretBundle::default(),
                Carried {
                    everywhere: &[RANGE],
                    ..Carried::default()
                },
            ),
            (
                "token",
                token_bundle("hf_table_token"),
                Carried {
                    credentials: &[("authorization", Some("Bearer hf_table_token"))],
                    query: None,
                    everywhere: &[RANGE],
                },
            ),
        ] {
            let run = RedirectRun::start(
                case,
                CannedHttpResponse::new("206 Partial Content", "answ")
                    .with_header("Content-Range", "bytes 0-3/6")
                    .with_header("ETag", "\"v1\""),
            );
            let layer = connected_layer(run.home(), credentials).await;
            // A tokened connection is verified against the Hub's API at
            // bring-up. That request is not the read under test, and the API
            // client follows no redirect, so it never leaves the Hub.
            for (site, raw) in run.requests() {
                assert_eq!(
                    site, case.chain[0],
                    "{}, {name}: bring-up left the Hub's origin: {raw}",
                    case.name
                );
            }
            run.forget_requests();
            let bytes = read_range(&layer).await.unwrap_or_else(|error| {
                panic!("{}, {name}: the chain is followed: {error:?}", case.name)
            });
            assert_eq!(bytes, b"answ", "{}, {name}", case.name);
            run.assert_followed(&carried);
        }
    }
}
