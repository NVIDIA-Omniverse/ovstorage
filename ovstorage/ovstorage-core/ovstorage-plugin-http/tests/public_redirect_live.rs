// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A public URL that redirects to another origin, read anonymously over the
//! network through an `http` connection that sets nothing but `root_url`.
//!
//! A Hugging Face `resolve/` URL of an LFS file is the case it exists for:
//! the Hub answers `302` to a signed URL on its CDN host. A plain
//! `cargo test` does no network I/O: the test skips, visibly, unless one of
//! two things asks for it.
//!
//! - The live suite does. When `OVSTORAGE_REQUIRE_LIVE_BACKENDS` names
//!   `huggingface`, as `make test-integration-live` is run with in CI, the
//!   test runs and cannot skip. It reads one fixed URL, the LFS file of the
//!   project's public fixture dataset at a pinned commit, whichever
//!   repository the suite's own scenarios were pointed at and whatever the
//!   variable below is set to: the check is that a real `resolve/` redirect
//!   is followed, and it needs a file whose size and bytes are known.
//! - Otherwise, `OVSTORAGE_HTTP_LIVE_REDIRECT_URL` names a URL to read by
//!   hand. Its content is not known, so only the length of the range served
//!   is checked:
//!
//! ```sh
//! OVSTORAGE_HTTP_LIVE_REDIRECT_URL=https://huggingface.co/gpt2/resolve/main/model.safetensors \
//!     cargo test -p ovstorage-plugin-http --test public_redirect_live -- --nocapture
//! ```

use std::collections::HashMap;

use futures::StreamExt as _;
use ovstorage_plugin::{
    BackendFactory, ByteRange, ConfigValue, ConnectionRequest, LayerConfig, LayerConnectionRequest,
    ReadOptions, ReadRequest, ReadResult, Request, SecretBundle, address,
};
use ovstorage_plugin_http::HttpBackendLayerFactory;

const URL_ENV: &str = "OVSTORAGE_HTTP_LIVE_REDIRECT_URL";
/// The live suite's list of targets that must run and may not skip.
const REQUIRE_ENV: &str = "OVSTORAGE_REQUIRE_LIVE_BACKENDS";

/// The LFS file of the project's public Hugging Face fixture, by its
/// `resolve/` URL at the commit the `cloud-live` workflow pins. A commit is
/// immutable, so the file's size and bytes below hold for this URL whatever
/// is later pushed to the dataset.
const FIXTURE_URL: &str = "https://huggingface.co/datasets/nvidia/ovstorage-cicd-public/resolve/\
                           93963357704eb3908ccabd3a3a4246bd68507179/lfs/blob.bin";
/// That file's size.
const FIXTURE_SIZE: u64 = 524_288;
/// That file's first sixteen bytes: the start of `noise("dataset
/// lfs/blob.bin", ..)` in `tools/ovtasks/_huggingface_public_fixture_content.py`,
/// the generator the fixture was seeded from.
const FIXTURE_HEAD: [u8; 16] = [
    0x4b, 0x2d, 0xed, 0x8b, 0x9b, 0xa3, 0xcf, 0x25, 0x0c, 0x7e, 0xb3, 0x93, 0x70, 0x8e, 0x6f, 0x6e,
];

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Whether the live suite requires its `huggingface` target, the anonymous
/// read of a public repository: the same reachable Hub and CDN this test
/// needs.
fn huggingface_is_required() -> bool {
    env(REQUIRE_ENV).is_some_and(|selectors| {
        selectors
            .split(',')
            .map(str::trim)
            .any(|selector| selector == "huggingface" || selector.starts_with("huggingface:"))
    })
}

#[tokio::test]
async fn a_public_url_that_redirects_across_origins_reads_through_the_default_config() {
    // What to read, and whether it is the fixture, whose content is known.
    // The required check is always the fixture: a URL given by hand could
    // serve the range without a redirect, and its bytes are not known.
    let (url, is_fixture) = match (huggingface_is_required(), env(URL_ENV)) {
        (true, given) => {
            if given.is_some() {
                eprintln!(
                    "{URL_ENV} is ignored: {REQUIRE_ENV} requires huggingface, which reads the \
                     project fixture"
                );
            }
            (FIXTURE_URL.to_string(), true)
        }
        (false, Some(url)) => (url, false),
        (false, None) => {
            eprintln!(
                "SKIP: neither {URL_ENV} nor a required huggingface target is set; no network \
                 read was made"
            );
            return;
        }
    };
    let object = address::parse(&url).expect("the URL parses");
    // The fixture's URL is public and fixed. A URL given by hand may carry
    // a signature in its query, so only its origin is printed.
    if is_fixture {
        eprintln!("reading the project fixture, {url}");
    } else {
        eprintln!(
            "reading the URL named by {URL_ENV}, on {}",
            object.origin().ascii_serialization()
        );
    }
    // The URL's whole origin, an explicit port included: a root without
    // the port would be another origin, and the read would be outside it.
    let root_url = format!("{}/", object.origin().ascii_serialization());

    let _ = ovstorage::init_auth_substrate(None);
    let layer = HttpBackendLayerFactory::default()
        .create_backend("http", &LayerConfig::new(), None)
        .await
        .expect("the HTTP layer factory builds an empty layer");
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "http".into(),
                connection: ConnectionRequest {
                    backend_kind: "http".into(),
                    // Nothing but the root: the redirect policy is the default.
                    config: HashMap::from([(
                        "root_url".to_string(),
                        ConfigValue::String(root_url),
                    )]),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("the anonymous connection is added");

    // The first sixteen bytes are enough to show the file is served, whatever
    // its size.
    let result = layer
        .read(
            Request::new(ReadRequest {
                address: object,
                options: ReadOptions {
                    range: Some(ByteRange {
                        start: 0,
                        end_inclusive: Some(15),
                    }),
                    ..ReadOptions::default()
                },
            }),
            None,
        )
        .await
        .expect("the redirected URL is read");
    let (bytes, info) = match result {
        ReadResult::Bytes { bytes, info } => (bytes, info),
        ReadResult::Stream { mut stream, info } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk.expect("chunk"));
            }
            (bytes, info)
        }
        other => panic!("a read returns bytes or a stream, got {other:?}"),
    };
    assert_eq!(bytes.len(), 16, "the requested range is returned");
    if is_fixture {
        assert_eq!(
            info.size,
            Some(FIXTURE_SIZE),
            "the object served is the fixture's LFS file"
        );
        assert_eq!(
            bytes, FIXTURE_HEAD,
            "the range served is the start of the fixture's LFS file"
        );
    }
    eprintln!(
        "read {} bytes (object size {:?}): {:02x?}",
        bytes.len(),
        info.size,
        bytes
    );
}
