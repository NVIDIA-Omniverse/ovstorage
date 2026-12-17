// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

use std::collections::HashMap;
use std::sync::Arc;

use ovstorage_plugin::content_cache::reqwest::parallel;
use ovstorage_plugin::*;
use parking_lot::RwLock;

mod api;
mod backend;
mod capabilities;
mod cdn_grants;
mod config;
mod content_cache;
mod driver;
mod errors;
mod http;
mod layer;
mod parse;
mod promotion;
mod watch;
mod xet;

pub use crate::backend::{HfBackend, REPOSITORY_STREAM_PREFIX_BYTES};
pub use crate::capabilities::{
    bucket_capabilities, bucket_write_capabilities, capabilities_for, hf_capabilities,
    repository_write_capabilities,
};
pub use crate::config::HfConnectionConfig;
pub use crate::layer::HfLayerFactory;

pub(crate) use crate::errors::{map_reqwest_error, map_status};
pub(crate) use crate::http::{
    build_http_client, build_http_clients, endpoint_is_cleartext_loopback,
};

use crate::config::{DEFAULT_ENDPOINT, DEFAULT_REVISION, READ_ONLY_KEY, text_field, url_field};

/// The static backend descriptor; converted to the v2 `LayerKindDescriptor`
/// via `descriptor_to_layer_kind` at the factory/layer surface.
pub(crate) fn kind_descriptor() -> StorageBackendKindDescriptor {
    let mut descriptor = StorageBackendKindDescriptor {
        kind: "huggingface".into(),
        display_name: "Hugging Face Hub".into(),
        description: Some(
            "Hugging Face Hub access to repositories (models, datasets, spaces) and Storage \
             Buckets: revision-pinned repository addresses, CDN read redirects, and \
             repository and Storage Bucket writes with a write-scoped token"
                .into(),
        ),
        config_schema: vec![
            text_field(
                "repo_id",
                "Repository",
                true,
                Some("google-bert/bert-base-uncased"),
                Some("Hub repository id as 'namespace/name'"),
                false,
            ),
            ConfigField {
                key: "repo_type".into(),
                display_name: "Repository type".into(),
                kind: ConfigFieldKind::Enum {
                    source: EnumSource::Static(vec![
                        "model".into(),
                        "dataset".into(),
                        "space".into(),
                        "bucket".into(),
                    ]),
                },
                required: false,
                default: Some(ConfigValue::String("model".into())),
                help: Some(
                    "Kind of Hub repository served by this connection; 'bucket' serves a \
                     Storage Bucket"
                        .into(),
                ),
                example: Some("model".into()),
                group: Some("provider".into()),
                advanced: false,
            },
            ConfigField {
                key: "revision".into(),
                display_name: "Revision".into(),
                kind: ConfigFieldKind::Text,
                required: false,
                default: Some(ConfigValue::String(DEFAULT_REVISION.into())),
                help: Some(
                    "Default git revision (branch, tag, or commit sha) served by this \
                     connection; callers pin another per address with ?revision=. A \
                     Storage Bucket has no revisions"
                        .into(),
                ),
                example: Some("main".into()),
                group: Some("provider".into()),
                advanced: true,
            },
            ConfigField {
                key: READ_ONLY_KEY.into(),
                display_name: "Read-only".into(),
                kind: ConfigFieldKind::Bool,
                required: false,
                default: None,
                help: Some(
                    "Keep this connection on the read set even when its token can write; \
                     writes and deletes then answer Unsupported before any request"
                        .into(),
                ),
                example: None,
                group: Some("provider".into()),
                advanced: true,
            },
            url_field(
                "endpoint",
                "Endpoint",
                false,
                Some(DEFAULT_ENDPOINT),
                Some(
                    "Endpoint override; non-default values are restricted to loopback test fixtures",
                ),
                true,
            ),
        ],
        credential_schema: vec![CredentialField {
            key: "token".into(),
            display_name: "Access token".into(),
            // Hosts may offer HF_TOKEN explicitly; this plugin never reads it.
            default: Some("${HF_TOKEN}".into()),
            help: Some(
                "Hugging Face access token (hf_…); leave empty for anonymous access to \
                 public repositories and public buckets"
                    .into(),
            ),
            advanced: false,
        }],
        credential_methods: vec![CredentialMethod {
            key: "token".into(),
            display_name: "Access token".into(),
            fields: vec!["token".into()],
            help: Some(
                "A read-scoped token serves reads; writes and deletes to a repository or a \
                 Storage Bucket need a write-scoped token."
                    .into(),
            ),
            advanced: false,
        }],
        icon: None,
        supports_runtime_add: true,
        // The Hub keeps no per-object user metadata, so a write carries none
        // and the host's attribution stamp has nothing to ride on.
        supports_user_metadata: false,
    };
    descriptor
        .config_schema
        .extend(content_cache::config_fields());
    descriptor.config_schema.extend(parallel::config_fields());
    descriptor
}

/// Test-only parser hook; not part of the published surface.
#[doc(hidden)]
pub fn __test_only_parse_config(
    config: &HashMap<String, ConfigValue>,
) -> Result<HfConnectionConfig> {
    HfConnectionConfig::from_request(&ConnectionRequest {
        backend_kind: "huggingface".into(),
        config: config.clone(),
        credentials: SecretBundle::default(),
        persist: false,
        display_name: None,
    })
}

/// Test-only constructor hook; builds a backend from a parsed config, an
/// explicit token cell, and freshly built clients.
#[doc(hidden)]
pub fn __test_only_backend(
    config: HfConnectionConfig,
    token: Option<Vec<u8>>,
) -> Result<HfBackend> {
    let clients = build_http_clients(&config)?;
    let live_token = Arc::new(RwLock::new(token.map(SecretBytes)));
    Ok(HfBackend::new(
        config,
        clients,
        live_token,
        watch::token_signal(),
        &Default::default(),
    ))
}

ovstorage_plugin::ovstorage_layer_plugin!(backend, HfLayerFactory::default);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_declares_the_huggingface_surface() {
        let descriptor = kind_descriptor();
        assert_eq!(descriptor.kind, "huggingface");
        assert!(!descriptor.supports_user_metadata);
        assert!(descriptor.supports_runtime_add);
        for key in [parallel::PART_BYTES_KEY, parallel::MAX_IN_FLIGHT_KEY] {
            assert!(
                descriptor
                    .config_schema
                    .iter()
                    .any(|field| field.key == key)
            );
        }
        let token = descriptor
            .credential_schema
            .iter()
            .find(|field| field.key == "token")
            .expect("token credential field");
        assert_eq!(token.default.as_deref(), Some("${HF_TOKEN}"));
        assert_eq!(descriptor.credential_schema.len(), 1);
    }
}
