// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! State-backed upstream at the injected broker transport seam. All caller
//! operations traverse BrokerClientLayer and BrokerClientBackend; TestLayer is
//! only the daemon-side storage engine. No scripted successful reads or etags.
//! This fixture covers the Layer/transport seam, not Tonic frame sequencing.
//! Protobuf conversion is checked in `ovstorage-broker-protocol` by
//! `read_options_pin_and_range_survive_protobuf_wire`,
//! `object_info_round_trips_flat_fields`, and
//! `read_redirect_round_trips_non_default_response_parsing`.

use async_trait::async_trait;
use ovstorage_broker_protocol::{
    BrokerClientTransport, BrokerClientWatchDirectoryStream, error_to_status, status_to_error,
};
use ovstorage_plugin::*;
use ovstorage_plugin_broker::new_layer_for_tests;
use ovstorage_plugin_test::{Scenario, ScenarioOutcome, ScenarioReport, TestLayerFactory};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[path = "../../../../ovstorage-core/ovstorage/tests/support/identity_stack.rs"]
mod identity_stack;

#[derive(Clone, Copy, Debug)]
enum Delivery {
    Inline,
    Stream,
    Redirect,
}
struct Upstream {
    layer: LayerHandle,
    delivery: Delivery,
    origin: wiremock::MockServer,
    reads: AtomicUsize,
}
fn wire<T>(result: Result<T>) -> Result<T> {
    result.map_err(|e| status_to_error(error_to_status(e)))
}
#[async_trait]
impl BrokerClientTransport for Upstream {
    async fn list_address_roots(&self) -> Result<Vec<AddressRoot>> {
        Ok(self
            .layer
            .list_address_roots(&Extensions::new(), None)
            .await?
            .0
            .roots
            .into_iter()
            .map(|r| AddressRoot {
                address: r.root,
                display_name: r.display_name,
                backend_kind: r.layer_kind,
                connection_id: r.connection_id,
                capabilities: r.capabilities,
                source: r.source,
                visibility: r.visibility,
                case_insensitive: r.case_insensitive,
                services: r.services,
                services_refreshed_at_unix_nanos: r.services_refreshed_at_unix_nanos,
                user_metadata: r.user_metadata,
            })
            .collect())
    }
    async fn read(&self, address: Url, options: ReadOptions) -> Result<ReadResult> {
        let index = self.reads.fetch_add(1, Ordering::SeqCst);
        // Evaluate the actual state-backed pin before choosing delivery, just
        // as a daemon must do before handing off a presigned transfer.
        let result = self
            .layer
            .read(Request::new(ReadRequest { address, options }), None)
            .await;
        let ReadResult::Bytes { bytes, info } = wire(result)? else {
            panic!("fixture must return stored bytes")
        };
        match self.delivery {
            Delivery::Inline => Ok(ReadResult::Bytes { bytes, info }),
            Delivery::Stream => {
                let bytes = bytes::Bytes::from(bytes);
                let chunks = (0..bytes.len())
                    .step_by(2)
                    .map(move |start| Ok(bytes.slice(start..(start + 2).min(bytes.len()))));
                Ok(ReadResult::Stream {
                    stream: Box::pin(futures::stream::iter(chunks)),
                    info,
                })
            }
            Delivery::Redirect => {
                // An immutable transfer URL captures precisely the version
                // validated above, not mutable latest bytes at GET time.
                let path = format!("/transfer/{index}");
                wiremock::Mock::given(wiremock::matchers::method("GET"))
                    .and(wiremock::matchers::path(path.clone()))
                    .respond_with(
                        wiremock::ResponseTemplate::new(200)
                            .insert_header("x-object-identity", info.etag.as_deref().unwrap())
                            .set_body_bytes(bytes),
                    )
                    .mount(&self.origin)
                    .await;
                let expires = std::time::SystemTime::now() + std::time::Duration::from_secs(300);
                Ok(ReadResult::Redirect(ReadRedirect {
                    request: HttpRequest {
                        method: "GET".into(),
                        url: format!("{}{path}", self.origin.uri()),
                        headers: vec![],
                    },
                    response_parsing: ResponseParsing {
                        etag_header: Some("x-object-identity".into()),
                        etag_strength: EtagStrength::Strong,
                        ..Default::default()
                    },
                    expires_at: expires,
                    scope: RedirectScope {
                        physical_url_prefix: self.origin.uri(),
                        operations: AccessOps {
                            read: true,
                            ..Default::default()
                        },
                        expires_at: expires,
                        credential: RedirectCredential::None,
                    },
                    audit_id: format!("identity-{index}"),
                    policy_epoch: 0,
                }))
            }
        }
    }
    async fn stat(&self, address: Url, options: StatOptions) -> Result<ObjectInfo> {
        wire(
            self.layer
                .stat(Request::new(StatRequest { address, options }), None)
                .await,
        )
    }
    async fn write(&self, address: Url, body: Body, options: WriteOptions) -> Result<WriteStep> {
        wire(
            self.layer
                .write(
                    Request::new(WriteRequest {
                        address,
                        body,
                        options,
                    }),
                    None,
                )
                .await,
        )
        .map(WriteStep::Done)
    }
    async fn delete(&self, address: Url, options: DeleteOptions) -> Result<()> {
        wire(
            self.layer
                .delete(Request::new(DeleteRequest { address, options }), None)
                .await,
        )
    }
    async fn copy(
        &self,
        source: Url,
        destination: Url,
        options: CopyOptions,
    ) -> Result<WriteResult> {
        wire(
            self.layer
                .copy(
                    Request::new(CopyRequest {
                        source,
                        destination,
                        options,
                    }),
                    None,
                )
                .await,
        )
        .map(|step| match step {
            WriteStep::Done(result) => result,
            _ => panic!("state fixture copy redirects"),
        })
    }
    async fn rename(&self, source: Url, destination: Url, options: RenameOptions) -> Result<()> {
        wire(
            self.layer
                .rename(
                    Request::new(RenameRequest {
                        source,
                        destination,
                        options,
                    }),
                    None,
                )
                .await,
        )
    }
    async fn write_redirect(
        &self,
        _address: Url,
        _options: WriteOptions,
    ) -> Result<WriteRedirectBatch> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use write_redirect",
        ))
    }
    async fn continue_write(
        &self,
        _address: Url,
        _redirects: WriteRedirectBatch,
        _results: RedirectResultBatch,
    ) -> Result<WriteStep> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use continue_write",
        ))
    }
    async fn list(&self, _prefix: Url, _options: ListOptions) -> Result<ListStream> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use list",
        ))
    }
    async fn list_versions(
        &self,
        _address: Url,
        _options: ListVersionsOptions,
    ) -> Result<ListStream> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use list_versions",
        ))
    }
    async fn get_latest_version(&self, _address: Url) -> Result<ObjectInfo> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use get_latest_version",
        ))
    }
    async fn watch_directory_with_cancel(
        &self,
        _prefix: Url,
        _options: WatchDirectoryOptions,
        _cancel: Option<CancellationToken>,
    ) -> Result<BrokerClientWatchDirectoryStream> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use watch_directory_with_cancel",
        ))
    }
    async fn create_directory(
        &self,
        _address: Url,
        _options: CreateDirectoryOptions,
    ) -> Result<ObjectInfo> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use create_directory",
        ))
    }
    async fn delete_directory(
        &self,
        _address: Url,
        _options: DeleteDirectoryOptions,
    ) -> Result<()> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use delete_directory",
        ))
    }
    async fn update_metadata(
        &self,
        _address: Url,
        _options: UpdateMetadataOptions,
    ) -> Result<ObjectInfo> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use update_metadata",
        ))
    }
    async fn check_access(&self, _address: Url, _operations: AccessOps) -> Result<AccessDecision> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "identity fixture does not use check_access",
        ))
    }
}

pub async fn drive(scenario: &Scenario) -> ScenarioReport {
    for delivery in [Delivery::Inline, Delivery::Stream, Delivery::Redirect] {
        let upstream = TestLayerFactory::default()
            .create_backend(
                "upstream",
                &LayerConfig::from([
                    (
                        "test_root".into(),
                        ConfigValue::String("test://identity/".into()),
                    ),
                    ("test_caps".into(), ConfigValue::String("full".into())),
                ]),
                None,
            )
            .await
            .unwrap();
        let transport = Arc::new(Upstream {
            layer: upstream,
            delivery,
            origin: wiremock::MockServer::start().await,
            reads: AtomicUsize::new(0),
        });
        let layer = new_layer_for_tests(transport).await.unwrap();
        let entry = identity_stack::drive(
            scenario,
            layer,
            "test://identity/object".parse().unwrap(),
            &(),
        )
        .await;
        // Pin every supported delivery separately: no skip can conceal a gap.
        assert!(
            matches!(entry.outcome, ScenarioOutcome::Passed),
            "{} {delivery:?}: {:?}",
            scenario.name,
            entry.outcome
        );
    }
    ScenarioReport::passed(scenario, vec![])
}
