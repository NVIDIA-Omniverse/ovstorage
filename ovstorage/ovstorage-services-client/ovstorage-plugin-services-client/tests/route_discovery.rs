// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Browsing and routing discovery share one policy across all connection paths.
mod support;

use futures::{Stream, StreamExt};
use ovstorage_plugin::{
    AddressRootsChange, AddressVisibility, ConfigValue, ErrorCode, Extensions,
    Request as LayerRequest, StatRequest, Url,
};
use ovstorage_plugin_services_client::{
    auth::DiscoveryState, backend::OmniverseStorageBackend, config,
    factory::connection_capabilities, transport::OmniverseStorageTransport,
};
use ovstorage_services_protos::nvidia::omniverse::storage::{
    capabilities::v1alpha as cap, filefolder::v1alpha as ff, fileobject::v1alpha as fo,
};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tonic::{Request, Response, Status, Streaming};

type Calls = Arc<Mutex<Vec<(String, Option<String>)>>>;
#[derive(Clone, Default)]
struct FakeObjects {
    calls: Calls,
}
struct FakeFolders;

#[tonic::async_trait]
impl fo::file_object_service_server::FileObjectService for FakeObjects {
    type EnumerateStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::EnumerateResponse, Status>> + Send>>;
    type ReadStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::ReadResponse, Status>> + Send>>;
    type ReadFromAddressStream = Pin<
        Box<dyn Stream<Item = std::result::Result<fo::ReadFromAddressResponse, Status>> + Send>,
    >;
    type WriteStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::WriteResponse, Status>> + Send>>;

    async fn enumerate(
        &self,
        _req: Request<fo::EnumerateRequest>,
    ) -> std::result::Result<Response<Self::EnumerateStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn stat(
        &self,
        req: Request<fo::StatRequest>,
    ) -> std::result::Result<Response<fo::StatResponse>, Status> {
        self.calls.lock().unwrap().push((
            req.get_ref().resource_address.clone(),
            support::authorization(&req),
        ));
        Ok(Response::new(fo::StatResponse {
            resource_info: Some(fo::ResourceInfo::default()),
        }))
    }

    async fn read(
        &self,
        _req: Request<fo::ReadRequest>,
    ) -> std::result::Result<Response<Self::ReadStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn read_from_address(
        &self,
        _req: Request<fo::ReadFromAddressRequest>,
    ) -> std::result::Result<Response<Self::ReadFromAddressStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn fetch_write_type_info(
        &self,
        _req: Request<fo::FetchWriteTypeInfoRequest>,
    ) -> std::result::Result<Response<fo::FetchWriteTypeInfoResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn write(
        &self,
        _req: Request<Streaming<fo::WriteRequest>>,
    ) -> std::result::Result<Response<Self::WriteStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn complete_redirect_upload(
        &self,
        _req: Request<fo::CompleteRedirectUploadRequest>,
    ) -> std::result::Result<Response<fo::CompleteRedirectUploadResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn upload_part(
        &self,
        _req: Request<fo::UploadPartRequest>,
    ) -> std::result::Result<Response<fo::UploadPartResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn complete_multipart_upload(
        &self,
        _req: Request<fo::CompleteMultipartUploadRequest>,
    ) -> std::result::Result<Response<fo::CompleteMultipartUploadResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn abort_multipart_upload(
        &self,
        _req: Request<fo::AbortMultipartUploadRequest>,
    ) -> std::result::Result<Response<fo::AbortMultipartUploadResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn delete(
        &self,
        _req: Request<fo::DeleteRequest>,
    ) -> std::result::Result<Response<fo::DeleteResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn copy(
        &self,
        _req: Request<fo::CopyRequest>,
    ) -> std::result::Result<Response<fo::CopyResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn r#move(
        &self,
        _req: Request<fo::MoveRequest>,
    ) -> std::result::Result<Response<fo::MoveResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_optimistic_locking_support(
        &self,
        _req: Request<fo::GetOptimisticLockingSupportRequest>,
    ) -> std::result::Result<Response<fo::GetOptimisticLockingSupportResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

#[tonic::async_trait]
impl ff::file_folder_service_server::FileFolderService for FakeFolders {
    type ListStream =
        Pin<Box<dyn Stream<Item = std::result::Result<ff::ListResponse, Status>> + Send>>;
    type ListStatStream =
        Pin<Box<dyn Stream<Item = std::result::Result<ff::ListStatResponse, Status>> + Send>>;

    async fn list(
        &self,
        _req: Request<ff::ListRequest>,
    ) -> std::result::Result<Response<Self::ListStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn list_stat(
        &self,
        _req: Request<ff::ListStatRequest>,
    ) -> std::result::Result<Response<Self::ListStatStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn create_folder(
        &self,
        _req: Request<ff::CreateFolderRequest>,
    ) -> std::result::Result<Response<ff::CreateFolderResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn delete_folder(
        &self,
        _req: Request<ff::DeleteFolderRequest>,
    ) -> std::result::Result<Response<ff::DeleteFolderResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_folder_mode(
        &self,
        _req: Request<ff::GetFolderModeRequest>,
    ) -> std::result::Result<Response<ff::GetFolderModeResponse>, Status> {
        Err(Status::permission_denied("root browsing is not granted"))
    }
}

async fn deployment(
    visible: &[&str],
    routes: &[&str],
) -> (
    HashMap<String, ConfigValue>,
    support::FakeCapabilities,
    Calls,
) {
    support::captured_events();
    let capabilities = support::FakeCapabilities::default();
    *capabilities.top_level_addresses.lock().unwrap() =
        Some(visible.iter().map(|s| (*s).into()).collect());
    *capabilities.routes.lock().unwrap() = routes.iter().map(|s| (*s).into()).collect();
    let observations = capabilities.clone();
    let objects = FakeObjects::default();
    let calls = objects.calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("grpc://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                cap::capabilities_service_server::CapabilitiesServiceServer::new(capabilities),
            )
            .add_service(fo::file_object_service_server::FileObjectServiceServer::new(objects))
            .add_service(ff::file_folder_service_server::FileFolderServiceServer::new(FakeFolders))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    (
        HashMap::from([("address".into(), ConfigValue::String(address))]),
        observations,
        calls,
    )
}

async fn roots(layer: &ovstorage_plugin::LayerHandle) -> Vec<(Url, AddressVisibility)> {
    let snapshot = layer
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap()
        .0;
    for root in &snapshot.roots {
        assert_eq!(root.visible, root.visibility == AddressVisibility::Visible);
    }
    let mut roots: Vec<_> = snapshot
        .roots
        .into_iter()
        .map(|r| (r.root, r.visibility))
        .collect();
    roots.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    roots
}

async fn watcher_snapshot(config: &HashMap<String, ConfigValue>) -> Vec<(Url, AddressVisibility)> {
    let location = config::service_location(config).unwrap();
    let caps = connection_capabilities(false);
    let transport =
        OmniverseStorageTransport::new(location.clone(), DiscoveryState::new("default"), None)
            .unwrap();
    let backend = OmniverseStorageBackend::new(location.locator().into(), caps, transport);
    let mut stream = backend.watch_address_roots(None).await.unwrap();
    let AddressRootsChange::Snapshot(snapshot) = stream.next().await.unwrap().unwrap() else {
        panic!("the first watcher event is a snapshot");
    };
    let mut roots: Vec<_> = snapshot
        .into_iter()
        .map(|r| (r.address, r.visibility))
        .collect();
    roots.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    roots
}

#[tokio::test]
async fn hidden_routes_authenticate_and_dispatch_stat_without_browse_access() {
    let (config, observations, calls) = deployment(&[], &["https://storage.example/root/**"]).await;
    let (layer, _) = support::connected_layer("hidden", config.clone(), "below-root").await;
    let expected = vec![(
        Url::parse("https://storage.example/root").unwrap(),
        AddressVisibility::Hidden,
    )];
    assert_eq!(roots(&layer).await, expected);
    assert_eq!(watcher_snapshot(&config).await, expected);
    let address = Url::parse("https://storage.example/root/alice/file.usd").unwrap();
    layer
        .stat(
            LayerRequest::new(StatRequest {
                address: address.clone(),
                options: Default::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(address.to_string(), support::bearer("below-root"))]
    );
    let error = layer
        .stat(
            LayerRequest::new(StatRequest {
                address: Url::parse("https://storage.example/outside/file.usd").unwrap(),
                options: Default::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NoRoute);
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert!(
        observations
            .route_bearers
            .lock()
            .unwrap()
            .contains(&support::bearer("below-root"))
    );
    let events = support::captured_events().lines();
    assert!(events.iter().any(|e| e.starts_with("DEBUG")
        && e.contains("GetFolderMode denied")
        && e.contains("https://storage.example/root")));
    assert!(!events.iter().any(|e| e.starts_with("WARN")
        && e.contains("GetFolderMode")
        && e.contains("https://storage.example/root")));
}

#[tokio::test]
async fn permission_denied_on_a_visible_root_keeps_the_warning_and_default_capabilities() {
    const VISIBLE: &str = "https://denied-visible.example/root";
    let (config, _, _) = deployment(&[VISIBLE], &[]).await;
    let (layer, _) = support::connected_layer("visible-denied", config.clone(), "below-root").await;
    assert_eq!(watcher_snapshot(&config).await, roots(&layer).await);
    let root = layer
        .root_info_for(&Url::parse(VISIBLE).unwrap(), &Extensions::new(), None)
        .await
        .unwrap();
    let default = connection_capabilities(false);
    assert_eq!(root.visibility, AddressVisibility::Visible);
    assert_eq!(
        root.capabilities.has_real_directories,
        default.has_real_directories
    );
    assert_eq!(
        root.capabilities.supports_create_directory,
        default.supports_create_directory
    );
    assert_eq!(
        root.capabilities.supports_delete_directory,
        default.supports_delete_directory
    );
    let events = support::captured_events().lines();
    assert!(events.iter().any(|event| {
        event.starts_with("WARN")
            && event.contains("GetFolderMode failed")
            && event.contains(VISIBLE)
    }));
    assert!(!events.iter().any(|event| {
        event.starts_with("DEBUG")
            && event.contains("GetFolderMode denied")
            && event.contains(VISIBLE)
    }));
}

#[tokio::test]
async fn the_layers_first_watcher_snapshot_preserves_its_bringup_roots() {
    use ovstorage_plugin::RootInfoChange;
    let (config, capabilities, _) = deployment(
        &["https://no-flicker.example/alice/"],
        &["https://no-flicker.example/**"],
    )
    .await;
    // Verification lists the routes, and bring-up reuses that listing; the
    // layer's one-shot watcher makes the second call.
    let held = capabilities.hold_routes_call(2);
    let (layer, _) = support::connected_layer("no-flicker", config, "below-root").await;
    held.arrived().await;
    let expected = vec![
        (
            Url::parse("https://no-flicker.example/").unwrap(),
            AddressVisibility::Hidden,
        ),
        (
            Url::parse("https://no-flicker.example/alice/").unwrap(),
            AddressVisibility::Visible,
        ),
    ];
    assert_eq!(roots(&layer).await, expected);
    let (_, updates) = layer
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    let mut updates = updates.unwrap();
    held.release();
    let update = tokio::time::timeout(support::DEADLINE, updates.next())
        .await
        .expect("the layer publishes its own watcher snapshot")
        .unwrap()
        .unwrap();
    let RootInfoChange::Snapshot(snapshot) = update else {
        panic!("the watcher publishes a snapshot");
    };
    let mut actual: Vec<_> = snapshot
        .into_iter()
        .map(|root| (root.root, root.visibility))
        .collect();
    actual.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    assert_eq!(actual, expected);
    assert_eq!(roots(&layer).await, expected);
}

#[tokio::test]
async fn hidden_server_route_preserves_visible_folders_and_deduplicates_nodes() {
    let (config, _, _) = deployment(
        &[
            "https://storage.example/folder1/",
            "https://storage.example/folder2/",
        ],
        &[
            "https://storage.example/folder1/**",
            "https://storage.example/**",
            "https://storage.example/**",
        ],
    )
    .await;
    let (layer, _) = support::connected_layer("mixed", config.clone(), "below-root").await;
    let actual = roots(&layer).await;
    assert_eq!(
        actual,
        vec![
            (
                Url::parse("https://storage.example/").unwrap(),
                AddressVisibility::Hidden
            ),
            (
                Url::parse("https://storage.example/folder1/").unwrap(),
                AddressVisibility::Visible
            ),
            (
                Url::parse("https://storage.example/folder2/").unwrap(),
                AddressVisibility::Visible
            ),
        ]
    );
    assert_eq!(watcher_snapshot(&config).await, actual);
    for (path, visibility) in [
        ("folder1/file.usd", AddressVisibility::Visible),
        ("folder2/file.usd", AddressVisibility::Visible),
        ("folder3/file.usd", AddressVisibility::Hidden),
    ] {
        let info = layer
            .root_info_for(
                &Url::parse(&format!("https://storage.example/{path}")).unwrap(),
                &Extensions::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(info.visibility, visibility);
    }
}

#[tokio::test]
async fn unsupported_patterns_and_invalid_prefixes_do_not_claim_routes() {
    let invalid = [
        "https://*.wildcard.example/root/**",
        "https://wildcard.example/*/**",
        "https://wildcard.example/root",
        "https://wildcard.example/root/*",
        "https://wildcard.example/a//b/**",
        "omni:team-share/**",
    ];
    let (config, _, _) = deployment(&[support::ROOT], &invalid).await;
    let (layer, _) = support::connected_layer("wildcards", config.clone(), "below-root").await;
    let expected = vec![(
        Url::parse(support::ROOT).unwrap(),
        AddressVisibility::Visible,
    )];
    assert_eq!(roots(&layer).await, expected);
    assert_eq!(watcher_snapshot(&config).await, expected);
    assert_eq!(
        layer
            .root_info_for(
                &Url::parse("https://wildcard.example/root/file.usd").unwrap(),
                &Extensions::new(),
                None
            )
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NoRoute
    );
    let events = support::captured_events().lines();
    let rejected = events
        .iter()
        .find(|e| {
            e.starts_with("WARN")
                && e.contains("ListRoutes entries omitted")
                && e.contains("wildcard.example/a//b")
        })
        .expect("aggregated warning names rejected routes");
    assert!(rejected.contains("wildcard.example/root/*"));
}

#[tokio::test]
async fn unimplemented_routes_preserve_legacy_browse_roots_but_other_errors_fail() {
    let (config, capabilities, _) = deployment(&[support::ROOT], &[]).await;
    *capabilities.routes_error.lock().unwrap() = Some(Status::unimplemented("legacy server"));
    let (layer, _) = support::connected_layer("legacy", config.clone(), "below-root").await;
    assert_eq!(
        roots(&layer).await,
        vec![(
            Url::parse(support::ROOT).unwrap(),
            AddressVisibility::Visible
        )]
    );
    assert_eq!(watcher_snapshot(&config).await, roots(&layer).await);
    *capabilities.routes_error.lock().unwrap() = Some(Status::unavailable("routes unavailable"));
    let location = config::service_location(&config).unwrap();
    let caps = connection_capabilities(false);
    let transport =
        OmniverseStorageTransport::new(location.clone(), DiscoveryState::new("default"), None)
            .unwrap();
    let backend = OmniverseStorageBackend::new(location.locator().into(), caps, transport);
    let error = match backend.watch_address_roots(None).await {
        Err(error) => error,
        Ok(_) => panic!("non-Unimplemented discovery errors propagate"),
    };
    assert_eq!(error.code(), ErrorCode::Transient);
}

#[tokio::test]
async fn credential_updates_install_new_hidden_routes() {
    use ovstorage_plugin::UpdateConnectionCredentialsRequest;
    use ovstorage_plugin::oauth_secret_store::oauth_bundle;
    let (config, capabilities, _) = deployment(&[], &["https://storage.example/first/**"]).await;
    let (layer, key) = support::connected_layer("rotation", config, "first").await;
    *capabilities.routes.lock().unwrap() = vec!["https://storage.example/second/**".into()];
    let connection = layer
        .update_connection_credentials(
            LayerRequest::new(UpdateConnectionCredentialsRequest {
                key,
                credentials: oauth_bundle("second", None, None),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        connection.current_addresses,
        vec![Url::parse("https://storage.example/second").unwrap()]
    );
    assert_eq!(
        roots(&layer).await,
        vec![(
            Url::parse("https://storage.example/second").unwrap(),
            AddressVisibility::Hidden
        )]
    );
    assert!(
        capabilities
            .route_bearers
            .lock()
            .unwrap()
            .contains(&support::bearer("second"))
    );
}

#[tokio::test]
async fn probe_discovers_hidden_routes_and_empty_address_spaces_fail() {
    use ovstorage_plugin::{
        BackendFactory, ConnectionRequest, LayerConnectionRequest, SecretBundle,
    };
    use ovstorage_plugin_services_client::OmniverseStorageLayerFactory;
    let layer = OmniverseStorageLayerFactory::default()
        .create_backend("probe", &HashMap::new(), None)
        .await
        .unwrap();
    let (config, capabilities, _) = deployment(&[], &["https://storage.example/**"]).await;
    let request = LayerConnectionRequest {
        target: "probe".into(),
        connection: ConnectionRequest {
            backend_kind: config::KIND.into(),
            config,
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        },
    };
    let probe = layer
        .probe(LayerRequest::new(request.clone()), None)
        .await
        .unwrap();
    assert_eq!(
        probe.current_addresses,
        vec![Url::parse("https://storage.example/").unwrap()]
    );
    assert!(
        roots(&layer).await.is_empty(),
        "a probe does not install routes"
    );
    for routes in [vec![], vec!["https://*.storage.example/**".to_owned()]] {
        *capabilities.routes.lock().unwrap() = routes;
        let error = layer
            .add_connection(LayerRequest::new(request.clone()), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotConfigured);
        assert!(
            error
                .message()
                .contains("top-level addresses or literal-prefix routes")
        );
    }
}
