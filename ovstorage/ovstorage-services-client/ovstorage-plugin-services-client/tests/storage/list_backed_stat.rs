// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A `metadata_cache` over a real Omniverse Storage Service connection, which
//! offers list-backed stat: a default stat may be answered from the parent
//! folder's `ListStat`, found or missing. These pin the two shapes that
//! listing cannot answer, so the stat reaches the service's `Stat`.

use crate::support;

use std::sync::Arc;

use async_trait::async_trait;
use ovstorage::layers::METADATA_CACHE_KIND;
use ovstorage::{
    BackendFactory, CancellationToken, ErrorCode, InfoFields, Layer as _, LayerConfig, LayerHandle,
    LayerKindDescriptor, LayerSpec, Request, Result, Stack, StatOptions, StatRequest, Url,
};
use ovstorage_plugin_cache::MetadataCacheWrapperFactory;
use ovstorage_plugin_services_client::{config, layer::OmniverseStorageLayerFactory};
use ovstorage_services_protos::nvidia::omniverse::storage::{
    filefolder::v1alpha as ff, fileobject::v1alpha as fo,
};
use support::{FakeStorageObjects, connected_layer, deployment_with_objects};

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

/// A metadata cache over one connection to a fake service serving `objects`.
async fn cached_stack(objects: &FakeStorageObjects) -> Stack {
    let deployment = deployment_with_objects(objects.clone()).await;
    let (backend, _) = connected_layer("backend", deployment, "fixture-token").await;
    Stack::builder("cache")
        .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::default()))
        .backend_factory(Arc::new(SharedBackendFactory { backend }))
        .layer(LayerSpec::wrapper("cache", METADATA_CACHE_KIND, "backend"))
        .layer(LayerSpec::backend("backend", config::KIND))
        .build()
        .await
        .expect("build a metadata cache over the services client")
}

fn address(name: &str) -> Url {
    Url::parse(&format!("{}dir/{name}", support::ROOT)).unwrap()
}

fn stat(address: &Url) -> Request<StatRequest> {
    Request::new(StatRequest {
        address: address.clone(),
        options: StatOptions::default(),
    })
}

fn listed(name: &str, resource_info: Option<fo::ResourceInfo>) -> ff::ListItem {
    ff::ListItem {
        resource_address: address(name).to_string(),
        resource_info,
    }
}

fn described(identity: &str, size: u64) -> fo::ResourceInfo {
    fo::ResourceInfo {
        resource_identity: Some(fo::ResourceIdentity {
            encoded_identity: identity.into(),
        }),
        metadata: Some(fo::Metadata {
            data_object_size: Some(size),
            last_modified_timestamp: None,
        }),
    }
}

/// `scene.usd;2` names a version of `scene.usd`. The folder's listing holds
/// only the live object, so answering from it would report an existing
/// version as missing without asking the service.
#[tokio::test]
async fn a_default_stat_of_a_path_suffixed_version_reaches_stat() {
    tokio::time::timeout(support::DEADLINE, async {
        let objects = FakeStorageObjects::new("version-2", "unused", "http://127.0.0.1:9/", 42);
        objects.set_listing(vec![listed("scene.usd", Some(described("live", 7)))]);
        let stack = cached_stack(&objects).await;
        let version = address("scene.usd;2");
        assert_eq!(version.path(), "/root/dir/scene.usd;2", "`;` stays literal");

        let info = stack
            .stat(stat(&version), None)
            .await
            .expect("the version exists");
        assert_eq!(info.etag.as_deref(), Some("version-2"));
        assert_eq!(info.size, Some(42));
        let snapshot = objects.snapshot();
        assert_eq!(snapshot.stat_addresses, [version.to_string()]);
        assert!(snapshot.list_stat_folders.is_empty());

        // The live object still answers from its folder's listing, and that
        // cached listing does not answer another version either.
        let live = stack.stat(stat(&address("scene.usd")), None).await.unwrap();
        assert_eq!(live.etag.as_deref(), Some("live"));
        let other = address("scene.usd;3");
        stack.stat(stat(&other), None).await.unwrap();
        let snapshot = objects.snapshot();
        assert_eq!(
            snapshot.list_stat_folders,
            [format!("{}dir/", support::ROOT)]
        );
        assert_eq!(
            snapshot.stat_addresses,
            [version.to_string(), other.to_string()]
        );
    })
    .await
    .expect("completes within the deadline");
}

/// A `ListStat` item may omit `resource_info`. That entry says the object
/// exists but not what a `Stat` reports, so its stat reaches `Stat`, whether
/// the folder's listing is cached or not; the listing still answers absence.
#[tokio::test]
async fn a_listed_object_without_resource_info_is_described_by_stat() {
    tokio::time::timeout(support::DEADLINE, async {
        let objects = FakeStorageObjects::new("from-stat", "unused", "http://127.0.0.1:9/", 42);
        objects.set_listing(vec![
            listed("scene.usd", Some(described("live", 7))),
            listed("bare.usd", None),
        ]);
        let stack = cached_stack(&objects).await;

        // The described sibling fetches and caches the folder's listing.
        let scene = stack.stat(stat(&address("scene.usd")), None).await.unwrap();
        assert_eq!(scene.etag.as_deref(), Some("live"));
        assert_eq!(objects.snapshot().stat_calls, 0);

        let bare = stack.stat(stat(&address("bare.usd")), None).await.unwrap();
        assert_eq!(bare.etag.as_deref(), Some("from-stat"));
        assert_eq!(bare.size, Some(42));
        assert_eq!(
            objects.snapshot().stat_addresses,
            [address("bare.usd").to_string()]
        );

        // The fake's `Stat` finds every address, so a NotFound here can only
        // be the cached listing's answer.
        let missing = stack
            .stat(stat(&address("missing.usd")), None)
            .await
            .unwrap_err();
        assert_eq!(missing.code(), ErrorCode::NotFound);
        let snapshot = objects.snapshot();
        assert_eq!(snapshot.stat_calls, 1);
        assert_eq!(snapshot.list_stat_folders.len(), 1);
    })
    .await
    .expect("completes within the deadline");
}

/// The USD resolver asks every stat for the size, modification time and etag.
/// A `ListStat` entry carries all three, so the folder's listing answers those
/// stats, found or missing, and no stat reaches `Stat`.
#[tokio::test]
async fn a_stat_for_size_mtime_and_etag_is_answered_from_the_listing() {
    tokio::time::timeout(support::DEADLINE, async {
        let objects = FakeStorageObjects::new("from-stat", "unused", "http://127.0.0.1:9/", 42);
        let dated = |identity: &str, size: u64| {
            let mut info = described(identity, size);
            info.metadata.as_mut().unwrap().last_modified_timestamp =
                Some(ovstorage_services_protos::google::protobuf::Timestamp {
                    seconds: 1_700_000_000,
                    nanos: 250_000_000,
                });
            info
        };
        objects.set_listing(vec![
            listed("scene.usd", Some(dated("live", 7))),
            listed("other.usd", Some(dated("sibling", 3))),
        ]);
        let stack = cached_stack(&objects).await;
        let resolver_stat = |name: &str| {
            Request::new(StatRequest {
                address: address(name),
                options: StatOptions {
                    fields: InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG,
                    ..StatOptions::default()
                },
            })
        };

        let info = stack
            .stat(resolver_stat("scene.usd"), None)
            .await
            .expect("the listed object exists");
        assert_eq!(info.etag.as_deref(), Some("live"));
        assert_eq!(info.size, Some(7));
        assert_eq!(
            info.mtime,
            Some(std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 250_000_000))
        );
        let sibling = stack.stat(resolver_stat("other.usd"), None).await.unwrap();
        assert_eq!(sibling.etag.as_deref(), Some("sibling"));
        let missing = stack
            .stat(resolver_stat("missing.usd"), None)
            .await
            .unwrap_err();
        assert_eq!(missing.code(), ErrorCode::NotFound);

        let snapshot = objects.snapshot();
        assert_eq!(snapshot.stat_calls, 0, "{:?}", snapshot.stat_addresses);
        assert_eq!(
            snapshot.list_stat_folders,
            [format!("{}dir/", support::ROOT)]
        );
    })
    .await
    .expect("completes within the deadline");
}

/// `ResourceInfo` makes each fact optional, so a `ListStat` entry can omit
/// the modification time a `Stat` of the object reports. That entry answers
/// a stat for its size and etag, but a stat that also asks for the
/// modification time reaches `Stat`, from a fresh listing and from the
/// cached one alike.
#[tokio::test]
async fn a_listed_entry_without_a_requested_fact_is_described_by_stat() {
    tokio::time::timeout(support::DEADLINE, async {
        let objects = FakeStorageObjects::new("from-stat", "unused", "http://127.0.0.1:9/", 42);
        // `described` carries an identity and a size but no modification time.
        objects.set_listing(vec![
            listed("scene.usd", Some(described("live", 7))),
            listed("other.usd", Some(described("sibling", 3))),
            listed("third.usd", Some(described("third", 5))),
        ]);
        let stack = cached_stack(&objects).await;
        let asking = |name: &str, fields: InfoFields| {
            Request::new(StatRequest {
                address: address(name),
                options: StatOptions {
                    fields,
                    ..StatOptions::default()
                },
            })
        };
        let all = InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG;

        // A fresh listing: the entry lacks the requested mtime, so Stat answers.
        let scene = stack.stat(asking("scene.usd", all), None).await.unwrap();
        assert_eq!(scene.etag.as_deref(), Some("from-stat"));
        let snapshot = objects.snapshot();
        assert_eq!(snapshot.list_stat_folders.len(), 1);
        assert_eq!(snapshot.stat_addresses, [address("scene.usd").to_string()]);

        // The cached listing: the sibling lacks it too, so Stat answers again.
        let other = stack.stat(asking("other.usd", all), None).await.unwrap();
        assert_eq!(other.etag.as_deref(), Some("from-stat"));
        assert_eq!(objects.snapshot().stat_calls, 2);

        // The facts an entry carries still answer from the listing.
        let third = stack
            .stat(
                asking("third.usd", InfoFields::SIZE | InfoFields::ETAG),
                None,
            )
            .await
            .unwrap();
        assert_eq!(third.etag.as_deref(), Some("third"));
        assert_eq!(third.size, Some(5));
        let snapshot = objects.snapshot();
        assert_eq!(snapshot.stat_calls, 2);
        assert_eq!(snapshot.list_stat_folders.len(), 1);
    })
    .await
    .expect("completes within the deadline");
}
