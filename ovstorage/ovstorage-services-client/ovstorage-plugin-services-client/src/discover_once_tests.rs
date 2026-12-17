// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A connection add lists the address space once: the add's root discovery
//! reuses the listing its credential validation made, and only when the
//! connection presents the bearer that listing was made with. Later
//! transitions list afresh.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ovstorage_plugin::connection::ConnectionAuthDriver as _;
use ovstorage_plugin::oauth_secret_store::oauth_bundle;
use ovstorage_plugin::{ConfigValue, ConnectionRequest, ConnectionSource, Url};
use ovstorage_services_protos::nvidia::omniverse::storage::capabilities::v1alpha as cap;
use tonic::{Request, Response, Status};

use super::tests::{authenticated_view, test_layer};
use super::{OmniverseStorageInstance, OmniverseStorageLayer};
use crate::driver::OmniverseStorageDriver;

/// Publishes one visible root per bearer, `omniverse://host/<bearer>/`, and
/// counts every listing call. Each listing call can be held for `delay`
/// before it answers, like a slow service.
#[derive(Clone, Default)]
struct CountedListings {
    browse: Arc<AtomicUsize>,
    routes: Arc<AtomicUsize>,
    delay: Duration,
}

impl CountedListings {
    /// A service whose every listing call takes `delay` to answer.
    fn delayed(delay: Duration) -> Self {
        Self {
            delay,
            ..Self::default()
        }
    }

    async fn hold(&self) {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
    }

    /// `(ListTopLevelAddresses, ListRoutes)` calls so far.
    fn calls(&self) -> (usize, usize) {
        (
            self.browse.load(Ordering::SeqCst),
            self.routes.load(Ordering::SeqCst),
        )
    }
}

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for CountedListings {
    async fn list_top_level_addresses(
        &self,
        request: Request<cap::ListTopLevelAddressesRequest>,
    ) -> Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        self.browse.fetch_add(1, Ordering::SeqCst);
        self.hold().await;
        let bearer = request
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("no bearer"))?;
        Ok(Response::new(cap::ListTopLevelAddressesResponse {
            items: vec![cap::TopLevelAddressEntry {
                top_level_address: root_of(bearer),
            }],
        }))
    }

    async fn list_routes(
        &self,
        _request: Request<cap::ListRoutesRequest>,
    ) -> Result<Response<cap::ListRoutesResponse>, Status> {
        self.routes.fetch_add(1, Ordering::SeqCst);
        self.hold().await;
        Ok(Response::new(cap::ListRoutesResponse::default()))
    }

    async fn list_services(
        &self,
        _request: Request<cap::ListServicesRequest>,
    ) -> Result<Response<cap::ListServicesResponse>, Status> {
        Ok(Response::new(cap::ListServicesResponse::default()))
    }
}

fn root_of(bearer: &str) -> String {
    format!("omniverse://host/{bearer}/")
}

/// Serve [`CountedListings`] on a loopback port and add a direct-endpoint
/// connection to it, signed in with `bearer`, the way `add_connection` does
/// up to the root watcher, which is left out so it lists nothing of its own.
async fn added(
    bearer: &str,
) -> (
    Arc<OmniverseStorageLayer>,
    Arc<OmniverseStorageInstance>,
    CountedListings,
) {
    added_to(CountedListings::default(), bearer).await
}

/// [`added`], against a given `service`.
async fn added_to(
    service: CountedListings,
    bearer: &str,
) -> (
    Arc<OmniverseStorageLayer>,
    Arc<OmniverseStorageInstance>,
    CountedListings,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("grpc://{}", listener.local_addr().unwrap());
    tokio::spawn({
        let service = service.clone();
        async move {
            tonic::transport::Server::builder()
                .add_service(
                    cap::capabilities_service_server::CapabilitiesServiceServer::new(service),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        }
    });
    let layer = test_layer();
    let request = ConnectionRequest {
        backend_kind: crate::config::KIND.into(),
        config: std::collections::HashMap::from([(
            "address".to_string(),
            ConfigValue::String(address),
        )]),
        credentials: oauth_bundle(bearer, None, None),
        persist: false,
        display_name: None,
    };
    let instance = layer
        .instantiate_connection(
            request,
            ConnectionSource::Runtime { persisted: false },
            None,
        )
        .await
        .expect("add connection");
    layer.instances.write().push(instance.clone());
    layer.rebuild_routes();
    (layer, instance, service)
}

/// The connection's installed roots.
fn roots(instance: &OmniverseStorageInstance) -> Vec<String> {
    instance
        .roots
        .read()
        .iter()
        .map(|root| root.root.to_string())
        .collect()
}

/// Validate `bearer` the way a credential update does, without activating it.
async fn validate(instance: &OmniverseStorageInstance, bearer: &str) {
    let transport = instance.backend.transport().clone();
    let driver = OmniverseStorageDriver::new(
        None,
        transport.auth_state().clone(),
        transport,
        reqwest::Client::new(),
        "",
        false,
    )
    .unwrap();
    driver
        .verify(&oauth_bundle(bearer, None, None), None)
        .await
        .expect("the service accepts the bearer");
}

/// A full connection add, validation included, lists the address space once.
#[tokio::test]
async fn a_connection_add_lists_the_address_space_once() {
    let (_layer, instance, service) = added("alice").await;
    assert_eq!(service.calls(), (1, 1));
    assert_eq!(roots(&instance), vec![root_of("alice")]);
}

/// Against a service that takes `DELAY` to answer each listing call, a full
/// connection add takes about one `DELAY`: validation sends both calls at
/// once, and the add's root discovery reuses that answer. Losing the reuse
/// would cost about two delays, and sending the calls one after the other
/// about four, which is what a connection add cost when validation and
/// the root discovery each sent the two calls one after the other.
#[tokio::test]
async fn a_connection_add_costs_about_one_listing_delay() {
    const DELAY: Duration = Duration::from_millis(800);
    let started = Instant::now();
    let (_layer, instance, service) = added_to(CountedListings::delayed(DELAY), "alice").await;
    let elapsed = started.elapsed();
    assert_eq!(service.calls(), (1, 1));
    assert_eq!(roots(&instance), vec![root_of("alice")]);
    assert!(
        elapsed >= DELAY,
        "the add answered before the service did: {elapsed:?}"
    );
    assert!(
        elapsed < DELAY * 3 / 2,
        "the add took {elapsed:?}, more than one listing delay ({DELAY:?}): \
         its listings were serialised or repeated"
    );
}

/// After the add has claimed its validation's listing, a sign-in's own
/// validation records nothing for the rediscovery that follows: the
/// rediscovery lists the new account's address space from the service.
#[tokio::test]
async fn a_sign_in_after_the_add_lists_afresh() {
    let (layer, instance, service) = added("alice").await;
    validate(&instance, "bob").await;
    assert_eq!(service.calls(), (2, 2));
    // What the activation installs: the validated bearer, as a new identity.
    let state = instance.backend.transport().auth_state();
    state.replace_tokens("bob".into(), None, None).await;
    layer
        .on_connection_authenticated(
            &authenticated_view(
                &instance.connection_id.0,
                vec![Url::parse(&root_of("alice")).unwrap()],
            ),
            None,
        )
        .await
        .expect("the new identity's roots install");
    assert_eq!(service.calls(), (3, 3));
    assert_eq!(roots(&instance), vec![root_of("bob")]);
}
