// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Test-only fixture helpers. The build script populates an
//! `OUT_DIR/test-plugins/` dir with the cdylibs broker tests dlopen and
//! exports the path as `OVSTORAGE_BROKER_TEST_PLUGIN_DIR`.

#![cfg(test)]

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ovstorage::layers::{
    ALIAS_KIND, BYTE_CACHE_KIND, COPY_RENAME_FALLBACK_KIND, REDIRECT_FOLLOWER_KIND, RETRY_KIND,
    register_default_layer_factories,
};
use ovstorage::{
    BackendFactory, BackendItemInfo, CancellationToken, ConfigValue, ConnectionConfig,
    ConnectionRequest, Layer, LayerConfig, LayerConnectionRequest, LayerHandle,
    LayerKindDescriptor, LayerSpec, LoadedLayerFactory, MetadataCache, Request, SecretBundle,
    Stack, UpdateMetadataRequest, Url, WriteRedirectBatch, WriteRequest, WriteResult,
};
use ovstorage_authz_layer::{ANONYMOUS_ALLOW_ALL_POLICY, POLICY_CONFIG_KEY};
use ovstorage_cache::Cache;
use ovstorage_plugin_cache::{ByteCacheWrapperFactory, MetadataCacheWrapperFactory};
use ovstorage_plugin_core::{
    AliasRules, AliasWrapperFactory, CopyRenameFallbackWrapperFactory, HideWrapperFactory,
    RetryWrapperFactory, RouterFactoryImpl,
};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_test::{Recorder, TestLayerFactory};

use crate::{
    Broker, BrokerGraphOptions, BrokerOAuthRouteBindings, BrokerStack, BrokerStackBuilder,
    OAuthProviderRegistry, broker_stack_config,
};

/// Rewrite a per-branch-attribution graph into the root-declared shape: every
/// router child becomes the backend layer it wraps, the branch wrappers are
/// dropped, and one attribution layer is placed over the current root. What the
/// host does with such a graph — refuse to start — is what the tests using this
/// assert.
fn root_attribution_graph(mut config: ovstorage::StackConfig) -> ovstorage::StackConfig {
    // A configuration written for the previous layout also predates the
    // broker-owned `upstream_credential` boundary: drop the emitted boundary
    // layer so the graph is exactly what such an operator would declare. The
    // builder re-injects the boundary; what must refuse the graph is the
    // attribution placement check.
    if let Some(boundary) = config.layers.remove(crate::UPSTREAM_CREDENTIAL_KIND) {
        let inner = boundary
            .inner
            .expect("the emitted broker boundary always wraps an inner layer");
        if config.root.as_deref() == Some(crate::UPSTREAM_CREDENTIAL_KIND) {
            config.root = Some(inner);
        }
    }
    let branches: Vec<String> = config
        .layers
        .iter()
        .filter(|(_, table)| table.kind.as_deref() == Some(ovstorage_authz::ATTRIBUTION_KIND))
        .map(|(name, _)| name.clone())
        .collect();
    for branch in &branches {
        let inner = config.layers[branch]
            .inner
            .clone()
            .expect("an attribution branch wrapper wraps its backend");
        for table in config.layers.values_mut() {
            for child in table.children.iter_mut() {
                if child == branch {
                    *child = inner.clone();
                }
            }
        }
        config.layers.remove(branch);
    }
    let root = config.root.clone().expect("fixture graph has a root");
    config.layers.insert(
        "attribution".into(),
        ovstorage::host::wrapper_layer(ovstorage_authz::ATTRIBUTION_KIND, &root),
    );
    config.root = Some("attribution".into());
    config
}

pub(crate) fn workspace_plugin_dir() -> PathBuf {
    PathBuf::from(env!("OVSTORAGE_BROKER_TEST_PLUGIN_DIR"))
}

/// Build the post-bind broker client Stack used by integration tests.
///
/// The discovery URL is only known after the listener binds, so the broker
/// connection and aliases are declared while composing this Stack rather than
/// added through runtime mutation after construction.
#[derive(Default)]
pub(crate) struct BrokerClientStackOptions {
    pub(crate) aliases: Vec<(Url, Url)>,
    pub(crate) byte_cache: Option<Arc<Cache>>,
    pub(crate) lost_backing_fallback: bool,
}

pub(crate) async fn broker_client_stack(discovery_url: &str) -> Arc<Stack> {
    broker_client_stack_with(discovery_url, BrokerClientStackOptions::default()).await
}

pub(crate) async fn broker_client_stack_with(
    discovery_url: &str,
    options: BrokerClientStackOptions,
) -> Arc<Stack> {
    let BrokerClientStackOptions {
        aliases,
        byte_cache,
        lost_backing_fallback,
    } = options;
    ensure_test_plugin_env();
    ovstorage::init_auth_substrate(None).expect("initialize broker-client test auth substrate");
    let stem = if cfg!(target_os = "windows") {
        "ovstorage_plugin_broker.dll"
    } else if cfg!(target_os = "macos") {
        "libovstorage_plugin_broker.dylib"
    } else {
        "libovstorage_plugin_broker.so"
    };
    let path = workspace_plugin_dir().join(stem);
    // SAFETY: the broker-client cdylib is built and staged by this crate's
    // integration-test build script.
    let broker_factory = unsafe { ovstorage::load_layer_plugin(&path, true) }
        .expect("load broker-client plugin")
        .into_iter()
        .find_map(|factory| match factory {
            LoadedLayerFactory::Backend(factory) if factory.descriptor().kind == "broker" => {
                Some(factory)
            }
            _ => None,
        })
        .expect("broker-client plugin exposes the broker backend");

    let mut builder = register_default_layer_factories(Stack::builder("alias"))
        .backend_factory(broker_factory)
        .wrapper_factory(Arc::new(AliasWrapperFactory::with_rules(AliasRules {
            aliases,
        })))
        .wrapper_factory(Arc::new(HideWrapperFactory))
        .wrapper_factory(Arc::new(CopyRenameFallbackWrapperFactory))
        .wrapper_factory(Arc::new(RedirectFollowerWrapperFactory))
        .wrapper_factory(Arc::new(RetryWrapperFactory));
    let retry_inner = if let Some(cache) = byte_cache {
        builder = builder.wrapper_factory(Arc::new(ByteCacheWrapperFactory::with_cache(cache)));
        let mut cache = LayerSpec::wrapper("byte_cache", BYTE_CACHE_KIND, "redirect_follower");
        cache.config.insert(
            "partition".into(),
            ConfigValue::String("broker-client-test".into()),
        );
        if lost_backing_fallback {
            cache
                .config
                .insert("lost_backing_fallback".into(), ConfigValue::Bool(true));
        }
        builder = builder.layer(cache);
        "byte_cache"
    } else {
        "redirect_follower"
    };

    let mut config = HashMap::new();
    config.insert(
        "address".into(),
        ConfigValue::String(discovery_url.to_string()),
    );
    let stack = builder
        .layer(LayerSpec::wrapper(
            "alias",
            ALIAS_KIND,
            "copy_rename_fallback",
        ))
        .layer(LayerSpec::wrapper(
            "copy_rename_fallback",
            COPY_RENAME_FALLBACK_KIND,
            retry_inner,
        ))
        .layer(LayerSpec::wrapper(
            "redirect_follower",
            REDIRECT_FOLLOWER_KIND,
            "retry",
        ))
        .layer(LayerSpec::wrapper("retry", RETRY_KIND, "broker"))
        .layer(LayerSpec::backend("broker", "broker"))
        .connection(LayerConnectionRequest {
            target: "broker".into(),
            connection: ConnectionRequest {
                backend_kind: "broker".into(),
                config,
                credentials: SecretBundle::default(),
                persist: false,
                display_name: Some("broker".into()),
            },
        })
        .build()
        .await
        .expect("build broker-client test Stack");
    Arc::new(stack)
}

/// Build a broker [`Stack`] for tests. The
/// single global follower's follow cap comes from the fixture's
/// [`follow_cap`](Self::follow_cap); a byte cache present + a cap ⇒
/// `follow_reads = true`.
#[derive(Default)]
pub(crate) struct BrokerStackFixture {
    connections: Vec<ConnectionRequest>,
    aliases: Vec<(Url, Url)>,
    hidden: Vec<Url>,
    byte_cache: Option<Arc<Cache>>,
    metadata_cache: Option<Arc<MetadataCache>>,
    /// Explicit plugin directory for fixtures that must control discovery.
    /// `None` uses the staged workspace plugins.
    plugin_dir: Option<PathBuf>,
    extra_factories: Vec<LoadedLayerFactory>,
    /// The daemon-wide follow cap threaded into the emitted graph's `byte_cache`
    /// (`max_object_bytes`) and `redirect_follower` (`follow_reads` +
    /// `follow_reads_max_bytes`). With a byte cache present, `Some(cap)` ⇒
    /// `follow_reads = true`; otherwise the follower forwards redirects unfollowed.
    follow_cap: Option<u64>,
    /// The per-listener built-in auth layer's policy. When set,
    /// `build`/`build_broker` compose the built-in auth layer over the shared
    /// inner with this policy; unset ⇒ allow-all.
    auth_policy: Option<String>,
    /// Attribution strategy for the shared inner's attribution wrapper.
    attribution_strategy: ovstorage_authz::AttributionStrategy,
    /// Emit the graph with ONE attribution wrapper declared at its root, over the
    /// whole chain, as an operator config may still name it.
    ///
    /// The host **refuses** such a graph: `ensure_branch_attribution` accepts an
    /// attribution layer only directly above a backend that can carry the reserved
    /// key. So this builds the shape a configuration written for the previous
    /// layout has, and a test using it asserts that a broker declines to start on
    /// it rather than quietly running something else.
    attribution_at_root: bool,
    /// OIDC bearer-JWT params for the built-in auth layer's `Tcp` authn.
    jwt: Option<crate::BrokerJwtParams>,
    /// Complete auth-layer config for tests of non-JWT TCP modes.
    explicit_auth_config: Option<LayerConfig>,
    /// OAuth providers and route bindings injected into the broker's
    /// `upstream_credential` wrapper.
    oauth_providers: Arc<OAuthProviderRegistry>,
    oauth_bindings: BrokerOAuthRouteBindings,
    /// The operator's `redirect_credential_disclosure`, applied the way
    /// production applies it: stamped onto every follower in the emitted graph
    /// AND carried on the `Broker` for its out-edge check. Both, because they
    /// are two enforcement points and a fixture that set only one would let a
    /// test pass through a path the other guards.
    disclose_redirect_credentials: bool,
    /// The operator's anonymous fallback grant (`anonymous_fallback_schemes`
    /// plus `http`/`https` when `anonymous_http_fallback` allows), stamped onto
    /// the emitted graph the way production stamps it. Empty by default, so a
    /// fixture grants nothing a shipped broker would not.
    anonymous_fallback: BTreeSet<String>,
    /// Emit the graph without a `redirect_follower`, as an operator's own graph
    /// may. See `without_a_follower`.
    drop_follower: bool,
    /// Optional small watch limits for daemon admission integration tests.
    watch_limits: Option<(usize, usize)>,
    /// Remove the declared guard so broker preparation has to inject it.
    omit_watch_limit: bool,
    /// Leave the declared guard orphaned below a different effective root so
    /// startup-refusal tests can exercise the operator graph diagnostic.
    misplace_watch_limit: bool,
}

impl BrokerStackFixture {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// A `file` backend connection rooted at `root`.
    pub(crate) fn file(mut self, root: &Path) -> Self {
        let mut config = HashMap::new();
        config.insert(
            "root".into(),
            ConfigValue::String(root.to_string_lossy().into_owned()),
        );
        self.connections.push(ConnectionRequest {
            backend_kind: "file".into(),
            config,
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        });
        self
    }

    /// The `test` fixture backend rooted at `test://demo/`, plus `extra` config.
    pub(crate) fn test_backend(mut self, extra: HashMap<String, ConfigValue>) -> Self {
        let mut config = extra;
        config.insert(
            "test_root".into(),
            ConfigValue::String("test://demo/".into()),
        );
        self.connections.push(ConnectionRequest {
            backend_kind: "test".into(),
            config,
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        });
        self
    }

    pub(crate) fn connection(mut self, request: ConnectionRequest) -> Self {
        self.connections.push(request);
        self
    }

    pub(crate) fn extra_factory(mut self, factory: LoadedLayerFactory) -> Self {
        self.extra_factories.push(factory);
        self
    }

    pub(crate) fn plugin_dir(mut self, plugin_dir: impl Into<PathBuf>) -> Self {
        self.plugin_dir = Some(plugin_dir.into());
        self
    }

    pub(crate) fn alias(mut self, from: Url, to: Url) -> Self {
        self.aliases.push((from, to));
        self
    }

    pub(crate) fn hide(mut self, address: Url) -> Self {
        self.hidden.push(address);
        self
    }

    /// Supply the daemon-wide follow cap that drives the single global follower.
    /// `Some(cap)` with a byte cache present ⇒ `follow_reads = true` with that cap
    /// — the follow-and-tee path; `None` ⇒ `follow_reads = false`.
    pub(crate) fn follow_cap(mut self, cap: Option<u64>) -> Self {
        self.follow_cap = cap;
        self
    }

    /// Compose the built-in auth layer over the shared inner with `policy_toml`.
    /// Re-points a test that used `.authz(policy)` onto the per-listener auth
    /// layer path.
    pub(crate) fn authz(mut self, policy_toml: impl Into<String>) -> Self {
        self.auth_policy = Some(policy_toml.into());
        self
    }

    /// Declare a single attribution wrapper at the graph root and none per branch
    /// — the shape a configuration written for the previous layout has. The host
    /// refuses such a graph; see the field's own note.
    pub(crate) fn attribution_at_root(mut self) -> Self {
        self.attribution_at_root = true;
        self
    }

    /// Set the attribution strategy for the shared inner's attribution wrapper.
    pub(crate) fn attribution_strategy(
        mut self,
        strategy: ovstorage_authz::AttributionStrategy,
    ) -> Self {
        self.attribution_strategy = strategy;
        self
    }

    /// Configure OIDC bearer-JWT authn for the built-in auth layer (a TCP
    /// listener's `Tcp` credentials).
    pub(crate) fn jwt(mut self, params: crate::BrokerJwtParams) -> Self {
        self.jwt = Some(params);
        self
    }

    pub(crate) fn auth_config(mut self, config: LayerConfig) -> Self {
        self.explicit_auth_config = Some(config);
        self
    }

    pub(crate) fn oauth(
        mut self,
        registry: Arc<OAuthProviderRegistry>,
        bindings: BrokerOAuthRouteBindings,
    ) -> Self {
        self.oauth_providers = registry;
        self.oauth_bindings = bindings;
        self
    }

    /// The operator's `redirect_credential_disclosure`, `true` meaning `allow`.
    /// Applied to both enforcement points, as production does.
    pub(crate) fn redirect_disclosure(mut self, disclose: bool) -> Self {
        self.disclose_redirect_credentials = disclose;
        self
    }

    /// Grant an anonymous fallback for `schemes`, as the operator's top-level
    /// keys would. Stamped onto the emitted graph at build, so a grant whose
    /// kind the graph lacks makes `try_build` refuse exactly as startup does.
    pub(crate) fn anonymous_fallback(mut self, schemes: &[&str]) -> Self {
        self.anonymous_fallback
            .extend(schemes.iter().map(|scheme| (*scheme).to_string()));
        self
    }

    /// Emit the graph with **no** `redirect_follower` layer in it, the layer
    /// above it repointed at `retry`.
    ///
    /// The layer graph is operator configuration and may omit the follower;
    /// this builds exactly that. It is the only way to exercise the broker's
    /// own out-edge guard, because in a stock graph the follower reaches every
    /// redirect first and a test over that graph passes as soon as *something*
    /// withholds it — proving nothing about the check that is supposed to be
    /// uncomposable-away.
    pub(crate) fn without_a_follower(mut self) -> Self {
        self.drop_follower = true;
        self
    }

    /// Override the canonical graph's watch limits for integration tests.
    pub(crate) fn watch_limits(mut self, per_principal: usize, total: usize) -> Self {
        self.watch_limits = Some((per_principal, total));
        self
    }

    /// Build from a declared graph with no `watch_limit` layer. Broker stack
    /// preparation must inject the guard with its defaults.
    pub(crate) fn omit_watch_limit(mut self) -> Self {
        self.omit_watch_limit = true;
        self
    }

    /// Move the declared guard off the effective root. Broker preparation must
    /// refuse the graph rather than silently changing what the limits govern.
    pub(crate) fn misplace_watch_limit(mut self) -> Self {
        self.misplace_watch_limit = true;
        self
    }

    pub(crate) fn byte_cache(mut self, cache: Arc<Cache>) -> Self {
        self.byte_cache = Some(cache);
        self
    }

    pub(crate) fn metadata_cache(mut self, cache: Arc<MetadataCache>) -> Self {
        self.metadata_cache = Some(cache);
        self
    }

    /// Assemble the built-in auth layer's [`LayerConfig`] the same way the
    /// resolved `auth` block would: an unset policy is the explicit anonymous
    /// allow-all (the single allow-all home in the auth crate), a set policy
    /// gates, and JWT params configure `Tcp` bearer authn.
    fn auth_layer_config(&self) -> LayerConfig {
        if let Some(config) = &self.explicit_auth_config {
            return config.clone();
        }
        let mut config = LayerConfig::new();
        let policy = self
            .auth_policy
            .clone()
            .unwrap_or_else(|| ANONYMOUS_ALLOW_ALL_POLICY.to_string());
        config.insert(POLICY_CONFIG_KEY.to_string(), ConfigValue::Toml(policy));
        if let Some(jwt) = &self.jwt {
            jwt.apply_to(&mut config);
        }
        config
    }

    /// Compose the [`BrokerStack`] (stack + discovered backend kinds), surfacing a
    /// build error — for tests that assert the host refuses a graph.
    pub(crate) async fn try_build(self) -> ovstorage::Result<BrokerStack> {
        ensure_test_plugin_env();
        // Assemble the auth-layer config before moving `self`'s other fields.
        let auth_config = self.auth_layer_config();
        let plugin_dir = self.plugin_dir;
        let disclose = self.disclose_redirect_credentials;
        let anonymous_fallback = self.anonymous_fallback;
        let drop_follower = self.drop_follower;
        // Emit the declarative graph — optional cache layers gated on the shared
        // instances the fixture holds; the concrete `Arc<Cache>` /
        // `Arc<MetadataCache>` are injected as override wrapper factories below,
        // so the emitted cache layers self-provision no roots.
        let connections: Vec<ConnectionConfig> = self
            .connections
            .into_iter()
            .map(ConnectionConfig::from_request)
            .collect();
        let mut stack_config = broker_stack_config(
            connections,
            BrokerGraphOptions {
                byte_cache: self.byte_cache.is_some(),
                metadata_cache: self.metadata_cache.is_some(),
                follow_cap: self.follow_cap,
            },
            &ovstorage_authz::UserMetadataKinds::from_factories(&[]),
        );
        if self.omit_watch_limit {
            let removed = stack_config
                .layers
                .remove(crate::watch_limit::WATCH_LIMIT_KIND)
                .expect("canonical broker test graph has watch_limit");
            let inner = removed
                .inner
                .expect("canonical watch_limit wraps the data-plane root");
            stack_config
                .layers
                .get_mut(crate::UPSTREAM_CREDENTIAL_KIND)
                .expect("canonical broker test graph has upstream_credential")
                .inner = Some(inner);
        } else if let Some((per_principal, total)) = self.watch_limits {
            let watch_limit = stack_config
                .layers
                .get_mut(crate::watch_limit::WATCH_LIMIT_KIND)
                .expect("canonical broker test graph has watch_limit");
            watch_limit.config.insert(
                "max_watches_per_principal".into(),
                toml::Value::Integer(per_principal as i64),
            );
            watch_limit.config.insert(
                "max_watches_total".into(),
                toml::Value::Integer(total as i64),
            );
        }
        if self.misplace_watch_limit {
            let watch_limit = stack_config
                .layers
                .remove(crate::watch_limit::WATCH_LIMIT_KIND)
                .expect("canonical broker test graph has watch_limit");
            let inner = watch_limit
                .inner
                .clone()
                .expect("canonical watch_limit wraps the data-plane root");
            stack_config
                .layers
                .insert("orphan_watch_limit".into(), watch_limit);
            stack_config
                .layers
                .get_mut(crate::UPSTREAM_CREDENTIAL_KIND)
                .expect("canonical broker test graph has upstream_credential")
                .inner = Some(inner);
        }

        let stack_config = if self.attribution_at_root {
            root_attribution_graph(stack_config)
        } else {
            stack_config
        };
        let stack_config = crate::with_alias_rules(stack_config, self.aliases, self.hidden)
            .expect("valid broker test alias rules");
        // Stamp the follower the way the operator-config path does, so a
        // fixture exercises the same two-point enforcement production has.
        let stack_config = ovstorage::host::stamp_redirect_disclosure(stack_config, disclose)?;
        let stack_config =
            ovstorage::host::stamp_anonymous_fallback(stack_config, &anonymous_fallback)?;
        let stack_config = if drop_follower {
            drop_follower_layer(stack_config)
        } else {
            stack_config
        };
        // Leave the auth substrate to `init_auth_substrate`'s default (`None`)
        // resolution: pinning a dir would make the process-global init reject a
        // later broker built under a different dir, and this suite builds many.
        let builder = match plugin_dir {
            Some(plugin_dir) => BrokerStackBuilder::new().plugin_dir(plugin_dir),
            None => BrokerStackBuilder::new(),
        };
        let mut builder = builder
            .allow_test_plugins(true)
            .stack_config(stack_config)
            .attribution_strategy(self.attribution_strategy)
            .auth_config(auth_config)
            .oauth(self.oauth_providers, self.oauth_bindings)
            // The public utility layers are plugin-provided. Unit tests link
            // their rlib forms and register the same factories explicitly;
            // production loads their cdylibs from the plugin directory.
            .extra_factory(LoadedLayerFactory::Router(Arc::new(RouterFactoryImpl)))
            .extra_factory(LoadedLayerFactory::Wrapper(Arc::new(
                AliasWrapperFactory::default(),
            )))
            .extra_factory(LoadedLayerFactory::Wrapper(Arc::new(HideWrapperFactory)))
            .extra_factory(LoadedLayerFactory::Wrapper(Arc::new(
                CopyRenameFallbackWrapperFactory,
            )))
            .extra_factory(LoadedLayerFactory::Wrapper(Arc::new(
                RedirectFollowerWrapperFactory,
            )))
            .extra_factory(LoadedLayerFactory::Wrapper(Arc::new(RetryWrapperFactory)));
        for factory in self.extra_factories {
            builder = builder.extra_factory(factory);
        }
        // Host-shared cache instances override the plugin cache factories by
        // kind, so the Stack shares the test's cache.
        if let Some(cache) = self.byte_cache {
            builder = builder.extra_factory(LoadedLayerFactory::Wrapper(Arc::new(
                ByteCacheWrapperFactory::with_cache(cache),
            )));
        }
        if let Some(cache) = self.metadata_cache {
            builder = builder.extra_factory(LoadedLayerFactory::Wrapper(Arc::new(
                MetadataCacheWrapperFactory::with_cache(cache),
            )));
        }
        // SAFETY: integration test pointing at the workspace plugin dir.
        unsafe { builder.build().await }
    }

    /// Compose the [`BrokerStack`], panicking on a build error — the common case.
    pub(crate) async fn build(self) -> BrokerStack {
        self.try_build().await.expect("broker test stack build")
    }

    /// Compose and return only the `Arc<Stack>` — the common case for
    /// `Broker::new(stack)` and friends.
    pub(crate) async fn build_stack(self) -> Arc<Stack> {
        self.build().await.stack
    }

    /// Compose the Stack and wrap it in a `Broker` carrying the concrete auth
    /// layer handle + discovered backend kinds. Without a
    /// configured policy the auth layer is allow-all.
    pub(crate) async fn build_broker(self) -> Broker {
        let disclose = self.disclose_redirect_credentials;
        Broker::from_composed(self.build().await).with_redirect_disclosure(disclose)
    }
}

/// Build the ordinary test-backend broker fixture while retaining its
/// in-process call recorder.
///
/// Most broker tests intentionally exercise the staged test-plugin cdylib.
/// Security-boundary tests additionally need to prove that a rejected request
/// never reached the backend. This fixture scans an empty plugin directory and
/// registers the equivalent factory in process, making that negative
/// observation direct and race-free without a duplicate `test` kind.
pub(crate) async fn recording_test_broker(
    config: HashMap<String, ConfigValue>,
) -> (Broker, Recorder) {
    let empty_plugin_dir = tempfile::tempdir().expect("create empty plugin directory");
    let factory = Arc::new(TestLayerFactory::default());
    let broker = BrokerStackFixture::new()
        .plugin_dir(empty_plugin_dir.path())
        .test_backend(config)
        .extra_factory(LoadedLayerFactory::Backend(factory.clone()))
        .build_broker()
        .await;
    let root = Url::parse("test://demo/").expect("test backend root is a valid URL");
    let recorder = factory
        .recorder_for(&root)
        .expect("building the test backend creates its recorder");
    (broker, recorder)
}

/// Metadata delivered to the backend, captured before it handles the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InboundMetadata {
    Write {
        user_metadata: Option<HashMap<String, String>>,
    },
    UpdateMetadata {
        set: HashMap<String, String>,
        remove: Vec<String>,
    },
}

pub(crate) type InboundLog = Arc<Mutex<Vec<InboundMetadata>>>;

/// A storing `test` backend whose kind declines the attribution stamp.
#[derive(Default)]
pub(crate) struct DecliningTestLayerFactory {
    inner: Arc<TestLayerFactory>,
    inbound: InboundLog,
}

impl DecliningTestLayerFactory {
    pub(crate) fn recorder_for(&self, root: &Url) -> Option<Recorder> {
        self.inner.recorder_for(root)
    }
}

#[async_trait]
impl BackendFactory for DecliningTestLayerFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = self.inner.descriptor();
        descriptor.supports_user_metadata = false;
        descriptor
    }

    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        cancel: Option<CancellationToken>,
    ) -> ovstorage::Result<LayerHandle> {
        let inner = self.inner.create_backend(name, config, cancel).await?;
        Ok(Arc::new(InboundMetadataRecorder {
            inner,
            descriptor: self.descriptor(),
            inbound: self.inbound.clone(),
        }))
    }
}

struct InboundMetadataRecorder {
    inner: LayerHandle,
    descriptor: LayerKindDescriptor,
    inbound: InboundLog,
}

impl InboundMetadataRecorder {
    fn record_write(&self, request: &Request<WriteRequest>) {
        self.inbound
            .lock()
            .expect("inbound metadata log lock")
            .push(InboundMetadata::Write {
                user_metadata: request.input.options.user_metadata.clone(),
            });
    }
}

#[async_trait]
impl Layer for InboundMetadataRecorder {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.descriptor.clone()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn owned_targets(&self) -> Vec<String> {
        // The recorder and inner backend share one connection-owning identity.
        self.inner.owned_targets()
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> ovstorage::Result<WriteResult> {
        self.record_write(&request);
        self.inner.write(request, cancel).await
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> ovstorage::Result<WriteResult> {
        self.record_write(&request);
        self.inner.write_stream(request, cancel).await
    }

    async fn write_redirect(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> ovstorage::Result<WriteRedirectBatch> {
        self.record_write(&request);
        self.inner.write_redirect(request, cancel).await
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> ovstorage::Result<BackendItemInfo> {
        self.inbound
            .lock()
            .expect("inbound metadata log lock")
            .push(InboundMetadata::UpdateMetadata {
                set: request.input.options.user_metadata_set.clone(),
                remove: request.input.options.user_metadata_remove.clone(),
            });
        self.inner.update_metadata(request, cancel).await
    }
}

/// Build a declining-kind broker while retaining both backend observation logs.
pub(crate) async fn declining_recording_test_broker(
    config: HashMap<String, ConfigValue>,
    strategy: ovstorage_authz::AttributionStrategy,
) -> (Broker, Recorder, InboundLog) {
    let (stack, recorder, inbound) = declining_recording_test_broker_stack(config, strategy).await;
    (Broker::from_composed(stack), recorder, inbound)
}

/// Retain the composed stack so tests can inspect attribution placement and mode.
pub(crate) async fn declining_recording_test_broker_stack(
    config: HashMap<String, ConfigValue>,
    strategy: ovstorage_authz::AttributionStrategy,
) -> (BrokerStack, Recorder, InboundLog) {
    let empty_plugin_dir = tempfile::tempdir().expect("create empty plugin directory");
    let factory = Arc::new(DecliningTestLayerFactory::default());
    let stack = BrokerStackFixture::new()
        .plugin_dir(empty_plugin_dir.path())
        .test_backend(config)
        .attribution_strategy(strategy)
        .extra_factory(LoadedLayerFactory::Backend(factory.clone()))
        .build()
        .await;
    let root = Url::parse("test://demo/").expect("test backend root is a valid URL");
    let recorder = factory
        .recorder_for(&root)
        .expect("building the test backend creates its recorder");
    (stack, recorder, factory.inbound.clone())
}

/// A forward-class broker [`Stack`] with a single `file` connection at `root`.
pub(crate) async fn file_broker_stack(root: &Path) -> Arc<Stack> {
    BrokerStackFixture::new().file(root).build_stack().await
}

/// A broker [`Stack`] with no connections (plugins loaded, empty router).
pub(crate) async fn empty_broker_stack() -> Arc<Stack> {
    BrokerStackFixture::new().build_stack().await
}

/// Holds the one auth `TempDir` for the whole test process so the `dtor` below
/// has a `'static` handle to it. The substrate `init_auth_substrate` opens
/// against this root is parked in a never-dropped `static`, so `TempDir::drop`
/// never runs on it; the exit hook removes the directory explicitly instead.
static TEST_AUTH_ROOT: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();

/// Exit cleanup of the per-process auth root.
///
/// The SQLite store and lock `install_auth_substrate` opens here are held by a
/// never-dropped `static` in the loader, so their handles are still open when
/// this atexit dtor runs. On Linux/macOS unlinking open files succeeds even so;
/// on Windows SQLite opens its db/-wal/-shm without `FILE_SHARE_DELETE`, so an
/// open handle blocks removal. Releasing the substrate's handles first drops
/// those files, after which the root removes cleanly on every platform. The
/// `let _ =` still swallows a residual error rather than failing the test binary
/// at exit.
#[ctor::dtor]
fn remove_test_auth_root() {
    if let Some(root) = TEST_AUTH_ROOT.get() {
        ovstorage::close_auth_substrate_handles_for_test();
        let _ = std::fs::remove_dir_all(root.path());
    }
}

/// Set `OVSTORAGE_PLUGIN_DIR` + auth dir once per test process so
/// production-path builders discover the fixture cdylibs.
pub(crate) fn ensure_test_plugin_env() {
    // `get_or_init` runs its closure exactly once per process, so it doubles as
    // the one-time env setup guard — no separate `Once` is needed.
    TEST_AUTH_ROOT.get_or_init(|| {
        let auth_root = tempfile::Builder::new()
            .prefix("ovstorage-broker-test-auth-")
            .tempdir()
            .expect("create broker test auth directory");
        // TODO: Audit that the environment access only happens in single-threaded code.
        unsafe {
            std::env::set_var("OVSTORAGE_PLUGIN_DIR", workspace_plugin_dir());
            std::env::set_var("OVSTORAGE_AUTH_DIR", auth_root.path());
            std::env::set_var("OVSTORAGE_ALLOW_TEST_PLUGINS", "1");
        }
        auth_root
    });
}

/// Remove the `redirect_follower` layer from a declared graph, repointing
/// whichever layer named it as `inner` at what the follower pointed to.
///
/// The shape an operator's own graph can have. Nothing in the host requires a
/// follower; what requires one is the *graceful* half of the disclosure policy.
fn drop_follower_layer(mut config: ovstorage::StackConfig) -> ovstorage::StackConfig {
    // Panic rather than return the graph unchanged. A silent no-op here would
    // leave the follower in place, and both tests using this fixture would keep
    // passing — the refusal one via the follower, which is precisely the false
    // pass the fixture exists to eliminate.
    let follower = config
        .layers
        .remove("redirect_follower")
        .expect("the broker twin's graph declares a redirect_follower to drop");
    let target = follower
        .inner
        .expect("the broker twin's follower always names an inner");
    for table in config.layers.values_mut() {
        if table.inner.as_deref() == Some("redirect_follower") {
            table.inner = Some(target.clone());
        }
    }
    if config.root.as_deref() == Some("redirect_follower") {
        config.root = Some(target);
    }
    config
}

mod declining_fixture_tests {
    use super::*;
    use ovstorage::{
        Body, BodyStream, StatOptions, StatRequest, UpdateMetadataOptions, WriteOptions,
    };
    use ovstorage_authz::AttributionStrategy;

    #[tokio::test]
    async fn declining_factory_records_exact_metadata_and_forwards_mutations() {
        let factory = DecliningTestLayerFactory::default();
        let mut expected_descriptor = TestLayerFactory::default().descriptor();
        expected_descriptor.supports_user_metadata = false;
        assert_eq!(factory.descriptor(), expected_descriptor);
        assert_eq!(factory.descriptor().kind, "test");

        let root = Url::parse("test://demo/").unwrap();
        let backend = factory
            .create_backend(
                "declining",
                &HashMap::from([
                    ("test_root".into(), ConfigValue::String(root.to_string())),
                    ("test_caps".into(), ConfigValue::String("full".into())),
                    (
                        "test_redirect_url".into(),
                        ConfigValue::String("http://127.0.0.1:1/upload".into()),
                    ),
                ]),
                None,
            )
            .await
            .unwrap();
        assert_eq!(backend.name(), "declining");
        assert_eq!(backend.descriptor(), expected_descriptor);
        assert_eq!(backend.owned_targets(), vec!["declining".to_string()]);
        let recorder = factory.recorder_for(&root).unwrap();
        let metadata = HashMap::from([
            ("OvStorage_modified_by".into(), "planted".into()),
            ("ordinary".into(), "kept".into()),
            ("ovstorage-hyphenated".into(), "also kept".into()),
        ]);
        let mut expected_log = Vec::new();
        for (index, user_metadata) in [None, Some(HashMap::new()), Some(metadata.clone())]
            .into_iter()
            .enumerate()
        {
            for verb in ["write", "write_stream", "write_redirect"] {
                let address = root.join(&format!("{verb}-{index}")).unwrap();
                let body = if verb == "write_stream" {
                    Body::Stream(BodyStream::from_iter(std::iter::once(Ok(
                        b"payload".to_vec()
                    ))))
                } else {
                    Body::Bytes(b"payload".to_vec())
                };
                let request = Request::new(WriteRequest {
                    address: address.clone(),
                    body,
                    options: WriteOptions {
                        user_metadata: user_metadata.clone(),
                        ..Default::default()
                    },
                });
                match verb {
                    "write" => {
                        backend.write(request, None).await.unwrap();
                    }
                    "write_stream" => {
                        backend.write_stream(request, None).await.unwrap();
                    }
                    "write_redirect" => {
                        backend.write_redirect(request, None).await.unwrap();
                    }
                    _ => unreachable!(),
                }
                expected_log.push(InboundMetadata::Write {
                    user_metadata: user_metadata.clone(),
                });
                assert_eq!(*factory.inbound.lock().unwrap(), expected_log);
                if verb != "write_redirect" && index == 2 {
                    let info = backend
                        .stat(
                            Request::new(StatRequest {
                                address,
                                options: StatOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .unwrap();
                    assert_eq!(info.user_metadata, user_metadata);
                    assert_eq!(info.size, Some(7));
                }
            }
        }

        let set = HashMap::from([("ovstorage_modified_by".into(), "updated".into())]);
        let remove = vec!["ordinary".into(), "OvStorage_modified_by".into()];
        let info = backend
            .update_metadata(
                Request::new(UpdateMetadataRequest {
                    address: root.join("write-2").unwrap(),
                    options: UpdateMetadataOptions {
                        user_metadata_set: set.clone(),
                        user_metadata_remove: remove.clone(),
                        ..Default::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        expected_log.push(InboundMetadata::UpdateMetadata { set, remove });
        assert_eq!(*factory.inbound.lock().unwrap(), expected_log);
        assert_eq!(
            info.user_metadata,
            Some(HashMap::from([
                ("ovstorage_modified_by".into(), "updated".into()),
                ("ovstorage-hyphenated".into(), "also kept".into()),
            ]))
        );
        for verb in ["write", "write_stream", "write_redirect"] {
            assert_eq!(recorder.count_method(verb), 3, "{verb} was forwarded");
        }
        assert_eq!(recorder.count_method("update_metadata"), 1);
    }

    #[tokio::test]
    async fn declining_broker_fixture_binds_test_connection_and_retains_logs() {
        for strategy in [
            AttributionStrategy::UserMetadata,
            AttributionStrategy::Passthrough,
        ] {
            let (broker, recorder, inbound) =
                declining_recording_test_broker(HashMap::new(), strategy).await;
            let address = Url::parse("test://demo/fixture.txt").unwrap();
            let metadata = HashMap::from([("ordinary".into(), "stored".into())]);
            broker
                .write(
                    &crate::default_context(),
                    address.clone(),
                    Body::Bytes(b"payload".to_vec()),
                    WriteOptions {
                        user_metadata: Some(metadata.clone()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let info = broker
                .stat(&crate::default_context(), address, StatOptions::default())
                .await
                .unwrap();
            assert_eq!(info.user_metadata, Some(metadata.clone()));
            assert_eq!(info.modified_by, None);
            // The follower probes write_redirect, which declines without a
            // configured redirect URL, then falls back to one buffered write.
            // Both calls carry metadata and are captured by the inbound log.
            assert_eq!(recorder.count_method("write_redirect"), 1);
            assert_eq!(recorder.count_method("write"), 1);
            assert_eq!(recorder.count_method("write_stream"), 0);
            assert_eq!(
                *inbound.lock().unwrap(),
                vec![
                    InboundMetadata::Write {
                        user_metadata: Some(metadata.clone()),
                    },
                    InboundMetadata::Write {
                        user_metadata: Some(metadata),
                    },
                ]
            );
        }
    }
}
