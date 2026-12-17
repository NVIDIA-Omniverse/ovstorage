// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The anonymous `http://` and `https://` scheme fallback.
//!
//! An `https://host/path` address that no configured connection serves reaches
//! the layer through the route table's second tier: one hidden, marked
//! placeholder root per granted scheme (`https://anonymous-fallback.invalid/`).
//! The layer binds those roots to an [`HttpSchemeFallback`], which derives the
//! **origin** — scheme, host and port — from the address itself (a tier-2 hit
//! has no prefix suffix to read), synthesizes an ordinary connection config
//! whose `root_url` is that origin, and builds an [`HttpBackend`] from it with
//! a literal empty [`SecretBundle`]. One backend serves one origin, and the
//! backends are cached in a bounded, single-flight, budgeted
//! [`FallbackCache`].
//!
//! The synthesized config is that of an anonymous connection. Its default
//! `any_origin` policy follows redirects across origins for up to
//! [`MAX_REDIRECT_HOPS`](crate::MAX_REDIRECT_HOPS) hops. The shared redirect
//! loop checks each destination with [`refuse_instance_metadata`], and the
//! root and hop clients share the same [`MetadataRefusingResolver`] for direct
//! connections. The fallback requests the address from its own origin with
//! its whole query, including any signature supplied by the caller. A hop
//! carrying a query bypasses the content cache. HTTPS retains end-to-end TLS
//! through an ambient proxy. HTTP with a query bypasses that proxy as well.
//! A redirect to another origin uses only the URL given by `Location`.
//! The empty [`SecretBundle`] supplies no additional credentials.
//!
//! Before any client is built the address is judged: one that carries
//! userinfo is refused, because the transport would lift it into an
//! `Authorization` header on a tier whose promise is that none is sent; one
//! whose host is the placeholder names no origin; and one whose host is a
//! cloud instance-metadata endpoint is refused by
//! [`refuse_instance_metadata`].
//!
//! A host written as a name is judged again by what it resolves to, so
//! `metadata.attacker.test` pointing at `169.254.169.254` is refused like the
//! literal. Every minted client resolves through [`MetadataRefusingResolver`],
//! which refuses a name if any address it resolves to is an instance-metadata
//! address, and the connector dials only the addresses it returned. That holds
//! on the direct route. On a proxied route the proxy resolves the origin's
//! name on its own side, so the client can judge a name only as written.
//! A direct library host gains nothing from the gap — the process could send
//! the same request with any HTTP client — and refusing proxies would leave
//! the tier unusable on a network that reaches the internet only through one.
//!
//! The tier is read-only. Every mutating slot and `watch_directory` on a
//! fallback-served address answers [`HttpSchemeFallback::mutation_refused`] —
//! the shared [`fallback_mutation_refused`], whose next action names the
//! origin a connection would be added for — before any name is resolved, any
//! backend minted or any body read; the root's capabilities advertise none of
//! those slots.

use ovstorage_plugin::fallback::{
    ANONYMOUS_FALLBACK_KEY, SCHEME_FALLBACK_PLACEHOLDER_HOST, fallback_mutation_refused,
    read_only_capabilities, scheme_fallback_root,
};
use ovstorage_plugin::fallback_cache::FallbackCache;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::Arc;

use ovstorage_plugin::instance_metadata::refuse_instance_metadata;
use ovstorage_plugin::*;

pub(crate) use ovstorage_plugin::metadata_resolver::{MetadataRefusingResolver, metadata_refusal};

use crate::{HttpBackend, HttpBackendFactory, LayerPartLimits, ParallelReadConfig};

/// Layer key: how many per-origin backends stay resident.
const MAX_BACKENDS_KEY: &str = "anonymous_fallback_max_backends";
/// Layer key: how many backends may be minted per sliding minute.
const MINTS_PER_MINUTE_KEY: &str = "anonymous_fallback_mints_per_minute";

const DEFAULT_MAX_BACKENDS: i64 = 64;
const DEFAULT_MINTS_PER_MINUTE: i64 = 120;
/// Upper bound on both tunables. Generous enough for any real deployment and
/// small enough that a typo cannot ask for a cache the process cannot hold.
const TUNABLE_CEILING: i64 = 1_000_000;

/// Every layer key this module reads, for the refusal that names them.
const POLICY_KEYS: &[&str] = &[
    ANONYMOUS_FALLBACK_KEY,
    MAX_BACKENDS_KEY,
    MINTS_PER_MINUTE_KEY,
];

/// The operator's tunables for the fallback, read off the policy half of the
/// layer table.
#[derive(Clone, Debug)]
pub(crate) struct FallbackPolicy {
    max_backends: usize,
    mints_per_minute: u32,
}

impl FallbackPolicy {
    /// Read and validate the fallback tunables on layer `layer_name`.
    ///
    /// Runs whether or not the grant names a scheme, so a bad value fails the
    /// layer loudly instead of waiting for the day the grant is added. An
    /// unknown `anonymous_fallback_*` key is refused by name: a misspelled
    /// tunable that parsed as nothing would leave the operator believing it
    /// took effect. There is no endpoint key: the origin an address names is
    /// the endpoint.
    pub(crate) fn parse(policy: &LayerConfig, layer_name: &str) -> Result<Self> {
        for key in policy.keys() {
            if !POLICY_KEYS.contains(&key.as_str()) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "`{key}` on layer `{layer_name}` is not an anonymous fallback key; the \
                         accepted keys are {}",
                        POLICY_KEYS.join(", ")
                    ),
                ));
            }
        }
        let max_backends =
            optional_tunable(policy, MAX_BACKENDS_KEY, layer_name)?.unwrap_or(DEFAULT_MAX_BACKENDS);
        let mints_per_minute = optional_tunable(policy, MINTS_PER_MINUTE_KEY, layer_name)?
            .unwrap_or(DEFAULT_MINTS_PER_MINUTE);
        Ok(Self {
            // Both fit: the ceiling is far below either target type's range.
            max_backends: usize::try_from(max_backends).unwrap_or(usize::MAX),
            mints_per_minute: u32::try_from(mints_per_minute).unwrap_or(u32::MAX),
        })
    }
}

/// An integer tunable in `1..=TUNABLE_CEILING`, or `None` when absent.
fn optional_tunable(policy: &LayerConfig, key: &str, layer_name: &str) -> Result<Option<i64>> {
    match policy.get(key) {
        Some(ConfigValue::Int(value)) if (1..=TUNABLE_CEILING).contains(value) => Ok(Some(*value)),
        Some(ConfigValue::Int(_)) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{key}` on layer `{layer_name}` must be between 1 and {TUNABLE_CEILING}"),
        )),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{key}` on layer `{layer_name}` must be an integer"),
        )),
        None => Ok(None),
    }
}

/// The `http://` / `https://` fallback a granted layer binds to its scheme
/// roots.
pub(crate) struct HttpSchemeFallback {
    /// One hidden, marked placeholder root per granted scheme.
    roots: Vec<RootInfo>,
    /// Each minted backend inherits the layer's content-cache and parallel-read
    /// settings and the stack's product identity.
    template: LayerConfig,
    part_limits: LayerPartLimits,
    cache: FallbackCache<String, HttpBackend>,
    /// The resolver every minted client looks names up through.
    resolver: Arc<MetadataRefusingResolver>,
}

impl HttpSchemeFallback {
    /// Build the fallback for the granted `schemes` on a layer of kind
    /// `layer_kind` under `policy`.
    ///
    /// `template` holds the connection keys every minted backend shares; a
    /// content cache named there is validated here, so a malformed one fails
    /// the layer at startup rather than on the first unrouted read. The roots
    /// advertise the `Native` ranged-read strategy a configured `http`
    /// connection's roots advertise, because the fallback runs the same
    /// backend.
    pub(crate) fn new(
        schemes: &[&str],
        policy: FallbackPolicy,
        template: LayerConfig,
        layer_kind: &str,
        icon: Option<Vec<u8>>,
        part_limits: LayerPartLimits,
    ) -> Result<Self> {
        ovstorage_plugin::content_cache::ContentCache::from_config(&template)?;
        ParallelReadConfig::from_config(&template)?;
        let roots = schemes
            .iter()
            .map(|scheme| {
                let mut root = scheme_fallback_root(
                    scheme,
                    layer_kind,
                    read_only_capabilities(HttpBackend::capabilities()),
                    icon.clone(),
                )?;
                root.range_read_strategy = RangeReadStrategy::Native;
                Ok(root)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            roots,
            template,
            part_limits,
            cache: FallbackCache::new(policy.max_backends, policy.mints_per_minute),
            resolver: Arc::new(MetadataRefusingResolver::system()),
        })
    }

    /// Resolve the minted clients' names through `resolver` instead.
    #[cfg(test)]
    fn with_resolver(mut self, resolver: MetadataRefusingResolver) -> Self {
        self.resolver = Arc::new(resolver);
        self
    }

    /// The hidden, marked roots the layer publishes, one per granted scheme.
    pub(crate) fn roots(&self) -> &[RootInfo] {
        &self.roots
    }

    /// The routing identity for `url` under this fallback. Never fails, so the
    /// layer can resolve a route before the address is judged; an address the
    /// fallback refuses is refused by [`Self::backend_for`], not here.
    fn resolved_target(url: &Url) -> ResolvedTarget {
        ResolvedTarget {
            backend_id: BackendId(format!("http-fallback:{}", origin_only(url))),
            resolved_address: url.clone(),
        }
    }

    /// The refusal a mutating slot or `watch_directory` answers for a
    /// fallback-served `url`: the address's own refusal first (userinfo, the
    /// placeholder host, a literal instance-metadata host), so a mutation
    /// cannot be used to learn less than a read would be told; otherwise the
    /// shared read-only refusal naming the origin's root. Resolves no name,
    /// mints nothing and contacts nobody.
    pub(crate) fn mutation_refused(&self, url: &Url) -> Error {
        let origin = match origin_of(url) {
            Ok(origin) => origin,
            Err(error) => return error,
        };
        match address::parse(&format!("{origin}/")) {
            Ok(root) => fallback_mutation_refused(url.scheme(), &root),
            Err(error) => error,
        }
    }

    /// Resolve `url` to its anonymous per-origin backend, minting one if none
    /// is resident.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::InvalidArgument`] — `url` carries userinfo, or names the
    ///   placeholder host and so no origin.
    /// - [`ErrorCode::PermissionDenied`] — the origin is a cloud
    ///   instance-metadata endpoint.
    /// - [`ErrorCode::ResourceExhausted`] — the mint budget is spent.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired first.
    pub(crate) async fn backend_for(
        &self,
        url: &Url,
        cancel: Option<CancellationToken>,
    ) -> Result<(std::sync::Arc<HttpBackend>, ResolvedTarget)> {
        bail_if_cancelled(&cancel)?;
        let origin = origin_of(url)?;
        let target = Self::resolved_target(url);
        let backend = self
            .cache
            .get_or_mint(origin.clone(), cancel.as_ref(), || async move {
                self.mint(&origin).await
            })
            .await?;
        Ok((backend, target))
    }

    /// Build the backend for `origin`. Zero requests: an anonymous connection
    /// is not probed, so the config is synthesized and the client assembled.
    /// The first-touch log names the origin only — never a path.
    async fn mint(&self, origin: &str) -> Result<HttpBackend> {
        let mut config = self.template.clone();
        config.insert(
            "root_url".to_string(),
            ConfigValue::String(format!("{origin}/")),
        );
        let request = ConnectionRequest {
            backend_kind: "http".to_string(),
            config,
            // A literal empty bundle is the whole of the anonymity guarantee:
            // the http plugin reads no credential from anywhere else.
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        };
        let instance = HttpBackendFactory
            .instantiate_with_resolver(
                &request,
                None,
                &self.resolver,
                &self.resolver,
                &self.part_limits,
            )
            .await?;
        tracing::info!(
            target: "ovstorage.fallback",
            scheme = origin.split_once("://").map_or("", |(scheme, _)| scheme),
            root = %origin,
            "anonymous fallback backend built"
        );
        let mut backend = Arc::into_inner(instance.backend).ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "a freshly instantiated http backend is shared",
            )
        })?;
        // Both origin and redirect clients use the same metadata-refusing
        // resolver here. The proxy-free client can serve a queried HTTP hop
        // on either origin without granting an exemption for the root host.
        backend.fallback_query_client = Some(backend.credentialed_client.clone());
        Ok(backend)
    }
}

/// The origin (`scheme://host[:port]`) a fallback-served address names, after
/// the judgements that must precede any client build.
fn origin_of(url: &Url) -> Result<String> {
    if !url.username().is_empty() || url.password().is_some() {
        // Never echo the address: the userinfo is the part being refused.
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "an {}:// address reached through the anonymous fallback must not carry \
                 userinfo; add a connection with credentials for its origin instead",
                url.scheme()
            ),
        ));
    }
    let host = url.host_str().unwrap_or_default();
    if host.is_empty() || host.eq_ignore_ascii_case(SCHEME_FALLBACK_PLACEHOLDER_HOST) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("an {}:// address names no origin", url.scheme()),
        ));
    }
    refuse_instance_metadata(url)?;
    Ok(origin_only(url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::fallback::is_scheme_fallback_root;

    fn policy(entries: &[(&str, ConfigValue)]) -> LayerConfig {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), value.clone()))
            .collect()
    }

    /// A public address the test names resolve to. Nothing dials it: the
    /// tests that send a request map their names to a loopback fixture.
    const PUBLIC: &str = "93.184.216.34:0";

    /// The names the unit tests use, resolved without the system resolver,
    /// which would answer none of them.
    fn test_names() -> MetadataRefusingResolver {
        MetadataRefusingResolver::from_table(
            [
                "assets.example.test",
                "cdn.example.test",
                "one.example.test",
                "two.example.test",
            ]
            .into_iter()
            .map(|name| (name, PUBLIC.parse().unwrap()))
            .collect(),
        )
    }

    fn built(schemes: &[&str], policy_table: LayerConfig) -> HttpSchemeFallback {
        let policy = FallbackPolicy::parse(&policy_table, "http").expect("policy parses");
        HttpSchemeFallback::new(
            schemes,
            policy,
            LayerConfig::new(),
            "http",
            None,
            Default::default(),
        )
        .expect("fallback builds")
        .with_resolver(test_names())
    }

    #[test]
    fn the_defaults_are_the_documented_bounds() {
        let parsed = FallbackPolicy::parse(&LayerConfig::new(), "http").unwrap();
        assert_eq!(parsed.max_backends, 64);
        assert_eq!(parsed.mints_per_minute, 120);
        let fallback = built(&["https"], LayerConfig::new());
        assert_eq!(fallback.cache.max_entries(), 64);
        assert_eq!(fallback.cache.mints_per_minute(), 120);
    }

    #[test]
    fn an_unknown_fallback_key_is_refused_by_name() {
        for key in ["anonymous_fallback_endpoint", "anonymous_fallback_region"] {
            let table = policy(&[(key, ConfigValue::String("x".into()))]);
            let error = FallbackPolicy::parse(&table, "http").unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{key}");
            assert!(
                error
                    .message()
                    .contains(&format!("`{key}` on layer `http`")),
                "{}",
                error.message()
            );
            assert!(
                error.message().contains(MINTS_PER_MINUTE_KEY),
                "the refusal lists the accepted keys: {}",
                error.message()
            );
        }
    }

    #[test]
    fn an_out_of_range_or_mistyped_tunable_is_refused() {
        for key in [MAX_BACKENDS_KEY, MINTS_PER_MINUTE_KEY] {
            for value in [0, -1, TUNABLE_CEILING + 1] {
                let table = policy(&[(key, ConfigValue::Int(value))]);
                let error = FallbackPolicy::parse(&table, "http").unwrap_err();
                assert_eq!(error.code(), ErrorCode::InvalidArgument, "{key}={value}");
                assert!(error.message().contains(key), "{}", error.message());
            }
            let table = policy(&[(key, ConfigValue::String("7".into()))]);
            let error = FallbackPolicy::parse(&table, "http").unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{key} as text");
        }
        let table = policy(&[
            (MAX_BACKENDS_KEY, ConfigValue::Int(3)),
            (MINTS_PER_MINUTE_KEY, ConfigValue::Int(5)),
        ]);
        let parsed = FallbackPolicy::parse(&table, "http").unwrap();
        assert_eq!((parsed.max_backends, parsed.mints_per_minute), (3, 5));
    }

    #[test]
    fn each_granted_scheme_publishes_its_marked_read_only_placeholder_root() {
        let fallback = built(&["http", "https"], LayerConfig::new());
        let spellings: Vec<&str> = fallback
            .roots()
            .iter()
            .map(|root| root.root.as_str())
            .collect();
        assert_eq!(
            spellings,
            [
                "http://anonymous-fallback.invalid/",
                "https://anonymous-fallback.invalid/"
            ]
        );
        for root in fallback.roots() {
            assert!(is_scheme_fallback_root(root), "{}", root.root);
            assert_eq!(root.layer_kind, "http");
            assert!(root.connection_id.is_none() && root.owning_target.is_none());
            assert!(!root.visible);
            assert_eq!(root.visibility, AddressVisibility::Hidden);
            assert_eq!(root.range_read_strategy, RangeReadStrategy::Native);
            assert_eq!(root.capabilities, HttpBackend::capabilities());
        }
        let only_https = built(&["https"], LayerConfig::new());
        assert_eq!(only_https.roots().len(), 1);
        assert_eq!(only_https.roots()[0].root.scheme(), "https");
    }

    #[test]
    fn the_origin_is_scheme_host_and_non_default_port() {
        for (spelling, expected) in [
            (
                "https://Assets.Example.Test/a/b.usd",
                "https://assets.example.test",
            ),
            (
                "https://assets.example.test:443/a",
                "https://assets.example.test",
            ),
            (
                "https://assets.example.test:8443/a?v=1",
                "https://assets.example.test:8443",
            ),
            ("http://127.0.0.1:8080/x", "http://127.0.0.1:8080"),
            ("http://[::1]:8080/x", "http://[::1]:8080"),
        ] {
            let url = address::parse(spelling).unwrap();
            assert_eq!(origin_of(&url).unwrap(), expected, "{spelling}");
        }
    }

    #[test]
    fn userinfo_is_refused_without_being_echoed() {
        for spelling in [
            "https://reader:hunter2@assets.example.test/a",
            "https://reader@assets.example.test/a",
            "https://:hunter2@assets.example.test/a",
        ] {
            let url = address::parse(spelling).unwrap();
            let error = origin_of(&url).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{spelling}");
            assert!(error.message().contains("userinfo"), "{}", error.message());
            assert!(
                !error.message().contains("hunter2") && !error.message().contains("reader"),
                "{}",
                error.message()
            );
        }
    }

    #[test]
    fn the_placeholder_host_names_no_origin() {
        for spelling in [
            "https://anonymous-fallback.invalid/",
            "https://anonymous-fallback.invalid/key",
            "http://ANONYMOUS-FALLBACK.INVALID:8080/key",
        ] {
            let url = address::parse(spelling).unwrap();
            let error = origin_of(&url).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{spelling}");
            assert_eq!(
                error.message(),
                format!("an {}:// address names no origin", url.scheme())
            );
        }
    }

    #[test]
    fn instance_metadata_origins_are_refused() {
        for spelling in [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://metadata.google.internal/computeMetadata/v1/",
            "https://metadata.google.internal./x",
            "http://[fe80::1]/x",
            "http://[fd00:ec2::254]/x",
            "http://100.100.100.200/x",
        ] {
            let url = address::parse(spelling).unwrap();
            let error = origin_of(&url).unwrap_err();
            assert_eq!(error.code(), ErrorCode::PermissionDenied, "{spelling}");
            assert!(
                error.message().contains("instance-metadata"),
                "{}",
                error.message()
            );
        }
    }

    #[tokio::test]
    async fn a_backend_is_minted_once_per_origin() {
        let fallback = built(&["https"], LayerConfig::new());
        let url = address::parse("https://assets.example.test/a.usd").unwrap();
        let (first, target) = fallback.backend_for(&url, None).await.unwrap();
        assert_eq!(
            target.backend_id.0,
            "http-fallback:https://assets.example.test"
        );
        assert_eq!(target.resolved_address, url);
        let sibling = address::parse("https://assets.example.test/other/b.usd").unwrap();
        let (second, _) = fallback.backend_for(&sibling, None).await.unwrap();
        assert!(
            std::sync::Arc::ptr_eq(&first, &second),
            "one origin, one backend"
        );
        assert_eq!(fallback.cache.len(), 1);
        let other = address::parse("https://cdn.example.test/a.usd").unwrap();
        let (third, _) = fallback.backend_for(&other, None).await.unwrap();
        assert!(!std::sync::Arc::ptr_eq(&first, &third));
        assert_eq!(fallback.cache.len(), 2);
    }

    #[tokio::test]
    async fn a_minted_backend_is_anonymous_and_follows_redirects_to_any_origin() {
        let fallback = built(&["https"], LayerConfig::new());
        let url = address::parse("https://assets.example.test/a.usd").unwrap();
        let (backend, _) = fallback.backend_for(&url, None).await.unwrap();
        assert!(backend.credentials.read().is_anonymous());
        assert!(backend.origin_headers.is_empty());
        assert!(!backend.sends_default_headers);
        assert!(matches!(
            backend.redirects,
            Some(crate::FollowScope::AnyOrigin)
        ));
        assert_eq!(
            backend.root_url.as_ref().map(Url::as_str),
            Some("https://assets.example.test/")
        );
    }

    #[tokio::test]
    async fn a_refused_address_is_never_minted() {
        let fallback = built(&["http"], LayerConfig::new());
        for spelling in [
            "http://169.254.169.254/latest/meta-data/",
            "http://user:pw@assets.example.test/a",
            "http://anonymous-fallback.invalid/a",
        ] {
            let url = address::parse(spelling).unwrap();
            assert!(
                fallback.backend_for(&url, None).await.is_err(),
                "{spelling}"
            );
        }
        assert!(fallback.cache.is_empty());
    }

    #[tokio::test]
    async fn the_mint_budget_bounds_new_origins_and_hits_keep_answering() {
        let fallback = built(
            &["https"],
            policy(&[(MINTS_PER_MINUTE_KEY, ConfigValue::Int(1))]),
        );
        let first = address::parse("https://one.example.test/a").unwrap();
        fallback.backend_for(&first, None).await.unwrap();
        let second = address::parse("https://two.example.test/a").unwrap();
        let error = match fallback.backend_for(&second, None).await {
            Err(error) => error,
            Ok(_) => panic!("a second origin inside the minute must exceed the budget"),
        };
        assert_eq!(error.code(), ErrorCode::ResourceExhausted);
        fallback
            .backend_for(&first, None)
            .await
            .expect("a resident origin is a hit and costs no mint");
    }

    fn resolve(
        resolver: &MetadataRefusingResolver,
        host: &str,
    ) -> std::result::Result<Vec<SocketAddr>, String> {
        use reqwest::dns::Resolve;
        let name: reqwest::dns::Name = host.parse().unwrap();
        futures::executor::block_on(resolver.resolve(name))
            .map(Iterator::collect)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn a_name_resolving_to_an_instance_metadata_address_is_refused() {
        let public: SocketAddr = "93.184.216.34:0".parse().unwrap();
        let resolver = MetadataRefusingResolver::from_table(vec![
            (
                "metadata.attacker.test",
                "169.254.169.254:0".parse().unwrap(),
            ),
            ("ecs.attacker.test", "169.254.170.2:0".parse().unwrap()),
            ("v6.attacker.test", "[fd00:ec2::254]:0".parse().unwrap()),
            (
                "mapped.attacker.test",
                "[::ffff:169.254.169.254]:0".parse().unwrap(),
            ),
            // One metadata answer among public ones refuses the whole name.
            ("mixed.attacker.test", public),
            ("mixed.attacker.test", "169.254.169.254:0".parse().unwrap()),
            ("assets.example.test", public),
        ]);
        for host in [
            "metadata.attacker.test",
            "ecs.attacker.test",
            "v6.attacker.test",
            "mapped.attacker.test",
            "mixed.attacker.test",
        ] {
            let error = resolve(&resolver, host).unwrap_err();
            assert_eq!(
                error,
                format!("{host} resolves to a cloud instance-metadata endpoint")
            );
        }
        assert_eq!(resolve(&resolver, "assets.example.test").unwrap(), [public]);
    }

    /// The names the end-to-end regressions resolve: one into the metadata
    /// range, one to the loopback fixture standing in for a public origin.
    fn attacker_names() -> MetadataRefusingResolver {
        MetadataRefusingResolver::from_table(vec![
            (
                "metadata.attacker.test",
                "169.254.169.254:0".parse().unwrap(),
            ),
            ("assets.attacker.test", "127.0.0.1:0".parse().unwrap()),
        ])
    }

    /// Through a minted backend: a caller-chosen name that resolves to
    /// `169.254.169.254` is `PermissionDenied` before any socket opens, while
    /// a name resolving to the loopback fixture is served — which is what
    /// shows the resolver is the one the minted client dials through.
    #[tokio::test]
    async fn a_minted_backend_refuses_a_name_that_resolves_to_instance_metadata() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("200 OK", "payload").with_header("ETag", "\"e\""),
        );
        let port = address::parse(origin.endpoint()).unwrap().port().unwrap();
        let fallback = built(&["http"], LayerConfig::new()).with_resolver(attacker_names());

        let refused = address::parse(&format!(
            "http://metadata.attacker.test:{port}/latest/meta-data/"
        ))
        .unwrap();
        let (backend, target) = fallback.backend_for(&refused, None).await.unwrap();
        let error = backend
            .stat(target, StatOptions::default(), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error:?}");
        assert_eq!(
            error.message(),
            "refusing to contact metadata.attacker.test: the name resolves to a cloud \
             instance-metadata endpoint, and ovstorage never fetches from one on a caller's \
             behalf"
        );

        let served = address::parse(&format!("http://assets.attacker.test:{port}/a.usd")).unwrap();
        let (backend, target) = fallback.backend_for(&served, None).await.unwrap();
        backend
            .stat(target, StatOptions::default(), None)
            .await
            .expect("a name resolving to a permitted address is served");
        assert_eq!(origin.hits(), 1, "only the permitted name reached a socket");
    }

    #[tokio::test]
    async fn a_redirect_hop_to_a_name_resolving_to_instance_metadata_is_refused() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let origin = ScriptedHttpServer::spawn_sequence_for(|endpoint| {
            let port = address::parse(endpoint).unwrap().port().unwrap();
            let location = format!("http://metadata.attacker.test:{port}/latest/meta-data/");
            vec![Some(
                CannedHttpResponse::new("302 Found", "").with_header("Location", location),
            )]
        });
        let port = address::parse(origin.endpoint()).unwrap().port().unwrap();
        let url = address::parse(&format!("http://assets.attacker.test:{port}/a.usd")).unwrap();
        let fallback = built(&["http"], LayerConfig::new()).with_resolver(attacker_names());
        let (backend, target) = fallback.backend_for(&url, None).await.unwrap();
        let error = backend
            .read(target, ReadOptions::default(), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error:?}");
        assert!(error.message().contains("instance-metadata"), "{error:?}");
        assert_eq!(origin.hits(), 1);
    }

    /// A content cache named in the layer's config carries `https` fallback
    /// fetches, as it does a configured connection's: the permitted origin's
    /// stat and read are served through it, in the cache's cleartext absolute
    /// form. A literal instance-metadata host is still refused before anything
    /// reaches the cache.
    #[tokio::test]
    async fn a_fallback_fetch_takes_the_content_cache() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let proxy = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("200 OK", "cached").with_header("ETag", "\"e\""),
        );
        let template = LayerConfig::from([(
            ovstorage_plugin::content_cache::URL_KEY.to_string(),
            ConfigValue::String(proxy.endpoint().to_string()),
        )]);
        let policy = FallbackPolicy::parse(&LayerConfig::new(), "http").unwrap();
        let fallback = HttpSchemeFallback::new(
            &["https"],
            policy,
            template,
            "http",
            None,
            Default::default(),
        )
        .unwrap()
        .with_resolver(attacker_names());

        let refused = address::parse("https://169.254.169.254/latest/meta-data/").unwrap();
        let error = match fallback.backend_for(&refused, None).await {
            Err(error) => error,
            Ok(_) => panic!("a literal metadata host is refused before any client is built"),
        };
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert_eq!(proxy.hits(), 0);

        let served = address::parse("https://assets.attacker.test/a.usd").unwrap();
        let (backend, target) = fallback.backend_for(&served, None).await.unwrap();
        assert!(backend.content_cache.is_some() && backend.cache_client.is_some());
        backend
            .stat(target.clone(), StatOptions::default(), None)
            .await
            .expect("the stat is served through the cache");
        match backend.read(target, ReadOptions::default(), None).await {
            Ok(ReadResult::Stream { .. }) => {}
            Ok(_) => panic!("the http backend streams its reads"),
            Err(error) => panic!("the read is served through the cache: {error:?}"),
        }
        let requests = proxy.requests();
        assert_eq!(requests.len(), 2, "{requests:?}");
        for raw in &requests {
            assert!(
                raw.contains(" http://assets.attacker.test/a.usd "),
                "the cache carried the fetch in absolute form: {raw}"
            );
        }
    }

    #[test]
    fn a_malformed_content_cache_in_the_template_fails_the_build() {
        let template = policy(&[(
            ovstorage_plugin::content_cache::URL_KEY,
            ConfigValue::Bool(true),
        )]);
        let policy = FallbackPolicy::parse(&LayerConfig::new(), "http").unwrap();
        let error = match HttpSchemeFallback::new(
            &["https"],
            policy,
            template,
            "http",
            None,
            Default::default(),
        ) {
            Err(error) => error,
            Ok(_) => panic!("a malformed content cache must fail the layer"),
        };
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    /// Set in the child process the ambient-proxy test re-runs itself in, so
    /// `HTTP_PROXY` is never set in a process other tests share.
    const AMBIENT_PROXY_CHILD: &str = "OVSTORAGE_HTTP_FALLBACK_AMBIENT_PROXY_CHILD";

    /// The proxy receives the query-free request. A queried HTTP request
    /// reaches the origin directly, and a metadata address is refused.
    #[test]
    fn a_fallback_fetch_honours_an_ambient_proxy() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        if std::env::var_os(AMBIENT_PROXY_CHILD).is_some() {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let fallback =
                        built(&["http"], LayerConfig::new()).with_resolver(attacker_names());
                    let refused =
                        address::parse("http://169.254.169.254/latest/meta-data/").unwrap();
                    let error = match fallback.backend_for(&refused, None).await {
                        Err(error) => error,
                        Ok(_) => panic!("a literal metadata host is refused before the proxy"),
                    };
                    assert_eq!(error.code(), ErrorCode::PermissionDenied);
                    let served = address::parse("http://assets.attacker.test/a.usd").unwrap();
                    let (backend, target) = fallback.backend_for(&served, None).await.unwrap();
                    backend
                        .stat(target, StatOptions::default(), None)
                        .await
                        .expect("the permitted origin is reached through the proxy");
                    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
                    let port = address::parse(origin.endpoint()).unwrap().port().unwrap();
                    let signed = address::parse(&format!(
                        "http://assets.attacker.test:{port}/a.usd?opaque=signature"
                    ))
                    .unwrap();
                    let (backend, target) = fallback.backend_for(&signed, None).await.unwrap();
                    backend
                        .stat(target, StatOptions::default(), None)
                        .await
                        .unwrap();
                    let requests = origin.requests();
                    assert_eq!(requests.len(), 1);
                    assert!(requests[0].starts_with("HEAD /a.usd?opaque=signature "));
                });
            return;
        }

        let proxy = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"e\""),
        );
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "fallback::tests::a_fallback_fetch_honours_an_ambient_proxy",
                "--exact",
                "--nocapture",
            ])
            .env(AMBIENT_PROXY_CHILD, "1")
            .env("HTTP_PROXY", proxy.endpoint())
            .env("http_proxy", proxy.endpoint());
        // `REQUEST_METHOD` makes hyper-util disable proxying (the httpoxy
        // mitigation), and a `NO_PROXY` could exempt the test names; either
        // would make the child go direct.
        for key in [
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
            "all_proxy",
            "REQUEST_METHOD",
        ] {
            command.env_remove(key);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "child failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let requests = proxy.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(
            requests[0].starts_with("HEAD http://assets.attacker.test/a.usd "),
            "the proxy carried the permitted stat: {}",
            requests[0]
        );
    }

    #[tokio::test]
    async fn a_pre_cancelled_caller_does_not_reach_the_cache() {
        let fallback = built(&["https"], LayerConfig::new());
        let token = CancellationToken::new();
        token.cancel();
        let url = address::parse("https://assets.example.test/a").unwrap();
        let error = match fallback.backend_for(&url, Some(token)).await {
            Err(error) => error,
            Ok(_) => panic!("a pre-cancelled caller must not be served"),
        };
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(fallback.cache.is_empty());
    }
}
