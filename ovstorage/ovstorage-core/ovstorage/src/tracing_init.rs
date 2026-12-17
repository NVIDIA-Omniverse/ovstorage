// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

use std::time::Duration;

use opentelemetry_otlp::WithHttpConfig;

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            service_name: "ovstorage".to_string(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            otlp_traces: false,
        }
    }
}

impl TracingConfig {
    pub fn from_env() -> Self {
        let mut config = Self::default();
        if let Ok(service_name) = std::env::var("OTEL_SERVICE_NAME")
            && !service_name.is_empty()
        {
            config.service_name = service_name;
        }
        if let Ok(service_version) = std::env::var("OVSTORAGE_SERVICE_VERSION")
            && !service_version.is_empty()
        {
            config.service_version = service_version;
        }
        config.otlp_traces = otlp_traces_enabled_from_env();
        config
    }
}

impl TracingGuard {
    pub fn noop() -> Self {
        Self {
            tracer_provider: None,
        }
    }
}

impl Drop for TracingGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.tracer_provider.take() {
            let _ = provider.shutdown();
        }
    }
}
/// The subscriber filter applied when neither `OVSTORAGE_LOG` nor `RUST_LOG` is
/// set: warnings and above from everything, plus `info` and above from
/// `ovstorage`-prefixed targets. `EnvFilter` matches targets by prefix, so a
/// target under that prefix emitting below `info` is dropped by default —
/// operator-facing diagnostics must be `warn` or above to be seen without an
/// explicit override.
pub const DEFAULT_LOG_FILTER: &str = "warn,ovstorage=info";

/// # Errors
///
/// - [`ErrorCode::Transient`] — OTLP trace exporter could not be created
///   (e.g. network or configuration error).
/// - [`ErrorCode::AlreadyExists`] — tracing has already been initialized in
///   this process.
pub fn init_tracing_from_env() -> Result<TracingGuard> {
    init_tracing(TracingConfig::from_env())
}

/// # Errors
///
/// - [`ErrorCode::Transient`] — OTLP trace exporter could not be created
///   (e.g. network or configuration error).
/// - [`ErrorCode::AlreadyExists`] — tracing has already been initialized in
///   this process.
pub fn init_tracing(config: TracingConfig) -> Result<TracingGuard> {
    crate::metrics::describe_metrics();
    ovstorage_cache::MetricsObserver::describe();
    // Bridge `log::log!` calls into the tracing pipeline. Plugin events
    // arrive via the host log callback as `log` records (so the
    // plugin-supplied target, only knowable at runtime, survives as the
    // event's metadata target — `tracing::event!`'s `target:` would
    // require const). `LogTracer` re-emits each record as a tracing
    // event with the right target, so EnvFilter rules like
    // `RUST_LOG=ovstorage_plugin_http=trace` work as expected.
    let _ = tracing_log::LogTracer::init();
    // The host log callback hands every plugin event to `log::log!`
    // regardless of level; downstream filtering happens at EnvFilter.
    // Override log's max-level filter so it doesn't drop events before
    // they reach our subscriber.
    log::set_max_level(log::LevelFilter::Trace);
    let tracer_provider = if config.otlp_traces {
        Some(build_tracer_provider(&config)?)
    } else {
        None
    };
    let otel_layer = tracer_provider
        .as_ref()
        .map(|provider| tracing_opentelemetry::layer().with_tracer(provider.tracer("ovstorage")));
    let directives = std::env::var("OVSTORAGE_LOG")
        .ok()
        .filter(|value| tracing_subscriber::EnvFilter::try_new(value).is_ok())
        .or_else(|| {
            std::env::var("RUST_LOG")
                .ok()
                .filter(|value| tracing_subscriber::EnvFilter::try_new(value).is_ok())
        })
        .unwrap_or_else(|| DEFAULT_LOG_FILTER.to_owned());
    let filter = tracing_subscriber::EnvFilter::new(&directives);
    // Suppress per-keystroke / per-frame chatter from UI / transport
    // crates that's almost never what someone debugging ovstorage
    // wants. Appending these directives last makes them override any
    // catch-all (e.g. `RUST_LOG=debug`). A directive that explicitly
    // names the crate root is left untouched and wins, as does a more
    // specific sub-target directive.
    let filter = noisy_silenced(filter, &directives);
    let registry = tracing_subscriber::registry().with(filter).with(otel_layer);
    match resolve_log_format() {
        LogFormat::Json => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(std::io::stderr),
            )
            .try_init(),
        LogFormat::Compact => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .compact()
                    .with_writer(std::io::stderr),
            )
            .try_init(),
        LogFormat::Pretty => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .pretty()
                    .with_writer(std::io::stderr),
            )
            .try_init(),
    }
    .map_err(|_| Error::new(ErrorCode::AlreadyExists, "tracing is already initialized"))?;
    // Publish the provider only after the subscriber accepts it, so a failed
    // initialization preserves the pipeline used by the plugin tracer sink.
    if let Some(provider) = &tracer_provider {
        opentelemetry::global::set_tracer_provider(provider.clone());
    }
    Ok(TracingGuard { tracer_provider })
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum LogFormat {
    Json,
    Compact,
    Pretty,
}

/// Appends `<crate>=warn` directives to silence crates whose `debug` output is
/// interactive-UI noise that drowns out the requested diagnostic signal.
/// These directives override catch-alls such as `debug`. A directive that
/// explicitly names the crate root (`tungstenite=trace`, `rustls=debug`, or
/// bare `tungstenite`) is left untouched and wins; sub-target directives also
/// win because they are more specific.
fn noisy_silenced(
    filter: tracing_subscriber::EnvFilter,
    directives: &str,
) -> tracing_subscriber::EnvFilter {
    // Crates whose `debug`/`trace` output is per-keystroke / per-frame /
    // per-poll plumbing chatter. Flooding from any of these drowns the
    // signal a debugger is actually looking for. Override explicitly to
    // re-enable: `RUST_LOG=debug,h2=trace`.
    const NOISY: &[&str] = &[
        // Interactive shell key handling.
        "rustyline=warn",
        // WebSocket frame-level chatter (one record per keepalive ping
        // and per frame parsed).
        "tungstenite=warn",
        "tokio_tungstenite=warn",
        // HTTP/2 framing — one event per data frame is too granular
        // for the application-level debugging anyone runs from the CLI.
        "h2=warn",
        // Hyper connection / pool management noise.
        "hyper=warn",
        "hyper_util=warn",
        // reqwest's per-request span tree.
        "reqwest=warn",
        // TLS handshake / cipher negotiation. Useful for cert / SNI
        // bring-up; opt back in with `rustls=debug`.
        "rustls=warn",
        // mio's `poll()` loop trace lines.
        "mio=warn",
    ];
    let explicitly_named = directives
        .split(',')
        .filter_map(|piece| {
            let piece = piece.trim();
            let before_span = piece
                .find('[')
                .map_or(piece, |span_start| &piece[..span_start]);
            match before_span.split_once('=') {
                Some((target, _)) => {
                    let target = target.trim();
                    (!target.is_empty()).then_some(target)
                }
                None if is_level_directive(before_span) => None,
                None => {
                    let target = before_span.trim();
                    (!target.is_empty()).then_some(target)
                }
            }
        })
        .collect::<std::collections::HashSet<_>>();

    NOISY.iter().fold(filter, |acc, directive| {
        let target = directive
            .split_once('=')
            .map_or(*directive, |(target, _)| target);
        if explicitly_named.contains(target) {
            return acc;
        }
        match directive.parse() {
            Ok(d) => acc.add_directive(d),
            // Static strings; if a parse error ever surfaces, it's a
            // typo above, not a runtime concern. Drop it silently.
            Err(_) => acc,
        }
    })
}

fn is_level_directive(value: &str) -> bool {
    matches!(value, "0" | "1" | "2" | "3" | "4" | "5")
        || ["off", "error", "warn", "info", "debug", "trace"]
            .iter()
            .any(|level| value.eq_ignore_ascii_case(level))
}

/// `OVSTORAGE_LOG_FORMAT=json|compact|pretty` overrides; otherwise pick
/// based on whether stderr is a terminal — humans get colored compact
/// lines, log shippers get JSON. Compact (not Pretty) is the
/// interactive default because Pretty's multi-line block-per-event
/// layout drowns CLI output for anything noisier than `info`.
fn resolve_log_format() -> LogFormat {
    if let Ok(value) = std::env::var("OVSTORAGE_LOG_FORMAT") {
        match value.trim().to_ascii_lowercase().as_str() {
            "json" => return LogFormat::Json,
            "compact" | "text" => return LogFormat::Compact,
            "pretty" => return LogFormat::Pretty,
            _ => {} // unknown values fall through to detection
        }
    }
    use std::io::IsTerminal;
    if std::io::stderr().is_terminal() {
        LogFormat::Compact
    } else {
        LogFormat::Json
    }
}

pub(crate) fn build_tracer_provider(
    config: &TracingConfig,
) -> Result<opentelemetry_sdk::trace::SdkTracerProvider> {
    // The batch exporter starts its thread from this one, which may be the
    // host's; blocking the host signals here leaves that thread blocking them
    // too, as every thread ovstorage starts does.
    let _host_signals = ovstorage_layer::host_signals::block_host_signals_for_scope();
    install_default_tls_provider();
    let http_client = build_otlp_http_client("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT")?;
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_http_client(http_client)
        .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
        .build()
        .map_err(|error| Error::new(ErrorCode::Transient, error.to_string()))?;
    let resource = opentelemetry_sdk::Resource::builder()
        .with_service_name(config.service_name.clone())
        .with_attribute(KeyValue::new(
            "service.version",
            config.service_version.clone(),
        ))
        .build();
    Ok(opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_resource(resource)
        .with_batch_exporter(exporter)
        .build())
}

/// Build the blocking HTTP client for the OTLP exporter.
///
/// The OTLP exporter ships over `reqwest-otlp` (reqwest 0.13), a separate
/// package from the workspace's reqwest 0.12. By default reqwest 0.13 uses
/// `rustls-platform-verifier`, which loads native roots (honouring
/// `SSL_CERT_FILE`) but does **not** add bundled WebPKI roots on Linux and
/// returns an error when the native store is empty. To match the combined-root
/// policy used by every other outbound TLS path, build a `rustls::ClientConfig`
/// from bundled WebPKI roots plus native roots and install it via
/// `tls_backend_preconfigured`, using this explicit verifier.
/// `signal_timeout_var` selects the signal-specific OTLP timeout, falling
/// back to `OTEL_EXPORTER_OTLP_TIMEOUT` and then the exporter's default.
/// Construction runs on a plain thread because blocking reqwest cannot build
/// its runtime inside an async runtime.
///
/// # Errors
///
/// Returns [`ErrorCode::Transient`] if the HTTP client cannot be constructed.
#[doc(hidden)]
pub fn build_otlp_http_client(signal_timeout_var: &str) -> Result<reqwest_otlp::blocking::Client> {
    let timeout = std::env::var(signal_timeout_var)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .or_else(|| {
            std::env::var("OTEL_EXPORTER_OTLP_TIMEOUT")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
        })
        .map(Duration::from_millis)
        .unwrap_or(opentelemetry_otlp::OTEL_EXPORTER_OTLP_TIMEOUT_DEFAULT);
    let tls_config = otlp_tls_config();
    std::thread::spawn(move || {
        // The client's runtime thread starts from this one and inherits it.
        ovstorage_layer::host_signals::block_host_signals_on_this_thread();
        reqwest_otlp::blocking::Client::builder()
            .timeout(timeout)
            .tls_backend_preconfigured(tls_config)
            .build()
    })
    .join()
    .map_err(|_| Error::new(ErrorCode::Transient, "OTLP HTTP client builder panicked"))?
    .map_err(|error| Error::new(ErrorCode::Transient, error.to_string()))
}

/// Construct a `rustls::ClientConfig` for the OTLP exporter from bundled
/// WebPKI roots plus whatever native certificates are available (honouring
/// `SSL_CERT_FILE` / `SSL_CERT_DIR` via `rustls-native-certs`). Native loading
/// is best-effort, so an empty or partially broken platform store does not
/// prevent client construction — the bundled roots remain.
fn otlp_tls_config() -> rustls::ClientConfig {
    let loaded = rustls_native_certs::load_native_certs();
    if !loaded.errors.is_empty() {
        tracing::warn!(errors = ?loaded.errors, "native root CA certificate loading errors for OTLP client");
    }
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports rustls default protocol versions")
        .with_root_certificates(otlp_root_store_with_native(loaded.certs))
        .with_no_client_auth()
}

fn otlp_root_store_with_native(
    native: impl IntoIterator<Item = rustls::pki_types::CertificateDer<'static>>,
) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let (valid, invalid) = roots.add_parsable_certificates(native);
    if valid == 0 {
        tracing::warn!("no native root CA certificates were added to the OTLP trust store");
    }
    if invalid > 0 {
        tracing::warn!(
            invalid,
            "invalid native root CA certificates were skipped for OTLP"
        );
    }
    roots
}

/// Install ring as the process-wide rustls default unless the host has
/// already selected a provider. The OTLP client uses an explicit ring-backed
/// TLS config, independently of the process-wide default.
fn install_default_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// `OVSTORAGE_PLUGIN_DIR` if set; else `<exe-dir>/plugins/`. `None`
/// if neither is available.
pub fn default_plugin_dir() -> Option<std::path::PathBuf> {
    if let Some(value) = std::env::var_os("OVSTORAGE_PLUGIN_DIR") {
        return Some(std::path::PathBuf::from(value));
    }
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    Some(parent.join("plugins"))
}

/// Used by `register_plugins_from_dir` to skip non-plugin dylibs
/// matching the name pattern (e.g. proc-macro dylibs in shared target
/// dirs).
pub(crate) fn missing_plugin_symbol(error: &Error) -> bool {
    error.code() == ErrorCode::InvalidArgument
        && error
            .message()
            .contains("plugin manifest symbol is missing")
}

/// Used by `load_plugins_from_dir` to skip plugins refused by host
/// policy (today: `test_only` manifests when `allow_test_plugins` is
/// off). Direct `load_plugin` callers still receive the rejection —
/// they asked for that specific plugin and silent success would
/// surprise them. Bulk discovery is lenient because the policy
/// rejection is a host-wide opt-out, not a "this file is broken"
/// signal.
pub(crate) fn policy_rejected_plugin(error: &Error) -> bool {
    error.code() == ErrorCode::PluginRejected
}

/// Used by `load_plugins_from_dir` to skip a cdylib whose manifest/init
/// advertises an ABI this host does not implement (a stale, foreign, or
/// future-version plugin left in the directory). The v2 loader reports these
/// as `IncompatibleType`, but it uses that code for structural corruption too;
/// match the two exact version-check messages so malformed current-ABI plugins
/// still abort discovery.
pub(crate) fn incompatible_abi_plugin(error: &Error) -> bool {
    error.code() == ErrorCode::IncompatibleType
        && matches!(
            error.message(),
            crate::loaded_v2::MANIFEST_ABI_MISMATCH_MESSAGE
                | crate::loaded_v2::INIT_ABI_MISMATCH_MESSAGE
                | crate::loaded_v2::PLUGIN_VTABLE_ABI_MISMATCH_MESSAGE
        )
}

/// Matches `libovstorage_plugin_*.{so,dylib}` on Unix, `ovstorage_plugin_*.dll`
/// on Windows -- per platform, not the union of both.
pub(crate) fn is_plugin_artifact(path: &std::path::Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    // Gated per platform, not `unix_ok || windows_ok`. A `.dll` sitting in a
    // Linux plugin directory -- a stale artefact from a cross-build, or a
    // release tree carrying both -- is not loadable here, and accepting it as
    // a candidate means `dlopen`ing a file that only resembles a plugin. That
    // runs its initializers in this process, which is a worse outcome than not
    // finding a plugin. The documented shape and this predicate are the same
    // rule stated twice, so they must not diverge.
    #[cfg(windows)]
    {
        ext == "dll" && stem.starts_with("ovstorage_plugin_")
    }
    #[cfg(not(windows))]
    {
        matches!(ext, "so" | "dylib") && stem.starts_with("libovstorage_plugin_")
    }
}

pub(crate) fn otlp_traces_enabled_from_env() -> bool {
    if env_is_true("OTEL_SDK_DISABLED") || env_is_false("OVSTORAGE_OTLP") {
        return false;
    }
    if env_is_true("OVSTORAGE_OTLP") {
        return true;
    }
    std::env::var_os("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").is_some()
        || std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_some()
}

pub(crate) fn env_is_true(name: &str) -> bool {
    std::env::var(name)
        .map(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

pub(crate) fn env_is_false(name: &str) -> bool {
    std::env::var(name)
        .map(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_otlp_init_preserves_global_provider() {
        use opentelemetry::trace::{Span, Tracer};
        use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};

        const CHILD_ENV: &str = "OVSTORAGE_TRACING_REINIT_TEST_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            // Subscriber installation is process-wide and cannot be undone.
            let test_name = format!(
                "{}::repeated_otlp_init_preserves_global_provider",
                module_path!().split_once("::").unwrap().1
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([&test_name, "--exact", "--nocapture", "--test-threads=1"])
                .env(CHILD_ENV, "1")
                .env("OVSTORAGE_LOG", "off")
                .env("OTEL_SDK_DISABLED", "false")
                .env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:1/")
                .output()
                .expect("run tracing initialization test in an isolated process");
            assert!(
                output.status.success(),
                "tracing initialization child failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let provider = SdkTracerProvider::builder()
            .with_sampler(Sampler::AlwaysOff)
            .build();
        opentelemetry::global::set_tracer_provider(provider.clone());
        tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(
                tracing_opentelemetry::layer().with_tracer(provider.tracer("embedding-host")),
            ),
        )
        .expect("install embedding application's subscriber");
        let mut before = opentelemetry::global::tracer_provider()
            .tracer("before-reinit")
            .start("before-reinit");
        assert!(before.span_context().is_valid());
        // Unsampled probes exercise provider identity without exporting to a collector.
        assert!(!before.is_recording());
        before.end();

        for _ in 0..2 {
            let error = init_tracing(TracingConfig {
                otlp_traces: true,
                ..TracingConfig::default()
            })
            .err()
            .expect("initialization must fail with an existing subscriber");
            assert_eq!(error.code(), ErrorCode::AlreadyExists);
        }
        provider.shutdown().expect("shut down embedding provider");

        // The global provider must still be the embedding application's:
        // shutting it down also disables spans from the global tracer.
        let mut after = opentelemetry::global::tracer_provider()
            .tracer("after-reinit")
            .start("after-reinit");
        assert!(
            !after.span_context().is_valid(),
            "failed initialization replaced the embedding application's global provider"
        );
        after.end();
    }

    /// The reqwest copy behind the OTLP exporter must speak TLS: an `https://`
    /// URL to a closed local port has to fail at connect, not at scheme
    /// validation (what reqwest reports when built without a TLS backend) and
    /// not by panicking over a missing crypto provider. This is the only
    /// assertion that the `reqwest-otlp` feature-unification edge actually
    /// links rustls into the reqwest 0.13 copy; the integration tests cover the
    /// orthogonal property that the production builders install the provider.
    #[test]
    fn otlp_http_client_speaks_tls() {
        install_default_tls_provider();
        let client = build_otlp_http_client("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT").unwrap();
        let error = client
            .get("https://127.0.0.1:1/")
            .send()
            .expect_err("nothing listens on port 1");
        assert!(
            error.is_connect(),
            "expected a connect error, got {error:?}"
        );
    }

    /// The exporter's threads (the batch processor and the blocking client's
    /// runtime) block the host signals even when the thread that builds the
    /// provider does not. Read from procfs, which sees the libraries' own
    /// threads, where no ovstorage hook runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn otlp_exporter_threads_block_host_signals() {
        const CHILD_ENV: &str = "OVSTORAGE_OTLP_THREAD_SIGNALS_TEST_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            // Isolate procfs from clients built by concurrent tests.
            let test_name = format!(
                "{}::otlp_exporter_threads_block_host_signals",
                module_path!().split_once("::").unwrap().1
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([&test_name, "--exact", "--nocapture", "--test-threads=1"])
                .env(CHILD_ENV, "1")
                .env("OTEL_SDK_DISABLED", "false")
                .env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:1/")
                .output()
                .expect("run exporter signal test in an isolated process");
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout)
                        .contains("test result: ok. 1 passed;"),
                "exporter signal child failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        fn exporter_threads_blocking_sigint() -> Vec<(String, bool)> {
            let mut found = Vec::new();
            for task in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
                let path = task.path();
                let (Ok(comm), Ok(status)) = (
                    std::fs::read_to_string(path.join("comm")),
                    std::fs::read_to_string(path.join("status")),
                ) else {
                    continue;
                };
                let comm = comm.trim().to_owned();
                if !(comm.starts_with("reqwest-interna") || comm.starts_with("OpenTelemetry")) {
                    continue;
                }
                let blocked = status
                    .lines()
                    .find_map(|line| line.strip_prefix("SigBlk:"))
                    .map(|mask| u64::from_str_radix(mask.trim(), 16).unwrap())
                    .unwrap();
                found.push((comm, blocked & (1 << (libc::SIGINT - 1)) != 0));
            }
            found
        }

        let provider = std::thread::spawn(|| {
            assert!(!ovstorage_layer::host_signals::blocks_host_signals());
            let provider = build_tracer_provider(&TracingConfig::default()).unwrap();
            assert!(!ovstorage_layer::host_signals::blocks_host_signals());
            provider
        })
        .join()
        .unwrap();
        // The worker answers the flush after setting its thread name.
        provider
            .force_flush()
            .expect("batch exporter worker is ready");
        let threads = exporter_threads_blocking_sigint();
        let _ = provider.shutdown();
        assert!(
            threads
                .iter()
                .any(|(comm, _)| comm.starts_with("OpenTelemetry")),
            "no batch exporter thread found: {threads:?}"
        );
        assert!(
            threads
                .iter()
                .any(|(comm, _)| comm.starts_with("reqwest-interna")),
            "no exporter client thread found: {threads:?}"
        );
        assert!(threads.iter().all(|(_, blocked)| *blocked), "{threads:?}");
    }

    #[test]
    fn otlp_root_store_retains_webpki_roots_without_native_certificates() {
        let roots = otlp_root_store_with_native([]);
        assert!(!roots.is_empty(), "bundled WebPKI roots must be present");
        assert_eq!(roots.len(), webpki_roots::TLS_SERVER_ROOTS.len());
    }

    fn enabled_with(directives: &str, probe: impl FnOnce() -> bool) -> bool {
        let subscriber = tracing_subscriber::registry().with(noisy_silenced(
            tracing_subscriber::EnvFilter::new(directives),
            directives,
        ));
        let enabled = tracing::subscriber::with_default(subscriber, probe);
        tracing::callsite::rebuild_interest_cache();
        enabled
    }

    #[test]
    fn noisy_silencing_respects_explicit_target_directives() {
        assert!(enabled_with("tungstenite=trace", || {
            tracing::event_enabled!(
                target: "tungstenite::handshake::client",
                tracing::Level::TRACE
            )
        }));
        assert!(enabled_with("info,tungstenite=trace", || {
            tracing::event_enabled!(
                target: "tungstenite::handshake::client",
                tracing::Level::TRACE
            )
        }));
        assert!(!enabled_with("trace", || {
            tracing::event_enabled!(
                target: "tungstenite::handshake::client",
                tracing::Level::TRACE
            )
        }));
        assert!(enabled_with("tungstenite::handshake=trace", || {
            tracing::event_enabled!(
                target: "tungstenite::handshake::client",
                tracing::Level::TRACE
            )
        }));
        assert!(!enabled_with(DEFAULT_LOG_FILTER, || {
            tracing::event_enabled!(
                target: "tungstenite::handshake::client",
                tracing::Level::TRACE
            )
        }));
        assert!(enabled_with("rustls=debug", || {
            tracing::event_enabled!(target: "rustls::client", tracing::Level::DEBUG)
        }));
        assert!(!enabled_with("debug", || {
            tracing::event_enabled!(target: "h2::proto::connection", tracing::Level::DEBUG)
        }));
        assert!(enabled_with("h2=trace", || {
            tracing::event_enabled!(target: "h2::proto::connection", tracing::Level::TRACE)
        }));
        assert!(enabled_with("tungstenite", || {
            tracing::event_enabled!(
                target: "tungstenite::handshake::client",
                tracing::Level::TRACE
            )
        }));
    }

    /// The three bulk-discovery skip classifiers must partition the error space
    /// correctly: each recognizes only its own case, and a genuine load failure
    /// (e.g. a panicking plugin) is recognized by none — so it still aborts the
    /// scan rather than being silently swallowed.
    #[test]
    fn bulk_discovery_classifiers_partition_load_errors() {
        // Adjacent non-plugin dylib (no manifest symbol).
        let missing = Error::new(
            ErrorCode::InvalidArgument,
            "plugin manifest symbol is missing",
        );
        assert!(missing_plugin_symbol(&missing));
        assert!(!policy_rejected_plugin(&missing));
        assert!(!incompatible_abi_plugin(&missing));

        // Host policy opt-out (`test_only` without `allow_test_plugins`).
        let rejected = Error::new(ErrorCode::PluginRejected, "test_only plugin rejected");
        assert!(policy_rejected_plugin(&rejected));
        assert!(!missing_plugin_symbol(&rejected));
        assert!(!incompatible_abi_plugin(&rejected));

        // Stale/foreign/future-ABI cdylib — what the v2 loader reports
        // (`loaded_v2::read_v2_manifest` / init check). Must be SKIPPED, not
        // abort the scan.
        let foreign_abi = Error::new(
            ErrorCode::IncompatibleType,
            crate::loaded_v2::MANIFEST_ABI_MISMATCH_MESSAGE,
        );
        assert!(incompatible_abi_plugin(&foreign_abi));
        assert!(!missing_plugin_symbol(&foreign_abi));
        assert!(!policy_rejected_plugin(&foreign_abi));

        // A current-ABI plugin with a truncated vtable is broken, not merely
        // incompatible, and must still abort the directory scan.
        let corrupt_current = Error::new(
            ErrorCode::IncompatibleType,
            "v2 plugin PluginVTableV1 struct_size is too small",
        );
        assert!(!incompatible_abi_plugin(&corrupt_current));

        // A genuine load failure is recognized by none → bulk discovery still
        // aborts (a broken plugin the operator should hear about).
        let genuine = Error::new(ErrorCode::Internal, "plugin panicked during init");
        assert!(!missing_plugin_symbol(&genuine));
        assert!(!policy_rejected_plugin(&genuine));
        assert!(!incompatible_abi_plugin(&genuine));
    }
}
