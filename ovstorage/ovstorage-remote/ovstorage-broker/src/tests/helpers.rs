// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Drain a test gRPC server cleanly. `BrokerGrpcServer::drop` only
/// fires the shutdown signal; it can't await the drain because Drop
/// isn't async. Tests that drop the server and then drop the client Stack
/// race the server's worker against the plugin .so unload — observable
/// on CI as SIGSEGV mid-RPC. Production code goes through
/// `lifecycle.rs` which awaits `take_drained()`; tests need to do the
/// same.
pub async fn shutdown_test_server(mut server: BrokerGrpcServer) {
    let drained = server.take_drained();
    server.fire_shutdown();
    if let Some(rx) = drained {
        // 5s is generous: in passing runs the drain completes in
        // milliseconds via the watch-supervisor + Hub Drop chain. The
        // timeout is a safety net so a stray bug bounds the test budget.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), rx).await;
    }
}

/// A discovery endpoint that serves `first` on the first services fetch (the
/// client's channel) and holds every later fetch (the root watcher's) until
/// [`ScriptedDiscovery::release`], then serves `later`. The watcher fetches
/// the document before it opens `WatchAddressRoots`, so holding the fetch
/// holds the snapshot it republishes until the test has subscribed to root
/// updates. The documents can differ to test refreshed services. Every other
/// discovery route is the daemon's own.
pub struct ScriptedDiscovery {
    pub base_url: String,
    release: tokio::sync::watch::Sender<bool>,
    server: tokio::task::JoinHandle<()>,
}

impl ScriptedDiscovery {
    pub async fn spawn(
        first: crate::discovery::BrokerDiscoveryConfig,
        later: crate::discovery::BrokerDiscoveryConfig,
        grpc_endpoint: &str,
    ) -> Self {
        use std::sync::atomic::Ordering;
        let first_document = first.services_document(grpc_endpoint).unwrap();
        let later_document = later.services_document(grpc_endpoint).unwrap();
        let (release, released) = tokio::sync::watch::channel(false);
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let services = move || {
            let fetches = fetches.clone();
            let mut released = released.clone();
            let first_document = first_document.clone();
            let later_document = later_document.clone();
            async move {
                if fetches.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Json(first_document);
                }
                released
                    .wait_for(|released| *released)
                    .await
                    .expect("the scripted discovery outlives its server");
                Json(later_document)
            }
        };
        let app = Router::new()
            .route(
                ovstorage_plugin::service_discovery::SERVICES_PATH_V2,
                get(services),
            )
            .fallback_service(crate::discovery::broker_discovery_app(
                crate::discovery::BrokerDiscoveryState::new(first, grpc_endpoint.to_owned()),
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base_url,
            release,
            server,
        }
    }

    pub fn release(&self) {
        self.release.send_replace(true);
    }
}

impl Drop for ScriptedDiscovery {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Three crates keep their own copy of this helper (this one,
/// `ovstorage-rest/src/tests.rs`, `ovstorage-rest/tests/rest_conformance.rs`)
/// because they share no test-support crate: two are `#[cfg(test)]` modules in
/// different libraries and the third is a separate integration binary. They
/// are kept identical in mechanism and in coverage, so a change to the naming
/// rule is the same edit three times rather than three different rules.
/// `ovstorage-rest/src/test_utils.rs`'s auth root is deliberately NOT one of
/// them: `ovstorage::init_auth_substrate` holds a process-global substrate and
/// rejects a second call naming a different `auth_dir`, so that name must stay
/// one-per-process and carries no serial.
static TEMP_DIR_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

thread_local! {
    // libtest gives each test its own thread. Keep roots alive through the
    // test, including async awaits, and remove them when that thread exits.
    static TEST_DIRS: std::cell::RefCell<Vec<tempfile::TempDir>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn next_temp_dir_serial() -> u64 {
    TEMP_DIR_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The naming rule, with both varying inputs supplied by the caller.
///
/// Split out so a test can freeze the clock reading. The collision this
/// helper defends against is two calls landing in the SAME tick, and two real
/// `SystemTime::now()` readings almost always differ -- so a test that simply
/// called `unique_temp_dir()` twice would stay green with the serial removed,
/// which is a regression guard that does not guard.
fn temp_dir_named(stamp: u128, serial: u64) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "ovstorage-broker-test-{}-{stamp}-{serial}-",
        std::process::id()
    ))
}

/// A temporary root no other call in this process can name.
///
/// The pid and the wall-clock stamp keep the name distinct across processes
/// and runs; the serial is what makes it distinct *within* a process. A key
/// built only from `SystemTime::now()` is probabilistically unique, and the
/// probability is worst exactly where it matters: several tests here take two
/// roots back to back on one thread and depend on them differing (a source and
/// a destination, a Visible and a Hidden root). Those two calls can fall in
/// the same nanosecond, and a collision then silently collapses the two roots
/// into one and the test passes for the wrong reason. The serial removes the
/// possibility instead of shrinking it.
///
/// `tempfile::Builder::tempdir()` also appends a random suffix and creates the
/// directory with `O_EXCL`, so the path this returns is unique on disk on its
/// own. That is why the same-tick and concurrency guards exercise
/// `temp_dir_named` directly: routing them through this helper would pass on
/// `tempfile`'s randomness even with the serial removed, so they would no
/// longer guard the naming rule they describe.
pub fn unique_temp_dir() -> std::path::PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = temp_dir_named(stamp, next_temp_dir_serial());
    let dir = tempfile::Builder::new()
        .prefix(name.file_name().unwrap())
        .tempdir()
        .expect("create broker test directory");
    let path = dir.path().to_path_buf();
    TEST_DIRS.with(|dirs| dirs.borrow_mut().push(dir));
    path
}

#[test]
fn test_root_is_removed_after_unwind() {
    // Naming the thread so the expected panic line in CI logs self-identifies
    // as intentional; a scoped panic hook is not an option since it is
    // process-global and tests run in parallel.
    let (sender, receiver) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("expected-panic-temp-root-cleanup".into())
        .spawn(move || {
            let root = unique_temp_dir();
            std::fs::write(root.join("payload"), b"test").unwrap();
            sender.send(root).unwrap();
            panic!("exercise test-thread cleanup");
        })
        .expect("spawn cleanup-exercise thread");
    assert!(worker.join().is_err());
    assert!(!receiver.recv().unwrap().exists());
}

#[test]
fn same_tick_temp_dirs_differ() {
    // The clock is frozen so the same-tick collision is certain rather than
    // merely possible; this is the case that silently collapses two roots a
    // test meant to keep apart.
    const FROZEN_TICK: u128 = 1_700_000_000_000_000_000;

    let first = temp_dir_named(FROZEN_TICK, next_temp_dir_serial());
    let second = temp_dir_named(FROZEN_TICK, next_temp_dir_serial());
    assert_ne!(
        first, second,
        "two temp roots minted in the same clock tick must not collide"
    );
}

#[test]
fn concurrent_temp_dirs_are_all_distinct() {
    // Freeze the clock so the serial is the only thing that can keep these
    // names apart: with a shared stamp a collision can only mean
    // `next_temp_dir_serial()` handed the same value to two threads. Names are
    // formatted directly rather than through `unique_temp_dir()`, whose
    // `tempfile` suffix would make the paths distinct even with the serial
    // removed -- and minting 1024 real directories just to compare strings.
    const FROZEN_TICK: u128 = 1_700_000_000_000_000_000;
    const THREADS: usize = 16;
    const PER_THREAD: usize = 64;

    let paths: Vec<std::path::PathBuf> = std::thread::scope(|scope| {
        // Every thread is spawned before any is joined, so the calls really do
        // overlap. Joining as part of the spawning iterator would run them one
        // after another and test nothing about concurrency.
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            handles.push(scope.spawn(|| {
                (0..PER_THREAD)
                    .map(|_| temp_dir_named(FROZEN_TICK, next_temp_dir_serial()))
                    .collect::<Vec<_>>()
            }));
        }
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect()
    });

    let distinct: std::collections::HashSet<_> = paths.iter().collect();
    assert_eq!(
        distinct.len(),
        THREADS * PER_THREAD,
        "{} of {} concurrently minted temp roots collided",
        THREADS * PER_THREAD - distinct.len(),
        THREADS * PER_THREAD
    );
}

/// The per-process auth root is removed when the test binary exits, even though
/// the substrate's SQLite handles are still open in the never-dropped loader
/// `static`.
///
/// Re-executes this one test in a child process so the `#[ctor::dtor]` in
/// `test_utils` runs for real at exit. The child opens the actual process-global
/// substrate under its auth root, then returns; the parent checks the root is
/// gone. Removing the dtor, or its `close_auth_substrate_handles_for_test` call,
/// leaves the root behind and fails this test (the handle release is what makes
/// removal succeed on Windows, where an open SQLite file blocks it).
#[test]
fn auth_root_is_removed_after_process_exit() {
    const CHILD_ENV: &str = "OVSTORAGE_BROKER_AUTH_ROOT_EXIT_TEST_CHILD";
    const MARKER: &str = "OVSTORAGE_AUTH_ROOT_EXIT_TEST_PATH=";

    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(
            std::env::current_exe().expect("current broker test binary"),
        )
        .args([
            "tests::helpers::auth_root_is_removed_after_process_exit",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .output()
        .expect("run isolated auth-root exit test");
        assert!(
            output.status.success(),
            "child auth-root exit test failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        // libtest prints the child's stdout inline after `test NAME ... `, so
        // the marker is mid-line rather than at a line start; split on it and
        // take the path up to the next newline.
        let stdout = String::from_utf8_lossy(&output.stdout);
        let root = stdout
            .split(MARKER)
            .nth(1)
            .and_then(|rest| rest.lines().next())
            .map(str::trim)
            .expect("child prints its auth root path");
        assert!(
            !std::path::Path::new(root).exists(),
            "auth root {root} survived the child's process-exit cleanup"
        );
        return;
    }

    // Child: open the real process-global substrate under the per-process auth
    // root, then return so the `#[ctor::dtor]` runs at process exit.
    crate::test_utils::ensure_test_plugin_env();
    let auth_root = std::env::var("OVSTORAGE_AUTH_DIR")
        .expect("ensure_test_plugin_env sets OVSTORAGE_AUTH_DIR");
    ovstorage::init_auth_substrate(Some(std::path::Path::new(&auth_root)))
        .expect("init auth substrate under the test auth root");
    ovstorage::marshal::host()
        .expect("registered host")
        .secret_put(
            "test",
            &ovstorage::ConnectionId("exit-cleanup".into()),
            "token",
            &ovstorage::SecretBytes(b"secret".to_vec()),
        )
        .expect("materialize auth.sqlite via secret_put");
    assert!(
        std::path::Path::new(&auth_root)
            .join("auth.sqlite")
            .exists(),
        "storing a credential opens auth.sqlite under the auth root"
    );
    println!("{MARKER}{auth_root}");
}

pub const TEST_TLS_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIC5zCCAc+gAwIBAgIJAJErJdEv/iZWMA0GCSqGSIb3DQEBCwUAMBQxEjAQBgNVBAMTCWxvY2Fs
aG9zdDAeFw0yNjA0MjYxOTQ4NDZaFw00NjA0MjcxOTQ4NDZaMBQxEjAQBgNVBAMTCWxvY2FsaG9z
dDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ81+KEuvI9hb92unBDJyN9NHMJTzr8o
EB4CIFtelESmd48VK+XqhN8Lf/7vy95eIfmjYabofFoPOWvs+qWCMXeFtwr5TrDXjl8jv3l3OC1z
AN+iZ3oXxeIsyzHqzaSQUgLwVutPAp9gA+fO3ARGykzGSTMCDC7UrpVpCaY0tnokJ4An38SzhQu5
Vzv9KhUKCEWW9tC9L9Ea2UJRTYoTk47Dvukry1iLMlvBis8do2iO3EbxaSFPREJ2DED8FyuOA9J4
lR7W9piBcEGpaLvhHD2zPoCp7CvysbfCbFfzUhbmtrzBol1S5x2fdW1SJD5iCJB3f9kLMyxkbtuL
n6AnVjkCAwEAAaM8MDowGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAwGA1UdEwEB/wQCMAAw
DgYDVR0PAQH/BAQDAgWgMA0GCSqGSIb3DQEBCwUAA4IBAQA8EDTq/d8n+7V+wH2VZJ2GHgbAg189
RTtoEfc3FyeQjyqwkcWXZ/J7iTlH9edpAdVg7t2gZ4jwUDjL1E1T2M2DYGe5pKQv8Blk4KM6LgD3
nd1QGfoA2VCnmsU7naikxhLso/TH5jyxeHn5PUbJlPPoZ4M4NWJzOztBCzu0IUWOpRxtnxnbfCCz
EpHwfx94Fu0ZyaxWjrhUHnxzPRcxf0VMAAf/YszqZXHNoM1N7vFyVvAllMTu6m4xDnc5J+l2o3jP
NT+LagetDlrcnS+GOpCGhDVq14mH8wg5alNTXTxWB/4sutoIXrZmz/yQTcxYbRjyaWf3LE3bka0J
dSCDhj0j
-----END CERTIFICATE-----"#;

pub const TEST_TLS_KEY_PEM: &str = r#"-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAnzX4oS68j2Fv3a6cEMnI300cwlPOvygQHgIgW16URKZ3jxUr5eqE3wt//u/L
3l4h+aNhpuh8Wg85a+z6pYIxd4W3CvlOsNeOXyO/eXc4LXMA36JnehfF4izLMerNpJBSAvBW608C
n2AD587cBEbKTMZJMwIMLtSulWkJpjS2eiQngCffxLOFC7lXO/0qFQoIRZb20L0v0RrZQlFNihOT
jsO+6SvLWIsyW8GKzx2jaI7cRvFpIU9EQnYMQPwXK44D0niVHtb2mIFwQalou+EcPbM+gKnsK/Kx
t8JsV/NSFua2vMGiXVLnHZ91bVIkPmIIkHd/2QszLGRu24ufoCdWOQIDAQABAoIBAFRywkBsk+PR
oQ6K8YkOHxgixOBmp8FJNNNV+We9kROg4MXqSvCXJodQiEHnW9HFSGwrtz5bDqqObLzMZF6p4ict
q9uMRasTixb31TZOgGPLHmmAsTZXqcTAUb9WdmGVk4qvhMsni5KR0UCBvr4d9mwmuOjvaxrkAP6L
Smz4hNnfwRNE4R8c2alX/WpttKCTIqqr77D9gTpKz6IsW4+sjZU2G2KxeZpeFF120UxvDvGBrr/v
KRtwvopKStNN1Y5OgvtdUqxklhIZBtomMnB2GbJYxfiy63Uh5e46IZU3xes0JhL6M54ITYnqytzo
n/1yfZ2LFK17TPtR/w/ek7vDLYkCgYEA06DJ4WnxewPirrjhgIFqwpXkRWh2dSvWtwe33fDnado/
CDWqMWHi+vYVuJlOU0mQKJH6PAt3J5B65/XFJQheyXPjhlk2O1fRBjWacFj3sGabY3dilk6cLwdo
Kztua1g5+wZ5JOTnj39lgG5rJRYrEOCcKRc1NvruVNW6hQRH/qcCgYEAwJerBZ2n8ut5OnS9Qhrz
kf9NZp9tMuv+QtxKmFKx2KeahcQ3jtRqRtYSdcN0DvE6aQy/2OvD601c6uYgY8xI1O8CiTqMyQxo
ph3uceS91nkPwKGrk/XlPR/KJl5rkwUBAGnLe6gzK4iLE7ycssnBf4PXnGP0g62eB0YnkIKEgB8C
gYB4aU8Uo7wTW1WaRnWAMaK2DqUwXMyxxHzJ7WlPraduEhC1MhuhN2n3kxcuzoPDXeLZQp3Xlkp4
x3s3Ch7fAFE2XGsD4TS7NS8oUk2KSQS9aNRXFvGQRjAVjihWGN2t1ChBTSCWvmuGuVzeY3UxR9i/
JJ2Vv6+2lbYPrQAQeSwhlwKBgQCu6Q/picV+WV1AOcWow9FyRuuEyEXkeW/ySR92N6RNn+o2kn3i
ugfLTaB2U4yUBYGG5o1V9Ml6akh5DYddG6sJuAgVmZdDAIIKXCSyS4wdvNURncK2HhyT5ssxDY+l
dmXyeiLTq27NmrS0uBeYSKPzq0mmPyFSdduPv6cvF1o/AQKBgAf4unOMtzz2aH4eumgc4YE46vF6
ZOdhyXirdi4+aMOHAhycv0ZYU/atAbDbJZPczrf1AElycRP1WTpbl6ipjd24v1KONMpDz0+pxxaF
b85i0FFYwEgGex5iJeDwQ6OBc64e3jyG+o/ADt4XAuu3dy7PPPPAo+D9fx+BLFCEmA8A
-----END RSA PRIVATE KEY-----"#;

pub fn address_for_path(path: &std::path::Path) -> Url {
    let mut path = path.to_string_lossy().replace('\\', "/");
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if !path.ends_with('/') {
        path.push('/');
    }
    address::parse(&format!("file:{path}")).unwrap()
}

pub fn remove_file_retry(path: std::path::PathBuf) -> std::io::Result<()> {
    let mut last_error = None;
    for _ in 0..20 {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(error) if error.raw_os_error() == Some(32) => {
                last_error = Some(error);
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.expect("retry loop records the last sharing violation"))
}

pub fn remove_dir_all_retry(path: std::path::PathBuf) -> std::io::Result<()> {
    let mut last_error = None;
    for _ in 0..20 {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => return Ok(()),
            Err(error) if error.raw_os_error() == Some(32) => {
                last_error = Some(error);
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.expect("retry loop records the last sharing violation"))
}

pub async fn broker_round_trip(prefix: &Url, discovery_url: &str) {
    let client = broker_client_stack(discovery_url).await;
    let object =
        address::join_relative(prefix, &format!("local-transport-{}.txt", unique_suffix()))
            .unwrap();
    ovstorage::ext::LayerExt::write(
        &*client,
        object.clone(),
        Body::Bytes(b"local broker bytes".to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();
    let (bytes, info) =
        ovstorage::ext::LayerExt::read_bytes(&*client, object, ReadOptions::default(), None)
            .await
            .unwrap();
    assert_eq!(bytes, b"local broker bytes");
    assert_eq!(info.size, Some(18));
}

/// A local (peer-cred) transport listener config for transport round-trip
/// tests. Authn is the auth layer's concern (transport-tag driven at request
/// time), so this only carries transport fields; `auth = "anonymous"` keeps the
/// listener valid without gating the round trip.
pub fn test_listener_config() -> BrokerListenerConfig {
    BrokerListenerConfig {
        bind: "127.0.0.1:0".into(),
        tls: None,
        trusted_proxy: false,
        allow_plaintext: false,
        trusted_peers: vec![],
        auth: Some(toml::Value::String("anonymous".into())),
    }
}

pub fn unique_suffix() -> String {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{}-{stamp}", std::process::id())
}

pub fn signed_test_jwt(
    subject: &str,
    issuer: &str,
    audience: &str,
    kid: &str,
    secret: &[u8],
    expiry_offset_seconds: i64,
) -> String {
    signed_test_jwt_with_nbf(
        subject,
        issuer,
        audience,
        kid,
        secret,
        expiry_offset_seconds,
        -60,
    )
}

pub fn signed_test_jwt_with_nbf(
    subject: &str,
    issuer: &str,
    audience: &str,
    kid: &str,
    secret: &[u8],
    expiry_offset_seconds: i64,
    nbf_offset_seconds: i64,
) -> String {
    #[derive(Serialize)]
    struct Claims<'a> {
        sub: &'a str,
        iss: &'a str,
        aud: &'a str,
        exp: u64,
        nbf: u64,
    }

    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.kid = Some(kid.into());
    jsonwebtoken::encode(
        &header,
        &Claims {
            sub: subject,
            iss: issuer,
            aud: audience,
            exp: jwt_timestamp(expiry_offset_seconds),
            nbf: jwt_timestamp(nbf_offset_seconds),
        },
        &jsonwebtoken::EncodingKey::from_secret(secret).unwrap(),
    )
    .unwrap()
}

pub fn list_roots_request_with_bearer(
    token: String,
) -> tonic::Request<pb::ListAddressRootsRequest> {
    let mut request = tonic::Request::new(pb::ListAddressRootsRequest {});
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
}

pub async fn assert_list_roots_unauthenticated(
    client: &mut pb::broker_service_client::BrokerServiceClient<tonic::transport::Channel>,
    token: String,
) {
    assert_eq!(
        client
            .list_address_roots(list_roots_request_with_bearer(token))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
}

pub fn jwt_timestamp(offset_seconds: i64) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    now.saturating_add(offset_seconds).max(0) as u64
}

pub fn spawn_test_jwks_server(kid: &str, secret: &[u8]) -> (String, oneshot::Sender<()>) {
    use base64::Engine as _;

    let jwks = json!({
        "keys": [
            {
                "kty": "oct",
                "kid": kid,
                "alg": "HS256",
                "k": URL_SAFE_NO_PAD.encode(secret),
            }
        ]
    });
    let app = Router::new().route(
        "/jwks",
        get(move || {
            let jwks = jwks.clone();
            async move { Json(jwks) }
        }),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "tokio's from_std requires a non-blocking listener and owns every socket it accepts"
    )]
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("ovs-test-jwks".into())
        .spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = shutdown_rx.await;
                    })
                    .await
                    .unwrap();
            });
        })
        .expect("failed to spawn thread");
    (format!("http://{addr}/jwks"), shutdown)
}

/// Allow-all authz policy TOML. The single home is the auth crate's
/// [`ANONYMOUS_ALLOW_ALL_POLICY`] (what `auth = "anonymous"` expands to); the
/// broker does not define its own allow-all body.
pub use ovstorage_authz_layer::ANONYMOUS_ALLOW_ALL_POLICY;

/// Deny-all authz policy TOML (an empty rule set denies by default).
pub const DENY_ALL_POLICY: &str = "";

/// Allow-all baseline plus a deny of `stat` + `read` on `denied` for a concrete
/// object address. The deny rule's prefix is the full object URL, longer than
/// the `*` allow, so longest-prefix precedence denies stat/read on exactly that
/// object while every other op/address stays allowed. Denying `stat` (not just
/// `read`) makes the object disappear from the in-stack list `Stat` post-filter;
/// denying `read` drives `check_access`'s read intersect.
pub fn deny_read_stat_on(denied: &Url) -> String {
    format!(
        r#"
[[policy]]
id = "allow-all"
effect = "allow"
principal = "*"
operations = ["*"]
prefix = "*"

[[policy]]
id = "deny-hidden"
effect = "deny"
principal = "*"
operations = ["stat", "read"]
prefix = "{denied}"
"#
    )
}
