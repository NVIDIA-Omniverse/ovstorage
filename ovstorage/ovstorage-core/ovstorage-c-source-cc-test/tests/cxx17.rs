// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The C++17 wrapper `ovstorage_cxx17.hpp` over the shipped C sources: header
//! conformance at both standards, the in-process contract, the standalone
//! `-fno-exceptions -fno-rtti` build under the sanitizers, and the two-copy
//! symbol-isolation check.
//!
//! Its own test binary, so `roundtrip.rs` carries nothing of it. The plugin
//! locator and the `OVSTORAGE_REQUIRE_*` reader come from `support`; the
//! other small helpers duplicate `roundtrip.rs`, as `router_collision.rs` does.

mod support;

use std::ffi::{CString, c_char, c_int};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use support::{locate_test_plugin_so, require_env};

unsafe extern "C" {
    fn ovstorage_c_source_runtime_contracts() -> c_int;
    fn ovstorage_c_source_header_cxx17_cpp17() -> c_int;
    fn ovstorage_c_source_cxx17_wrapper(plugin_dir: *const c_char, isolated_env: c_int) -> c_int;
}

// The C++20 conformance TU of the C++17 header is compiled only on a toolchain
// that clears the C++20 floor; `build.rs` emits `ovstorage_cpp20` there.
#[cfg(ovstorage_cpp20)]
unsafe extern "C" {
    fn ovstorage_c_source_header_cxx17_cpp20() -> c_int;
}

static RUNTIME_CONTRACTS: OnceLock<c_int> = OnceLock::new();

fn ensure_runtime_contracts() {
    // Every integration test enters this OnceLock before it can build a Stack.
    // That makes the two-thread Stack deterministic even under libtest's
    // default parallel execution and pins first-build-wins semantics once.
    let status = *RUNTIME_CONTRACTS.get_or_init(|| {
        // SAFETY: the C entry point owns its temporary Stacks and returns only
        // after their callbacks have quiesced.
        unsafe { ovstorage_c_source_runtime_contracts() }
    });
    assert_eq!(
        status, 0,
        "the process-global runtime warn/reuse contract failed"
    );
}

struct CredentialScratch {
    path: PathBuf,
}

impl CredentialScratch {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static NEXT: AtomicU64 = AtomicU64::new(0);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock is after the Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ovstorage-c-source-cred-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap_or_else(|error| {
            panic!(
                "failed to create credential-store scratch directory {}: {error}",
                path.display()
            )
        });
        Self { path }
    }
}

impl Drop for CredentialScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The directory the contract's plugin leg loads: exactly the core (`router`),
/// http (`http`, `redirect_follower`) and test-only plugins, each linked
/// (copied on Windows) under `scratch`, so `load_plugin_dir` sees them in
/// sorted order (core, http, test_abi) and nothing else.
///
/// Neither existing directory will do. `target/debug` also holds a plugin
/// pinned to an older ABI, whose refusal is not the `PluginRejected` the leg
/// asserts, and the staged `target/test-plugins` lacks the test-only plugin.
/// The loader opens the path it is given without canonicalising it, so a
/// symlink stands in for the file.
///
/// `None`, after a printed skip, when a plugin is unavailable and
/// `OVSTORAGE_REQUIRE_TEST_PLUGINS` is not set.
fn test_plugin_dir(scratch: &CredentialScratch) -> Option<PathBuf> {
    const PLUGINS: [(&str, &str); 3] = [
        ("ovstorage-plugin-core-abi", "ovstorage_plugin_core"),
        ("ovstorage-plugin-http-abi", "ovstorage_plugin_http"),
        ("ovstorage-plugin-test-abi", "ovstorage_plugin_test_abi"),
    ];
    let require = require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS");
    let located = PLUGINS
        .iter()
        .map(|(package, stem)| locate_test_plugin_so(package, stem, require))
        .collect::<Option<Vec<_>>>()?;
    let dir = scratch.path.join("plugins");
    std::fs::create_dir(&dir).unwrap_or_else(|error| {
        panic!(
            "failed to create the plugin directory {}: {error}",
            dir.display()
        )
    });
    for plugin in located {
        let name = plugin.file_name().expect("a plugin path has a file name");
        link_plugin(&plugin, &dir.join(name));
    }
    Some(dir)
}

#[cfg(unix)]
fn link_plugin(source: &Path, target: &Path) {
    std::os::unix::fs::symlink(source, target).unwrap_or_else(|error| {
        panic!(
            "failed to link {} as {}: {error}",
            source.display(),
            target.display()
        )
    });
}

#[cfg(not(unix))]
fn link_plugin(source: &Path, target: &Path) {
    std::fs::copy(source, target).unwrap_or_else(|error| {
        panic!(
            "failed to copy {} to {}: {error}",
            source.display(),
            target.display()
        )
    });
}

/// Exit code the self-check demands from a working LeakSanitizer.
///
/// Any value ASan will exit with does; 23 is simply outside the range the
/// probe program can produce itself (it returns 0 or calls `abort`), and it
/// matches the pure-C examples gate's constant so the two probes read alike.
#[cfg(unix)]
const LEAK_PROBE_EXIT: i32 = 23;

/// The stderr a leak report contains, and an unrelated fatal does not.
///
/// Matching `LeakSanitizer` alone is too weak: 23 is also ASan's generic
/// `common_flags()->exitcode`, which any post-parse fatal uses — including
/// `detect_leaks is not supported on this platform`, whose text does not
/// contain this phrase. Requiring the report headline means only an actual
/// leak report reads as success.
#[cfg(unix)]
const LEAK_PROBE_REPORT: &str = "detected memory leaks";

/// A hung probe is a broken sanitizer, not a slow one.
///
/// The probe leaks 64 KiB and exits; on a working runtime it finishes in
/// milliseconds. A sanitizer that wedges during initialisation would otherwise
/// block the collecting read forever, outside the abandon regression's own
/// 120 s bound, and never reach the strict failure this probe exists to
/// trigger.
#[cfg(unix)]
const LEAK_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether this machine's LeakSanitizer reports a leak it is handed.
///
/// Runs the probe `build.rs` compiled, every time, because this is a question
/// about the current host and not about the build that produced the binary.
/// An absent, unlaunchable, hung or silent probe all mean the same thing here
/// — detection cannot be demonstrated — and the caller decides how loudly to
/// treat that.
#[cfg(unix)]
fn leak_detection_works() -> bool {
    let Some(probe) = option_env!("OVSTORAGE_C_SOURCE_CXX17_NOEXCEPT_LEAK_PROBE") else {
        return false;
    };
    let Ok(mut child) = std::process::Command::new(probe)
        .env(
            "ASAN_OPTIONS",
            format!("detect_leaks=1:exitcode={LEAK_PROBE_EXIT}"),
        )
        // Consulted after ASAN_OPTIONS for leak settings, so a stale
        // `detect_leaks=0` here would silently answer "LSan is broken" on a
        // host where it works.
        .env("LSAN_OPTIONS", "")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
    else {
        return false;
    };
    // Drained while the probe runs, as `run_with_success_line` does: a
    // sanitizer report larger than the pipe buffer would otherwise block the
    // child until the deadline and read as a wedged runtime.
    let mut stderr_pipe = child.stderr.take().expect("piped stderr");
    let stderr = std::thread::spawn(move || {
        use std::io::Read as _;
        let mut text = String::new();
        let _ = stderr_pipe.read_to_string(&mut text);
        text
    });

    let deadline = std::time::Instant::now() + LEAK_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                eprintln!(
                    "the LeakSanitizer self-check hung for {}s and was killed: its \
                     runtime wedged rather than reporting, so leak detection is \
                     treated as unproven",
                    LEAK_PROBE_TIMEOUT.as_secs()
                );
                return false;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(_) => return false,
        }
    };
    let stderr = stderr.join().unwrap_or_default();
    status.code() == Some(LEAK_PROBE_EXIT) && stderr.contains(LEAK_PROBE_REPORT)
}

/// The sanitizer environment one standalone driver runs with, decided per run.
#[cfg(unix)]
struct SanitizerEnv {
    leak_detection: bool,
}

/// The verdict for a standalone driver whose `build.rs` sanitizer status is
/// `asan` ("1": AddressSanitizer and UndefinedBehaviorSanitizer are linked,
/// "0": neither), with LeakSanitizer re-probed on this host: whether the ASan
/// runtime LINKS is settled at build time, whether its leak half REPORTS is a
/// property of the machine the test runs on. Each degradation is reported, and
/// fails under `OVSTORAGE_REQUIRE_SANITIZERS`, which CI sets on a runner that
/// must have the full article.
#[cfg(unix)]
fn sanitizer_env(asan: &str, label: &str, require_sanitizers: bool) -> SanitizerEnv {
    assert!(
        asan == "1" || asan == "0",
        "unknown {label} sanitizer status: {asan}"
    );
    let leak_detection = asan == "1" && leak_detection_works();
    let sanitizer = if asan != "1" {
        let notice = format!(
            "running {label} WITHOUT AddressSanitizer or UndefinedBehaviorSanitizer: this \
             toolchain cannot link or run an -fsanitize=address,undefined binary, so only \
             a wrong outcome or a hang is observed."
        );
        assert!(!require_sanitizers, "{notice}");
        eprintln!("{notice}");
        "sanitizers-unavailable"
    } else if !leak_detection {
        let notice = format!(
            "running {label} WITHOUT leak detection: AddressSanitizer links here, but the \
             self-check handed its LeakSanitizer a batch of deliberately leaked blocks and \
             got no report, so a leaked handle or buffer is not observed. Raise LEAK_BLOCKS \
             in build.rs before concluding the toolchain is at fault: a lone stale root can \
             pin a small leak, and this probe has been miscalibrated that way before."
        );
        assert!(!require_sanitizers, "{notice}");
        eprintln!("{notice}");
        "leak-detection-unproven"
    } else {
        "leak-checked"
    };
    eprintln!("running {label} (sanitizer: {sanitizer})");
    SanitizerEnv { leak_detection }
}

#[cfg(unix)]
impl SanitizerEnv {
    fn apply(&self, command: &mut std::process::Command) {
        // `detect_leaks=1` is stated only where the probe just demonstrated
        // that LeakSanitizer reports, and is OMITTED otherwise: where ASan
        // links but LeakSanitizer cannot exist for the host, an explicit
        // request is fatal before `main` (roundtrip.rs says why at length).
        let asan_options = if self.leak_detection {
            "detect_leaks=1:abort_on_error=1:halt_on_error=1:exitcode=1"
        } else {
            "abort_on_error=1:halt_on_error=1:exitcode=1"
        };
        command
            .env("ASAN_OPTIONS", asan_options)
            // Consulted AFTER `ASAN_OPTIONS` for leak settings, so a stale
            // `detect_leaks=0` in a developer's environment would otherwise
            // switch leak detection back off.
            .env("LSAN_OPTIONS", "")
            // The build already has -fno-sanitize-recover=undefined; this
            // keeps a report fatal even if that flag is ever lost, and adds
            // the trace.
            .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1");
    }
}

/// Run a standalone driver to completion under `timeout` and fail with its
/// transcript unless it exits 0 and prints `success_line`.
///
/// Both pipes are drained on their own threads so a chatty child cannot block
/// on a full pipe while this thread polls for its exit, and so a child spawned
/// while another test captures this process's stderr still logs here. The
/// success line may be on either stream: the C++ contract reports on stderr,
/// the C driver on stdout.
#[cfg(unix)]
fn run_with_success_line(
    mut command: std::process::Command,
    label: &str,
    success_line: &str,
    timeout: std::time::Duration,
) {
    use std::io::Read as _;

    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("failed to launch the {label}: {error}"));
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let stdout = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let stderr = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the {label} hung for {}s", timeout.as_secs());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(error) => panic!("failed to poll the {label}: {error}"),
        }
    };
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    eprintln!("{label} stdout:\n{stdout}\n{label} stderr:\n{stderr}");
    assert!(
        status.success(),
        "the {label} failed ({status})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(success_line) || stderr.contains(success_line),
        "the {label} exited 0 without its success line\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// Assert with `nm -D --defined-only -C` (`NM` names the tool) that `library`
/// exports its own prefixed entry points and no wrapper or runtime symbol.
/// Demangled, because the wrapper's inline code would leak under mangled
/// `ovstorage_cxx17::...` names that a prefix check on raw symbols never sees.
#[cfg(unix)]
fn assert_wrapper_symbols_private(library: &str, label: &str) {
    let nm = std::env::var("NM").unwrap_or_else(|_| "nm".to_owned());
    let output = std::process::Command::new(&nm)
        .args(["-D", "--defined-only", "-C"])
        .arg(library)
        .output()
        .unwrap_or_else(|error| panic!("`{nm}` is needed to inspect {label} ({library}): {error}"));
    assert!(
        output.status.success(),
        "`{nm} -D {library}` failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let table = String::from_utf8_lossy(&output.stdout);
    // "<value> <type> <demangled name>"; the name may contain spaces.
    let names = table
        .lines()
        .filter_map(|line| line.splitn(3, ' ').nth(2))
        .collect::<Vec<_>>();
    assert!(
        names.iter().any(|name| name.ends_with("_adopt")),
        "{label} ({library}) does not export its own entry points; is `{nm}` reading it?\n{table}"
    );
    let leaked = names
        .iter()
        .filter(|name| {
            name.contains("ovstorage_cxx17")
                || name.starts_with("ovstorage_")
                || name.starts_with("ovc_")
        })
        .collect::<Vec<_>>();
    assert!(
        leaked.is_empty(),
        "{label} ({library}) exports {} ovstorage symbol(s); another library in the process \
         can bind to them:\n{}",
        leaked.len(),
        leaked
            .iter()
            .map(|name| format!("  {name}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// `ovstorage_cxx17.hpp` compiles as a standalone C++17 translation unit under
/// `-Wall -Wextra -Werror -pedantic-errors` (`/W4 /WX` on MSVC); the probe
/// pulls that object into the link.
#[test]
fn cxx17_header_conforms_at_cpp17() {
    ensure_runtime_contracts();
    // SAFETY: the probe is a freestanding pure function in a TU that includes
    // exactly one shipped header. Calling it pulls that object into the link.
    let status = unsafe { ovstorage_c_source_header_cxx17_cpp17() };
    assert_eq!(
        status, 0,
        "header conformance probe failed: ovstorage_cxx17.hpp as C++17"
    );
}

/// The same header at `-std=c++20`: a C++20 host includes the C++17 wrapper
/// too, so nothing it parses may be deprecated there.
#[test]
#[cfg(ovstorage_cpp20)]
fn cxx17_header_conforms_at_cpp20() {
    ensure_runtime_contracts();
    // SAFETY: as for the C++17 probe.
    let status = unsafe { ovstorage_c_source_header_cxx17_cpp20() };
    assert_eq!(
        status, 0,
        "header conformance probe failed: ovstorage_cxx17.hpp as C++20"
    );
}

/// `tests/cc/cxx17_wrapper.cpp` in this process, built at `-std=c++17` with
/// exceptions on: values and status mapping, ownership and move-only types,
/// blocking and callback-based stat/read/range/local-file, write and read
/// preconditions, access checks and the effective permissions a stat
/// reports, listing (collected and streamed, truncation, in-flight
/// cancellation), the builder, share/adopt/retain, all against the built-in
/// file backend; connection watches over file and stub roots (owned snapshot,
/// auth changes, removal attribution, cancellation and terminal delivery);
/// then, with the test plugins built, `load_plugin_dir` over a
/// directory of exactly the core, http and test-only plugins (lenient load
/// skips the test-only plugin with `PluginRejected`, a strict one refuses),
/// a router(file, http) Stack and a `redirect_follower(router)` builder chain
/// over an in-process loopback origin. Windows loads the directory and stops
/// there: the origin is POSIX-only.
///
/// This run cannot pin `OVSTORAGE_AUTH_DIR`: every plugin load initialises the
/// auth substrate, and setting the environment inside a parallel test binary
/// races the other tests, so the Makefile's `TEST_ENV` (locally) and a
/// disposable HOME (CI) keep the developer's credentials out of reach, as for
/// `router_collision.rs`. The default-config section changes the cwd and the
/// environment, so only the standalone build below runs it.
#[test]
fn cxx17_wrapper_contract() {
    ensure_runtime_contracts();
    let scratch = CredentialScratch::new();
    let plugin_dir = test_plugin_dir(&scratch);
    if plugin_dir.is_none() {
        eprintln!("running the C++17 wrapper contract without its plugin leg");
    }
    let plugin_dir = plugin_dir.map(|dir| {
        CString::new(dir.to_string_lossy().as_bytes()).expect("plugin dir has no interior NUL")
    });
    let plugin_dir_ptr = plugin_dir
        .as_ref()
        .map_or(std::ptr::null(), |dir| dir.as_ptr());
    // SAFETY: the path (or NULL) stays live for the call. The C++ entry owns
    // its temp directories, Stacks, loopback server and callback state, and
    // returns only after every callback it issued has fired.
    let status = unsafe { ovstorage_c_source_cxx17_wrapper(plugin_dir_ptr, 0) };
    assert_eq!(
        status, 0,
        "the ovstorage_cxx17.hpp contract failed (see stderr)"
    );
}

/// The standalone build of the same contract (`build.rs`,
/// `build_cxx17_noexcept`): `-fno-exceptions -fno-rtti`, with AddressSanitizer
/// and UndefinedBehaviorSanitizer, plus LeakSanitizer where this host
/// demonstrably reports leaks, in its own process under a timeout. It takes
/// the same plugin directory, pins `OVSTORAGE_AUTH_DIR` and `NO_PROXY`, and
/// runs the default-config section (`--isolated-env`), which only a
/// single-test process may.
///
/// Under `OVSTORAGE_REQUIRE_SANITIZERS=1` every degradation fails: a build
/// that was skipped, a toolchain without the sanitizers, or leak detection the
/// self-check could not prove.
#[test]
#[cfg(unix)]
fn cxx17_wrapper_contract_without_exceptions_under_sanitizers() {
    ensure_runtime_contracts();
    let status = match option_env!("OVSTORAGE_C_SOURCE_CXX17_NOEXCEPT_STATUS") {
        Some(status) => status,
        None => panic!("build.rs must report a -fno-exceptions wrapper contract status"),
    };
    let require_sanitizers = require_env("OVSTORAGE_REQUIRE_SANITIZERS");
    match status {
        "built" => {}
        "skipped" => {
            let notice = "skipping: the -fno-exceptions wrapper contract needs a native build";
            assert!(!require_sanitizers, "{notice}");
            eprintln!("{notice}");
            return;
        }
        other => panic!("the -fno-exceptions wrapper contract did not build: {other}"),
    }
    let (Some(binary), Some(asan)) = (
        option_env!("OVSTORAGE_C_SOURCE_CXX17_NOEXCEPT_BIN"),
        option_env!("OVSTORAGE_C_SOURCE_CXX17_NOEXCEPT_ASAN"),
    ) else {
        panic!(
            "a built -fno-exceptions wrapper contract must report its path and sanitizer status"
        );
    };
    let sanitizer = sanitizer_env(
        asan,
        "the -fno-exceptions wrapper contract",
        require_sanitizers,
    );
    let scratch = CredentialScratch::new();
    let plugin_dir = test_plugin_dir(&scratch);
    let mut command = std::process::Command::new(binary);
    command.arg("--isolated-env");
    if let Some(dir) = &plugin_dir {
        command.arg("--plugins").arg(dir);
    }
    command
        // A harness must never resolve the developer's real auth directory.
        .env("OVSTORAGE_AUTH_DIR", scratch.path.join("auth"))
        // The plugin leg reaches its in-process loopback origin through the
        // http plugin, which honours the proxy variables.
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost");
    sanitizer.apply(&mut command);
    run_with_success_line(
        command,
        "-fno-exceptions wrapper contract",
        "ovstorage_cxx17: ",
        std::time::Duration::from_secs(120),
    );
}

/// Two shared libraries, each embedding its own copy of the pure-C runtime
/// and including `ovstorage_cxx17.hpp` from a translation unit built without
/// `-fvisibility=hidden`, keep the wrapper private to themselves:
///
/// - neither library's dynamic symbol table (`nm -D --defined-only -C`)
///   defines an `ovstorage_cxx17` symbol, nor any `ovstorage_*` / `ovc_*` one;
/// - the driver finds each library's `ovstorage_cxx17::Stack::adopt` in that
///   library, not bound to the other's copy, and hands a Stack both ways with
///   `Stack::share()` / `Stack::adopt()`, reading and writing through the
///   adopted Stack after the producer released its own, plus a `SharedStack`
///   dropped unadopted by the other copy.
///
/// Linux only: the driver identifies images with `dladdr` and the property it
/// pins is the ELF one. Sanitised like the standalone contract above, with the
/// same leak verdict, so a reference the adopt fails to release fails the run.
#[test]
#[cfg(unix)]
fn two_copy_embedding_keeps_the_cxx17_wrapper_private() {
    ensure_runtime_contracts();
    let status = match option_env!("OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_STATUS") {
        Some(status) => status,
        None => panic!("build.rs must report a two-copy C++17 wrapper status"),
    };
    let require_sanitizers = require_env("OVSTORAGE_REQUIRE_SANITIZERS");
    match status {
        "built" => {}
        "skipped" => {
            let notice = "skipping: the two-copy C++17 wrapper check needs a native Linux build";
            assert!(!require_sanitizers, "{notice}");
            eprintln!("{notice}");
            return;
        }
        other => panic!("the two-copy C++17 wrapper check did not build: {other}"),
    }
    let (Some(binary), Some(lib_a), Some(lib_b), Some(asan)) = (
        option_env!("OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_BIN"),
        option_env!("OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_LIB_A"),
        option_env!("OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_LIB_B"),
        option_env!("OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_ASAN"),
    ) else {
        panic!("a built two-copy C++17 wrapper check must report its paths and sanitizer status");
    };

    assert_wrapper_symbols_private(lib_a, "copy A");
    assert_wrapper_symbols_private(lib_b, "copy B");

    let sanitizer = sanitizer_env(
        asan,
        "the two-copy C++17 wrapper driver",
        require_sanitizers,
    );
    let scratch = CredentialScratch::new();
    let work = scratch.path.join("work");
    std::fs::create_dir(&work).expect("create the two-copy work directory");
    let mut command = std::process::Command::new(binary);
    command
        .arg(&work)
        // Nothing here loads a plugin, but pin the credential store anyway:
        // a harness must never resolve the developer's real auth directory.
        .env("OVSTORAGE_AUTH_DIR", scratch.path.join("auth"));
    sanitizer.apply(&mut command);
    run_with_success_line(
        command,
        "two-copy C++17 wrapper driver",
        "two-copy cxx17: ok",
        std::time::Duration::from_secs(120),
    );
}
