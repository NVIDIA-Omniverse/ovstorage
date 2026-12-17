// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Tests whose body runs alone in a child process of their own test binary.
//! A body that aborts the process (a failed C `assert`, a fault) then fails
//! its own test, with the child's output under the test's name, and every
//! other test of the binary still runs and reports.

use std::process::Command;

/// The name libtest gives a test, as `--exact` wants it: `module_path`, as
/// `module_path!()` spells it where the test is defined, with the crate
/// segment dropped, then the function's own name. Both inputs are specified
/// output, unlike `std::any::type_name`, so the name cannot drift with the
/// compiler; a test inside a module keeps its `module::` prefix.
pub fn libtest_name(module_path: &str, function: &str) -> String {
    match module_path.split_once("::") {
        Some((_crate, modules)) => format!("{modules}::{function}"),
        None => function.to_string(),
    }
}

/// The line a child prints once the body it was given has returned, naming
/// the test. The parent looks for this line, not for libtest's own summary,
/// whose wording is not specified. A child that ran some other test, or none
/// (an `--exact` filter that matches nothing exits successfully having run
/// nothing), never prints it.
fn child_ran_body_line(test: &str) -> String {
    format!("OVSTORAGE_CC_ISOLATED_BODY_RAN {test}")
}

/// Run `body`, the calling test's contract, alone in a child of this binary.
/// In the parent, where `switch` is unset in the environment, this re-runs
/// the test in a child with `switch` set and asserts on what the child
/// reported; in that child it runs `body` and then prints
/// [`child_ran_body_line`]. The body runs nowhere else, so a caller cannot
/// run the contract in the parent by mistake. Contracts use this when they
/// park one of the process-global runtime's workers or read the runtime's
/// process-global thread and scan counters, which libtest's concurrently
/// running cases would disturb, or when a failure inside them ends the
/// process. `configure` adds whatever
/// else the child needs; what it returns is kept alive until the child has
/// exited. [`isolated_test!`] derives `test` for its callers.
///
/// The child must exit successfully and must have printed the line, so a
/// filter that matched nothing reads here as the contract failing, never as
/// the contract passing.
pub fn run_alone_in_child<Keep>(
    test: &str,
    switch: &str,
    configure: impl FnOnce(&mut Command) -> Keep,
    body: impl FnOnce(),
) {
    if std::env::var_os(switch).is_some() {
        body();
        println!("{}", child_ran_body_line(test));
        return;
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test, "--nocapture"])
        .env(switch, "1");
    let _kept_alive = configure(&mut command);
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("start the isolated child process for {test}: {error}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{test} failed in its child process ({}):\n{stdout}\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains(&child_ran_body_line(test)),
        "{test}: its child process did not report running the body, so the exact filter \
         matched nothing:\n{stdout}\n{stderr}"
    );
}

/// Define a test whose body runs alone in a child of this binary through
/// [`run_alone_in_child`]. The libtest name the child is told to run is built
/// from `module_path!()` and the function's own identifier, so a rename or a
/// move cannot leave a stale filter. `configure` is optional.
macro_rules! isolated_test {
    (
        $(#[$attr:meta])*
        fn $name:ident(), switch $switch:literal $(, configure $configure:expr)? => $body:block
    ) => {
        $(#[$attr])*
        #[test]
        fn $name() {
            crate::isolated::run_alone_in_child(
                &crate::isolated::libtest_name(module_path!(), stringify!($name)),
                $switch,
                isolated_test!(@configure $($configure)?),
                || $body,
            );
        }
    };
    (@configure) => {
        |_child: &mut ::std::process::Command| ()
    };
    (@configure $configure:expr) => {
        $configure
    };
}
