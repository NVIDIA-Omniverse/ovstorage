// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The one deadline for waits on events a correct run produces.

use std::time::Duration;

/// How long a test or fixture waits for an event a correct run produces
/// (a request reaching a fixture, a stream item, a spawned task finishing, a
/// client closing its socket) before treating the run as hung.
///
/// It is a hang guard, not a performance bound. A passing run never reaches
/// it, so its size costs nothing until a test has already failed, and it is
/// sized for the slowest build the suites run in rather than the fastest. In
/// the ThreadSanitizer build of the plugin crates, integration binaries that
/// finish in a few hundred milliseconds uninstrumented take several seconds,
/// so a deadline of a few seconds sits inside the instrumented run's ordinary
/// latency and fails correct code. One minute is above any such run by an
/// order of magnitude and still ends a genuinely hung test well inside the CI
/// job's own timeout.
///
/// Two kinds of wait do not use it:
///
/// - A negative wait, which asserts that something does NOT happen within a
///   window. A slow run only makes it pass more easily, so it stays short.
/// - A product budget under test, where the duration is the contract being
///   checked; those tests assert on the budget itself.
///
/// It is as long as the plugins' own request timeouts, so a wait whose
/// expected outcome a product timeout can also produce (a closed socket, a
/// `Lapsed` event) proves nothing by arriving within it. Such a test also
/// checks that the outcome arrived before that timeout could have fired.
pub const HANG_GUARD: Duration = Duration::from_secs(60);
