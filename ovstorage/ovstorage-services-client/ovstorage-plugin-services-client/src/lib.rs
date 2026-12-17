// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Read futures nest the backend RPC and credential recovery inside the
// overload retry loop. Their layout exceeds rustc's default query depth.
#![recursion_limit = "256"]

//! Omniverse Storage Service backend for ovstorage.
//!
//! Loads as a cdylib via the ABI-v2 Layer surface declared by
//! `ovstorage-plugin`. A single `layer::OmniverseStorageLayer` owns its
//! connections, routes addresses to the Omniverse Storage Service's gRPC
//! services (stat / read / write / list / copy / write_redirect / …), and
//! surfaces connection management + interactive auth on the vtable slots.
//! Discovery + OIDC bearer auth mirror the C++ reference client.
//! # Credential lock order
//!
//! Every lock a credential operation may hold, in the order they must be
//! acquired. A path may take a suffix or a prefix of this order, never a
//! permutation.
//!
//! 1. **Cross-process auth-refresh lock** (host
//!    `auth_refresh_lock_try_with_refresh` / `AuthRefreshLock`; an OS advisory
//!    file lock under the host state root keyed on `(backend_kind, stable id)`).
//!    `ConnectionSet` holds it around the whole reload -> grant -> persist
//!    transaction, so it is acquired BEFORE the publication lock, which the
//!    persist inside that transaction takes. Nothing running under the
//!    in-process tiers may call into it. Acquisition through the try slot is
//!    time-bounded. On contention, refresh can retain its existing local
//!    credential only while it remains valid, without reloading the stored
//!    head, granting, or persisting. Expired access uses at most two bounded
//!    acquisition attempts, including freshness skips and their zero-window
//!    re-entry; exhausting this budget returns
//!    a retriable refresh-lock contention error. Initial validation parks for
//!    retry; explicit credential updates return a retriable error.
//!    Hosts without the try slot use the serialized legacy
//!    `auth_refresh_lock_with_refresh` callback, whose wait may be unbounded.
//!    The in-tree C host provides the bounded slot. Connections without a
//!    stable id keep their in-process fallback. On current-thread runtimes,
//!    a separate worker holds the host lock while the async credential
//!    transaction runs on the caller runtime. The lock's position in this
//!    order is fixed across runtime flavors and callback versions.
//! 2. **Publication lock.** Held across a durable write and across an
//!    identity-changing install, so a keyring write and an install cannot
//!    interleave. It exists as a lock of its own — rather than reusing the
//!    identity fence — because an OS secret-store round trip (DBus, Keychain, the
//!    Windows credential manager) can take seconds, and the identity fence is
//!    on the read path. It is acquired FIRST among the in-process tiers for the
//!    same reason: a lock taken ahead of it is held for that entire round trip,
//!    and the credential cells are read by the transport interceptor on every RPC.
//! 3. **Credential state locks** (access token → refresh token → expiry →
//!    cached client credentials). Held by an install so the bundle it writes is
//!    never observed half-applied. They are synchronous locks, not async ones,
//!    precisely so an install can hold the publication lock — a
//!    `std::sync::MutexGuard` — while acquiring them.
//! 4. **Binding mutex / identity fence.** Held across the identity generation
//!    bump and the binding write, so the two are one step to any observer. Work
//!    under it must be bounded and non-blocking: no I/O, no further locks.
//!
//! **Every** install site takes the publication lock before any credential
//! guard — the `client_credentials` update included, not just the token
//! installs. These locks are synchronous and non-reentrant, so a single site
//! that took a credential guard first would close the graph into a cycle and
//! permanently deadlock the connection's credential path (and, with it, durable
//! persistence, which takes the publication lock on every write). The compiler
//! does not catch this: holding a `parking_lot` guard across a
//! `std::sync::Mutex::lock()` is legal Rust. Enumerate the sites by reading.
//!
//! The in-process tiers are never held across an `.await`. The durable writes
//! they guard are synchronous host callbacks, which is what makes that possible.
//! The cross-process lock is held across the async grant on a `block_in_place`
//! thread or a separate worker for a current-thread runtime; no in-process tier
//! is held across that grant.

pub mod auth;
pub mod backend;
pub mod config;
pub mod convert;
pub mod discovery;
pub mod driver;
pub mod factory;
pub mod layer;
pub mod multipart;
pub mod overload;
pub mod root_services;
pub mod setup;
mod tls;
pub mod transport;

/// Test-only re-export of the TLS trust-root configuration for the outbound
/// TLS integration test under `tests/`.
#[cfg(feature = "_test_support")]
#[doc(hidden)]
pub mod tls_test {
    pub use crate::tls::combined_tls_config;
}

pub use backend::OmniverseStorageBackend;
pub use factory::OmniverseStorageFactory;
pub use layer::OmniverseStorageLayerFactory;

ovstorage_plugin::ovstorage_layer_plugin!(backend, OmniverseStorageLayerFactory::default);
