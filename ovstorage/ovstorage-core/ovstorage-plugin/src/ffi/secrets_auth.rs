// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

// Secrets + connection request
// ---------------------------------------------------------------------

/// Secret bytes carrier. Dropping one zeroizes the buffer before the ABI
/// allocator reclaims it, so no plaintext reaches the process heap's free
/// list.
///
/// The wipe lives here, in the ownership cleanup itself, rather than in the
/// conversions that consume a secret: a decode that fails partway, or a
/// panic unwinding through a partly-consumed structure, drops whatever
/// secrets remain without ever reaching a conversion. Lending the buffer to
/// a downstream call is unaffected — the wipe happens only at release.
#[repr(C)]
#[derive(Debug)]
pub struct SecretBytes {
    pub bytes: Bytes,
}

unsafe impl Send for SecretBytes {}

impl SecretBytes {
    /// Zeroize the buffer in place, leaving it allocated and owned.
    ///
    /// [`Drop`] calls this; it is separate so the wipe is observable
    /// without also releasing the buffer it just cleared.
    pub(crate) fn wipe(&mut self) {
        use zeroize::Zeroize as _;
        if self.bytes.ptr.is_null() {
            return;
        }
        // SAFETY: `bytes` owns `len` initialized bytes for as long as it is
        // alive, and this neither frees nor reallocates them.
        unsafe { std::slice::from_raw_parts_mut(self.bytes.ptr, self.bytes.len).zeroize() };
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // Field drop glue runs `Bytes: Drop` right after this, releasing the
        // buffer this call just cleared.
        self.wipe();
        #[cfg(test)]
        released_secrets::record(self);
    }
}

/// Test-only witness for the wipe, recorded at the one moment it can be
/// observed soundly: after [`SecretBytes::wipe`] and before the field drop
/// glue frees the buffer, while this value still owns it.
///
/// The alternative — reading the block back after release — means reading
/// freed and then uninitialized storage, and depends on the allocator
/// handing the same address back without scribbling on it. Recording here
/// needs none of that.
///
/// Thread-local, so a test observes only the secrets its own thread
/// released and the harness can keep running tests in parallel.
#[cfg(test)]
pub(crate) mod released_secrets {
    use std::cell::RefCell;

    thread_local! {
        static RELEASED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn record(secret: &super::SecretBytes) {
        if secret.bytes.ptr.is_null() {
            return;
        }
        // SAFETY: called from `SecretBytes::drop` before the buffer is
        // released, so it is still owned, allocated, and initialized.
        let contents =
            unsafe { std::slice::from_raw_parts(secret.bytes.ptr, secret.bytes.len).to_vec() };
        let _ = RELEASED.try_with(|released| released.borrow_mut().push(contents));
    }

    /// Drain what this thread has released since the last call.
    pub(crate) fn take() -> Vec<Vec<u8>> {
        RELEASED.with(|released| std::mem::take(&mut *released.borrow_mut()))
    }
}

/// Tag for [`SecretValue`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SecretValueTag {
    Bytes = 0,
    OAuthToken = 1,
    File = 2,
    MtlsCertPair = 3,
    SystemIdentity = 4,
}

abi_discriminant!(SecretValueTag: u32 { Bytes, OAuthToken, File, MtlsCertPair, SystemIdentity });

/// `SecretValue::OAuthToken` payload.
#[repr(C)]
#[derive(Debug)]
pub struct SecretValueOAuthToken {
    pub token: SecretBytes,
    pub refresh: Optional<SecretBytes>,
    pub expires_at_unix_ms: Optional<i64>,
}

unsafe impl Send for SecretValueOAuthToken {}

/// `SecretValue::MtlsCertPair` payload.
#[repr(C)]
#[derive(Debug)]
pub struct SecretValueMtlsCertPair {
    pub cert_pem: SecretBytes,
    pub key_pem: SecretBytes,
}

unsafe impl Send for SecretValueMtlsCertPair {}

/// One credential value in a [`SecretBundle`].
#[repr(C)]
#[derive(Debug)]
pub struct SecretValue {
    /// A [`SecretValueTag`] discriminant. A plugin writes it in the
    /// credentials of `AuthEvent::Succeeded`; the host writes it in a
    /// `SecretBundle`.
    pub tag: u32,
    pub bytes: core::mem::MaybeUninit<SecretBytes>,
    pub oauth_token: core::mem::MaybeUninit<SecretValueOAuthToken>,
    pub file: core::mem::MaybeUninit<SecretBytes>,
    pub mtls_cert_pair: core::mem::MaybeUninit<SecretValueMtlsCertPair>,
}

unsafe impl Send for SecretValue {}

impl SecretValue {
    pub fn from_bytes(value: SecretBytes) -> Self {
        Self {
            tag: SecretValueTag::Bytes.to_raw(),
            bytes: core::mem::MaybeUninit::new(value),
            oauth_token: core::mem::MaybeUninit::uninit(),
            file: core::mem::MaybeUninit::uninit(),
            mtls_cert_pair: core::mem::MaybeUninit::uninit(),
        }
    }

    pub fn from_oauth(value: SecretValueOAuthToken) -> Self {
        Self {
            tag: SecretValueTag::OAuthToken.to_raw(),
            bytes: core::mem::MaybeUninit::uninit(),
            oauth_token: core::mem::MaybeUninit::new(value),
            file: core::mem::MaybeUninit::uninit(),
            mtls_cert_pair: core::mem::MaybeUninit::uninit(),
        }
    }

    pub fn from_file(value: SecretBytes) -> Self {
        Self {
            tag: SecretValueTag::File.to_raw(),
            bytes: core::mem::MaybeUninit::uninit(),
            oauth_token: core::mem::MaybeUninit::uninit(),
            file: core::mem::MaybeUninit::new(value),
            mtls_cert_pair: core::mem::MaybeUninit::uninit(),
        }
    }

    pub fn from_mtls_cert_pair(value: SecretValueMtlsCertPair) -> Self {
        Self {
            tag: SecretValueTag::MtlsCertPair.to_raw(),
            bytes: core::mem::MaybeUninit::uninit(),
            oauth_token: core::mem::MaybeUninit::uninit(),
            file: core::mem::MaybeUninit::uninit(),
            mtls_cert_pair: core::mem::MaybeUninit::new(value),
        }
    }

    pub fn system_identity() -> Self {
        Self {
            tag: SecretValueTag::SystemIdentity.to_raw(),
            bytes: core::mem::MaybeUninit::uninit(),
            oauth_token: core::mem::MaybeUninit::uninit(),
            file: core::mem::MaybeUninit::uninit(),
            mtls_cert_pair: core::mem::MaybeUninit::uninit(),
        }
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        unsafe {
            match SecretValueTag::from_raw(self.tag) {
                Some(SecretValueTag::Bytes) => self.bytes.assume_init_drop(),
                Some(SecretValueTag::OAuthToken) => self.oauth_token.assume_init_drop(),
                Some(SecretValueTag::File) => self.file.assume_init_drop(),
                Some(SecretValueTag::MtlsCertPair) => self.mtls_cert_pair.assume_init_drop(),
                Some(SecretValueTag::SystemIdentity) => {}
                // An unknown tag selects no initialized slot: release nothing.
                None => {}
            }
        }
    }
}

/// `(field_name, secret_value)` entry inside a [`SecretBundle`].
#[repr(C)]
#[derive(Debug)]
pub struct SecretBundleEntry {
    pub field: Str,
    pub value: SecretValue,
}

unsafe impl Send for SecretBundleEntry {}

/// Owned secret bundle.
#[repr(C)]
#[derive(Debug)]
pub struct SecretBundle {
    pub entries: List<SecretBundleEntry>,
}

unsafe impl Send for SecretBundle {}

/// Host-declared interactive-auth capability. Discriminants are the
/// ABI contract; adding a variant is a breaking change.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InteractiveAuthCapabilityV1 {
    None = 0,
    Headless = 1,
    Browser = 2,
}

/// Connection-create request. `config` is a flat key/value list;
/// top-level scalars use the matching `ConfigValue` variant, nested
/// values arrive as `ConfigValue::Toml`.
#[repr(C)]
#[derive(Debug)]
pub struct ConnectionRequest {
    pub backend_kind: Str,
    pub config: List<ConnectionConfigEntry>,
    pub credentials: SecretBundle,
    pub persist: bool,
    pub display_name: Optional<Str>,
}

unsafe impl Send for ConnectionRequest {}

/// `(key, ConfigValue)` entry inside a [`ConnectionRequest::config`]
/// list. Iteration order is not preserved.
#[repr(C)]
#[derive(Debug)]
pub struct ConnectionConfigEntry {
    pub key: Str,
    pub value: ConfigValue,
}

unsafe impl Send for ConnectionConfigEntry {}

/// Drop a [`StorageBackendKindDescriptor`]'s nested allocations in
/// place. Safe with NULL. The pointee is caller-owned (the
/// `descriptor` sync slot's out-parameter).
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// descriptor produced by an ovstorage call. Double-freeing is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_storage_backend_kind_descriptor_free(
    value: *mut StorageBackendKindDescriptor,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

/// Drop a [`ConnectionRequest`]'s nested allocations in place. Safe
/// with NULL. The pointee is caller-owned input storage.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`ConnectionRequest`] produced by an ovstorage call.
/// Double-freeing is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_connection_request_free(value: *mut ConnectionRequest) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

// ---------------------------------------------------------------------
// Auth state machine + Connection + AuthEvent
//
// State-machine errors embed inline `(code, message)` rather than the
// full `Error` type; standalone `Error` stays purely return-shaped.
// ---------------------------------------------------------------------

/// Tag for [`AuthReason`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthReasonTag {
    NeverAuthenticated = 0,
    RefreshTokenExpired = 1,
    RefreshTokenRevoked = 2,
    CredentialsRotated = 3,
    ManuallyRequested = 4,
    BackendUnreachable = 5,
    Unknown = 6,
}

abi_discriminant!(AuthReasonTag: u32 {
    NeverAuthenticated,
    RefreshTokenExpired,
    RefreshTokenRevoked,
    CredentialsRotated,
    ManuallyRequested,
    BackendUnreachable,
    Unknown,
});

/// Why a connection is awaiting authentication. `Unknown` carries a
/// free-form details string.
#[repr(C)]
#[derive(Debug)]
pub struct AuthReason {
    /// An [`AuthReasonTag`] discriminant.
    pub tag: u32,
    pub unknown_details: core::mem::MaybeUninit<Str>,
}

unsafe impl Send for AuthReason {}

impl AuthReason {
    pub fn never_authenticated() -> Self {
        Self {
            tag: AuthReasonTag::NeverAuthenticated.to_raw(),
            unknown_details: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn refresh_token_expired() -> Self {
        Self {
            tag: AuthReasonTag::RefreshTokenExpired.to_raw(),
            unknown_details: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn refresh_token_revoked() -> Self {
        Self {
            tag: AuthReasonTag::RefreshTokenRevoked.to_raw(),
            unknown_details: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn credentials_rotated() -> Self {
        Self {
            tag: AuthReasonTag::CredentialsRotated.to_raw(),
            unknown_details: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn manually_requested() -> Self {
        Self {
            tag: AuthReasonTag::ManuallyRequested.to_raw(),
            unknown_details: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn backend_unreachable() -> Self {
        Self {
            tag: AuthReasonTag::BackendUnreachable.to_raw(),
            unknown_details: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn unknown(details: Str) -> Self {
        Self {
            tag: AuthReasonTag::Unknown.to_raw(),
            unknown_details: core::mem::MaybeUninit::new(details),
        }
    }
}

impl Drop for AuthReason {
    fn drop(&mut self) {
        if let Some(AuthReasonTag::Unknown) = AuthReasonTag::from_raw(self.tag) {
            unsafe {
                self.unknown_details.assume_init_drop();
            }
        }
    }
}

/// Inline `(code, message)` pair for state-shaped fields where the
/// owning `Error` cannot be used (it is return-shaped).
#[repr(C)]
#[derive(Debug)]
pub struct AuthAttemptError {
    /// An [`ErrorCode`] discriminant.
    pub code: u32,
    pub message: Str,
}

unsafe impl Send for AuthAttemptError {}

/// One auth-attempt record.
#[repr(C)]
#[derive(Debug)]
pub struct AuthAttempt {
    pub at_unix_ms: i64,
    pub error: Optional<AuthAttemptError>,
}

unsafe impl Send for AuthAttempt {}

/// Tag for [`ConnectionAuthState`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConnectionAuthStateTag {
    Authenticated = 0,
    AwaitingAuth = 1,
    AuthFailed = 2,
    Anonymous = 3,
}

abi_discriminant!(ConnectionAuthStateTag: u32 {
    Authenticated,
    AwaitingAuth,
    AuthFailed,
    Anonymous,
});

/// `ConnectionAuthState::Authenticated` payload.
#[repr(C)]
#[derive(Debug)]
pub struct ConnectionAuthStateAuthenticated {
    pub last_authenticated_at_unix_ms: i64,
    pub expires_at_unix_ms: Optional<i64>,
}

unsafe impl Send for ConnectionAuthStateAuthenticated {}

/// `ConnectionAuthState::AwaitingAuth` payload.
#[repr(C)]
#[derive(Debug)]
pub struct ConnectionAuthStateAwaitingAuth {
    pub reason: AuthReason,
    pub last_attempt: Optional<AuthAttempt>,
}

unsafe impl Send for ConnectionAuthStateAwaitingAuth {}

/// `ConnectionAuthState::AuthFailed` payload (inline error).
#[repr(C)]
#[derive(Debug)]
pub struct ConnectionAuthStateAuthFailed {
    /// An [`ErrorCode`] discriminant.
    pub error_code: u32,
    pub error_message: Str,
    pub attempts: u32,
}

unsafe impl Send for ConnectionAuthStateAuthFailed {}

/// Persisted auth state of a connection.
#[repr(C)]
#[derive(Debug)]
pub struct ConnectionAuthState {
    /// A [`ConnectionAuthStateTag`] discriminant.
    pub tag: u32,
    pub authenticated: core::mem::MaybeUninit<ConnectionAuthStateAuthenticated>,
    pub awaiting_auth: core::mem::MaybeUninit<ConnectionAuthStateAwaitingAuth>,
    pub auth_failed: core::mem::MaybeUninit<ConnectionAuthStateAuthFailed>,
}

unsafe impl Send for ConnectionAuthState {}

impl ConnectionAuthState {
    pub fn from_authenticated(value: ConnectionAuthStateAuthenticated) -> Self {
        Self {
            tag: ConnectionAuthStateTag::Authenticated.to_raw(),
            authenticated: core::mem::MaybeUninit::new(value),
            awaiting_auth: core::mem::MaybeUninit::uninit(),
            auth_failed: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn from_awaiting_auth(value: ConnectionAuthStateAwaitingAuth) -> Self {
        Self {
            tag: ConnectionAuthStateTag::AwaitingAuth.to_raw(),
            authenticated: core::mem::MaybeUninit::uninit(),
            awaiting_auth: core::mem::MaybeUninit::new(value),
            auth_failed: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn from_auth_failed(value: ConnectionAuthStateAuthFailed) -> Self {
        Self {
            tag: ConnectionAuthStateTag::AuthFailed.to_raw(),
            authenticated: core::mem::MaybeUninit::uninit(),
            awaiting_auth: core::mem::MaybeUninit::uninit(),
            auth_failed: core::mem::MaybeUninit::new(value),
        }
    }
    pub fn anonymous() -> Self {
        Self {
            tag: ConnectionAuthStateTag::Anonymous.to_raw(),
            authenticated: core::mem::MaybeUninit::uninit(),
            awaiting_auth: core::mem::MaybeUninit::uninit(),
            auth_failed: core::mem::MaybeUninit::uninit(),
        }
    }
}

impl Drop for ConnectionAuthState {
    fn drop(&mut self) {
        unsafe {
            match ConnectionAuthStateTag::from_raw(self.tag) {
                Some(ConnectionAuthStateTag::Authenticated) => {
                    self.authenticated.assume_init_drop()
                }
                Some(ConnectionAuthStateTag::AwaitingAuth) => self.awaiting_auth.assume_init_drop(),
                Some(ConnectionAuthStateTag::AuthFailed) => self.auth_failed.assume_init_drop(),
                Some(ConnectionAuthStateTag::Anonymous) => {}
                // An unknown tag selects no initialized slot: release nothing.
                None => {}
            }
        }
    }
}

/// Connection — a configured backend instance plus its auth state.
///
/// Tail-appended fields grow this struct and its by-value embeddings in
/// `Optional<Connection>`, `List<Connection>`, and `AuthEventSucceeded`.
/// In particular, the element stride of `List<Connection>` changes. There is
/// no `struct_size` prefix or `_reserved` tail; an exact `abi_version` match
/// is the only guard against reading a producer with a different layout.
#[repr(C)]
#[derive(Debug)]
pub struct Connection {
    pub id: ConnectionId,
    pub backend_kind: Str,
    pub display_name: Str,
    pub source: ConnectionSource,
    pub capabilities: Capabilities,
    pub current_addresses: List<Str>,
    pub auth_state: ConnectionAuthState,
    pub last_probed_unix_ms: Optional<i64>,
    pub user_metadata: KeyValueList,
    /// The instance name of the Layer that owns this connection — the
    /// `ConnectionKey.target` a connection op routes by, and the same fact
    /// [`RootInfo::owning_target`](crate::ffi::v2::RootInfo) already reports for
    /// a root. A plugin sets one of its own `owned_targets()` entries; a
    /// composite sets the INTERNAL child's name, never its outer host name.
    /// Absent means the plugin declines to attribute the row, and the host fills
    /// it from the sole `owned_targets` entry where there is one.
    pub owning_target: Optional<Str>,
    /// Stored value of `AttributePatch.access_mode`, never a proxy default.
    /// `present == false` means the plugin reports no stored value; it does
    /// not say whether the plugin accepts this patch field.
    pub access_mode: Optional<Str>,
    /// Stored value of `AttributePatch.visible`, never a proxy default.
    /// `present == false` means the plugin reports no stored value; it does
    /// not say whether the plugin accepts this patch field.
    /// A present value is 0 for false or 1 for true; other bytes are rejected.
    pub visible: Optional<u8>,
    /// The normalized credential realm the connection signs in to
    /// (`discovery:<root>/`, `nucleus:<server>/`, `oidc:<issuer>/`).
    /// `present == false` means the connection names no realm. Hosts answer
    /// a token request by realm from this field.
    pub realm: Optional<Str>,
}

/// Pin the `#[repr(C)] Connection` tail: `owning_target` follows
/// `user_metadata`, then `access_mode`, `visible`, and `realm` follow in order.
/// Appending fields grows the struct and its by-value embeddings; no
/// `struct_size` covers them. Only an exact `abi_version` match protects a
/// mixed build. Shifting these offsets fails compilation and requires a
/// deliberate `OVSTORAGE_PLUGIN_ABI_V2_VERSION` decision.
/// cbindgen:ignore
const _: () = {
    assert!(core::mem::size_of::<Optional<Str>>() == 24);
    assert!(core::mem::size_of::<Optional<u8>>() == 2);
    assert!(core::mem::offset_of!(Optional<u8>, value) == 1);
    assert!(
        core::mem::offset_of!(Connection, owning_target)
            == core::mem::offset_of!(Connection, user_metadata)
                + core::mem::size_of::<KeyValueList>()
    );
    assert!(
        core::mem::offset_of!(Connection, access_mode)
            == core::mem::offset_of!(Connection, owning_target)
                + core::mem::size_of::<Optional<Str>>()
    );
    assert!(
        core::mem::offset_of!(Connection, visible)
            == core::mem::offset_of!(Connection, access_mode)
                + core::mem::size_of::<Optional<Str>>()
    );
    assert!(
        core::mem::offset_of!(Connection, realm)
            == (core::mem::offset_of!(Connection, visible) + core::mem::size_of::<Optional<u8>>())
                .next_multiple_of(core::mem::align_of::<Optional<Str>>())
    );
};

unsafe impl Send for Connection {}

/// Drop a [`Connection`]'s nested allocations in place. Safe with
/// NULL. The pointee is caller-owned (input parameter or embedded in
/// `AuthEvent::Succeeded`).
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`Connection`] produced by an ovstorage call. Double-freeing is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_connection_free(value: *mut Connection) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

/// Tag for [`AuthEvent`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthEventTag {
    OpenBrowser = 0,
    DeviceCode = 1,
    Progress = 2,
    Succeeded = 3,
    Failed = 4,
    Cancelled = 5,
}

abi_discriminant!(AuthEventTag: u32 {
    OpenBrowser,
    DeviceCode,
    Progress,
    Succeeded,
    Failed,
    Cancelled,
});

/// `AuthEvent::OpenBrowser` payload.
#[repr(C)]
#[derive(Debug)]
pub struct AuthEventOpenBrowser {
    pub url: Str,
    pub expires_at_unix_ms: i64,
}

unsafe impl Send for AuthEventOpenBrowser {}

/// `AuthEvent::DeviceCode` payload.
#[repr(C)]
#[derive(Debug)]
pub struct AuthEventDeviceCode {
    pub user_code: Str,
    pub verification_url: Str,
    pub expires_at_unix_ms: i64,
    pub interval_ms: u64,
}

unsafe impl Send for AuthEventDeviceCode {}

/// `AuthEvent::Progress` payload.
#[repr(C)]
#[derive(Debug)]
pub struct AuthEventProgress {
    pub message: Str,
}

unsafe impl Send for AuthEventProgress {}

/// `AuthEvent::Failed` payload (inline error).
#[repr(C)]
#[derive(Debug)]
pub struct AuthEventFailed {
    /// An [`ErrorCode`] discriminant.
    pub error_code: u32,
    pub error_message: Str,
}

unsafe impl Send for AuthEventFailed {}

/// `AuthEvent::Succeeded` payload — connection plus optional credentials
/// the host should install via `update_credentials`.
#[repr(C)]
#[derive(Debug)]
pub struct AuthEventSucceeded {
    pub connection: Connection,
    pub credentials: Optional<SecretBundle>,
}

unsafe impl Send for AuthEventSucceeded {}

/// One auth-flow event yielded by an [`AuthEventStream`].
#[repr(C)]
#[derive(Debug)]
pub struct AuthEvent {
    /// An [`AuthEventTag`] discriminant.
    pub tag: u32,
    pub open_browser: core::mem::MaybeUninit<AuthEventOpenBrowser>,
    pub device_code: core::mem::MaybeUninit<AuthEventDeviceCode>,
    pub progress: core::mem::MaybeUninit<AuthEventProgress>,
    pub succeeded: core::mem::MaybeUninit<AuthEventSucceeded>,
    pub failed: core::mem::MaybeUninit<AuthEventFailed>,
}

unsafe impl Send for AuthEvent {}

impl AuthEvent {
    pub fn from_open_browser(value: AuthEventOpenBrowser) -> Self {
        Self {
            tag: AuthEventTag::OpenBrowser.to_raw(),
            open_browser: core::mem::MaybeUninit::new(value),
            device_code: core::mem::MaybeUninit::uninit(),
            progress: core::mem::MaybeUninit::uninit(),
            succeeded: core::mem::MaybeUninit::uninit(),
            failed: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn from_device_code(value: AuthEventDeviceCode) -> Self {
        Self {
            tag: AuthEventTag::DeviceCode.to_raw(),
            open_browser: core::mem::MaybeUninit::uninit(),
            device_code: core::mem::MaybeUninit::new(value),
            progress: core::mem::MaybeUninit::uninit(),
            succeeded: core::mem::MaybeUninit::uninit(),
            failed: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn from_progress(value: AuthEventProgress) -> Self {
        Self {
            tag: AuthEventTag::Progress.to_raw(),
            open_browser: core::mem::MaybeUninit::uninit(),
            device_code: core::mem::MaybeUninit::uninit(),
            progress: core::mem::MaybeUninit::new(value),
            succeeded: core::mem::MaybeUninit::uninit(),
            failed: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn from_succeeded(value: AuthEventSucceeded) -> Self {
        Self {
            tag: AuthEventTag::Succeeded.to_raw(),
            open_browser: core::mem::MaybeUninit::uninit(),
            device_code: core::mem::MaybeUninit::uninit(),
            progress: core::mem::MaybeUninit::uninit(),
            succeeded: core::mem::MaybeUninit::new(value),
            failed: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn from_failed(value: AuthEventFailed) -> Self {
        Self {
            tag: AuthEventTag::Failed.to_raw(),
            open_browser: core::mem::MaybeUninit::uninit(),
            device_code: core::mem::MaybeUninit::uninit(),
            progress: core::mem::MaybeUninit::uninit(),
            succeeded: core::mem::MaybeUninit::uninit(),
            failed: core::mem::MaybeUninit::new(value),
        }
    }
    pub fn cancelled() -> Self {
        Self {
            tag: AuthEventTag::Cancelled.to_raw(),
            open_browser: core::mem::MaybeUninit::uninit(),
            device_code: core::mem::MaybeUninit::uninit(),
            progress: core::mem::MaybeUninit::uninit(),
            succeeded: core::mem::MaybeUninit::uninit(),
            failed: core::mem::MaybeUninit::uninit(),
        }
    }
}

impl Drop for AuthEvent {
    fn drop(&mut self) {
        unsafe {
            match AuthEventTag::from_raw(self.tag) {
                Some(AuthEventTag::OpenBrowser) => self.open_browser.assume_init_drop(),
                Some(AuthEventTag::DeviceCode) => self.device_code.assume_init_drop(),
                Some(AuthEventTag::Progress) => self.progress.assume_init_drop(),
                Some(AuthEventTag::Succeeded) => self.succeeded.assume_init_drop(),
                Some(AuthEventTag::Failed) => self.failed.assume_init_drop(),
                Some(AuthEventTag::Cancelled) => {}
                // An unknown tag selects no initialized slot: release nothing.
                None => {}
            }
        }
    }
}

/// Drop an [`AuthEvent`]'s active payload in place. Safe with NULL.
/// `AuthEvent` is delivered through caller-owned `out_item` storage
/// from `AuthEventStream::next_fn`.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`AuthEvent`] produced by an ovstorage call. Double-freeing is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_auth_event_free(value: *mut AuthEvent) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

// ---------------------------------------------------------------------
