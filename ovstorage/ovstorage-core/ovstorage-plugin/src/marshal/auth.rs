// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub fn auth_reason_to_ffi(value: AuthReason) -> ffi::AuthReason {
    match value {
        AuthReason::NeverAuthenticated => ffi::AuthReason::never_authenticated(),
        AuthReason::RefreshTokenExpired => ffi::AuthReason::refresh_token_expired(),
        AuthReason::RefreshTokenRevoked => ffi::AuthReason::refresh_token_revoked(),
        AuthReason::CredentialsRotated => ffi::AuthReason::credentials_rotated(),
        AuthReason::ManuallyRequested => ffi::AuthReason::manually_requested(),
        AuthReason::BackendUnreachable => ffi::AuthReason::backend_unreachable(),
        AuthReason::Unknown { details } => ffi::AuthReason::unknown(primitive::str_to_ffi(details)),
    }
}

/// # Safety
///
/// `value` must be a valid [`ffi::AuthReason`] produced by
/// [`auth_reason_to_ffi`].
pub unsafe fn auth_reason_from_ffi(value: ffi::AuthReason) -> Result<AuthReason, Error> {
    unsafe {
        match discriminant::<ffi::AuthReasonTag>(value.tag)? {
            ffi::AuthReasonTag::NeverAuthenticated => {
                std::mem::forget(value);
                Ok(AuthReason::NeverAuthenticated)
            }
            ffi::AuthReasonTag::RefreshTokenExpired => {
                std::mem::forget(value);
                Ok(AuthReason::RefreshTokenExpired)
            }
            ffi::AuthReasonTag::RefreshTokenRevoked => {
                std::mem::forget(value);
                Ok(AuthReason::RefreshTokenRevoked)
            }
            ffi::AuthReasonTag::CredentialsRotated => {
                std::mem::forget(value);
                Ok(AuthReason::CredentialsRotated)
            }
            ffi::AuthReasonTag::ManuallyRequested => {
                std::mem::forget(value);
                Ok(AuthReason::ManuallyRequested)
            }
            ffi::AuthReasonTag::BackendUnreachable => {
                std::mem::forget(value);
                Ok(AuthReason::BackendUnreachable)
            }
            ffi::AuthReasonTag::Unknown => {
                let details = std::ptr::read(value.unknown_details.as_ptr());
                std::mem::forget(value);
                Ok(AuthReason::Unknown {
                    details: primitive::str_from_ffi(details)?,
                })
            }
        }
    }
}

pub fn auth_attempt_to_ffi(value: AuthAttempt) -> ffi::AuthAttempt {
    ffi::AuthAttempt {
        at_unix_ms: primitive::system_time_to_unix_ms(value.at),
        error: primitive::optional_to_ffi(value.error, |error| ffi::AuthAttemptError {
            code: error::code_to_ffi(error.code()),
            message: primitive::str_to_ffi(error.message().to_owned()),
        }),
    }
}

/// # Safety
///
/// `value` must be a valid [`ffi::AuthAttempt`] produced by
/// [`auth_attempt_to_ffi`].
pub unsafe fn auth_attempt_from_ffi(value: ffi::AuthAttempt) -> Result<AuthAttempt, Error> {
    unsafe {
        let at = primitive::system_time_from_unix_ms(value.at_unix_ms);
        let error = primitive::optional_from_ffi(value.error, |attempt_error| {
            let message = primitive::str_from_ffi(attempt_error.message)?;
            Ok::<_, Error>(Error::new(
                error::code_from_ffi(attempt_error.code),
                message,
            ))
        })?;
        Ok(AuthAttempt { at, error })
    }
}

pub fn connection_auth_state_to_ffi(value: ConnectionAuthState) -> ffi::ConnectionAuthState {
    match value {
        ConnectionAuthState::Authenticated {
            last_authenticated_at,
            expires_at,
        } => ffi::ConnectionAuthState::from_authenticated(ffi::ConnectionAuthStateAuthenticated {
            last_authenticated_at_unix_ms: primitive::system_time_to_unix_ms(last_authenticated_at),
            expires_at_unix_ms: primitive::optional_to_ffi(
                expires_at,
                primitive::system_time_to_unix_ms,
            ),
        }),
        ConnectionAuthState::AwaitingAuth {
            reason,
            last_attempt,
        } => ffi::ConnectionAuthState::from_awaiting_auth(ffi::ConnectionAuthStateAwaitingAuth {
            reason: auth_reason_to_ffi(reason),
            last_attempt: primitive::optional_to_ffi(last_attempt, auth_attempt_to_ffi),
        }),
        ConnectionAuthState::AuthFailed { error, attempts } => {
            ffi::ConnectionAuthState::from_auth_failed(ffi::ConnectionAuthStateAuthFailed {
                error_code: error::code_to_ffi(error.code()),
                error_message: primitive::str_to_ffi(error.message().to_owned()),
                attempts,
            })
        }
        ConnectionAuthState::Anonymous => ffi::ConnectionAuthState::anonymous(),
    }
}

/// # Safety
///
/// `value` must be a valid [`ffi::ConnectionAuthState`].
pub unsafe fn connection_auth_state_from_ffi(
    value: ffi::ConnectionAuthState,
) -> Result<ConnectionAuthState, Error> {
    unsafe {
        let state = match discriminant::<ffi::ConnectionAuthStateTag>(value.tag)? {
            ffi::ConnectionAuthStateTag::Authenticated => {
                let payload = std::ptr::read(value.authenticated.as_ptr());
                std::mem::forget(value);
                let expires_at = primitive::optional_from_ffi::<i64, SystemTime, Error>(
                    payload.expires_at_unix_ms,
                    |ms| Ok(primitive::system_time_from_unix_ms(ms)),
                )?;
                ConnectionAuthState::Authenticated {
                    last_authenticated_at: primitive::system_time_from_unix_ms(
                        payload.last_authenticated_at_unix_ms,
                    ),
                    expires_at,
                }
            }
            ffi::ConnectionAuthStateTag::AwaitingAuth => {
                let payload = std::ptr::read(value.awaiting_auth.as_ptr());
                std::mem::forget(value);
                let reason = auth_reason_from_ffi(payload.reason)?;
                let last_attempt = primitive::optional_from_ffi(payload.last_attempt, |a| {
                    auth_attempt_from_ffi(a)
                })?;
                ConnectionAuthState::AwaitingAuth {
                    reason,
                    last_attempt,
                }
            }
            ffi::ConnectionAuthStateTag::AuthFailed => {
                let payload = std::ptr::read(value.auth_failed.as_ptr());
                std::mem::forget(value);
                let message = primitive::str_from_ffi(payload.error_message)?;
                ConnectionAuthState::AuthFailed {
                    error: Error::new(error::code_from_ffi(payload.error_code), message),
                    attempts: payload.attempts,
                }
            }
            ffi::ConnectionAuthStateTag::Anonymous => {
                std::mem::forget(value);
                ConnectionAuthState::Anonymous
            }
        };
        Ok(state)
    }
}

pub fn connection_to_ffi(value: Connection) -> ffi::Connection {
    ffi::Connection {
        id: connection::connection_id_to_ffi(value.id),
        backend_kind: primitive::str_to_ffi(value.backend_kind),
        display_name: primitive::str_to_ffi(value.display_name),
        source: connection::connection_source_to_ffi(value.source),
        capabilities: capabilities::capabilities_to_ffi(value.capabilities),
        current_addresses: primitive::list_to_ffi(
            value.current_addresses,
            address::object_address_to_ffi,
        ),
        auth_state: connection_auth_state_to_ffi(value.auth_state),
        last_probed_unix_ms: primitive::optional_to_ffi(
            value.last_probed,
            primitive::system_time_to_unix_ms,
        ),
        user_metadata: primitive::key_value_list_to_ffi(value.user_metadata),
        owning_target: primitive::optional_to_ffi(value.owning_target, primitive::str_to_ffi),
        access_mode: primitive::optional_to_ffi(value.access_mode, primitive::str_to_ffi),
        visible: primitive::optional_to_ffi(value.visible, u8::from),
        realm: primitive::optional_to_ffi(value.realm, primitive::str_to_ffi),
    }
}

/// # Safety
///
/// `value` must be a valid [`ffi::Connection`].
pub unsafe fn connection_from_ffi(value: ffi::Connection) -> Result<Connection, Error> {
    unsafe {
        let id_ffi = value.id;
        let backend_kind_ffi = value.backend_kind;
        let display_name_ffi = value.display_name;
        let source_ffi = value.source;
        let capabilities_ffi = value.capabilities;
        let current_addresses_ffi = value.current_addresses;
        let auth_state_ffi = value.auth_state;
        let last_probed_ffi = value.last_probed_unix_ms;
        let user_metadata_ffi = value.user_metadata;
        // Every field is moved out by name: this function partial-moves `value`,
        // so a field left unread here would be dropped at end of scope — freed
        // correctly, but silently lost, with nothing on the FFI side failing to
        // compile. `connection_round_trip_preserves_full_payload` is the guard.
        let owning_target_ffi = value.owning_target;
        let access_mode_ffi = value.access_mode;
        let visible_ffi = value.visible;
        let realm_ffi = value.realm;

        let id = connection::connection_id_from_ffi(id_ffi);
        let backend_kind = primitive::str_from_ffi(backend_kind_ffi);
        let display_name = primitive::str_from_ffi(display_name_ffi);
        let source = connection::connection_source_from_ffi(source_ffi);
        let capabilities = capabilities::capabilities_from_ffi(capabilities_ffi);
        let current_addresses = primitive::list_from_ffi(current_addresses_ffi, |a| {
            address::object_address_from_ffi(a)
        });
        let auth_state = connection_auth_state_from_ffi(auth_state_ffi);
        let last_probed =
            primitive::optional_from_ffi::<i64, SystemTime, Error>(last_probed_ffi, |ms| {
                Ok(primitive::system_time_from_unix_ms(ms))
            });
        let user_metadata = primitive::key_value_list_from_ffi(user_metadata_ffi);
        // **`present` can outrun the payload, and this is the one place the two
        // shapes underneath it can be told apart.** `present == true` with
        // `ptr == NULL, len == 0` is what `calloc` already gives a C plugin, so
        // it arrives by omission and carries no attribution: it decodes to
        // `None`, which keeps the host's sole-target fill and every
        // owner-deriving fallback reachable. `present == true` with a non-NULL
        // pointer and a zero length is a target the producer encoded as `""` on
        // purpose, and it decodes to `Some("")`: an empty layer instance name is
        // legal at the graph level, so discarding it would drop an attribution
        // the producer really made.
        //
        // `optional_str_unset_as_none` is the single definition of that rule;
        // `RootInfo::owning_target` decodes through the same helper, so the two
        // decoders of this one field cannot disagree about what absence means.
        let owning_target = primitive::optional_str_unset_as_none(owning_target_ffi);
        let access_mode = primitive::optional_str_unset_as_none(access_mode_ffi);
        let realm = primitive::optional_str_unset_as_none(realm_ffi);
        let visible = primitive::optional_from_ffi(visible_ffi, |raw| match raw {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::new(
                ErrorCode::InvalidArgument,
                "FFI Connection.visible must be 0 or 1",
            )),
        });

        Ok(Connection {
            id: id?,
            backend_kind: backend_kind?,
            display_name: display_name?,
            source: source?,
            capabilities: capabilities?,
            current_addresses: current_addresses?,
            auth_state: auth_state?,
            last_probed: last_probed?,
            user_metadata: user_metadata?,
            owning_target: owning_target?,
            access_mode: access_mode?,
            visible: visible?,
            realm: realm?,
        })
    }
}

pub fn auth_event_to_ffi(value: AuthEvent) -> ffi::AuthEvent {
    match value {
        AuthEvent::OpenBrowser { url, expires_at } => {
            ffi::AuthEvent::from_open_browser(ffi::AuthEventOpenBrowser {
                url: primitive::str_to_ffi(url),
                expires_at_unix_ms: primitive::system_time_to_unix_ms(expires_at),
            })
        }
        AuthEvent::DeviceCode {
            user_code,
            verification_url,
            expires_at,
            interval,
        } => ffi::AuthEvent::from_device_code(ffi::AuthEventDeviceCode {
            user_code: primitive::str_to_ffi(user_code),
            verification_url: primitive::str_to_ffi(verification_url),
            expires_at_unix_ms: primitive::system_time_to_unix_ms(expires_at),
            interval_ms: clamp_duration_to_ms(interval),
        }),
        AuthEvent::Progress { message } => ffi::AuthEvent::from_progress(ffi::AuthEventProgress {
            message: primitive::str_to_ffi(message),
        }),
        AuthEvent::Succeeded {
            connection,
            credentials,
        } => ffi::AuthEvent::from_succeeded(ffi::AuthEventSucceeded {
            connection: connection_to_ffi(*connection),
            credentials: primitive::optional_to_ffi(credentials, descriptor::secret_bundle_to_ffi),
        }),
        AuthEvent::Failed { error } => ffi::AuthEvent::from_failed(ffi::AuthEventFailed {
            error_code: error::code_to_ffi(error.code()),
            error_message: primitive::str_to_ffi(error.message().to_owned()),
        }),
        AuthEvent::Cancelled => ffi::AuthEvent::cancelled(),
    }
}

/// # Safety
///
/// `value` must be a valid [`ffi::AuthEvent`].
pub unsafe fn auth_event_from_ffi(value: ffi::AuthEvent) -> Result<AuthEvent, Error> {
    unsafe {
        let event = match discriminant::<ffi::AuthEventTag>(value.tag)? {
            ffi::AuthEventTag::OpenBrowser => {
                let payload = std::ptr::read(value.open_browser.as_ptr());
                std::mem::forget(value);
                AuthEvent::OpenBrowser {
                    url: primitive::str_from_ffi(payload.url)?,
                    expires_at: primitive::system_time_from_unix_ms(payload.expires_at_unix_ms),
                }
            }
            ffi::AuthEventTag::DeviceCode => {
                let payload = std::ptr::read(value.device_code.as_ptr());
                std::mem::forget(value);
                let user_code = primitive::str_from_ffi(payload.user_code);
                let verification_url = primitive::str_from_ffi(payload.verification_url);
                AuthEvent::DeviceCode {
                    user_code: user_code?,
                    verification_url: verification_url?,
                    expires_at: primitive::system_time_from_unix_ms(payload.expires_at_unix_ms),
                    interval: Duration::from_millis(payload.interval_ms),
                }
            }
            ffi::AuthEventTag::Progress => {
                let payload = std::ptr::read(value.progress.as_ptr());
                std::mem::forget(value);
                AuthEvent::Progress {
                    message: primitive::str_from_ffi(payload.message)?,
                }
            }
            ffi::AuthEventTag::Succeeded => {
                let payload = std::ptr::read(value.succeeded.as_ptr());
                std::mem::forget(value);
                let connection = connection_from_ffi(payload.connection)?;
                let credentials =
                    primitive::optional_from_ffi::<ffi::SecretBundle, SecretBundle, Error>(
                        payload.credentials,
                        |b| descriptor::secret_bundle_from_ffi(b),
                    )?;
                AuthEvent::Succeeded {
                    connection: Box::new(connection),
                    credentials,
                }
            }
            ffi::AuthEventTag::Failed => {
                let payload = std::ptr::read(value.failed.as_ptr());
                std::mem::forget(value);
                let message = primitive::str_from_ffi(payload.error_message)?;
                AuthEvent::Failed {
                    error: Error::new(error::code_from_ffi(payload.error_code), message),
                }
            }
            ffi::AuthEventTag::Cancelled => {
                std::mem::forget(value);
                AuthEvent::Cancelled
            }
        };
        Ok(event)
    }
}

fn clamp_duration_to_ms(duration: Duration) -> u64 {
    let ms = duration.as_millis();
    if ms > u64::MAX as u128 {
        u64::MAX
    } else {
        ms as u64
    }
}

/// Host-side adapter that turns a plugin-emitted
/// [`ffi::AuthEventStream`] into a Rust iterator over
/// `Result<crate::AuthEvent>`.
///
/// Holds the FFI stream by value; on drop, the FFI stream's
/// `drop_fn` runs (via `ffi::AuthEventStream: Drop`), so plugin
/// state is released even if the host stops mid-iteration.
/// Once `next` has yielded `Ended` or `Failed`, subsequent calls
/// return `None`.
pub struct AuthEventStream {
    inner: ffi::AuthEventStream,
    finished: bool,
}

impl AuthEventStream {
    /// Wrap an `ffi::AuthEventStream` exported by a plugin.
    ///
    /// # Safety
    ///
    /// `inner` must satisfy the `ffi::AuthEventStream` contract:
    /// `state` valid for the lifetime of `next_fn` / `drop_fn`,
    /// `next_fn` populates `out_item` exactly when it returns
    /// `Yielded` and `out_error` exactly when it returns
    /// `Failed`.
    pub unsafe fn from_ffi(inner: ffi::AuthEventStream) -> Self {
        Self {
            inner,
            finished: false,
        }
    }
}

impl Iterator for AuthEventStream {
    type Item = Result<AuthEvent, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let mut item = std::mem::MaybeUninit::<ffi::AuthEvent>::uninit();
        let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();
        // SAFETY: caller of `from_ffi` asserted the stream
        // contract; calling `next_fn` with valid out-pointers
        // is part of that contract.
        let step = unsafe {
            (self.inner.next_fn)(self.inner.state, item.as_mut_ptr(), error.as_mut_ptr())
        };
        match ffi::StreamStep::from_raw(step) {
            Some(ffi::StreamStep::Yielded) => {
                // SAFETY: `Yielded` means `out_item` was written.
                let item = unsafe { item.assume_init() };
                Some(unsafe { auth_event_from_ffi(item) })
            }
            Some(ffi::StreamStep::Ended) => {
                self.finished = true;
                None
            }
            // The auth-event stream is terminal-on-error; `TransientError`
            // is treated identically to `Failed` here.
            Some(ffi::StreamStep::Failed | ffi::StreamStep::TransientError) => {
                self.finished = true;
                // SAFETY: both error variants mean `out_error` was written.
                let error = unsafe { error.assume_init() };
                Some(Err(unsafe { error::from_ffi(error) }))
            }
            // A step no variant carries: neither out-pointer is known to be
            // written, so nothing is read or freed, and the stream ends.
            None => {
                self.finished = true;
                Some(Err(unknown_discriminant::<ffi::StreamStep>(step)))
            }
        }
    }
}

/// Map `InteractiveAuthCapability` to its closed-discriminant FFI
/// shadow. Discriminants are pinned (`None=0, Headless=1, Browser=2`)
/// and form the wire ABI for the capability parameter on
/// `Factory::authenticate`.
pub fn interactive_auth_capability_to_ffi(
    value: crate::InteractiveAuthCapability,
) -> ffi::InteractiveAuthCapabilityV1 {
    match value {
        crate::InteractiveAuthCapability::None => ffi::InteractiveAuthCapabilityV1::None,
        crate::InteractiveAuthCapability::Headless => ffi::InteractiveAuthCapabilityV1::Headless,
        crate::InteractiveAuthCapability::Browser => ffi::InteractiveAuthCapabilityV1::Browser,
    }
}

/// Inverse of [`interactive_auth_capability_to_ffi`]. Closed
/// discriminants make this infallible.
pub fn interactive_auth_capability_from_ffi(
    value: ffi::InteractiveAuthCapabilityV1,
) -> crate::InteractiveAuthCapability {
    match value {
        ffi::InteractiveAuthCapabilityV1::None => crate::InteractiveAuthCapability::None,
        ffi::InteractiveAuthCapabilityV1::Headless => crate::InteractiveAuthCapability::Headless,
        ffi::InteractiveAuthCapabilityV1::Browser => crate::InteractiveAuthCapability::Browser,
    }
}

/// Encode an [`AccessToken`] result. The plaintext is copied into the ABI
/// buffer and the source wrapper zeroes its own bytes on drop.
pub fn access_token_to_ffi(value: AccessToken) -> ffi::AccessToken {
    let bytes = value.access_token.as_bytes();
    let ptr = crate::ffi::abi_alloc::abi_slice_into_raw(bytes);
    ffi::AccessToken {
        struct_size: std::mem::size_of::<ffi::AccessToken>(),
        access_token: ffi::Str {
            ptr: ptr as *mut std::os::raw::c_char,
            len: bytes.len(),
        },
        expires_at_unix_nanos: crate::token_events::unix_nanos(value.expires_at),
        generation: value.generation,
        _reserved: [std::ptr::null_mut(); 4],
    }
}

/// Decode an [`ffi::AccessToken`] result, zeroing the ABI copy of the token
/// before its buffer is released.
///
/// # Safety
///
/// `value` must be a valid [`ffi::AccessToken`] whose buffers came from the
/// ABI allocator.
pub unsafe fn access_token_from_ffi(value: ffi::AccessToken) -> AccessToken {
    let token = if value.access_token.ptr.is_null() {
        Vec::new()
    } else {
        // SAFETY: the producer wrote `len` initialized bytes at `ptr`.
        unsafe {
            let slice = std::slice::from_raw_parts_mut(
                value.access_token.ptr.cast::<u8>(),
                value.access_token.len,
            );
            let copied = slice.to_vec();
            slice.fill(0);
            copied
        }
    };
    let expires_at = (value.expires_at_unix_nanos != 0).then(|| {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(value.expires_at_unix_nanos)
    });
    let generation = value.generation;
    // `value` drops here and releases the zeroed buffer.
    AccessToken {
        access_token: SecretBytes(token),
        expires_at,
        generation,
    }
}
