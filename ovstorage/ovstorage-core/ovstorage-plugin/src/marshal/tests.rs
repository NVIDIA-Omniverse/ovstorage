// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::InfoFields;

/// Every `ErrorCode` round-trips Rust → ffi → Rust losslessly. This
/// is the contract the host's vtable thunks rely on, so an
/// accidental enum-variant skew shows up immediately as a failed
/// equality.
#[test]
fn every_error_code_round_trips() {
    for code in ErrorCode::KNOWN {
        let ffi_code = error::code_to_ffi(*code);
        let back = error::code_from_ffi(ffi_code);
        assert_eq!(*code, back, "{code:?} did not round-trip");
    }
}

#[test]
fn error_round_trip_preserves_code_and_message() {
    let original = Error::new(
        ErrorCode::ObjectModified,
        "etag mismatch on s3://bucket/key",
    );
    let ffi_value = error::to_ffi(&original);
    // SAFETY: `to_ffi` returned a valid FFI Error with an owned
    // message buffer.
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
}

#[test]
fn error_round_trip_handles_empty_message() {
    let original = Error::new(ErrorCode::Cancelled, "");
    let ffi_value = error::to_ffi(&original);
    assert_eq!(ffi_value.message_len, 0);
    assert!(!ffi_value.message_ptr.is_null());
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
}

#[test]
fn error_round_trip_handles_non_ascii_message() {
    let original = Error::new(
        ErrorCode::Internal,
        "❌ object key contained \u{2028} U+2028 line separator",
    );
    let ffi_value = error::to_ffi(&original);
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
}

/// An error without `with_context` round-trips with a NULL context
/// pointer on the FFI side and `None` context on the Rust side.
#[test]
fn error_round_trip_without_context_uses_null_pointer() {
    let original = Error::new(ErrorCode::NotFound, "missing");
    let ffi_value = error::to_ffi(&original);
    assert!(ffi_value.context.is_null());
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
    assert!(back.context().is_none());
}

/// `ObjectModified` carries an `Identity` context whose `new_etag`
/// survives FFI round-trip when populated.
#[test]
fn error_identity_context_round_trips_full_identity() {
    let original = Error::new(ErrorCode::ObjectModified, "etag changed").with_context(
        ErrorContext::Identity {
            new_etag: Some("abc123".to_string()),
        },
    );
    let ffi_value = error::to_ffi(&original);
    assert!(!ffi_value.context.is_null());
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
}

/// `Identity` context with `new_etag` set to `None` round-trips —
/// the marshaller must not silently elide the context.
#[test]
fn error_identity_context_round_trips_empty_identity() {
    let original = Error::new(ErrorCode::ObjectModified, "no metadata returned")
        .with_context(ErrorContext::Identity { new_etag: None });
    let ffi_value = error::to_ffi(&original);
    assert!(!ffi_value.context.is_null());
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
    assert!(matches!(
        back.context(),
        Some(ErrorContext::Identity { new_etag: None })
    ));
}

/// `AuthRequired` with a connection id and a reason round-trips.
#[test]
fn error_auth_context_round_trips_required_with_reason() {
    let original = Error::new(ErrorCode::AuthRequired, "interactive auth needed").with_context(
        ErrorContext::Auth {
            connection_id: ConnectionId("conn-abc-123".to_string()),
            reason: Some("refresh token absent".to_string()),
            expired_at: None,
        },
    );
    let ffi_value = error::to_ffi(&original);
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
}

/// `AuthCancelled` with an unset `reason` and unset `expired_at`
/// round-trips — both `Optional`s preserve their `None` value.
#[test]
fn error_auth_context_round_trips_cancelled_minimal() {
    let original = Error::new(ErrorCode::AuthCancelled, "cancelled by deadline").with_context(
        ErrorContext::Auth {
            connection_id: ConnectionId("conn-xyz".to_string()),
            reason: None,
            expired_at: None,
        },
    );
    let ffi_value = error::to_ffi(&original);
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
}

/// `AuthExpired` carries an `expired_at` timestamp; verify the
/// Unix-ms FFI clock contract preserves it across the boundary.
#[test]
fn error_auth_context_round_trips_expired_with_timestamp() {
    let expired_at = SystemTime::UNIX_EPOCH + Duration::from_millis(1_650_000_000_000);
    let original =
        Error::new(ErrorCode::AuthExpired, "token expired").with_context(ErrorContext::Auth {
            connection_id: ConnectionId("conn-expired".to_string()),
            reason: Some("token past `exp`".to_string()),
            expired_at: Some(expired_at),
        });
    let ffi_value = error::to_ffi(&original);
    let back = unsafe { error::from_ffi(ffi_value) };
    assert_eq!(original, back);
    match back.context() {
        Some(ErrorContext::Auth {
            expired_at: Some(t),
            ..
        }) => {
            assert_eq!(*t, expired_at);
        }
        other => panic!("unexpected context: {other:?}"),
    }
}

/// The exported `ovstorage_plugin_error_context_free` accepts NULL
/// (no-op). The standard pattern for hosts that lift the context
/// out of an error is to call this function exactly once.
#[test]
fn error_context_free_accepts_null() {
    unsafe {
        ffi::ovstorage_plugin_error_context_free(std::ptr::null_mut());
    }
}

/// Regression: an `ffi::Error` whose `context` slot is left
/// uninitialized — e.g. produced by a plugin compiled before the
/// `context` field existed, or built from a `MaybeUninit`
/// slot whose tail bytes were never written — surfaces a
/// non-null but **misaligned** pointer to the host. A naive read or
/// free of such a pointer would abort the process with a
/// "misaligned pointer dereference" panic; both `from_ffi` and
/// `ffi::Error: Drop` instead treat misaligned pointers as absent
/// context and continue.
#[test]
fn error_round_trip_with_misaligned_context_does_not_deref_garbage() {
    // Synthesize the old-ABI failure: build an Error whose `context`
    // field carries a tagged-int sentinel (0x25 — the discriminant
    // byte the original repro found) instead of a heap pointer.
    let message = b"injected\0".to_vec();
    let mut message = message;
    let message_len = message.len() - 1; // exclude NUL
    let message_ptr = message.as_mut_ptr() as *mut std::os::raw::c_char;
    std::mem::forget(message);
    let bogus_context = 0x25usize as *mut ffi::ErrorContextV1;
    let synth = ffi::Error {
        code: ffi::ErrorCode::Transient.to_raw(),
        message_ptr,
        message_len,
        context: bogus_context,
        next_action: ffi::Optional::none(),
    };
    // `from_ffi` must not deref the misaligned pointer.
    let recovered = unsafe { error::from_ffi(synth) };
    assert_eq!(recovered.code(), ErrorCode::Transient);
    assert_eq!(recovered.message(), "injected");
    assert!(recovered.context().is_none());
}

/// Companion regression for the explicit free entry point: the
/// `ovstorage_plugin_error_context_free` C export must not
/// dereference a misaligned context pointer either. (Hosts that
/// lift the context out of an error and free it later go through
/// this path.)
#[test]
fn error_context_free_ignores_misaligned_pointer() {
    let bogus = 0x25usize as *mut ffi::ErrorContextV1;
    unsafe {
        ffi::ovstorage_plugin_error_context_free(bogus);
    }
}

/// Every `ovstorage_*_free` exported so far accepts NULL, so
/// callers that have already consumed the value don't have to
/// branch on it.
#[test]
fn free_functions_accept_null_pointer() {
    unsafe {
        ffi::ovstorage_plugin_error_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_str_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_bytes_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_backend_id_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_resolved_target_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_object_info_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_body_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_write_result_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_read_result_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_write_step_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_access_decision_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_storage_backend_kind_descriptor_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_connection_request_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_connection_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_auth_event_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_backend_change_event_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_auth_event_stream_free(std::ptr::null_mut());
        ffi::ovstorage_plugin_backend_change_stream_free(std::ptr::null_mut());
    }
}

/// `_free` exports for caller-owned types must release nested
/// allocations *without* trying to reclaim the outer slot — the
/// pointee storage isn't a `Box`. Pass them stack-allocated values
/// to prove they don't `Box::from_raw` a non-Box pointer.
#[test]
fn free_functions_accept_caller_owned_storage_for_in_place_clear() {
    unsafe {
        let mut s = primitive::str_to_ffi("hello".to_owned());
        ffi::ovstorage_plugin_str_free(&mut s as *mut ffi::Str);

        let mut b = primitive::bytes_to_ffi(vec![1u8, 2, 3]);
        ffi::ovstorage_plugin_bytes_free(&mut b as *mut ffi::Bytes);

        let mut id = ffi::BackendId {
            id: primitive::str_to_ffi("backend".to_owned()),
        };
        ffi::ovstorage_plugin_backend_id_free(&mut id as *mut ffi::BackendId);

        let mut target = ffi::ResolvedTarget {
            backend_id: ffi::BackendId {
                id: primitive::str_to_ffi("backend".to_owned()),
            },
            resolved_address: primitive::str_to_ffi("s3://bucket/key".to_owned()),
        };
        ffi::ovstorage_plugin_resolved_target_free(&mut target as *mut ffi::ResolvedTarget);
    }
}

#[test]
fn str_round_trip_preserves_bytes_including_empty() {
    for input in ["", "abc", "❌ unicode \u{2028} edges", "tab\there"] {
        let ffi_value = primitive::str_to_ffi(input.to_owned());
        assert!(!ffi_value.ptr.is_null());
        // SAFETY: just constructed.
        let back = unsafe { primitive::str_from_ffi(ffi_value).unwrap() };
        assert_eq!(input, back);
    }
}

#[test]
fn str_from_ffi_rejects_invalid_utf8() {
    // Borrow the Bytes allocator path to mint an invalid-UTF-8 Str:
    // forget the Bytes shadow and reuse its ptr/len in an ffi::Str,
    // which owns the allocation thereafter.
    let invalid = vec![0xFFu8, 0xFE, 0xFD];
    let bytes = primitive::bytes_to_ffi(invalid);
    let ptr = bytes.ptr;
    let len = bytes.len;
    std::mem::forget(bytes);
    let ffi_value = ffi::Str {
        ptr: ptr as *mut std::os::raw::c_char,
        len,
    };
    // SAFETY: `ffi_value` owns the allocation `bytes` produced.
    let result = unsafe { primitive::str_from_ffi(ffi_value) };
    assert!(matches!(
        result,
        Err(ref e) if e.code() == ErrorCode::InvalidArgument
    ));
}

#[test]
fn bytes_round_trip_preserves_arbitrary_data() {
    for input in [vec![], vec![0u8], (0..=255u8).collect::<Vec<_>>()] {
        let ffi_value = primitive::bytes_to_ffi(input.clone());
        assert!(!ffi_value.ptr.is_null());
        // SAFETY: just constructed.
        let back = unsafe { primitive::bytes_from_ffi(ffi_value) };
        assert_eq!(input, back);
    }
}

#[test]
fn key_value_list_round_trip_preserves_entries() {
    let mut original = HashMap::new();
    original.insert("alpha".to_string(), "one".to_string());
    original.insert("beta".to_string(), "two".to_string());
    original.insert("".to_string(), "empty key value".to_string());

    let ffi_value = primitive::key_value_list_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { primitive::key_value_list_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn empty_key_value_list_round_trips() {
    let original: HashMap<String, String> = HashMap::new();
    let ffi_value = primitive::key_value_list_to_ffi(original.clone());
    assert_eq!(ffi_value.len, 0);
    assert!(!ffi_value.ptr.is_null());
    // SAFETY: just constructed.
    let back = unsafe { primitive::key_value_list_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn optional_constructors_track_present_flag() {
    let some: ffi::Optional<u64> = ffi::Optional::some(7);
    assert!(some.is_some());
    // SAFETY: constructor wrote the value; `as_ptr` keeps `some` owning it.
    unsafe {
        assert_eq!(*some.value.as_ptr(), 7);
    }

    let none: ffi::Optional<u64> = ffi::Optional::none();
    assert!(none.is_none());
}

#[test]
fn system_time_round_trip_at_millisecond_resolution() {
    // SystemTime → unix_ms is lossy below ms; ms-expressible input round-trips.
    let pinned = primitive::system_time_from_unix_ms(1_700_000_000_123);
    let ms = primitive::system_time_to_unix_ms(pinned);
    assert_eq!(ms, 1_700_000_000_123);
    let back = primitive::system_time_from_unix_ms(ms);
    assert_eq!(pinned, back);
}

#[test]
fn system_time_round_trip_handles_pre_epoch() {
    let pinned = primitive::system_time_from_unix_ms(-1_500);
    let ms = primitive::system_time_to_unix_ms(pinned);
    assert_eq!(ms, -1_500);
    let back = primitive::system_time_from_unix_ms(ms);
    assert_eq!(pinned, back);
}

#[test]
fn object_address_round_trip_preserves_canonical_url() {
    let original = crate::address::parse("s3://bucket/team/file.txt").unwrap();
    let ffi_value = address::object_address_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { address::object_address_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

/// A returned address whose canonical form names a **different** object is
/// refused, not rewritten.
///
/// This is the direction that inverts: normalizing a request is the point,
/// normalizing an answer is retargeting. Before this check the address below
/// was silently remapped to `s3://bucket/private/secret`, so a caller that
/// deleted the address it had just been handed destroyed a different object.
#[test]
fn returned_address_that_would_be_retargeted_is_refused() {
    for returned in [
        // Dot-segment resolution moves it.
        "s3://bucket/public%2F..%2Fprivate/secret",
        // The same retarget spelled RAW, which `Url::parse` resolves before
        // `canonicalize_preserves_node` can see it: this arrives already
        // flattened to `s3://bucket/private/secret` and is a fixed point.
        // `parsing_preserves_node` is the check that refuses it, and removing
        // that call turns this row — and only this row — red.
        "s3://bucket/public/../private/secret",
        // The parser removes ASCII TAB/LF/CR from anywhere in the input, which
        // manufactures a dot segment out of a key that has none.
        "s3://bucket/team/.\t./private",
        // So does the empty-segment collapse. This regressed once: the
        // predicate checked only dot segments, so when the collapse was added
        // to `canonicalize` a plugin's answer started being silently
        // retargeted. Both steps now come from one shared pipeline.
        "s3://bucket/a//b",
        "s3://bucket/a%2F%2Fb",
    ] {
        let ffi_value = primitive::str_to_ffi(returned.to_string());
        // SAFETY: just constructed.
        let result = unsafe { address::object_address_from_ffi(ffi_value) };
        let error = match result {
            Ok(address) => panic!("{returned} must be refused, got {address}"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::Internal, "{returned}");
    }
}

/// No refusal of a returned address echoes a secret.
///
/// All three fire on a string the host did not choose, and a plugin's answer
/// can carry userinfo or a signed query. Each row is shaped so that only the
/// rendering under test can catch it:
///
/// - The authority-less address gets **only its scheme**, because its whole
///   post-scheme payload is opaque. `Error`'s redactor recognizes only
///   `scheme://`-shaped tokens, so it does not see this one at all, and
///   `RedactedUrl` would render the payload as a path.
/// - The retargeted address is rendered through `RedactedUrl`, and its secret
///   is a **query** parameter rather than userinfo: `Error`'s redactor strips
///   userinfo on its own, so a userinfo row would pass with the rendering
///   removed and prove nothing. It scrubs only the provider parameter names it
///   knows, and `api_key` is not one of them.
#[test]
fn a_refused_return_address_does_not_echo_its_secrets() {
    for returned in [
        // No authority: `s3:` with an opaque payload the parser never splits.
        "s3:reader:hunter2@bucket/team/file.txt",
        // Retargeted, and carrying a secret the error redactor does not know.
        "https://origin.invalid/a//b?api_key=hunter2",
        // Refused by the PARSE-step arm rather than either of the two above:
        // the raw dot segment is resolved before `canonicalize_preserves_node`
        // can see it, so neither other row reaches this rendering. Measured
        // with the arm's `RedactedUrl(&url)` replaced by `raw` — only this row
        // turns red.
        "https://origin.invalid/public/../private/secret?api_key=hunter2",
    ] {
        let ffi_value = primitive::str_to_ffi(returned.to_string());
        // SAFETY: just constructed.
        let result = unsafe { address::object_address_from_ffi(ffi_value) };
        let error = match result {
            Ok(address) => panic!("{returned} must be refused, got {address}"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::Internal, "{returned}");
        assert!(
            !error.message().contains("hunter2"),
            "the refusal of {returned} leaked the credential: {}",
            error.message()
        );
    }
}

/// Normalizing is not retargeting. Everything `canonicalize` does other than
/// the path pipeline leaves the address naming the same node, so a plugin
/// answering with any of these spellings is answering correctly and gets the
/// normalized form back rather than an error.
///
/// An earlier version of this check compared the whole address and refused the
/// first two, which would have broken every plugin publishing a bare authority
/// root or an uppercase host.
#[test]
fn returned_addresses_the_host_merely_normalizes_are_accepted() {
    for (returned, expected) in [
        // Rule 1: the host is case-insensitive.
        ("omniverse://SERVER/p", "omniverse://server/p"),
        // Rule 2: an empty authority path gains a `/`.
        ("omniverse://host", "omniverse://host/"),
        // Rule 4: the fragment is client-side and never reached the server.
        ("s3://bucket/obj#frag", "s3://bucket/obj"),
        // Re-encoding: both spellings decode to the same key.
        ("s3://bucket/a%7bb", "s3://bucket/a%7Bb"),
    ] {
        let ffi_value = primitive::str_to_ffi(returned.to_string());
        // SAFETY: just constructed.
        let back = unsafe { address::object_address_from_ffi(ffi_value) }
            .unwrap_or_else(|error| panic!("{returned} must be accepted: {error:?}"));
        assert_eq!(back.as_str(), expected, "{returned}");
    }
}

#[test]
fn backend_id_round_trip_preserves_string() {
    let original = BackendId("backend-7".to_string());
    let ffi_value = address::backend_id_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { address::backend_id_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn backend_id_from_ffi_rejects_empty_id() {
    let ffi_value = ffi::BackendId {
        id: primitive::str_to_ffi(String::new()),
    };
    // SAFETY: just constructed.
    let result = unsafe { address::backend_id_from_ffi(ffi_value) };
    assert!(matches!(
        result,
        Err(ref e) if e.code() == ErrorCode::InvalidArgument
    ));
}

#[test]
fn resolved_target_round_trip_preserves_both_halves() {
    let original = ResolvedTarget {
        backend_id: BackendId("be-1".to_string()),
        resolved_address: crate::address::parse("https://files.example.com/a").unwrap(),
    };
    let ffi_value = address::resolved_target_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { address::resolved_target_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn checksum_algorithm_round_trip_preserves_normalized_token() {
    for raw in ["sha256", "crc32c", "md5", "x-provider-hash"] {
        let original = ChecksumAlgorithm::new(raw).unwrap();
        let ffi_value = metadata::checksum_algorithm_to_ffi(original.clone());
        // SAFETY: just constructed.
        let back = unsafe { metadata::checksum_algorithm_from_ffi(ffi_value).unwrap() };
        assert_eq!(original, back);
    }
}

#[test]
fn checksum_algorithm_from_ffi_rejects_empty_token() {
    let ffi_value = ffi::ChecksumAlgorithm {
        token: primitive::str_to_ffi(String::new()),
    };
    // SAFETY: just constructed.
    let result = unsafe { metadata::checksum_algorithm_from_ffi(ffi_value) };
    assert!(matches!(
        result,
        Err(ref e) if e.code() == ErrorCode::InvalidArgument
    ));
}

#[test]
fn checksum_set_round_trip_preserves_entries() {
    let mut original = ChecksumSet::new();
    original.insert(ChecksumAlgorithm::sha256(), vec![0xde, 0xad, 0xbe, 0xef]);
    original.insert(ChecksumAlgorithm::crc32c(), vec![0x01, 0x02, 0x03, 0x04]);

    let ffi_value = metadata::checksum_set_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { metadata::checksum_set_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn empty_checksum_set_round_trips() {
    let original = ChecksumSet::new();
    let ffi_value = metadata::checksum_set_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { metadata::checksum_set_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
    assert!(back.is_empty());
}

#[test]
fn effective_permissions_round_trip_preserves_known_bits() {
    let cases = [
        EffectivePermissions::empty(),
        EffectivePermissions::READ,
        EffectivePermissions::READ | EffectivePermissions::WRITE,
        EffectivePermissions::all(),
    ];
    for original in cases {
        let ffi_value = metadata::effective_permissions_to_ffi(original);
        assert_eq!(ffi_value.bits, original.bits());
        let back = metadata::effective_permissions_from_ffi(ffi_value);
        assert_eq!(original, back);
    }
}

#[test]
fn effective_permissions_from_ffi_truncates_unknown_bits() {
    // Pins current truncation behavior; loosening it requires
    // updating both the impl and this assertion.
    let ffi_value = ffi::EffectivePermissions { bits: 0xFFFF_FFFF };
    let back = metadata::effective_permissions_from_ffi(ffi_value);
    assert_eq!(back, EffectivePermissions::all());
}

#[test]
fn object_info_round_trip_preserves_full_payload() {
    let mut checksums = ChecksumSet::new();
    checksums.insert(ChecksumAlgorithm::sha256(), vec![0xab; 32]);

    let mut user_meta: HashMap<String, String> = HashMap::new();
    user_meta.insert("x-app-tag".to_string(), "v1".to_string());

    for etag_strength in [
        crate::EtagStrength::Unspecified,
        crate::EtagStrength::Strong,
        crate::EtagStrength::Weak,
    ] {
        let original = ObjectInfo {
            etag_strength,
            address: crate::address::parse("s3://b/k").unwrap(),
            kind: ObjectKind::DirectoryMarker,
            etag: Some("\"abc\"".to_string()),
            version: None,
            size: Some(7),
            mtime: Some(primitive::system_time_from_unix_ms(42)),
            checksums: checksums.clone(),
            effective_permissions: Some(EffectivePermissions::READ | EffectivePermissions::DELETE),
            system_metadata: Some(HashMap::new()),
            user_metadata: Some(user_meta.clone()),
            modified_by: Some("alice@example.com".to_string()),
            versioned_address: Some(
                crate::address::parse(
                    "s3://b/k?versionId=3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY+MTRCxf3vjVBH40Nr8X8gdRQBpUMLUo",
                )
                .unwrap(),
            ),
        };

        let ffi_value = metadata::object_info_to_ffi(original.clone());
        assert_eq!(ffi_value.etag_strength as u8, etag_strength as u8);
        assert!(ffi_value.versioned_address.present);
        // SAFETY: just constructed.
        let back = unsafe { metadata::object_info_from_ffi(ffi_value).unwrap() };
        assert_eq!(original, back);
    }
}

#[test]
fn backend_item_info_round_trip_preserves_each_etag_strength() {
    for etag_strength in [
        crate::EtagStrength::Unspecified,
        crate::EtagStrength::Strong,
        crate::EtagStrength::Weak,
    ] {
        let original = BackendItemInfo {
            kind: ObjectKind::File,
            etag: Some("\"abc\"".to_string()),
            etag_strength,
            version: Some("v1".to_string()),
            size: Some(7),
            mtime: Some(primitive::system_time_from_unix_ms(42)),
            checksums: ChecksumSet::new(),
            effective_permissions: Some(EffectivePermissions::READ),
            system_metadata: Some(HashMap::new()),
            user_metadata: Some(HashMap::new()),
            modified_by: Some("alice@example.com".to_string()),
            versioned_address: Some(crate::address::parse("s3://b/k?versionId=v1").unwrap()),
        };

        let ffi_value = payload::backend_item_info_to_ffi(original.clone());
        assert_eq!(ffi_value.etag_strength as u8, etag_strength as u8);
        // SAFETY: just constructed.
        let back = unsafe { payload::backend_item_info_from_ffi(ffi_value).unwrap() };
        assert_eq!(original, back);
    }
}

#[test]
fn object_info_round_trip_with_all_optionals_absent() {
    let original = ObjectInfo {
        etag_strength: Default::default(),
        address: crate::address::parse("file:///tmp/x").unwrap(),
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    };
    let ffi_value = metadata::object_info_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { metadata::object_info_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

/// The present-but-unwritten shape a C producer reaches by `calloc`: the
/// encoder cannot produce it, so these tests overwrite an absent field with it.
fn unset_str() -> ffi::Optional<ffi::Str> {
    ffi::Optional::some(ffi::Str {
        ptr: std::ptr::null_mut(),
        len: 0,
    })
}

fn object_info_with_no_strings() -> ObjectInfo {
    ObjectInfo {
        etag_strength: Default::default(),
        address: crate::address::parse("file:///tmp/x").unwrap(),
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

fn backend_item_info_with_no_strings() -> BackendItemInfo {
    BackendItemInfo {
        kind: ObjectKind::File,
        etag: None,
        etag_strength: Default::default(),
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

/// Every optional string a plugin returns through an operation result decodes
/// the unset shape as `None`, the way the C host delivers NULL for the same
/// bytes: `etag`, `version` and `modified_by` on both info structs, the access
/// reason, and the two change-event strings.
#[test]
fn unset_result_string_payloads_decode_as_absent() {
    let mut info = metadata::object_info_to_ffi(object_info_with_no_strings());
    assert!(!info.etag.present && !info.version.present && !info.modified_by.present);
    info.etag = unset_str();
    info.version = unset_str();
    info.modified_by = unset_str();
    // SAFETY: a freshly encoded value with three fields overwritten in place.
    let back = unsafe { metadata::object_info_from_ffi(info).unwrap() };
    assert_eq!(back, object_info_with_no_strings());

    let mut item = payload::backend_item_info_to_ffi(backend_item_info_with_no_strings());
    assert!(!item.etag.present && !item.version.present && !item.modified_by.present);
    item.etag = unset_str();
    item.version = unset_str();
    item.modified_by = unset_str();
    // SAFETY: as above.
    let back = unsafe { payload::backend_item_info_from_ffi(item).unwrap() };
    assert_eq!(back, backend_item_info_with_no_strings());

    let decision = AccessDecision {
        allowed: true,
        denied_ops: AccessOps::default(),
        reason: None,
    };
    let mut access = payload::access_decision_to_ffi(decision.clone());
    assert!(!access.reason.present);
    access.reason = unset_str();
    // SAFETY: as above.
    let back = unsafe { payload::access_decision_from_ffi(access).unwrap() };
    assert_eq!(back, decision);

    let event = BackendChangeEvent::Object {
        address: Url::parse("test://root/foo/bar.bin").unwrap(),
        kind: ChangeKind::Created,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        at: primitive::system_time_from_unix_ms(1_700_000_000_000),
    };
    let mut change = change::backend_change_event_to_ffi(event.clone());
    assert!(change.tag == ffi::BackendChangeEventTag::Object.to_raw());
    // SAFETY: the tag was just asserted, so the object payload is initialized.
    unsafe {
        let object = &mut *change.object.as_mut_ptr();
        assert!(!object.etag.present && !object.version.present);
        object.etag = unset_str();
        object.version = unset_str();
    }
    // SAFETY: as above.
    let back = unsafe { change::backend_change_event_from_ffi(change).unwrap() };
    assert_eq!(back, event);
}

/// The deliberately-empty shape — a sentinel allocation of zero length, which
/// is what the encoder emits for `Some("")` — still decodes as `Some("")`, so
/// the rule above is a discrimination on the encoding and not a length test.
#[test]
fn deliberately_empty_result_strings_survive_the_round_trip() {
    let info = ObjectInfo {
        etag: Some(String::new()),
        modified_by: Some(String::new()),
        ..object_info_with_no_strings()
    };
    let encoded = metadata::object_info_to_ffi(info.clone());
    assert!(encoded.etag.present);
    // SAFETY: `present` was just asserted, so the payload is initialized.
    let payload = unsafe { &*encoded.etag.value.as_ptr() };
    assert!(
        !payload.ptr.is_null() && payload.len == 0,
        "the encoder mints the sentinel"
    );
    // SAFETY: just constructed.
    let back = unsafe { metadata::object_info_from_ffi(encoded).unwrap() };
    assert_eq!(back, info);

    let decision = AccessDecision {
        allowed: false,
        denied_ops: AccessOps::default(),
        reason: Some(String::new()),
    };
    let encoded = payload::access_decision_to_ffi(decision.clone());
    // SAFETY: just constructed.
    let back = unsafe { payload::access_decision_from_ffi(encoded).unwrap() };
    assert_eq!(back, decision);
}

#[test]
fn stat_options_round_trip() {
    for fields in [
        InfoFields::empty(),
        InfoFields::SIZE,
        InfoFields::CHECKSUMS,
        InfoFields::all(),
    ] {
        for pinned in [false, true] {
            let original = StatOptions {
                fields,
                versioned_address: pinned,
            };
            let back =
                options::stat_options_from_ffi(options::stat_options_to_ffi(original.clone()))
                    .unwrap();
            assert_eq!(original, back);
        }
    }
}

#[test]
fn stat_options_field_offsets_match_abi_v30() {
    assert_eq!(
        std::mem::offset_of!(ffi::StatOptions, fields),
        std::mem::size_of::<usize>()
    );
    assert_eq!(
        std::mem::offset_of!(ffi::StatOptions, versioned_address),
        std::mem::size_of::<usize>() + std::mem::size_of::<u32>()
    );
}

#[test]
fn stat_options_from_ffi_drops_unknown_field_bits() {
    let value = ffi::StatOptions {
        struct_size: std::mem::size_of::<ffi::StatOptions>(),
        fields: InfoFields::ETAG.bits() | (1 << 31),
        versioned_address: false,
    };
    assert_eq!(
        options::stat_options_from_ffi(value).unwrap().fields,
        InfoFields::ETAG
    );
}

/// Every in-tree pin spelling crosses the FFI byte-for-byte: the answer-side
/// validator normalizes host and path only and leaves the query — where the
/// version lives — untouched.
#[test]
fn versioned_address_pins_survive_the_ffi_round_trip() {
    for pin in [
        "s3://bucket/key?versionId=3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY+MTRCxf3vjVBH40Nr8X8gdRQBpUMLUo",
        "azure://account/container/blob?versionid=2024-05-01T12:34:56.7890123Z",
        "gs://bucket/obj?generation=1712345678901234",
        "omniverse://server/Projects/scene.usd?main&3",
        "hf://org/repo/model.bin?revision=0123456789abcdef0123456789abcdef01234567",
    ] {
        let ffi_value = address::object_address_to_ffi(crate::Url::parse(pin).unwrap());
        // SAFETY: just constructed.
        let back = unsafe { address::object_address_from_ffi(ffi_value) }
            .unwrap_or_else(|error| panic!("{pin} must be accepted: {error:?}"));
        assert_eq!(back.as_str(), pin, "the pin must cross byte-for-byte");
    }
}

#[test]
fn read_options_round_trip_with_range_identity_and_buffer_cap() {
    let original = ReadOptions {
        if_match: Some("abc".into()),
        range: Some(ByteRange {
            start: 0,
            end_inclusive: Some(1023),
        }),
        max_bytes: Some(4096),
    };
    let ffi_value = options::read_options_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { options::read_options_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn read_options_undersized_struct_size_is_rejected() {
    // Build a deliberately undersized `struct_size` and assert the
    // converter refuses with `InvalidArgument` rather than reading
    // past the declared size.
    let original = ReadOptions {
        if_match: None,
        range: None,
        max_bytes: None,
    };
    let mut ffi_value = options::read_options_to_ffi(original);
    ffi_value.struct_size = 0x10; // smaller than size_of::<ffi::ReadOptions>()
    // SAFETY: just constructed; we only mutate the `struct_size` prefix.
    let err = unsafe { options::read_options_from_ffi(ffi_value).unwrap_err() };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    let message = err.message();
    assert!(
        message.contains("ReadOptions"),
        "error message should name the rejected struct, got: {message}"
    );
    assert!(
        message.contains("struct_size"),
        "error message should mention struct_size, got: {message}"
    );
}

#[test]
fn read_options_struct_size_zero_is_rejected() {
    // 0 is rejected the same as any undersized prefix — the
    // converter reads tail fields unconditionally, so accepting 0
    // would be UB on uninitialised memory.
    let original = ReadOptions {
        if_match: None,
        range: None,
        max_bytes: None,
    };
    let mut ffi_value = options::read_options_to_ffi(original);
    ffi_value.struct_size = 0;
    // SAFETY: just constructed.
    let err = unsafe { options::read_options_from_ffi(ffi_value).unwrap_err() };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("ReadOptions"));
}

#[test]
fn write_options_round_trip_carries_user_metadata() {
    let mut user_meta: HashMap<String, String> = HashMap::new();
    user_meta.insert("k".to_string(), "v".to_string());
    let original = WriteOptions {
        if_dest: IfDestExists::Fail,
        size_hint: Some(4096),
        user_metadata: Some(user_meta),
        message: Some("v3".into()),
    };
    let ffi_value = options::write_options_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { options::write_options_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn delete_options_round_trip() {
    let original = DeleteOptions {
        if_match: Some("etag-v9".into()),
    };
    let ffi_value = options::delete_options_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { options::delete_options_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn list_options_round_trip() {
    let original = ListOptions {
        recursive: true,
        fields: InfoFields::ETAG | InfoFields::MTIME,
        versioned_address: true,
    };
    let ffi_value = options::list_options_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = options::list_options_from_ffi(ffi_value).unwrap();
    assert_eq!(original, back);
}

#[test]
fn list_versions_options_round_trip() {
    let original = ListVersionsOptions {};
    let ffi_value = options::list_versions_options_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = options::list_versions_options_from_ffi(ffi_value).unwrap();
    assert_eq!(original, back);
}

#[test]
fn create_directory_options_round_trip() {
    let original = CreateDirectoryOptions {};
    let back = options::create_directory_options_from_ffi(
        options::create_directory_options_to_ffi(original.clone()),
    )
    .unwrap();
    assert_eq!(original, back);
}

#[test]
fn delete_directory_options_round_trip() {
    let original = DeleteDirectoryOptions;
    let ffi_value = options::delete_directory_options_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { options::delete_directory_options_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn copy_and_rename_options_round_trip() {
    let copy = CopyOptions {
        if_source: Some("a".into()),
        if_dest: IfDestExists::Overwrite,
        message: Some("copy msg".into()),
    };
    let rename = RenameOptions {
        if_source: Some("b".into()),
        if_dest: IfDestExists::Overwrite,
        message: Some("rename msg".into()),
    };

    let copy_back = unsafe {
        options::copy_options_from_ffi(options::copy_options_to_ffi(copy.clone())).unwrap()
    };
    assert_eq!(copy, copy_back);

    let rename_back = unsafe {
        options::rename_options_from_ffi(options::rename_options_to_ffi(rename.clone())).unwrap()
    };
    assert_eq!(rename, rename_back);
}

#[test]
fn update_metadata_options_round_trip_with_set_and_remove() {
    let mut set = HashMap::new();
    set.insert("x-app".to_string(), "1".to_string());
    let original = UpdateMetadataOptions {
        if_match: None,
        allow_rewrite_emulation: true,
        user_metadata_set: set,
        user_metadata_remove: vec!["legacy-key".to_string()],
        message: Some("annotated patch".to_string()),
    };
    let ffi_value = options::update_metadata_options_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { options::update_metadata_options_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn watch_directory_options_round_trip() {
    let original = WatchDirectoryOptions {
        recursive: true,
        include_metadata_changes: true,
        poll_interval: std::time::Duration::from_millis(2_500),
    };
    let ffi_value = options::watch_directory_options_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = options::watch_directory_options_from_ffi(ffi_value).unwrap();
    assert_eq!(original, back);
}

#[test]
fn access_ops_round_trip() {
    let original = AccessOps {
        read: true,
        write: false,
        delete: true,
        update_metadata: false,
    };
    let back = access::access_ops_from_ffi(access::access_ops_to_ffi(original.clone()));
    assert_eq!(original, back);
}

#[test]
fn http_request_round_trip_preserves_headers() {
    let original = HttpRequest {
        method: "PUT".into(),
        url: "https://example.com/k".into(),
        headers: vec![
            ("content-type".into(), "application/octet-stream".into()),
            ("x-amz-meta-app".into(), "ovstorage".into()),
        ],
    };
    let ffi_value = redirect::http_request_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { redirect::http_request_from_ffi(ffi_value).unwrap() };
    // Header order is not preserved (KeyValueList is unordered),
    // so compare as sets.
    let original_set: std::collections::HashSet<_> = original.headers.into_iter().collect();
    let back_set: std::collections::HashSet<_> = back.headers.into_iter().collect();
    assert_eq!(original_set, back_set);
    assert_eq!(original.method, back.method);
    assert_eq!(original.url, back.url);
}

#[test]
fn mtime_format_round_trips_each_variant() {
    for variant in [
        MtimeFormat::Rfc1123,
        MtimeFormat::Iso8601,
        MtimeFormat::UnixSeconds,
    ] {
        let back = redirect::mtime_format_from_ffi(redirect::mtime_format_to_ffi(variant)).unwrap();
        assert_eq!(variant, back);
    }
}

#[test]
fn redirect_body_source_round_trips_every_variant() {
    let cases = [
        RedirectBodySource::Empty,
        RedirectBodySource::UserBytes {
            offset: 1024,
            len: 2048,
        },
        RedirectBodySource::Inline(b"complete-multipart-xml".to_vec()),
    ];
    for original in cases {
        let ffi_value = redirect::redirect_body_source_to_ffi(original.clone());
        // SAFETY: just constructed.
        let back = unsafe { redirect::redirect_body_source_from_ffi(ffi_value).unwrap() };
        assert_eq!(original, back);
    }
}

#[test]
fn read_redirect_round_trip_preserves_every_field() {
    let original = ReadRedirect {
        request: HttpRequest {
            method: "GET".into(),
            url: "https://b.example.com/k".into(),
            headers: Vec::new(),
        },
        response_parsing: ResponseParsing {
            etag_strength: crate::EtagStrength::Strong,
            user_metadata_header_prefixes: vec!["x-amz-meta-".into()],
            declared_etag: Some("identity-1".into()),
            ..ResponseParsing::default()
        },
        expires_at: primitive::system_time_from_unix_ms(1_700_000_000_000),
        scope: RedirectScope {
            physical_url_prefix: "https://b.example.com/".into(),
            operations: AccessOps {
                read: true,
                write: false,
                delete: false,
                update_metadata: false,
            },
            expires_at: primitive::system_time_from_unix_ms(1_700_000_001_000),
            // The two redirect fixtures carry different non-default
            // credentials, so a marshal that dropped the field would fail one
            // of them instead of passing on a shared value.
            credential: RedirectCredential::Request,
        },
        audit_id: "audit-id-1".into(),
        policy_epoch: 7,
    };
    let ffi_value = redirect::read_redirect_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { redirect::read_redirect_from_ffi(ffi_value).unwrap() };
    assert_eq!(
        back.response_parsing.declared_etag.as_deref(),
        Some("identity-1")
    );
    assert_eq!(original, back);
}

#[test]
fn write_redirect_batch_round_trip_preserves_continuation_and_payload() {
    let single_redirect = WriteRedirect {
        request: HttpRequest {
            method: "PUT".into(),
            url: "https://b.example.com/k?upload=1&part=2".into(),
            headers: Vec::new(),
        },
        body_source: RedirectBodySource::UserBytes {
            offset: 0,
            len: 5_242_880,
        },
        result_capture: ResultCapture {
            headers: vec!["etag".into()],
            body_max_bytes: 0,
        },
        expires_at: primitive::system_time_from_unix_ms(1_700_000_000_000),
        scope: RedirectScope {
            physical_url_prefix: "https://b.example.com/".into(),
            operations: AccessOps {
                read: false,
                write: true,
                delete: false,
                update_metadata: false,
            },
            expires_at: primitive::system_time_from_unix_ms(1_700_000_001_000),
            credential: RedirectCredential::Connection,
        },
        audit_id: "audit-id-2".into(),
        policy_epoch: 9,
    };
    let original = WriteRedirectBatch {
        continuation: b"opaque-state".to_vec(),
        redirects: vec![single_redirect],
    };
    let ffi_value = redirect::write_redirect_batch_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { redirect::write_redirect_batch_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn redirect_result_batch_round_trips_with_captured_data() {
    let original = RedirectResultBatch {
        results: vec![RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), "\"abc\"".into())],
            captured_body: b"<UploadId>123</UploadId>".to_vec(),
        }],
    };
    let ffi_value = redirect::redirect_result_batch_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { redirect::redirect_result_batch_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn body_round_trips_bytes_and_local_file_variants() {
    {
        let original_bytes = vec![0xde, 0xad, 0xbe, 0xef];
        let ffi_value = payload::body_to_ffi(Body::Bytes(original_bytes.clone()));
        let back = unsafe { payload::body_from_ffi(ffi_value).unwrap() };
        match back {
            Body::Bytes(bytes) => assert_eq!(bytes, original_bytes),
            other => panic!("expected Bytes, got {other:?}"),
        }
    }
    {
        let original_path = PathBuf::from("/tmp/file");
        let ffi_value = payload::body_to_ffi(Body::LocalFile(original_path.clone()));
        let back = unsafe { payload::body_from_ffi(ffi_value).unwrap() };
        match back {
            Body::LocalFile(path) => assert_eq!(path, original_path),
            other => panic!("expected LocalFile, got {other:?}"),
        }
    }
}

#[test]
fn body_stream_round_trips_chunks_through_ffi() {
    let chunks: Vec<Result<Vec<u8>, Error>> = vec![Ok(b"hello ".to_vec()), Ok(b"world".to_vec())];
    let stream = crate::BodyStream::from_iter(chunks.into_iter());
    let ffi_value = payload::body_to_ffi(Body::Stream(stream));
    let back = unsafe { payload::body_from_ffi(ffi_value).unwrap() };
    match back {
        Body::Stream(mut s) => {
            let c1 = s.next_chunk().expect("first chunk").expect("ok");
            assert_eq!(c1, b"hello ");
            let c2 = s.next_chunk().expect("second chunk").expect("ok");
            assert_eq!(c2, b"world");
            assert!(s.next_chunk().is_none(), "stream should be exhausted");
        }
        other => panic!("expected Stream, got {other:?}"),
    }
}

#[test]
fn body_stream_propagates_chunk_error_through_ffi() {
    let chunks: Vec<Result<Vec<u8>, Error>> = vec![
        Ok(b"first".to_vec()),
        Err(Error::new(ErrorCode::Internal, "synthetic stream failure")),
        Ok(b"unreachable".to_vec()),
    ];
    let stream = crate::BodyStream::from_iter(chunks.into_iter());
    let ffi_value = payload::body_to_ffi(Body::Stream(stream));
    let back = unsafe { payload::body_from_ffi(ffi_value).unwrap() };
    match back {
        Body::Stream(mut s) => {
            assert_eq!(s.next_chunk().unwrap().unwrap(), b"first");
            let err = s.next_chunk().unwrap().unwrap_err();
            assert_eq!(err.code(), ErrorCode::Internal);
            assert!(err.message().contains("synthetic"));
            assert!(
                s.next_chunk().is_none(),
                "stream must be exhausted after Failed per StreamStep contract"
            );
            assert!(
                s.next_chunk().is_none(),
                "follow-up polls also stay terminal"
            );
        }
        other => panic!("expected Stream, got {other:?}"),
    }
}

#[test]
fn body_stream_plugin_side_latches_failed_terminal_state() {
    // Drive `next_fn` directly (skipping the host-side
    // `BodyStreamIter` latch) to prove the plugin wrapper enforces
    // the terminal contract by itself, even when the underlying
    // iterator yields more after the error.
    let chunks: Vec<Result<Vec<u8>, Error>> = vec![
        Ok(b"first".to_vec()),
        Err(Error::new(ErrorCode::Internal, "synthetic")),
        Ok(b"unreachable-after-failed".to_vec()),
    ];
    let stream = crate::BodyStream::from_iter(chunks.into_iter());
    let mut handle = payload::body_stream_to_ffi(stream);
    let mut chunk = std::mem::MaybeUninit::<ffi::Bytes>::uninit();
    let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();

    unsafe {
        let step = (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr());
        assert_eq!(step, ffi::StreamStep::Yielded.to_raw());
        let bytes = chunk.assume_init();
        let recovered = primitive::bytes_from_ffi(bytes);
        assert_eq!(recovered, b"first");
        chunk = std::mem::MaybeUninit::uninit();

        let step = (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr());
        assert_eq!(step, ffi::StreamStep::Failed.to_raw());
        let err = error::from_ffi(error.assume_init());
        assert_eq!(err.code(), ErrorCode::Internal);
        error = std::mem::MaybeUninit::uninit();

        let step = (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr());
        assert_eq!(
            step,
            ffi::StreamStep::Ended.to_raw(),
            "plugin-side latch must short-circuit subsequent calls to Ended"
        );

        let step = (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr());
        assert_eq!(
            step,
            ffi::StreamStep::Ended.to_raw(),
            "latch stays Ended on follow-up polls"
        );

        (handle.drop_fn)(handle.state);
        handle.state = std::ptr::null_mut();
    }
    std::mem::forget(handle);
}

/// Records the marker on every pull and on drop.
struct MarkerRecordingBody(std::sync::Arc<std::sync::Mutex<Vec<(&'static str, bool)>>>);

impl Iterator for MarkerRecordingBody {
    type Item = Result<Vec<u8>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .lock()
            .unwrap()
            .push(("next", crate::is_runtime_thread()));
        None
    }
}

impl Drop for MarkerRecordingBody {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap()
            .push(("drop", crate::is_runtime_thread()));
    }
}

#[test]
fn a_foreign_pull_and_release_of_a_host_body_run_marked() {
    let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream =
        crate::BodyStream::from_iter(MarkerRecordingBody(std::sync::Arc::clone(&observed)));
    let handle = payload::body_stream_to_ffi(stream);
    let mut chunk = std::mem::MaybeUninit::<ffi::Bytes>::uninit();
    let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();
    // SAFETY: the handle was just minted; dropping it runs `drop_fn` once.
    let step = unsafe { (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr()) };
    assert_eq!(step, ffi::StreamStep::Ended.to_raw());
    drop(handle);
    assert_eq!(*observed.lock().unwrap(), [("next", true), ("drop", true)]);
    assert!(!crate::is_runtime_thread());
}

/// Records whether the pulling thread was marked: 1 marked, 2 unmarked.
unsafe extern "C" fn marker_recording_body_next(
    state: *mut core::ffi::c_void,
    _out_chunk: *mut ffi::Bytes,
    _out_error: *mut ffi::Error,
) -> u32 {
    let observed = unsafe { &*(state as *const std::sync::atomic::AtomicU8) };
    let value = if crate::is_runtime_thread() { 1 } else { 2 };
    observed.store(value, std::sync::atomic::Ordering::SeqCst);
    ffi::StreamStep::Ended.to_raw()
}

unsafe extern "C" fn marker_recording_body_drop(_state: *mut core::ffi::c_void) {}

#[test]
fn the_read_bridge_thread_is_marked() {
    use futures::StreamExt;
    let observed: &'static std::sync::atomic::AtomicU8 =
        Box::leak(Box::new(std::sync::atomic::AtomicU8::new(0)));
    let value = ffi::ReadResult::from_stream(ffi::ReadResultStream {
        stream: ffi::BodyStream {
            state: observed as *const _ as *mut core::ffi::c_void,
            next_fn: marker_recording_body_next,
            drop_fn: marker_recording_body_drop,
        },
        info: metadata::object_info_to_ffi(read_stream_test_info()),
    });
    // SAFETY: the stream's state outlives the bridge thread (leaked).
    let back = unsafe { payload::read_result_from_ffi(value).unwrap() };
    let ReadResult::Stream { stream, .. } = back else {
        panic!("expected a stream");
    };
    let collected: Vec<_> = futures::executor::block_on(stream.collect());
    assert!(collected.is_empty());
    assert_eq!(observed.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn body_stream_plugin_side_latches_natural_end() {
    // Once the iterator returns None, subsequent polls must stay
    // Ended without re-entering the iterator.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let calls_inner = calls.clone();
    let mut yielded = false;
    let stream = crate::BodyStream::from_iter(std::iter::from_fn(move || {
        calls_inner.fetch_add(1, Ordering::SeqCst);
        if !yielded {
            yielded = true;
            Some(Ok(b"only".to_vec()))
        } else {
            None
        }
    }));
    let mut handle = payload::body_stream_to_ffi(stream);
    let mut chunk = std::mem::MaybeUninit::<ffi::Bytes>::uninit();
    let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();

    unsafe {
        let step = (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr());
        assert_eq!(step, ffi::StreamStep::Yielded.to_raw());
        drop(primitive::bytes_from_ffi(chunk.assume_init()));
        chunk = std::mem::MaybeUninit::uninit();

        let step = (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr());
        assert_eq!(step, ffi::StreamStep::Ended.to_raw());
        let calls_after_first_end = calls.load(Ordering::SeqCst);

        let step = (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr());
        assert_eq!(step, ffi::StreamStep::Ended.to_raw());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_after_first_end,
            "Ended latch must short-circuit without re-entering the underlying iterator"
        );

        (handle.drop_fn)(handle.state);
        handle.state = std::ptr::null_mut();
    }
    std::mem::forget(handle);
}

#[test]
fn write_result_round_trip_preserves_info() {
    let original = WriteResult {
        info: ObjectInfo {
            etag_strength: Default::default(),
            address: crate::address::parse("s3://b/k").unwrap(),
            kind: ObjectKind::File,
            etag: Some("\"abc\"".into()),
            version: None,
            size: None,
            mtime: None,
            checksums: ChecksumSet::new(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        },
    };
    let ffi_value = payload::write_result_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { payload::write_result_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn local_delegate_round_trip_preserves_path_and_info() {
    let original = LocalDelegate {
        path: PathBuf::from("/var/cache/ov/abc"),
        info: ObjectInfo {
            etag_strength: Default::default(),
            address: crate::address::parse("file:///x").unwrap(),
            kind: ObjectKind::File,
            etag: None,
            version: None,
            size: None,
            mtime: None,
            checksums: ChecksumSet::new(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        },
        guard: None,
    };
    let ffi_value = payload::local_delegate_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { payload::local_delegate_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn read_result_round_trips_each_variant() {
    let info = ObjectInfo {
        etag_strength: Default::default(),
        address: crate::address::parse("s3://b/k").unwrap(),
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    };

    let bytes_variant = ReadResult::Bytes {
        bytes: vec![1, 2, 3],
        info: info.clone(),
    };
    let ffi_value = payload::read_result_to_ffi(bytes_variant);
    // SAFETY: just constructed.
    let back = unsafe { payload::read_result_from_ffi(ffi_value).unwrap() };
    match back {
        ReadResult::Bytes {
            bytes,
            info: back_info,
        } => {
            assert_eq!(bytes, vec![1, 2, 3]);
            assert_eq!(back_info, info);
        }
        other => panic!("expected Bytes after round-trip, got {other:?}"),
    }

    let local_variant = ReadResult::LocalDelegate(LocalDelegate {
        path: PathBuf::from("/tmp/x"),
        info: info.clone(),
        guard: None,
    });
    let ffi_value = payload::read_result_to_ffi(local_variant);
    // SAFETY: just constructed.
    let back = unsafe { payload::read_result_from_ffi(ffi_value).unwrap() };
    match back {
        ReadResult::LocalDelegate(delegate) => {
            assert_eq!(delegate.path, PathBuf::from("/tmp/x"));
            assert_eq!(delegate.info, info);
        }
        other => panic!("expected LocalDelegate after round-trip, got {other:?}"),
    }
}

#[tokio::test]
async fn read_result_stream_round_trips_chunks_through_ffi() {
    use futures::StreamExt;
    let info = ObjectInfo {
        etag_strength: Default::default(),
        address: crate::address::parse("s3://b/k").unwrap(),
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    };
    let chunks: Vec<Result<bytes::Bytes, Error>> = vec![
        Ok(bytes::Bytes::from_static(&[1, 2, 3])),
        Ok(bytes::Bytes::from_static(&[4, 5])),
        Ok(bytes::Bytes::from_static(&[6, 7, 8, 9])),
    ];
    let stream: crate::ReadStream = Box::pin(futures::stream::iter(chunks));
    let original = ReadResult::Stream {
        stream,
        info: info.clone(),
    };
    let ffi_value = payload::read_result_to_ffi(original);
    // SAFETY: just constructed.
    let back = unsafe { payload::read_result_from_ffi(ffi_value).unwrap() };
    match back {
        ReadResult::Stream {
            stream,
            info: back_info,
        } => {
            assert_eq!(back_info, info);
            let collected: Vec<Vec<u8>> =
                stream.map(|chunk| chunk.unwrap().to_vec()).collect().await;
            assert_eq!(collected, vec![vec![1, 2, 3], vec![4, 5], vec![6, 7, 8, 9]]);
        }
        other => panic!("expected Stream after round-trip, got {other:?}"),
    }
}

fn read_stream_test_info() -> ObjectInfo {
    ObjectInfo {
        etag_strength: Default::default(),
        address: crate::address::parse("s3://b/k").unwrap(),
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

#[derive(Debug, PartialEq)]
enum PulledStep {
    Yielded(Vec<u8>),
    Failed(Error),
    Ended,
}

/// # Safety
///
/// `handle` must be a live FFI stream with no concurrent calls to `next_fn`.
unsafe fn pull_read_stream_step(handle: &ffi::BodyStream) -> PulledStep {
    let mut chunk = std::mem::MaybeUninit::<ffi::Bytes>::uninit();
    let mut error = std::mem::MaybeUninit::<ffi::Error>::uninit();
    // SAFETY: the caller guarantees a live stream and exclusive polling.
    // Each step initializes only its corresponding output, consumed once here.
    unsafe {
        let step = (handle.next_fn)(handle.state, chunk.as_mut_ptr(), error.as_mut_ptr());
        match ffi::StreamStep::from_raw(step).expect("a known StreamStep") {
            ffi::StreamStep::Yielded => {
                PulledStep::Yielded(primitive::bytes_from_ffi(chunk.assume_init()))
            }
            ffi::StreamStep::Failed => PulledStep::Failed(error::from_ffi(error.assume_init())),
            ffi::StreamStep::Ended => PulledStep::Ended,
            ffi::StreamStep::TransientError => {
                let error = error::from_ffi(error.assume_init());
                panic!("unexpected TransientError from read stream: {error:?}");
            }
        }
    }
}

#[test]
fn read_result_stream_producer_panic_is_reported_as_failed_at_ffi_boundary() {
    use futures::StreamExt;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let guard = rt.enter();
    let stream: crate::ReadStream = Box::pin(
        futures::stream::iter(vec![Ok(bytes::Bytes::from_static(b"prefix"))]).chain(
            futures::stream::poll_fn(
                |_| -> std::task::Poll<Option<Result<bytes::Bytes, Error>>> {
                    panic!("injected ReadStream panic")
                },
            ),
        ),
    );
    let value = payload::read_result_to_ffi(ReadResult::Stream {
        stream,
        info: read_stream_test_info(),
    });
    assert_eq!(value.tag, ffi::ReadResultTag::Stream.to_raw());
    // SAFETY: the tag selects the initialized stream, owned by `value`.
    let handle = unsafe { &(*value.stream.as_ptr()).stream };
    // SAFETY: `value` stays alive and only this test thread pulls the stream.
    unsafe {
        assert_eq!(
            pull_read_stream_step(handle),
            PulledStep::Yielded(b"prefix".to_vec())
        );
        match pull_read_stream_step(handle) {
            PulledStep::Failed(error) => {
                assert_eq!(error.code(), ErrorCode::Internal);
                assert!(error.message().contains("panicked"));
            }
            other => panic!("expected Failed after producer panic, got {other:?}"),
        }
        assert_eq!(pull_read_stream_step(handle), PulledStep::Ended);
        assert_eq!(pull_read_stream_step(handle), PulledStep::Ended);
    }
    drop(value);
    drop(guard);
    drop(rt);
}

#[test]
fn read_result_stream_dropped_producer_is_reported_as_failed_at_ffi_boundary() {
    use futures::StreamExt;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let guard = rt.enter();
    let stream: crate::ReadStream = Box::pin(
        futures::stream::iter([Ok(bytes::Bytes::from_static(b"prefix"))])
            .chain(futures::stream::pending()),
    );
    let value = payload::read_result_to_ffi(ReadResult::Stream {
        stream,
        info: read_stream_test_info(),
    });
    assert_eq!(value.tag, ffi::ReadResultTag::Stream.to_raw());
    // SAFETY: the tag selects the initialized stream, owned by `value`.
    let handle = unsafe { &(*value.stream.as_ptr()).stream };
    // SAFETY: `value` stays alive and only this test thread pulls the stream.
    unsafe {
        assert_eq!(
            pull_read_stream_step(handle),
            PulledStep::Yielded(b"prefix".to_vec())
        );
    }
    // Shut down the runtime to drop the pending producer without a terminal marker.
    drop(guard);
    drop(rt);
    // SAFETY: the FFI stream remains owned by `value` after producer shutdown.
    unsafe {
        match pull_read_stream_step(handle) {
            PulledStep::Failed(error) => {
                assert_eq!(error.code(), ErrorCode::Internal);
                assert!(error.message().contains("end-of-stream marker"));
            }
            other => panic!("expected Failed after producer drop, got {other:?}"),
        }
        assert_eq!(pull_read_stream_step(handle), PulledStep::Ended);
    }
    drop(value);
}

/// A read source that counts the items it yields and reports when it is
/// dropped.
struct DropSignalStream {
    inner: crate::ReadStream,
    yielded: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    dropped: std::sync::mpsc::Sender<()>,
}

impl futures::Stream for DropSignalStream {
    type Item = Result<bytes::Bytes, Error>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let next = self.inner.as_mut().poll_next(cx);
        if let std::task::Poll::Ready(Some(_)) = next {
            self.yielded
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        next
    }
}

impl Drop for DropSignalStream {
    fn drop(&mut self) {
        let _ = self.dropped.send(());
    }
}

/// A host-cancellable bridged read over `chunks` that then either ends or
/// stalls, with a receiver that fires when the bridge drops its source.
struct CancellableBridge {
    rt: tokio::runtime::Runtime,
    host_handle: ffi::CancelTokenHandle,
    value: ffi::ReadResult,
    yielded: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    dropped: std::sync::mpsc::Receiver<()>,
}

impl CancellableBridge {
    fn new(chunks: usize, then_end: bool) -> Self {
        use futures::StreamExt;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let entered = rt.enter();
        // A host token whose cancel fires its callbacks synchronously on the
        // calling thread, as the C host's token does.
        let host_handle = ffi::CancelTokenHandle::private();
        // SAFETY: `host_handle` outlives the local token built from it.
        let cancel_guard = ffi::cancel_token_from_ffi(unsafe { &*host_handle.as_ffi_ptr() });
        let body =
            futures::stream::iter((0..chunks).map(|_| Ok(bytes::Bytes::from_static(b"chunk"))));
        let inner: crate::ReadStream = if then_end {
            Box::pin(body)
        } else {
            Box::pin(body.chain(futures::stream::pending()))
        };
        let (dropped_tx, dropped) = std::sync::mpsc::channel();
        let yielded = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stream: crate::ReadStream = Box::pin(DropSignalStream {
            inner,
            yielded: yielded.clone(),
            dropped: dropped_tx,
        });
        let value = payload::read_result_to_ffi_with_cancel(
            ReadResult::Stream {
                stream,
                info: read_stream_test_info(),
            },
            Some(cancel_guard),
        );
        drop(entered);
        Self {
            rt,
            host_handle,
            value,
            yielded,
            dropped,
        }
    }

    fn handle(&self) -> &ffi::BodyStream {
        // SAFETY: the tag selects the initialized stream, owned by `value`.
        unsafe { &(*self.value.stream.as_ptr()).stream }
    }

    /// Waits until the pump has pulled `items` from the source.
    fn wait_for_pump_to_pull(&self, items: usize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while self.yielded.load(std::sync::atomic::Ordering::SeqCst) < items {
            assert!(
                std::time::Instant::now() < deadline,
                "the pump never pulled {items} items"
            );
            std::thread::yield_now();
        }
    }

    fn cancel(&self) {
        self.host_handle.cancel_producer();
    }

    fn source_dropped_within(&self, bound: std::time::Duration) -> bool {
        self.dropped.recv_timeout(bound).is_ok()
    }

    fn finish(self) {
        drop(self.value);
        drop(self.host_handle);
        drop(self.rt);
    }
}

#[test]
fn a_host_cancel_wins_over_chunks_already_queued_in_the_bridge() {
    let bridge = CancellableBridge::new(3, false);
    bridge.wait_for_pump_to_pull(3);
    bridge.cancel();
    // SAFETY: `bridge` keeps the stream alive; only this thread pulls it.
    unsafe {
        match pull_read_stream_step(bridge.handle()) {
            PulledStep::Failed(error) => assert_eq!(error.code(), ErrorCode::Cancelled),
            other => panic!("expected Failed(Cancelled) before queued chunks, got {other:?}"),
        }
        assert_eq!(pull_read_stream_step(bridge.handle()), PulledStep::Ended);
    }
    assert!(bridge.source_dropped_within(std::time::Duration::from_secs(5)));
    bridge.finish();
}

#[test]
fn a_host_cancel_wins_over_a_queued_end_of_stream() {
    let bridge = CancellableBridge::new(1, true);
    assert!(
        bridge.source_dropped_within(std::time::Duration::from_secs(5)),
        "the pump finishes a short source on its own"
    );
    bridge.cancel();
    // SAFETY: as above.
    unsafe {
        match pull_read_stream_step(bridge.handle()) {
            PulledStep::Failed(error) => assert_eq!(error.code(), ErrorCode::Cancelled),
            other => panic!("expected Failed(Cancelled) before a queued end, got {other:?}"),
        }
    }
    bridge.finish();
}

#[test]
fn a_host_cancel_drops_the_source_while_the_bridge_channel_is_full() {
    // More chunks than the bridge channel holds, and nobody pulls: the pump
    // waits on a full channel, not on its source.
    let bridge = CancellableBridge::new(64, false);
    // The channel's 16 slots plus the item the pump is waiting to send.
    bridge.wait_for_pump_to_pull(17);
    assert!(!bridge.source_dropped_within(std::time::Duration::from_millis(50)));
    bridge.cancel();
    assert!(
        bridge.source_dropped_within(std::time::Duration::from_secs(5)),
        "a cancel must reach a pump blocked on a full channel"
    );
    bridge.finish();
}

#[test]
fn dropping_a_bridged_stream_drops_its_stalled_source() {
    let bridge = CancellableBridge::new(0, false);
    let CancellableBridge {
        rt,
        host_handle,
        value,
        dropped,
        ..
    } = bridge;
    drop(value);
    assert!(
        dropped
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok(),
        "dropping the stream must stop the pump and its stalled source"
    );
    drop(host_handle);
    drop(rt);
}

#[test]
fn read_result_stream_ends_cancelled_when_the_host_cancels_after_read_returned() {
    use futures::StreamExt;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let guard = rt.enter();
    let host_token = tokio_util::sync::CancellationToken::new();
    let host_handle = ffi::cancel_token_to_ffi(host_token.clone());
    // SAFETY: `host_handle` outlives the local token built from it.
    let cancel_guard = ffi::cancel_token_from_ffi(unsafe { &*host_handle.as_ffi_ptr() });
    // A source that stalls after its first chunk, as a stalled origin does.
    let stream: crate::ReadStream = Box::pin(
        futures::stream::iter([Ok(bytes::Bytes::from_static(b"prefix"))])
            .chain(futures::stream::pending()),
    );
    let value = payload::read_result_to_ffi_with_cancel(
        ReadResult::Stream {
            stream,
            info: read_stream_test_info(),
        },
        Some(cancel_guard),
    );
    assert_eq!(value.tag, ffi::ReadResultTag::Stream.to_raw());
    // SAFETY: the tag selects the initialized stream, owned by `value`.
    let handle = unsafe { &(*value.stream.as_ptr()).stream };
    // SAFETY: `value` stays alive and only this test thread pulls the stream.
    unsafe {
        assert_eq!(
            pull_read_stream_step(handle),
            PulledStep::Yielded(b"prefix".to_vec())
        );
    }
    drop(guard);
    // Without the host link, only runtime shutdown would end the next pull.
    // The watchdog shuts the runtime down after a bound, so a regression fails
    // the assertion below instead of hanging the test.
    let (finished, wait) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        let _ = wait.recv_timeout(std::time::Duration::from_secs(5));
        drop(rt);
    });
    host_token.cancel();
    // SAFETY: as above.
    unsafe {
        match pull_read_stream_step(handle) {
            PulledStep::Failed(error) => {
                assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}")
            }
            other => panic!("expected Failed(Cancelled) after host cancel, got {other:?}"),
        }
        assert_eq!(pull_read_stream_step(handle), PulledStep::Ended);
    }
    let _ = finished.send(());
    watchdog.join().unwrap();
    drop(value);
    drop(host_handle);
}

#[test]
fn read_result_stream_source_error_is_reported_as_failed_at_ffi_boundary() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let guard = rt.enter();
    let stream: crate::ReadStream = Box::pin(futures::stream::iter([
        Ok(bytes::Bytes::from_static(b"prefix")),
        Err(Error::new(ErrorCode::Internal, "synthetic source failure")),
        Ok(bytes::Bytes::from_static(b"unreachable")),
    ]));
    let value = payload::read_result_to_ffi(ReadResult::Stream {
        stream,
        info: read_stream_test_info(),
    });
    assert_eq!(value.tag, ffi::ReadResultTag::Stream.to_raw());
    // SAFETY: the tag selects the initialized stream, owned by `value`.
    let handle = unsafe { &(*value.stream.as_ptr()).stream };
    // SAFETY: `value` stays alive and only this test thread pulls the stream.
    unsafe {
        assert_eq!(
            pull_read_stream_step(handle),
            PulledStep::Yielded(b"prefix".to_vec())
        );
        match pull_read_stream_step(handle) {
            PulledStep::Failed(error) => {
                assert_eq!(error.code(), ErrorCode::Internal);
                assert!(error.message().contains("synthetic"));
            }
            other => panic!("expected Failed after source error, got {other:?}"),
        }
        assert_eq!(pull_read_stream_step(handle), PulledStep::Ended);
    }
    drop(value);
    drop(guard);
    drop(rt);
}

#[test]
fn read_result_stream_clean_end_is_reported_as_ended_at_ffi_boundary() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let guard = rt.enter();
    let stream: crate::ReadStream = Box::pin(futures::stream::iter([
        Ok(bytes::Bytes::from_static(b"a")),
        Ok(bytes::Bytes::from_static(b"b")),
    ]));
    let value = payload::read_result_to_ffi(ReadResult::Stream {
        stream,
        info: read_stream_test_info(),
    });
    assert_eq!(value.tag, ffi::ReadResultTag::Stream.to_raw());
    // SAFETY: the tag selects the initialized stream, owned by `value`.
    let handle = unsafe { &(*value.stream.as_ptr()).stream };
    // SAFETY: `value` stays alive and only this test thread pulls the stream.
    unsafe {
        assert_eq!(
            pull_read_stream_step(handle),
            PulledStep::Yielded(b"a".to_vec())
        );
        assert_eq!(
            pull_read_stream_step(handle),
            PulledStep::Yielded(b"b".to_vec())
        );
        assert_eq!(pull_read_stream_step(handle), PulledStep::Ended);
        assert_eq!(pull_read_stream_step(handle), PulledStep::Ended);
    }
    drop(value);
    drop(guard);
    drop(rt);
}

#[test]
fn write_step_round_trips_each_variant() {
    let info = ObjectInfo {
        etag_strength: Default::default(),
        address: crate::address::parse("s3://b/k").unwrap(),
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    };
    let result = WriteResult { info };

    let done = WriteStep::Done(result);
    let back =
        unsafe { payload::write_step_from_ffi(payload::write_step_to_ffi(done.clone())).unwrap() };
    assert_eq!(done, back);

    let redirects = WriteStep::Redirects(WriteRedirectBatch {
        continuation: vec![],
        redirects: vec![],
    });
    let back = unsafe {
        payload::write_step_from_ffi(payload::write_step_to_ffi(redirects.clone())).unwrap()
    };
    assert_eq!(redirects, back);
}

#[test]
fn access_decision_round_trip_with_reason() {
    let original = AccessDecision {
        allowed: false,
        denied_ops: AccessOps {
            read: false,
            write: true,
            delete: false,
            update_metadata: false,
        },
        reason: Some("not allowed".into()),
    };
    let ffi_value = payload::access_decision_to_ffi(original.clone());
    // SAFETY: just constructed.
    let back = unsafe { payload::access_decision_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn capabilities_round_trip_preserves_every_field() {
    let original = Capabilities {
        supports_if_match_write: true,
        supports_no_overwrite_write: true,
        supports_native_metadata_patch: false,
        supports_metadata_rewrite_emulation: true,
        writes_are_atomic: true,
        supports_copy: true,
        supports_rename: false,
        supports_server_side_copy: false,
        supports_server_side_rename: false,
        supports_atomic_rename: false,
        has_real_directories: true,
        supports_list: true,
        wants_list_backed_stat: false,
        supports_recursive_list: true,
        populates_subdirectory_metadata: false,
        supports_version_listing: true,
        version_list_order: Some(VersionListOrder::Newest),
        populates_effective_permissions_on_stat: false,
        supports_access_check: false,
        supports_watch_directory: true,
        watch_directory_kinds: ChangeKindSet {
            created: true,
            modified: true,
            deleted: true,
            metadata_changed: false,
        },
        watch_directory_max_lag: Some(Duration::from_millis(15_000)),
        redirect_size_threshold: Some(8 * 1024 * 1024),
        supports_write: true,
        supports_write_stream: true,
        supports_write_redirect: false,
        supports_delete: true,
        supports_if_match_delete: true,
        list_entry_fields: InfoFields::SIZE | InfoFields::MTIME,
        stat_fields: InfoFields::all(),
        supports_create_directory: false,
        supports_delete_directory: false,
    };
    let ffi_value = capabilities::capabilities_to_ffi(original.clone());
    assert_eq!(
        ffi_value.list_entry_fields,
        original.list_entry_fields.bits()
    );
    assert_eq!(ffi_value.stat_fields, original.stat_fields.bits());
    // SAFETY: just constructed.
    let back = unsafe { capabilities::capabilities_from_ffi(ffi_value).unwrap() };
    assert_eq!(original, back);
}

#[test]
fn connection_id_round_trip_rejects_empty() {
    let original = ConnectionId("00000000-0000-0000-0000-000000000001".to_string());
    let back = unsafe {
        connection::connection_id_from_ffi(connection::connection_id_to_ffi(original.clone()))
            .unwrap()
    };
    assert_eq!(original, back);

    let empty = ffi::ConnectionId {
        id: primitive::str_to_ffi(String::new()),
    };
    let result = unsafe { connection::connection_id_from_ffi(empty) };
    assert!(matches!(
        result,
        Err(ref e) if e.code() == ErrorCode::InvalidArgument
    ));
}

#[test]
fn connection_source_round_trips_each_variant() {
    for original in [
        ConnectionSource::Static {
            layer: ConfigLayer::User,
        },
        ConnectionSource::Runtime { persisted: true },
        ConnectionSource::BrokerDelivered {
            broker_principal: "svc-broker".into(),
        },
    ] {
        let back = unsafe {
            connection::connection_source_from_ffi(connection::connection_source_to_ffi(
                original.clone(),
            ))
            .unwrap()
        };
        assert_eq!(original, back);
    }
}

#[test]
fn config_value_round_trips_each_variant() {
    let cases = [
        ConfigValue::String("text".into()),
        ConfigValue::Int(-12345),
        ConfigValue::Bool(true),
        ConfigValue::Toml("[[policy]]\nid = \"r1\"\n".into()),
    ];
    for original in cases {
        let back = unsafe {
            descriptor::config_value_from_ffi(descriptor::config_value_to_ffi(original.clone()))
                .unwrap()
        };
        assert_eq!(original, back);
    }
}

#[test]
fn config_field_kind_round_trips_each_variant() {
    for original in [
        ConfigFieldKind::Url,
        ConfigFieldKind::Text,
        ConfigFieldKind::Integer,
        ConfigFieldKind::Bool,
        ConfigFieldKind::Path,
        ConfigFieldKind::Enum {
            source: EnumSource::Static(vec!["a".into(), "b".into()]),
        },
        ConfigFieldKind::Enum {
            source: EnumSource::Discovered,
        },
    ] {
        let back = unsafe {
            descriptor::config_field_kind_from_ffi(descriptor::config_field_kind_to_ffi(
                original.clone(),
            ))
            .unwrap()
        };
        assert_eq!(original, back);
    }
}

#[test]
fn descriptor_round_trip_preserves_full_payload() {
    let original = StorageBackendKindDescriptor {
        kind: "s3".into(),
        display_name: "Amazon S3".into(),
        description: Some("AWS S3 backend".into()),
        config_schema: vec![ConfigField {
            key: "bucket".into(),
            display_name: "Bucket".into(),
            kind: ConfigFieldKind::Text,
            required: true,
            default: None,
            help: Some("S3 bucket name".into()),
            example: Some("my-bucket".into()),
            group: None,
            advanced: false,
        }],
        credential_schema: vec![CredentialField {
            key: "access_key".into(),
            display_name: "Access Key".into(),
            default: Some("${AWS_ACCESS_KEY_ID}".into()),
            help: None,
            advanced: false,
        }],
        credential_methods: vec![CredentialMethod {
            key: "static_key".into(),
            display_name: "Static access key".into(),
            fields: vec!["access_key".into()],
            help: None,
            advanced: false,
        }],
        icon: Some(b"icon-bytes".to_vec()),
        supports_runtime_add: true,
        // Exercised in both directions by
        // `each_projection_carries_the_user_metadata_declaration`; a symmetric
        // round trip like this one cannot tell a forwarded value from a
        // constant substituted on both sides.
        supports_user_metadata: true,
    };
    let back = unsafe {
        descriptor::storage_backend_kind_descriptor_from_ffi(
            descriptor::storage_backend_kind_descriptor_to_ffi(original.clone()),
        )
        .unwrap()
    };
    assert_eq!(original, back);
}

#[test]
fn secret_bundle_round_trip_preserves_each_value_kind() {
    let mut fields = HashMap::new();
    fields.insert(
        "password".to_string(),
        SecretValue::Bytes(SecretBytes(b"hunter2".to_vec())),
    );
    fields.insert(
        "oauth".to_string(),
        SecretValue::OAuthToken {
            token: SecretBytes(b"access".to_vec()),
            refresh: Some(SecretBytes(b"refresh".to_vec())),
            expires_at: Some(primitive::system_time_from_unix_ms(1_700_000_000_000)),
        },
    );
    fields.insert("system".to_string(), SecretValue::SystemIdentity);
    let original = SecretBundle { fields };
    let back = unsafe {
        descriptor::secret_bundle_from_ffi(descriptor::secret_bundle_to_ffi(original.clone()))
            .unwrap()
    };
    assert_eq!(original, back);
}

#[test]
fn auth_reason_round_trips_each_variant() {
    for original in [
        AuthReason::NeverAuthenticated,
        AuthReason::RefreshTokenExpired,
        AuthReason::RefreshTokenRevoked,
        AuthReason::CredentialsRotated,
        AuthReason::ManuallyRequested,
        AuthReason::BackendUnreachable,
        AuthReason::Unknown {
            details: "policy-rotated".into(),
        },
    ] {
        let back = unsafe {
            auth::auth_reason_from_ffi(auth::auth_reason_to_ffi(original.clone())).unwrap()
        };
        assert_eq!(original, back);
    }
}

#[test]
fn auth_attempt_round_trip_with_and_without_error() {
    let with_error = AuthAttempt {
        at: primitive::system_time_from_unix_ms(1_700_000_000_000),
        error: Some(Error::new(ErrorCode::AuthCancelled, "user dismissed")),
    };
    let back = unsafe {
        auth::auth_attempt_from_ffi(auth::auth_attempt_to_ffi(with_error.clone())).unwrap()
    };
    assert_eq!(with_error, back);

    let no_error = AuthAttempt {
        at: primitive::system_time_from_unix_ms(1_700_000_001_000),
        error: None,
    };
    let back = unsafe {
        auth::auth_attempt_from_ffi(auth::auth_attempt_to_ffi(no_error.clone())).unwrap()
    };
    assert_eq!(no_error, back);
}

#[test]
fn connection_auth_state_round_trips_each_variant() {
    let cases = [
        ConnectionAuthState::Authenticated {
            last_authenticated_at: primitive::system_time_from_unix_ms(1_700_000_000_000),
            expires_at: Some(primitive::system_time_from_unix_ms(1_700_003_600_000)),
        },
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::RefreshTokenExpired,
            last_attempt: Some(AuthAttempt {
                at: primitive::system_time_from_unix_ms(1_699_999_000_000),
                error: None,
            }),
        },
        ConnectionAuthState::AuthFailed {
            error: Error::new(ErrorCode::CredentialUnavailable, "no password in keyring"),
            attempts: 3,
        },
        ConnectionAuthState::Anonymous,
    ];
    for original in cases {
        let back = unsafe {
            auth::connection_auth_state_from_ffi(auth::connection_auth_state_to_ffi(
                original.clone(),
            ))
            .unwrap()
        };
        assert_eq!(original, back);
    }
}

#[test]
fn connection_round_trip_preserves_full_payload() {
    let original = Connection {
        id: ConnectionId("c-1".into()),
        backend_kind: "s3".into(),
        display_name: "Prod S3".into(),
        source: ConnectionSource::Static {
            layer: ConfigLayer::User,
        },
        capabilities: Capabilities::empty(),
        current_addresses: vec![crate::address::parse("s3://b/").unwrap()],
        auth_state: ConnectionAuthState::Anonymous,
        last_probed: Some(primitive::system_time_from_unix_ms(1_700_000_001_000)),
        user_metadata: HashMap::new(),
        owning_target: Some("s3_prod".into()),
        access_mode: Some("read-only".into()),
        visible: Some(false),
        realm: None,
    };
    let back =
        unsafe { auth::connection_from_ffi(auth::connection_to_ffi(original.clone())).unwrap() };
    assert_eq!(original, back);

    // The absent case is not the same code path: an `Optional` that is not
    // present carries unspecified bytes, and the decoder must answer `None`
    // rather than reading them.
    let unattributed = Connection {
        owning_target: None,
        access_mode: None,
        visible: None,
        ..original
    };
    let back = unsafe {
        auth::connection_from_ffi(auth::connection_to_ffi(unattributed.clone())).unwrap()
    };
    assert_eq!(unattributed, back);
}

fn connection_fixture(owning_target: Option<String>) -> Connection {
    Connection {
        id: ConnectionId("c-1".into()),
        backend_kind: "s3".into(),
        display_name: "Prod S3".into(),
        source: ConnectionSource::Runtime { persisted: false },
        capabilities: Capabilities::empty(),
        current_addresses: vec![],
        auth_state: ConnectionAuthState::Anonymous,
        last_probed: None,
        user_metadata: HashMap::new(),
        owning_target,
        access_mode: None,
        visible: None,
        realm: None,
    }
}

#[test]
fn connection_access_mode_and_visible_are_not_dropped_by_the_decoder() {
    for access_mode in [None, Some("read-only".to_owned()), Some(String::new())] {
        for visible in [None, Some(false), Some(true)] {
            let original = Connection {
                access_mode: access_mode.clone(),
                visible,
                ..connection_fixture(None)
            };
            let encoded = auth::connection_to_ffi(original);
            assert_eq!(encoded.access_mode.present, access_mode.is_some());
            assert_eq!(encoded.visible.present, visible.is_some());
            if let Some(visible) = visible {
                assert_eq!(
                    unsafe { encoded.visible.value.assume_init() },
                    u8::from(visible)
                );
            }

            let decoded = unsafe { auth::connection_from_ffi(encoded).unwrap() };
            assert_eq!(decoded.access_mode, access_mode);
            assert_eq!(decoded.visible, visible);
        }
    }
}

#[test]
fn connection_visible_rejects_invalid_boolean_bytes() {
    for raw in 2..=u8::MAX {
        let mut encoded = auth::connection_to_ffi(connection_fixture(None));
        encoded.visible = ffi::Optional::some(raw);
        let error = unsafe { auth::connection_from_ffi(encoded).unwrap_err() };
        assert_eq!(
            error.code(),
            ErrorCode::InvalidArgument,
            "visible byte {raw}"
        );
    }
}

#[test]
fn absent_connection_visible_ignores_payload_bytes() {
    for raw in 0..=u8::MAX {
        let mut encoded = auth::connection_to_ffi(connection_fixture(None));
        assert!(!encoded.visible.present);
        encoded.visible.value.write(raw);
        let decoded = unsafe { auth::connection_from_ffi(encoded).unwrap() };
        assert_eq!(decoded.visible, None, "absent visible byte {raw}");
    }
}

#[test]
fn an_unset_connection_access_mode_payload_decodes_as_absent() {
    let mut encoded = auth::connection_to_ffi(connection_fixture(None));
    assert!(!encoded.access_mode.present);

    // A C producer can mark a calloc-initialized string present without
    // supplying a stored value. This differs from an encoded empty string.
    encoded.access_mode = ffi::Optional::some(ffi::Str {
        ptr: std::ptr::null_mut(),
        len: 0,
    });

    let decoded = unsafe { auth::connection_from_ffi(encoded).unwrap() };
    assert_eq!(decoded.access_mode, None);
}

/// An UNSET `owning_target` payload on a `Connection` decodes to `None`.
///
/// `present == true` with `ptr == NULL, len == 0` is the shape a C plugin
/// reaches by omission rather than by mistake: `calloc` gives exactly that,
/// so setting `present` on a zero-initialised struct produces it. The
/// producer never wrote the field, so there is no attribution to carry, and
/// `None` is what the row means. Without the guard the row would arrive
/// attributed to a name no layer answers to, and every consumer downstream
/// would decline to act for a locally correct reason, leaving the connection
/// unaddressable where an unattributed row still has its fallbacks.
///
/// The premise is asserted first, because a test that silently stopped
/// building the unset case would keep passing while proving nothing.
#[test]
fn an_unset_connection_owning_target_payload_decodes_as_absent() {
    let mut encoded = auth::connection_to_ffi(connection_fixture(None));

    // The fixture must arrive UNATTRIBUTED, or the overwrite below would not
    // be what makes the payload unset and the test would be proving something
    // about the encoder instead.
    assert!(
        !encoded.owning_target.present,
        "an unattributed fixture must encode to an absent Optional",
    );

    // Overwrite it with the zeroed-but-present shape. The encoder cannot
    // produce this; a C producer does, which is the point.
    encoded.owning_target = ffi::Optional::some(ffi::Str {
        ptr: std::ptr::null_mut(),
        len: 0,
    });

    let decoded = unsafe { auth::connection_from_ffi(encoded).unwrap() };
    assert_eq!(
        decoded.owning_target, None,
        "a payload the producer never wrote is not an attribution",
    );
}

/// A DELIBERATELY empty `owning_target` on a `Connection` survives the ROUND
/// TRIP as `Some("")`, through the real encoder rather than a hand-built `Str`.
///
/// This is the half that distinguishes discriminating on the encoding from
/// testing the decoded length. `str_to_ffi` routes the empty string through
/// `abi_capacity`, which returns a one-element sentinel for a zero length, so
/// `Some(String::new())` on a plugin's `Connection` encodes to
/// `ptr != NULL, len == 0` every time. The encoded assertions below pin that,
/// so the claim rests on this test rather than on a comment elsewhere.
///
/// Losing it would matter: an empty layer instance name is legal at the graph
/// level (neither stack builder nor the TOML config path rejects one) and a
/// Router routes target `""` like any other key, so a decode that read the
/// empty string as absent would discard an attribution the producer made.
#[test]
fn a_deliberately_empty_connection_owning_target_survives_the_round_trip() {
    let encoded = auth::connection_to_ffi(connection_fixture(Some(String::new())));

    // The encoder's own output is the premise: `present`, a non-NULL pointer,
    // and a zero length. If this ever became the calloc shape the decode below
    // would be reading the OTHER case and would pass for the wrong reason.
    assert!(
        encoded.owning_target.present,
        "an attributed fixture must encode to a present Optional",
    );
    // SAFETY: `present` was just asserted, so the payload is initialized.
    let payload = unsafe { &*encoded.owning_target.value.as_ptr() };
    assert!(
        !payload.ptr.is_null(),
        "str_to_ffi must mint the sentinel allocation for an empty string",
    );
    assert_eq!(payload.len, 0, "an empty target encodes to a zero length");

    let decoded = unsafe { auth::connection_from_ffi(encoded).unwrap() };
    assert_eq!(
        decoded.owning_target,
        Some(String::new()),
        "an empty target the producer encoded on purpose must survive",
    );
}

/// `connection_from_ffi` partial-moves its argument field by field, so a field
/// nobody reads is dropped at end of scope: freed correctly, no leak, no double
/// free -- and silently gone, with nothing on the FFI side failing to compile.
/// The whole-value equality above would catch that for `owning_target`; this
/// pins it on its own so the failure names the field rather than the struct.
#[test]
fn connection_owning_target_is_not_dropped_by_the_decoder() {
    let original = connection_fixture(Some("s3_prod".into()));
    let back = unsafe { auth::connection_from_ffi(auth::connection_to_ffi(original)).unwrap() };
    assert_eq!(back.owning_target.as_deref(), Some("s3_prod"));
}

#[test]
fn auth_event_round_trips_each_variant() {
    let connection = Connection {
        id: ConnectionId("c-1".into()),
        backend_kind: "s3".into(),
        display_name: "Prod S3".into(),
        source: ConnectionSource::Static {
            layer: ConfigLayer::User,
        },
        capabilities: Capabilities::empty(),
        current_addresses: vec![],
        auth_state: ConnectionAuthState::Authenticated {
            last_authenticated_at: primitive::system_time_from_unix_ms(1_700_000_000_000),
            expires_at: None,
        },
        last_probed: None,
        user_metadata: HashMap::new(),
        owning_target: None,
        access_mode: Some("read-only".into()),
        visible: Some(false),
        realm: None,
    };
    let cases = [
        AuthEvent::OpenBrowser {
            url: "https://idp.example.com/auth".into(),
            expires_at: primitive::system_time_from_unix_ms(1_700_000_300_000),
        },
        AuthEvent::DeviceCode {
            user_code: "ABC-DEF".into(),
            verification_url: "https://idp.example.com/device".into(),
            expires_at: primitive::system_time_from_unix_ms(1_700_000_300_000),
            interval: Duration::from_secs(5),
        },
        AuthEvent::Progress {
            message: "polling token endpoint".into(),
        },
        AuthEvent::Succeeded {
            connection: Box::new(connection.clone()),
            credentials: None,
        },
        AuthEvent::Succeeded {
            connection: Box::new(connection),
            credentials: Some({
                let mut bundle = SecretBundle::default();
                bundle.fields.insert(
                    "oauth".into(),
                    SecretValue::OAuthToken {
                        token: SecretBytes(b"access-xyz".to_vec()),
                        refresh: Some(SecretBytes(b"refresh-abc".to_vec())),
                        expires_at: Some(primitive::system_time_from_unix_ms(1_700_000_900_000)),
                    },
                );
                bundle.fields.insert(
                    "api_key".into(),
                    SecretValue::Bytes(SecretBytes(b"sk-test".to_vec())),
                );
                bundle
                    .fields
                    .insert("anon".into(), SecretValue::SystemIdentity);
                bundle
            }),
        },
        AuthEvent::Failed {
            error: Error::new(ErrorCode::AuthCancelled, "user dismissed"),
        },
        AuthEvent::Cancelled,
    ];
    for original in cases {
        let back = unsafe {
            auth::auth_event_from_ffi(auth::auth_event_to_ffi(original.clone())).unwrap()
        };
        assert_eq!(original, back);
    }
}

#[test]
fn backend_change_event_round_trips_each_variant() {
    let cases = [
        BackendChangeEvent::Object {
            address: Url::parse("test://root/foo/bar.bin").unwrap(),
            kind: ChangeKind::Created,
            etag: Some("\"abc\"".into()),
            version: None,
            size: None,
            mtime: None,
            at: primitive::system_time_from_unix_ms(1_700_000_000_000),
        },
        BackendChangeEvent::Lapsed {
            since: Some(primitive::system_time_from_unix_ms(1_699_999_000_000)),
        },
        BackendChangeEvent::Lapsed { since: None },
    ];
    for original in cases {
        let back = unsafe {
            change::backend_change_event_from_ffi(change::backend_change_event_to_ffi(
                original.clone(),
            ))
            .unwrap()
        };
        assert_eq!(original, back);
    }
}

/// End-to-end exercise of the stream adapter: build an
/// `ffi::AuthEventStream` whose plugin-state is a Rust `Vec` of
/// preconstructed events, hand it to `marshal::auth::AuthEventStream`,
/// and assert the iterator yields the expected sequence.
#[test]
fn auth_event_stream_iterator_yields_expected_sequence_then_ends() {
    struct State {
        events: std::vec::IntoIter<AuthEvent>,
    }

    unsafe extern "C" fn next_fn(
        state: *mut std::ffi::c_void,
        out_item: *mut ffi::AuthEvent,
        _out_error: *mut ffi::Error,
    ) -> u32 {
        unsafe {
            let state = &mut *(state as *mut State);
            match state.events.next() {
                Some(event) => {
                    std::ptr::write(out_item, auth::auth_event_to_ffi(event));
                    ffi::StreamStep::Yielded.to_raw()
                }
                None => ffi::StreamStep::Ended.to_raw(),
            }
        }
    }

    unsafe extern "C" fn drop_fn(state: *mut std::ffi::c_void) {
        unsafe {
            drop(Box::from_raw(state as *mut State));
        }
    }

    let events = vec![
        AuthEvent::Progress {
            message: "step 1".into(),
        },
        AuthEvent::Progress {
            message: "step 2".into(),
        },
        AuthEvent::Cancelled,
    ];
    let state = Box::new(State {
        events: events.clone().into_iter(),
    });
    let ffi_stream = ffi::AuthEventStream {
        state: Box::into_raw(state) as *mut std::ffi::c_void,
        next_fn,
        drop_fn,
    };

    let mut iter = unsafe { auth::AuthEventStream::from_ffi(ffi_stream) };
    let collected: Vec<_> = (&mut iter).collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(events, collected);
    assert!(iter.next().is_none());
}

/// A failing stream surfaces the error and short-circuits.
#[test]
fn auth_event_stream_iterator_surfaces_failure_then_ends() {
    struct State {
        yielded: bool,
    }

    unsafe extern "C" fn next_fn(
        state: *mut std::ffi::c_void,
        _out_item: *mut ffi::AuthEvent,
        out_error: *mut ffi::Error,
    ) -> u32 {
        unsafe {
            let state = &mut *(state as *mut State);
            if !state.yielded {
                state.yielded = true;
                std::ptr::write(
                    out_error,
                    error::to_ffi(&Error::new(ErrorCode::Transient, "lost connection")),
                );
                ffi::StreamStep::Failed.to_raw()
            } else {
                ffi::StreamStep::Ended.to_raw()
            }
        }
    }

    unsafe extern "C" fn drop_fn(state: *mut std::ffi::c_void) {
        unsafe {
            drop(Box::from_raw(state as *mut State));
        }
    }

    let state = Box::new(State { yielded: false });
    let ffi_stream = ffi::AuthEventStream {
        state: Box::into_raw(state) as *mut std::ffi::c_void,
        next_fn,
        drop_fn,
    };
    let mut iter = unsafe { auth::AuthEventStream::from_ffi(ffi_stream) };
    let first = iter.next().unwrap();
    assert!(first.is_err());
    assert_eq!(first.unwrap_err().code(), ErrorCode::Transient);
    assert!(iter.next().is_none());
}

/// The stream's `drop_fn` runs even if the iterator is dropped
/// mid-way without exhausting the stream.
#[test]
fn auth_event_stream_drop_fn_runs_on_early_termination() {
    struct State {
        drops_seen: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        events: std::vec::IntoIter<AuthEvent>,
    }

    unsafe extern "C" fn next_fn(
        state: *mut std::ffi::c_void,
        out_item: *mut ffi::AuthEvent,
        _out_error: *mut ffi::Error,
    ) -> u32 {
        unsafe {
            let state = &mut *(state as *mut State);
            match state.events.next() {
                Some(event) => {
                    std::ptr::write(out_item, auth::auth_event_to_ffi(event));
                    ffi::StreamStep::Yielded.to_raw()
                }
                None => ffi::StreamStep::Ended.to_raw(),
            }
        }
    }

    unsafe extern "C" fn drop_fn(state: *mut std::ffi::c_void) {
        unsafe {
            let state = Box::from_raw(state as *mut State);
            state
                .drops_seen
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    let drops_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let state = Box::new(State {
        drops_seen: drops_seen.clone(),
        events: vec![
            AuthEvent::Progress {
                message: "step 1".into(),
            },
            AuthEvent::Progress {
                message: "step 2".into(),
            },
            AuthEvent::Cancelled,
        ]
        .into_iter(),
    });
    let ffi_stream = ffi::AuthEventStream {
        state: Box::into_raw(state) as *mut std::ffi::c_void,
        next_fn,
        drop_fn,
    };
    {
        let mut iter = unsafe { auth::AuthEventStream::from_ffi(ffi_stream) };
        let _first = iter.next().unwrap().unwrap();
    }
    assert_eq!(
        drops_seen.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "drop_fn must run exactly once on early termination",
    );
}

#[test]
fn connection_request_round_trip() {
    let mut config = HashMap::new();
    config.insert(
        "region".to_string(),
        ConfigValue::String("us-west-2".into()),
    );
    config.insert("retries".to_string(), ConfigValue::Int(5));

    let mut creds = HashMap::new();
    creds.insert(
        "access_key".to_string(),
        SecretValue::Bytes(SecretBytes(b"AK".to_vec())),
    );

    let original = ConnectionRequest {
        backend_kind: "s3".into(),
        config,
        credentials: SecretBundle { fields: creds },
        persist: true,
        display_name: Some("Prod S3".into()),
    };
    let back = unsafe {
        descriptor::connection_request_from_ffi(descriptor::connection_request_to_ffi(
            original.clone(),
        ))
        .unwrap()
    };
    assert_eq!(original, back);
}

/// The `Result<T>` constructors set the discriminant correctly
/// and initialize the matching payload. The values drop normally
/// at end of scope; `Result<T>: Drop` releases the active variant
/// (the inline `u32` is trivial; the `Error` payload's message
/// buffer is freed via `Error: Drop`).
#[test]
fn result_constructors_track_discriminant() {
    let ok: ffi::Result<u32> = ffi::Result::ok(42);
    assert_eq!(ok.tag, ffi::ResultTag::Ok);
    assert!(ok.is_ok());

    let err: ffi::Result<u32> =
        ffi::Result::err(error::to_ffi(&Error::new(ErrorCode::Cancelled, "test")));
    assert_eq!(err.tag, ffi::ResultTag::Err);
    assert!(err.is_err());
}

// -----------------------------------------------------------------
// marshal::HostCallbacks
// -----------------------------------------------------------------

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Build a stub `ffi::HostCallbacks` whose function pointers we
/// control so we can drive `marshal::HostCallbacks` deterministically
/// from tests.
struct StubHost {
    secrets: std::sync::Mutex<HashMap<(String, String, String), SecretBytes>>,
    refresh_calls: AtomicU32,
    log_calls: AtomicU32,
    counter_value: AtomicU32,
    invoke_twice: AtomicBool,
    contended: AtomicBool,
    last_lock_timeout_ms: AtomicU64,
}

impl StubHost {
    fn new() -> Box<Self> {
        Box::new(Self {
            secrets: std::sync::Mutex::new(HashMap::new()),
            refresh_calls: AtomicU32::new(0),
            log_calls: AtomicU32::new(0),
            counter_value: AtomicU32::new(0),
            invoke_twice: AtomicBool::new(false),
            contended: AtomicBool::new(false),
            last_lock_timeout_ms: AtomicU64::new(0),
        })
    }

    #[allow(clippy::borrowed_box)]
    fn callbacks(self: &Box<Self>) -> ffi::HostCallbacks {
        ffi::HostCallbacks {
            struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
            host_state: std::ptr::from_ref::<Self>(&**self) as *mut core::ffi::c_void,
            secret_get: stub_secret_get,
            secret_put: stub_secret_put,
            secret_delete: stub_secret_delete,
            auth_refresh_lock_with_refresh: stub_auth_refresh,
            host_kind: ffi::HostKindV1::Library as u32,
            log: stub_log,
            metrics: std::ptr::null(),
            counter: None,
            tracer: std::ptr::null(),
            auth_refresh_lock_try_with_refresh: Some(stub_auth_refresh_try),
            token_rotated: None,
        }
    }
}

unsafe extern "C" fn stub_log(
    state: *mut core::ffi::c_void,
    _level: u8,
    _target: *const ffi::Str,
    _message: *const ffi::Str,
) {
    // SAFETY: callbacks() supplies the live StubHost as state.
    unsafe { &*state.cast::<StubHost>() }
        .log_calls
        .fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn stub_counter(
    state: *mut core::ffi::c_void,
    _name: *const ffi::Str,
    _labels: *const ffi::MetricLabel,
    _label_count: usize,
    value: u64,
) {
    // SAFETY: callbacks() supplies the live StubHost as state.
    unsafe { &*state.cast::<StubHost>() }
        .counter_value
        .fetch_add(value.try_into().unwrap(), Ordering::SeqCst);
}

const fn registration_table() -> ffi::HostCallbacks {
    ffi::HostCallbacks {
        struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
        host_state: std::ptr::null_mut(),
        secret_get: stub_secret_get,
        secret_put: stub_secret_put,
        secret_delete: stub_secret_delete,
        auth_refresh_lock_with_refresh: stub_auth_refresh,
        host_kind: ffi::HostKindV1::Library as u32,
        log: stub_log,
        counter: None,
        tracer: std::ptr::null(),
        auth_refresh_lock_try_with_refresh: None,
        metrics: std::ptr::null(),
        token_rotated: None,
    }
}

static REFUSAL_LOGS: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" fn refusal_log(
    _state: *mut core::ffi::c_void,
    level: u8,
    _target: *const ffi::Str,
    message: *const ffi::Str,
) {
    assert_eq!(level, ffi::LogLevelV1::Warn as u8);
    // SAFETY: HostCallbacks::log lends valid message bytes for this call.
    let message = unsafe { &*message };
    let message = unsafe { std::slice::from_raw_parts(message.ptr.cast(), message.len) };
    let message = std::str::from_utf8(message).unwrap();
    assert!(message.contains("different host identity"));
    assert!(message.contains("exactly one runtime copy loads a plugin file; other copies import"));
    REFUSAL_LOGS.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn host_registration_binds_identity_and_restores_equivalent_table() {
    static FIRST: ffi::HostCallbacks = registration_table();
    static BROKER: ffi::HostCallbacks = ffi::HostCallbacks {
        host_kind: ffi::HostKindV1::Broker as u32,
        ..registration_table()
    };
    static STATE: u8 = 0;
    static OTHER_STATE: ffi::HostCallbacks = ffi::HostCallbacks {
        host_state: std::ptr::from_ref(&STATE).cast_mut().cast(),
        ..registration_table()
    };
    static OTHER_LOG: ffi::HostCallbacks = ffi::HostCallbacks {
        log: refusal_log,
        ..registration_table()
    };
    let slot = AtomicPtr::new(std::ptr::null_mut());
    // SAFETY: all tables are static; comparison does not invoke the callbacks.
    unsafe {
        assert_eq!(
            bind_once(&slot, std::ptr::null()),
            HostRegistration::AlreadyBound
        );
        assert!(slot.load(Ordering::SeqCst).is_null());
        assert_eq!(bind_once(&slot, &FIRST), HostRegistration::Bound);
        assert_eq!(bind_once(&slot, &FIRST), HostRegistration::AlreadyBound);
        assert_ne!(std::ptr::from_ref(&FIRST), std::ptr::from_ref(&BROKER));
        assert_eq!(bind_once(&slot, &BROKER), HostRegistration::AlreadyBound);
        assert_eq!(
            slot.load(Ordering::SeqCst).cast_const(),
            std::ptr::from_ref(&BROKER)
        );
        for candidate in [&OTHER_STATE, &OTHER_LOG] {
            assert_eq!(
                bind_once(&slot, candidate),
                HostRegistration::Conflict { bound: &BROKER }
            );
            assert_eq!(
                slot.load(Ordering::SeqCst).cast_const(),
                std::ptr::from_ref(&BROKER)
            );
        }
        assert_eq!(
            bind_once(&slot, std::ptr::null()),
            HostRegistration::AlreadyBound
        );
        assert_eq!(
            slot.load(Ordering::SeqCst).cast_const(),
            std::ptr::from_ref(&BROKER)
        );
    }
}

#[test]
fn host_identity_respects_declared_prefix_and_ignores_counter() {
    #[repr(C)]
    struct Prefix {
        struct_size: usize,
        host_state: *mut core::ffi::c_void,
        secret_get: ffi::HostSecretGetFn,
        secret_put: ffi::HostSecretPutFn,
        secret_delete: ffi::HostSecretDeleteFn,
        auth_refresh_lock_with_refresh: ffi::HostAuthRefreshLockFn,
        host_kind: u32,
    }
    let prefix = Prefix {
        struct_size: std::mem::offset_of!(ffi::HostCallbacks, log),
        host_state: std::ptr::null_mut(),
        secret_get: stub_secret_get,
        secret_put: stub_secret_put,
        secret_delete: stub_secret_delete,
        auth_refresh_lock_with_refresh: stub_auth_refresh,
        host_kind: ffi::HostKindV1::Library as u32,
    };
    unsafe extern "C" fn counter(
        _state: *mut core::ffi::c_void,
        _name: *const ffi::Str,
        _labels: *const ffi::MetricLabel,
        _label_count: usize,
        _value: u64,
    ) {
    }
    let full = registration_table();
    let with_counter = ffi::HostCallbacks {
        counter: Some(counter),
        ..registration_table()
    };
    let other_log = ffi::HostCallbacks {
        log: refusal_log,
        ..registration_table()
    };
    let other_state = Prefix {
        host_state: std::ptr::from_ref(&full).cast_mut().cast(),
        ..prefix
    };
    let prefix = std::ptr::from_ref(&prefix).cast();
    let other_state = std::ptr::from_ref(&other_state).cast();
    let slot = AtomicPtr::new(std::ptr::null_mut());
    // SAFETY: each table has the initialized bytes its prefix advertises and
    // outlives the local registration slot. Comparison never invokes callbacks.
    unsafe {
        assert!(same_host(prefix, &full));
        assert!(same_host(&full, prefix));
        assert!(same_host(&other_log, prefix));
        assert!(same_host(&full, &with_counter));
        assert!(!same_host(&full, &other_log));
        assert!(!same_host(prefix, other_state));
        assert!(!same_host(other_state, prefix));
        assert_eq!(bind_once(&slot, prefix), HostRegistration::Bound);
        assert_eq!(bind_once(&slot, &full), HostRegistration::AlreadyBound);
        assert_eq!(bind_once(&slot, prefix), HostRegistration::AlreadyBound);
        assert_eq!(
            bind_once(&slot, other_state),
            HostRegistration::Conflict { bound: prefix }
        );
        assert_eq!(slot.load(Ordering::SeqCst).cast_const(), prefix);
    }
}

#[test]
fn plugin_init_refusal_logs_only_through_rejecting_table() {
    // Registration is permanent for an image. Isolate it from parallel tests
    // that use the linked copy's host callbacks.
    const CHILD: &str = "OVSTORAGE_PLUGIN_HOST_REFUSAL_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "marshal::tests::plugin_init_refusal_logs_only_through_rejecting_table",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "host refusal test failed: {status}");
        return;
    }
    static BOUND_LOGS: AtomicU32 = AtomicU32::new(0);
    unsafe extern "C" fn bound_log(
        _state: *mut core::ffi::c_void,
        level: u8,
        _target: *const ffi::Str,
        _message: *const ffi::Str,
    ) {
        if level >= ffi::LogLevelV1::Warn as u8 {
            BOUND_LOGS.fetch_add(1, Ordering::SeqCst);
        }
    }
    static BOUND: ffi::HostCallbacks = ffi::HostCallbacks {
        log: bound_log,
        ..registration_table()
    };
    static REJECTING: ffi::HostCallbacks = ffi::HostCallbacks {
        log: refusal_log,
        ..registration_table()
    };
    // SAFETY: both tables are fully initialized statics with process-lifetime callbacks.
    let refused = unsafe {
        assert!(crate::thunks_v2::bind_host_or_refuse(&BOUND).is_none());
        assert!(crate::thunks_v2::bind_host_or_refuse(&BOUND).is_none());
        crate::thunks_v2::bind_host_or_refuse(&REJECTING).expect("different host refused")
    };
    assert_eq!(
        refused.struct_size,
        std::mem::size_of::<ffi::PluginInitResultV1>()
    );
    assert_eq!(refused.abi_version, ffi::OVSTORAGE_PLUGIN_ABI_V2_VERSION);
    assert!(refused.plugin_state.is_null());
    assert_eq!(
        refused.plugin_vtable,
        &crate::thunks_v2::PLUGIN_VTABLE as *const _
    );
    assert!(refused.kinds.is_null());
    assert_eq!(refused.kind_count, 0);
    assert_eq!(REFUSAL_LOGS.load(Ordering::SeqCst), 1);
    assert_eq!(BOUND_LOGS.load(Ordering::SeqCst), 0);
    assert_eq!(
        REGISTERED_HOST.load(Ordering::SeqCst).cast_const(),
        std::ptr::from_ref(&BOUND)
    );
}

unsafe fn read_key(key: *const ffi::SecretKey) -> (String, String, String) {
    unsafe {
        let key = &*key;
        let backend_kind = std::str::from_utf8(std::slice::from_raw_parts(
            key.backend_kind.ptr as *const u8,
            key.backend_kind.len,
        ))
        .unwrap()
        .to_owned();
        let connection_id = std::str::from_utf8(std::slice::from_raw_parts(
            key.connection_id.id.ptr as *const u8,
            key.connection_id.id.len,
        ))
        .unwrap()
        .to_owned();
        let field = std::str::from_utf8(std::slice::from_raw_parts(
            key.field.ptr as *const u8,
            key.field.len,
        ))
        .unwrap()
        .to_owned();
        (backend_kind, connection_id, field)
    }
}

unsafe extern "C" fn stub_secret_get(
    state: *mut core::ffi::c_void,
    key: *const ffi::SecretKey,
    out_value: *mut ffi::Optional<ffi::SecretBytes>,
) -> *mut ffi::Error {
    unsafe {
        let host = &*(state as *const StubHost);
        let parsed = read_key(key);
        let map = host.secrets.lock().unwrap();
        let opt = match map.get(&parsed) {
            Some(secret) => ffi::Optional::some(descriptor::secret_bytes_to_ffi(secret.clone())),
            None => ffi::Optional::none(),
        };
        std::ptr::write(out_value, opt);
        std::ptr::null_mut()
    }
}

unsafe extern "C" fn stub_secret_put(
    state: *mut core::ffi::c_void,
    key: *const ffi::SecretKey,
    value: *const ffi::SecretBytes,
) -> *mut ffi::Error {
    unsafe {
        let host = &*(state as *const StubHost);
        let parsed = read_key(key);
        let bytes = std::slice::from_raw_parts((*value).bytes.ptr, (*value).bytes.len).to_vec();
        host.secrets
            .lock()
            .unwrap()
            .insert(parsed, SecretBytes(bytes));
        std::ptr::null_mut()
    }
}

unsafe extern "C" fn stub_secret_delete(
    state: *mut core::ffi::c_void,
    key: *const ffi::SecretKey,
) -> *mut ffi::Error {
    unsafe {
        let host = &*(state as *const StubHost);
        host.secrets.lock().unwrap().remove(&read_key(key));
        std::ptr::null_mut()
    }
}

unsafe extern "C" fn stub_auth_refresh(
    state: *mut core::ffi::c_void,
    _backend_kind: *const ffi::Str,
    _connection_id: *const ffi::ConnectionId,
    _freshness_window_ms: u64,
    refresh_state: *mut core::ffi::c_void,
    refresh_fn: ffi::HostRefreshFn,
) -> *mut ffi::Error {
    unsafe {
        let host = &*(state as *const StubHost);
        host.refresh_calls.fetch_add(1, Ordering::SeqCst);
        let err = refresh_fn(refresh_state);
        if err.is_null() && host.invoke_twice.load(Ordering::SeqCst) {
            refresh_fn(refresh_state)
        } else {
            err
        }
    }
}

unsafe extern "C" fn stub_auth_refresh_try(
    state: *mut core::ffi::c_void,
    _backend_kind: *const ffi::Str,
    _connection_id: *const ffi::ConnectionId,
    _freshness_window_ms: u64,
    lock_timeout_ms: u64,
    refresh_state: *mut core::ffi::c_void,
    refresh_fn: ffi::HostRefreshFn,
    out_acquired: *mut bool,
) -> *mut ffi::Error {
    unsafe {
        let host = &*(state as *const StubHost);
        host.last_lock_timeout_ms
            .store(lock_timeout_ms, Ordering::SeqCst);
        if host.contended.load(Ordering::SeqCst) {
            *out_acquired = false;
            return std::ptr::null_mut();
        }
        host.refresh_calls.fetch_add(1, Ordering::SeqCst);
        let err = refresh_fn(refresh_state);
        *out_acquired = true;
        if err.is_null() && host.invoke_twice.load(Ordering::SeqCst) {
            refresh_fn(refresh_state)
        } else {
            err
        }
    }
}

#[test]
fn host_callbacks_auth_refresh_try_acquired_invokes_closure_once() {
    let stub = StubHost::new();
    let cb = stub.callbacks();
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    let invocations = Cell::new(0);
    let result = host
        .auth_refresh_lock_try_with_refresh(
            "nucleus",
            &ConnectionId("c-1".into()),
            Duration::from_secs(60),
            Duration::from_millis(1234),
            || {
                invocations.set(invocations.get() + 1);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(result, RefreshLockAttempt::Acquired);
    assert_eq!(invocations.get(), 1);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(stub.last_lock_timeout_ms.load(Ordering::SeqCst), 1234);
}

#[test]
fn host_callbacks_auth_refresh_try_contended_does_not_invoke_closure() {
    let stub = StubHost::new();
    stub.contended.store(true, Ordering::SeqCst);
    let cb = stub.callbacks();
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    let invocations = Cell::new(0);
    let result = host
        .auth_refresh_lock_try_with_refresh(
            "nucleus",
            &ConnectionId("c-1".into()),
            Duration::from_secs(60),
            Duration::from_millis(27),
            || {
                invocations.set(invocations.get() + 1);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(result, RefreshLockAttempt::Contended);
    assert_eq!(invocations.get(), 0);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stub.last_lock_timeout_ms.load(Ordering::SeqCst), 27);
}

#[test]
fn host_callbacks_auth_refresh_try_rejects_contention_after_invoking_closure() {
    unsafe extern "C" fn refresh_then_report_contention(
        _state: *mut core::ffi::c_void,
        _backend_kind: *const ffi::Str,
        _connection_id: *const ffi::ConnectionId,
        _freshness_window_ms: u64,
        _lock_timeout_ms: u64,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
        out_acquired: *mut bool,
    ) -> *mut ffi::Error {
        unsafe {
            let err = refresh_fn(refresh_state);
            *out_acquired = false;
            err
        }
    }

    let stub = StubHost::new();
    let mut cb = stub.callbacks();
    cb.auth_refresh_lock_try_with_refresh = Some(refresh_then_report_contention);
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    for fails in [false, true] {
        let invocations = Cell::new(0);
        let err = host
            .auth_refresh_lock_try_with_refresh(
                "nucleus",
                &ConnectionId("c-1".into()),
                Duration::ZERO,
                Duration::ZERO,
                || {
                    invocations.set(invocations.get() + 1);
                    if fails {
                        Err(Error::new(ErrorCode::Transient, "lost network"))
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap_err();
        assert_eq!(invocations.get(), 1);
        if fails {
            // On an error return, out_acquired has no meaning.
            assert_eq!(err.code(), ErrorCode::Transient);
            assert_eq!(err.message(), "lost network");
        } else {
            assert_eq!(err.code(), ErrorCode::Internal);
            assert_eq!(
                err.message(),
                "host reported auth-refresh lock contention after invoking the closure"
            );
        }
    }
}

#[test]
fn host_callbacks_auth_refresh_try_propagates_error_and_clamps_timeout() {
    let stub = StubHost::new();
    let cb = stub.callbacks();
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    let err = host
        .auth_refresh_lock_try_with_refresh(
            "nucleus",
            &ConnectionId("c-1".into()),
            Duration::ZERO,
            Duration::MAX,
            || Err(Error::new(ErrorCode::Transient, "lost network")),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient);
    assert_eq!(err.message(), "lost network");
    assert_eq!(stub.last_lock_timeout_ms.load(Ordering::SeqCst), u64::MAX);
}

#[test]
fn host_callbacks_auth_refresh_try_null_slot_uses_serialized_legacy_callback() {
    let stub = StubHost::new();
    let mut cb = stub.callbacks();
    cb.auth_refresh_lock_try_with_refresh = None;
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    let invocations = Cell::new(0);
    let result = host
        .auth_refresh_lock_try_with_refresh(
            "nucleus",
            &ConnectionId("c-1".into()),
            Duration::ZERO,
            Duration::ZERO,
            || {
                invocations.set(invocations.get() + 1);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(result, RefreshLockAttempt::Acquired);
    assert_eq!(invocations.get(), 1);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);

    let result = host
        .auth_refresh_lock_try_with_refresh(
            "nucleus",
            &ConnectionId("c-1".into()),
            Duration::ZERO,
            Duration::ZERO,
            || {
                invocations.set(invocations.get() + 1);
                Err(Error::new(ErrorCode::Transient, "lost network"))
            },
        )
        .unwrap_err();
    assert_eq!(result.code(), ErrorCode::Transient);
    assert_eq!(result.message(), "lost network");
    assert_eq!(invocations.get(), 2);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn host_callbacks_accept_a_shorter_allocation_without_try_lock_slot() {
    #[repr(C)]
    struct LegacyHostCallbacks {
        struct_size: usize,
        host_state: *mut core::ffi::c_void,
        secret_get: ffi::HostSecretGetFn,
        secret_put: ffi::HostSecretPutFn,
        secret_delete: ffi::HostSecretDeleteFn,
        auth_refresh_lock_with_refresh: ffi::HostAuthRefreshLockFn,
        host_kind: u32,
        log: ffi::HostLogFn,
        counter: Option<ffi::HostCounterFn>,
        tracer: *const ffi::HostTracerV1,
    }
    let stub = StubHost::new();
    let cb = stub.callbacks();
    let legacy = LegacyHostCallbacks {
        struct_size: std::mem::size_of::<LegacyHostCallbacks>(),
        host_state: cb.host_state,
        secret_get: cb.secret_get,
        secret_put: cb.secret_put,
        secret_delete: cb.secret_delete,
        auth_refresh_lock_with_refresh: cb.auth_refresh_lock_with_refresh,
        host_kind: cb.host_kind,
        log: cb.log,
        counter: cb.counter,
        tracer: cb.tracer,
    };
    assert_eq!(
        legacy.struct_size,
        std::mem::offset_of!(ffi::HostCallbacks, auth_refresh_lock_try_with_refresh)
    );
    // SAFETY: the allocation contains exactly the advertised initialized prefix;
    // its callbacks and host state remain valid throughout the wrapper's lifetime.
    let host = unsafe { HostCallbacks::from_raw(std::ptr::from_ref(&legacy).cast()).unwrap() };
    let invocations = Cell::new(0);
    let result = host
        .auth_refresh_lock_try_with_refresh(
            "nucleus",
            &ConnectionId("c-1".into()),
            Duration::ZERO,
            Duration::from_millis(27),
            || {
                invocations.set(invocations.get() + 1);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(result, RefreshLockAttempt::Acquired);
    assert_eq!(invocations.get(), 1);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(stub.last_lock_timeout_ms.load(Ordering::SeqCst), 0);

    let result = host
        .auth_refresh_lock_try_with_refresh(
            "nucleus",
            &ConnectionId("c-1".into()),
            Duration::ZERO,
            Duration::ZERO,
            || {
                invocations.set(invocations.get() + 1);
                Err(Error::new(ErrorCode::Transient, "lost network"))
            },
        )
        .unwrap_err();
    assert_eq!(result.code(), ErrorCode::Transient);
    assert_eq!(result.message(), "lost network");
    assert_eq!(invocations.get(), 2);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn host_callbacks_auth_refresh_slots_reject_double_invocation() {
    let stub = StubHost::new();
    stub.invoke_twice.store(true, Ordering::SeqCst);
    let cb = stub.callbacks();
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    let invocations = Cell::new(0);
    for bounded in [false, true] {
        let refresh = || {
            invocations.set(invocations.get() + 1);
            Ok(())
        };
        let err = if bounded {
            host.auth_refresh_lock_try_with_refresh(
                "nucleus",
                &ConnectionId("c-1".into()),
                Duration::ZERO,
                Duration::ZERO,
                refresh,
            )
            .unwrap_err()
        } else {
            host.auth_refresh_lock_with_refresh(
                "nucleus",
                &ConnectionId("c-1".into()),
                Duration::ZERO,
                refresh,
            )
            .unwrap_err()
        };
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(err.message(), "host invoked the auth-refresh closure twice");
    }
    assert_eq!(invocations.get(), 2);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn host_callbacks_wrapper_is_send_and_sync() {
    // Plugin code holds the wrapper across threads and `.await` points.
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HostCallbacks<'static>>();
}

#[test]
fn host_callbacks_keyring_round_trip() {
    let stub = StubHost::new();
    let cb = stub.callbacks();
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    let connection_id = ConnectionId("c-1".into());

    // Miss returns None.
    let miss = host.secret_get("s3", &connection_id, "access_key").unwrap();
    assert!(miss.is_none());

    // Put + get round-trips bytes.
    host.secret_put(
        "s3",
        &connection_id,
        "access_key",
        &SecretBytes(b"hunter2".to_vec()),
    )
    .unwrap();
    let hit = host
        .secret_get("s3", &connection_id, "access_key")
        .unwrap()
        .expect("expected stored secret");
    assert_eq!(hit, SecretBytes(b"hunter2".to_vec()));

    // Delete drops it.
    host.secret_delete("s3", &connection_id, "access_key")
        .unwrap();
    let after_delete = host.secret_get("s3", &connection_id, "access_key").unwrap();
    assert!(after_delete.is_none());
}

#[test]
fn host_callbacks_auth_refresh_invokes_closure_once() {
    let stub = StubHost::new();
    let cb = stub.callbacks();
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    let connection_id = ConnectionId("c-1".into());

    let invocations = Cell::new(0u32);
    host.auth_refresh_lock_with_refresh(
        "nucleus",
        &connection_id,
        std::time::Duration::from_secs(60),
        || {
            invocations.set(invocations.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(invocations.get(), 1);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn host_callbacks_auth_refresh_propagates_error() {
    let stub = StubHost::new();
    let cb = stub.callbacks();
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    let connection_id = ConnectionId("c-1".into());

    let result = host.auth_refresh_lock_with_refresh(
        "nucleus",
        &connection_id,
        std::time::Duration::from_secs(60),
        || Err(Error::new(ErrorCode::Transient, "lost network")),
    );
    let err = result.unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient);
    assert_eq!(err.message(), "lost network");
}

#[test]
fn host_callbacks_accept_a_shorter_allocation_without_counter_slot() {
    #[repr(C)]
    struct LegacyHostCallbacks {
        struct_size: usize,
        host_state: *mut core::ffi::c_void,
        secret_get: ffi::HostSecretGetFn,
        secret_put: ffi::HostSecretPutFn,
        secret_delete: ffi::HostSecretDeleteFn,
        auth_refresh_lock_with_refresh: ffi::HostAuthRefreshLockFn,
        host_kind: u32,
        log: ffi::HostLogFn,
    }
    let stub = StubHost::new();
    let cb = stub.callbacks();
    let legacy = LegacyHostCallbacks {
        struct_size: std::mem::size_of::<LegacyHostCallbacks>(),
        host_state: cb.host_state,
        secret_get: cb.secret_get,
        secret_put: cb.secret_put,
        secret_delete: cb.secret_delete,
        auth_refresh_lock_with_refresh: cb.auth_refresh_lock_with_refresh,
        host_kind: cb.host_kind,
        log: cb.log,
    };
    // The legacy prefix ends at `log`; the next field in the current table
    // is `counter`, so a host advertising only through `log` stops there.
    assert_eq!(
        legacy.struct_size,
        std::mem::offset_of!(ffi::HostCallbacks, counter)
    );
    assert!(legacy.struct_size < std::mem::offset_of!(ffi::HostCallbacks, tracer));
    // SAFETY: this is the initialized prefix advertised by legacy.struct_size,
    // with valid callbacks and state that outlive the borrowed wrapper.
    let host = unsafe { HostCallbacks::from_raw(std::ptr::from_ref(&legacy).cast()).unwrap() };
    assert!(host.tracer().is_none());
    assert!(!host.counter("test_counter", &[("route", "http")], 1));
    host.log(ffi::LogLevelV1::Info, "test", "compatible");
    assert!(
        host.secret_get("http", &ConnectionId("c-1".into()), "token")
            .unwrap()
            .is_none()
    );
    let invocations = Cell::new(0);
    let result = host
        .auth_refresh_lock_try_with_refresh(
            "nucleus",
            &ConnectionId("c-1".into()),
            Duration::ZERO,
            Duration::ZERO,
            || {
                invocations.set(invocations.get() + 1);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(result, RefreshLockAttempt::Acquired);
    assert_eq!(invocations.get(), 1);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
    // A current table may also explicitly decline counter support.
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    assert!(!host.counter("test_counter", &[], 1));
    assert!(host.tracer().is_none());
}

#[test]
fn host_callbacks_accept_a_shorter_allocation_without_tracer_slot() {
    #[repr(C)]
    struct LegacyHostCallbacks {
        struct_size: usize,
        host_state: *mut core::ffi::c_void,
        secret_get: ffi::HostSecretGetFn,
        secret_put: ffi::HostSecretPutFn,
        secret_delete: ffi::HostSecretDeleteFn,
        auth_refresh_lock_with_refresh: ffi::HostAuthRefreshLockFn,
        host_kind: u32,
        log: ffi::HostLogFn,
        counter: Option<ffi::HostCounterFn>,
    }
    let stub = StubHost::new();
    let cb = stub.callbacks();
    let legacy = LegacyHostCallbacks {
        struct_size: std::mem::size_of::<LegacyHostCallbacks>(),
        host_state: cb.host_state,
        secret_get: cb.secret_get,
        secret_put: cb.secret_put,
        secret_delete: cb.secret_delete,
        auth_refresh_lock_with_refresh: cb.auth_refresh_lock_with_refresh,
        host_kind: cb.host_kind,
        log: cb.log,
        counter: Some(stub_counter),
    };
    assert_eq!(
        legacy.struct_size,
        std::mem::offset_of!(ffi::HostCallbacks, tracer)
    );
    // SAFETY: this is the initialized prefix advertised by legacy.struct_size,
    // with valid callbacks and state that outlive the borrowed wrapper.
    let host = unsafe { HostCallbacks::from_raw(std::ptr::from_ref(&legacy).cast()).unwrap() };
    assert!(host.tracer().is_none());
    assert!(host.counter("test_counter", &[], 7));
    assert_eq!(stub.counter_value.load(Ordering::SeqCst), 7);
    host.log(ffi::LogLevelV1::Info, "test", "compatible");
    assert_eq!(stub.log_calls.load(Ordering::SeqCst), 1);

    // A tracer-capable host allocates exactly the prefix preceding the bounded-refresh slot.
    #[repr(C)]
    struct TracerHostCallbacks {
        prefix: LegacyHostCallbacks,
        tracer: *const ffi::HostTracerV1,
    }
    let mut tracer_host = TracerHostCallbacks {
        prefix: legacy,
        tracer: std::ptr::null(),
    };
    tracer_host.prefix.struct_size = std::mem::size_of::<TracerHostCallbacks>();
    assert_eq!(
        std::mem::offset_of!(TracerHostCallbacks, tracer),
        std::mem::offset_of!(ffi::HostCallbacks, tracer)
    );
    assert_eq!(
        tracer_host.prefix.struct_size,
        std::mem::offset_of!(ffi::HostCallbacks, auth_refresh_lock_try_with_refresh)
    );
    // SAFETY: the initialized prefix and its state outlive this wrapper.
    let host = unsafe { HostCallbacks::from_raw(std::ptr::from_ref(&tracer_host).cast()).unwrap() };
    assert!(host.tracer().is_none());
    assert!(host.metrics_sink().is_none());
    assert!(host.counter("test_counter", &[], 3));
    assert_eq!(stub.counter_value.load(Ordering::SeqCst), 10);
    stub.secrets.lock().unwrap().insert(
        ("http".into(), "c-1".into(), "token".into()),
        SecretBytes(b"stub-secret".to_vec()),
    );
    assert_eq!(
        host.secret_get("http", &ConnectionId("c-1".into()), "token")
            .unwrap(),
        Some(SecretBytes(b"stub-secret".to_vec()))
    );
}

#[test]
fn host_callbacks_tracer_rejects_null_and_undersized_subtables() {
    let stub = StubHost::new();
    let mut cb = stub.callbacks();
    assert!(cb.tracer.is_null());
    // SAFETY: the initialized callbacks and stub outlive the wrapper.
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    assert!(host.tracer().is_none());

    // Aligned, initialized storage advertises one byte less than a full table.
    // Callback bytes are intentionally invalid and must never be read.
    let mut short =
        [0_usize; std::mem::size_of::<ffi::HostTracerV1>() / std::mem::size_of::<usize>()];
    short[0] = std::mem::size_of::<ffi::HostTracerV1>() - 1;
    cb.tracer = short.as_ptr().cast();
    // SAFETY: the subtable's size field and advertised bytes are readable;
    // the bridge must reject its size before accessing function pointers.
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    assert!(host.tracer().is_none());
}

#[test]
fn host_callbacks_gate_bounded_refresh_and_metrics_independently() {
    let stub = StubHost::new();
    let mut cb = stub.callbacks();
    let refresh_end = std::mem::offset_of!(ffi::HostCallbacks, auth_refresh_lock_try_with_refresh)
        + std::mem::size_of::<Option<ffi::HostAuthRefreshTryLockFn>>();
    assert_eq!(
        refresh_end,
        std::mem::offset_of!(ffi::HostCallbacks, metrics)
    );

    // A host advertising the bounded-refresh slot need not supply metrics.
    // An invalid sink pointer proves the wrapper gates it before dereferencing.
    cb.metrics = std::ptr::dangling();
    for (size, expected_timeout) in [(refresh_end - 1, 0), (refresh_end, 27)] {
        cb.struct_size = size;
        // SAFETY: the advertised prefix is initialized and outlives the wrapper.
        // The metrics pointer lies outside that prefix and must not be read.
        let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
        assert!(host.metrics_sink().is_none());
        let mut called = false;
        assert_eq!(
            host.auth_refresh_lock_try_with_refresh(
                "nucleus",
                &ConnectionId("c-1".into()),
                Duration::ZERO,
                Duration::from_millis(27),
                || {
                    called = true;
                    Ok(())
                },
            )
            .unwrap(),
            RefreshLockAttempt::Acquired
        );
        assert!(called);
        assert_eq!(
            stub.last_lock_timeout_ms.load(Ordering::SeqCst),
            expected_timeout
        );
    }
}

#[test]
fn host_callbacks_read_tracer_only_when_the_entire_pointer_is_covered() {
    let stub = StubHost::new();
    let mut cb = stub.callbacks();
    // A size-only tracer table advertises no callable slots. Its address is
    // enough to verify pointer preservation without invoking a tracing sink.
    let tracer_size = std::mem::size_of::<usize>();
    cb.tracer = std::ptr::from_ref(&tracer_size).cast();
    let tracer_end = std::mem::offset_of!(ffi::HostCallbacks, tracer)
        + std::mem::size_of::<*const ffi::HostTracerV1>();
    assert_eq!(
        tracer_end,
        std::mem::offset_of!(ffi::HostCallbacks, auth_refresh_lock_try_with_refresh)
    );

    cb.struct_size = tracer_end - 1;
    // SAFETY: the allocation contains the advertised prefix, and all callbacks,
    // state, and the tracer table remain alive while the wrapper is used.
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    assert!(host.tracer().is_none());

    cb.struct_size = tracer_end;
    // SAFETY: the complete callback table and its pointees remain alive.
    let host = unsafe { HostCallbacks::from_raw(&cb).unwrap() };
    assert_eq!(host_field!(host, tracer), cb.tracer);
    assert!(host.metrics_sink().is_none());
}

#[test]
fn host_callbacks_reject_an_undersized_prefix_before_reading_fields() {
    let struct_size = std::mem::size_of::<usize>();
    // SAFETY: only the advertised size word exists. No later field is read.
    assert!(unsafe { HostCallbacks::from_raw(std::ptr::from_ref(&struct_size).cast()) }.is_none());
}

#[test]
fn ffi_status_constants_distinct_from_error_codes() {
    assert_eq!(ffi::FFI_STATUS_OK, 0);
    assert_ne!(ffi::FFI_STATUS_ERR, ffi::FFI_STATUS_OK);
    assert_ne!(ffi::FFI_STATUS_ERR, ErrorCode::NotFound as i32);
    assert_ne!(ffi::FFI_STATUS_ERR, ErrorCode::AlreadyExists as i32);
}

#[test]
fn write_options_undersized_struct_size_is_rejected() {
    let original = WriteOptions {
        if_dest: IfDestExists::Overwrite,
        size_hint: None,
        user_metadata: None,
        message: None,
    };
    let mut ffi_value = options::write_options_to_ffi(original);
    ffi_value.struct_size = 0x10;
    let err = unsafe { options::write_options_from_ffi(ffi_value).unwrap_err() };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("WriteOptions"));
}

#[test]
fn delete_options_undersized_struct_size_is_rejected() {
    let original = DeleteOptions { if_match: None };
    let mut ffi_value = options::delete_options_to_ffi(original);
    ffi_value.struct_size = 0x4;
    let err = unsafe { options::delete_options_from_ffi(ffi_value).unwrap_err() };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("DeleteOptions"));
}

#[test]
fn list_options_undersized_struct_size_is_rejected() {
    let original = ListOptions {
        recursive: false,
        fields: InfoFields::empty(),
        versioned_address: false,
    };
    let mut ffi_value = options::list_options_to_ffi(original);
    ffi_value.struct_size = 0x4;
    let err = options::list_options_from_ffi(ffi_value).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("ListOptions"));
}

#[test]
fn update_metadata_options_undersized_struct_size_is_rejected() {
    let original = UpdateMetadataOptions {
        if_match: None,
        allow_rewrite_emulation: false,
        user_metadata_set: HashMap::new(),
        user_metadata_remove: Vec::new(),
        message: None,
    };
    let mut ffi_value = options::update_metadata_options_to_ffi(original);
    ffi_value.struct_size = 0x10;
    let err = unsafe { options::update_metadata_options_from_ffi(ffi_value).unwrap_err() };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("UpdateMetadataOptions"));
}

#[test]
fn watch_directory_options_undersized_struct_size_is_rejected() {
    let original = WatchDirectoryOptions {
        recursive: false,
        include_metadata_changes: false,
        poll_interval: std::time::Duration::from_millis(100),
    };
    let mut ffi_value = options::watch_directory_options_to_ffi(original);
    ffi_value.struct_size = 0x10;
    let err = options::watch_directory_options_from_ffi(ffi_value).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("WatchDirectoryOptions"));
}

#[test]
fn stat_options_undersized_struct_size_is_rejected() {
    let mut ffi_value = options::stat_options_to_ffi(StatOptions {
        fields: InfoFields::empty(),
        versioned_address: false,
    });
    ffi_value.struct_size = 0x4;
    let err = options::stat_options_from_ffi(ffi_value).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("StatOptions"));
    assert!(err.message().contains("struct_size"));
}

#[test]
fn list_versions_options_undersized_struct_size_is_rejected() {
    let mut ffi_value = options::list_versions_options_to_ffi(ListVersionsOptions {});
    ffi_value.struct_size = 0x4;
    let err = options::list_versions_options_from_ffi(ffi_value).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("ListVersionsOptions"));
}

#[test]
fn create_directory_options_undersized_struct_size_is_rejected() {
    let mut ffi_value = options::create_directory_options_to_ffi(CreateDirectoryOptions {});
    ffi_value.struct_size = 0x4;
    let err = options::create_directory_options_from_ffi(ffi_value).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("CreateDirectoryOptions"));
}

#[test]
fn delete_directory_options_undersized_struct_size_is_rejected() {
    let mut ffi_value = options::delete_directory_options_to_ffi(DeleteDirectoryOptions);
    ffi_value.struct_size = 0x4;
    let err = unsafe { options::delete_directory_options_from_ffi(ffi_value).unwrap_err() };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("DeleteDirectoryOptions"));
}

#[test]
fn copy_options_undersized_struct_size_is_rejected() {
    let mut ffi_value = options::copy_options_to_ffi(CopyOptions {
        if_source: None,
        if_dest: IfDestExists::Overwrite,
        message: None,
    });
    ffi_value.struct_size = 0x10;
    let err = unsafe { options::copy_options_from_ffi(ffi_value).unwrap_err() };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("CopyOptions"));
}

#[test]
fn rename_options_undersized_struct_size_is_rejected() {
    let mut ffi_value = options::rename_options_to_ffi(RenameOptions {
        if_source: None,
        if_dest: IfDestExists::Overwrite,
        message: None,
    });
    ffi_value.struct_size = 0x10;
    let err = unsafe { options::rename_options_from_ffi(ffi_value).unwrap_err() };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.message().contains("RenameOptions"));
}

#[test]
fn secret_bytes_from_ffi_round_trips_the_plaintext() {
    let plaintext = vec![0xAA, 0xBB, 0xCC, 0xDD];
    let ffi_value = descriptor::secret_bytes_to_ffi(SecretBytes(plaintext.clone()));
    let secret = unsafe { descriptor::secret_bytes_from_ffi(ffi_value) };
    assert_eq!(secret.as_bytes(), plaintext.as_slice());
}

/// The ABI buffer must carry no cleartext into the allocator's free list.
/// Inspecting it requires holding the `ffi::Bytes` past the copy, so this
/// drives the wipe step directly rather than through
/// `secret_bytes_from_ffi`, which releases the buffer on the way out.
#[test]
fn taking_secret_bytes_wipes_the_abi_buffer() {
    let plaintext = vec![0xAA, 0xBB, 0xCC, 0xDD];
    let mut ffi_value = descriptor::secret_bytes_to_ffi(SecretBytes(plaintext.clone()));
    let taken = unsafe { descriptor::take_secret_bytes(&mut ffi_value.bytes) };
    assert_eq!(taken, plaintext);

    // SAFETY: `ffi_value` still owns its buffer; only the contents changed.
    let residue = unsafe { std::slice::from_raw_parts(ffi_value.bytes.ptr, ffi_value.bytes.len) };
    assert!(
        residue.iter().all(|byte| *byte == 0),
        "secret plaintext survives in the ABI buffer: {residue:02x?}"
    );
}

/// The outbound mirror of `taking_secret_bytes_wipes_the_abi_buffer`: the
/// `Vec` a secret is copied out of must carry no cleartext into the global
/// allocator's free list either. `secret_bytes_to_ffi` consumes its source,
/// so this drives the wipe step directly to keep the source inspectable.
#[test]
fn putting_secret_bytes_wipes_the_source_buffer() {
    let plaintext = vec![0xAA, 0xBB, 0xCC, 0xDD];
    let mut source = plaintext.clone();
    let ffi_bytes = descriptor::put_secret_bytes(&mut source);

    // SAFETY: `ffi_bytes` owns a live ABI buffer of `len` bytes.
    let copied = unsafe { std::slice::from_raw_parts(ffi_bytes.ptr, ffi_bytes.len) };
    assert_eq!(copied, plaintext.as_slice());

    // `Vec::zeroize` clears the whole capacity and truncates, so inspect the
    // spare capacity rather than just the (now empty) live region.
    let residue = unsafe { std::slice::from_raw_parts(source.as_ptr(), source.capacity()) };
    assert!(
        residue.iter().all(|byte| *byte == 0),
        "secret plaintext survives in the source buffer: {residue:02x?}"
    );
}

// ---------------------------------------------------------------------
// Secret residue on release
//
// The wipe lives in `ffi::SecretBytes::drop`, so it covers paths that never
// reach a conversion: a decode that fails partway, and a panic unwinding
// through a partly-consumed structure.
//
// Observation is through `ffi::secrets_auth::released_secrets`, a test-only
// witness that records the buffer from inside `Drop` — after the wipe, while
// the value still owns the allocation. Nothing here reads freed or
// uninitialized memory, and nothing depends on how the allocator recycles a
// block. The record is thread-local, so these tests measure only what they
// themselves released and stay correct under the parallel harness.
// ---------------------------------------------------------------------

// `released_secrets` is the test-only witness inside `ffi::secrets_auth`,
// reached through that module's glob re-export.
use crate::ffi::released_secrets;

/// A plaintext distinctive enough to spot in a recorded buffer.
const SECRET_PROBE: [u8; 128] = [0xA5; 128];

fn probe_secret_bytes() -> ffi::SecretBytes {
    descriptor::secret_bytes_to_ffi(SecretBytes(SECRET_PROBE.to_vec()))
}

/// Every secret this thread released since the last drain, with the plain
/// requirement that there was at least one and none of them held plaintext.
fn assert_released_secrets_are_clean(expected: usize, what: &str) {
    let released = released_secrets::take();
    assert_eq!(
        released.len(),
        expected,
        "expected {expected} secret(s) to be released by {what}, saw {}",
        released.len(),
    );
    for buffer in &released {
        assert!(
            buffer.iter().all(|byte| *byte == 0),
            "secret plaintext survived into release by {what}: {buffer:02x?}"
        );
    }
}

/// `wipe` clears in place without releasing, which is the half `Drop`
/// reuses.
#[test]
fn ffi_secret_bytes_wipe_clears_in_place() {
    let mut secret = probe_secret_bytes();
    secret.wipe();

    // SAFETY: `secret` still owns its buffer; only the contents changed.
    let live = unsafe { std::slice::from_raw_parts(secret.bytes.ptr, secret.bytes.len) };
    assert!(
        live.iter().all(|byte| *byte == 0),
        "wipe left plaintext behind: {live:02x?}"
    );
}

/// Dropping an FFI secret must clear it before the ABI allocator reclaims
/// the block. This is the path `secret_put` takes: it lends the buffer to
/// the host and then drops it, converting nothing.
#[test]
fn dropping_ffi_secret_bytes_clears_the_block_it_releases() {
    let _ = released_secrets::take();
    drop(probe_secret_bytes());
    assert_released_secrets_are_clean(1, "a plain drop");
}

/// A bundle whose field name is invalid UTF-8 fails in `str_from_ffi`
/// before the entry's secret is converted. The unconverted secret is
/// dropped, and must still be cleared.
#[test]
fn secret_bundle_decode_failure_clears_the_unconverted_secret() {
    let _ = released_secrets::take();
    let secret = probe_secret_bytes();

    let entries = primitive::list_to_ffi(vec![secret], |secret| ffi::SecretBundleEntry {
        // Invalid UTF-8: the decode fails on the field name, leaving
        // `value` unconverted.
        field: ffi::Str {
            ptr: crate::ffi::abi_alloc::abi_slice_into_raw(&[0xFFu8, 0xFE])
                as *mut std::os::raw::c_char,
            len: 2,
        },
        value: ffi::SecretValue::from_bytes(secret),
    });
    let error = unsafe { descriptor::secret_bundle_from_ffi(ffi::SecretBundle { entries }) }
        .expect_err("an invalid UTF-8 field name must fail the decode");
    assert_eq!(error.code(), ErrorCode::InvalidArgument);

    assert_released_secrets_are_clean(1, "a failed secret-bundle decode");
}

/// A panic unwinding through a live FFI secret has the same exposure as an
/// early return, and the same cleanup covers it.
///
/// The witness records from inside `Drop`, so this observes the unwind's own
/// cleanup directly — no allocator counter, and nothing the panic
/// machinery's own allocations can perturb.
#[test]
fn panic_unwinding_through_an_ffi_secret_clears_it() {
    let _ = released_secrets::take();

    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = probe_secret_bytes();
        panic!("unwind past a live FFI secret");
    }));
    assert!(unwound.is_err(), "the closure must have unwound");

    assert_released_secrets_are_clean(1, "a panic unwind");
}

/// Every `RedirectCredential` value survives the FFI boundary as itself.
///
/// The two `RedirectScope` round-trips above set only `Request` and
/// `Connection`, so `None` and `Unspecified` never cross — and those are the two
/// whose confusion is a disclosure. A swapped arm mapping `Unspecified => None`
/// would make every OpenDAL and Omniverse Storage Service redirect delegable
/// under the default policy, because both declare `Unspecified` precisely
/// *because* they cannot classify what they forward. Both existing round-trips
/// would still pass.
///
/// So this walks all four in both directions, and separately pins the
/// discriminants, since the FFI contract is the numbers and a host on the other
/// side of the boundary reads those rather than the names.
#[test]
fn every_redirect_credential_survives_the_ffi_round_trip_as_itself() {
    let all = [
        (RedirectCredential::Unspecified, 0i32),
        (RedirectCredential::None, 1),
        (RedirectCredential::Request, 2),
        (RedirectCredential::Connection, 3),
    ];

    for (value, discriminant) in all {
        let ffi = super::redirect::redirect_credential_to_ffi(value);
        assert_eq!(
            ffi as i32, discriminant,
            "{value:?} must marshal to discriminant {discriminant}; the wire \
             contract is the number, not the name"
        );
        assert_eq!(
            super::redirect::redirect_credential_from_ffi(ffi).unwrap(),
            value,
            "{value:?} did not survive the round trip"
        );
    }

    // Anti-vacuity: the mapping must be injective. A `to_ffi` that collapsed
    // two values onto one discriminant would still satisfy the round trip if
    // `from_ffi` collapsed them the same way, and the fail-safe distinction
    // between "declared nothing" and "declared no credential" would be gone.
    let mut discriminants: Vec<i32> = all
        .iter()
        .map(|(value, _)| super::redirect::redirect_credential_to_ffi(*value) as i32)
        .collect();
    discriminants.sort_unstable();
    discriminants.dedup();
    assert_eq!(
        discriminants.len(),
        4,
        "two credential values share an FFI discriminant, so one is unrecoverable \
         on the far side of the boundary"
    );
}

// ---------------------------------------------------------------------
// Unknown discriminants a plugin writes
//
// Every enum field a plugin writes crosses as a raw integer. A value no
// variant carries must reach a defined outcome, never be read as the enum.
// Each test encodes a valid value, overwrites one field with an
// out-of-range value, and decodes.
// ---------------------------------------------------------------------

/// Out-of-range values for a `uint32_t` discriminant.
const UNKNOWN_U32: [u32; 2] = [99, u32::MAX];
/// Out-of-range values for a `uint8_t` discriminant.
const UNKNOWN_U8: [u8; 2] = [99, u8::MAX];

/// The decode failed with the `Internal` error naming enum `D`.
fn assert_unknown<D: ffi::AbiDiscriminant, T: std::fmt::Debug>(result: Result<T, Error>) {
    let error = result.expect_err("an unknown discriminant must not decode");
    assert_eq!(error.code(), ErrorCode::Internal, "{error:?}");
    assert!(
        error.message().contains(D::NAME),
        "the error names {}: {error:?}",
        D::NAME
    );
}

fn plain_object_info() -> ObjectInfo {
    ObjectInfo {
        etag_strength: Default::default(),
        address: crate::address::parse("s3://b/k").unwrap(),
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

#[test]
fn object_info_with_unknown_kind_or_etag_strength_fails_to_decode() {
    for bad in UNKNOWN_U8 {
        let mut value = metadata::object_info_to_ffi(plain_object_info());
        value.kind = bad;
        assert_unknown::<ffi::ObjectKindV1, _>(unsafe { metadata::object_info_from_ffi(value) });

        let mut value = metadata::object_info_to_ffi(plain_object_info());
        value.etag_strength = bad;
        assert_unknown::<ffi::EtagStrengthV1, _>(unsafe { metadata::object_info_from_ffi(value) });

        let mut value = payload::backend_item_info_to_ffi(BackendItemInfo::default());
        value.kind = bad;
        assert_unknown::<ffi::ObjectKindV1, _>(unsafe {
            payload::backend_item_info_from_ffi(value)
        });

        let mut value = payload::backend_item_info_to_ffi(BackendItemInfo::default());
        value.etag_strength = bad;
        assert_unknown::<ffi::EtagStrengthV1, _>(unsafe {
            payload::backend_item_info_from_ffi(value)
        });
    }
}

#[test]
fn connection_source_with_unknown_tag_or_layer_fails_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value =
            connection::connection_source_to_ffi(ConnectionSource::Runtime { persisted: false });
        value.tag = bad;
        assert_unknown::<ffi::ConnectionSourceTag, _>(unsafe {
            connection::connection_source_from_ffi(value)
        });

        let value = ffi::ConnectionSource::from_static(bad);
        assert_unknown::<ffi::ConfigLayer, _>(unsafe {
            connection::connection_source_from_ffi(value)
        });
    }
}

#[test]
fn config_value_with_unknown_tag_fails_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = descriptor::config_value_to_ffi(ConfigValue::Int(1));
        value.tag = bad;
        assert_unknown::<ffi::ConfigValueTag, _>(unsafe {
            descriptor::config_value_from_ffi(value)
        });
    }
}

#[test]
fn config_field_kind_with_unknown_tag_fails_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = descriptor::config_field_kind_to_ffi(ConfigFieldKind::Url);
        value.tag = bad;
        assert_unknown::<ffi::ConfigFieldKindTag, _>(unsafe {
            descriptor::config_field_kind_from_ffi(value)
        });

        let mut value = descriptor::enum_source_to_ffi(EnumSource::Discovered);
        value.tag = bad;
        assert_unknown::<ffi::EnumSourceTag, _>(unsafe { descriptor::enum_source_from_ffi(value) });
    }
}

#[test]
fn response_parsing_with_unknown_mtime_format_or_etag_strength_fails_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = redirect::response_parsing_to_ffi(ResponseParsing::default());
        value.mtime_format = bad;
        assert_unknown::<ffi::MtimeFormat, _>(unsafe {
            redirect::response_parsing_from_ffi(value)
        });
    }
    for bad in UNKNOWN_U8 {
        let mut value = redirect::response_parsing_to_ffi(ResponseParsing::default());
        value.etag_strength = bad;
        assert_unknown::<ffi::EtagStrengthV1, _>(unsafe {
            redirect::response_parsing_from_ffi(value)
        });
    }
}

#[test]
fn redirect_scope_with_unknown_credential_fails_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = redirect::redirect_scope_to_ffi(RedirectScope {
            physical_url_prefix: "https://b.example.com/".into(),
            operations: AccessOps::default(),
            expires_at: primitive::system_time_from_unix_ms(0),
            credential: RedirectCredential::Request,
        });
        value.credential = bad;
        assert_unknown::<ffi::RedirectCredential, _>(unsafe {
            redirect::redirect_scope_from_ffi(value)
        });
    }
}

#[test]
fn redirect_body_source_with_unknown_tag_fails_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = redirect::redirect_body_source_to_ffi(RedirectBodySource::Empty);
        value.tag = bad;
        assert_unknown::<ffi::RedirectBodySourceTag, _>(unsafe {
            redirect::redirect_body_source_from_ffi(value)
        });
    }
}

#[test]
fn read_result_and_write_step_with_unknown_tag_fail_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = payload::read_result_to_ffi(ReadResult::Bytes {
            bytes: vec![1],
            info: plain_object_info(),
        });
        value.tag = bad;
        assert_unknown::<ffi::ReadResultTag, _>(unsafe { payload::read_result_from_ffi(value) });

        let mut value = payload::write_step_to_ffi(WriteStep::Done(WriteResult {
            info: plain_object_info(),
        }));
        value.tag = bad;
        assert_unknown::<ffi::WriteStepTag, _>(unsafe { payload::write_step_from_ffi(value) });
    }
}

/// An unknown error code still delivers the error: it decodes as
/// `Internal` and keeps the plugin's message.
#[test]
fn error_with_unknown_code_decodes_as_internal() {
    for bad in UNKNOWN_U32 {
        let mut value = error::to_ffi(&Error::new(ErrorCode::NotFound, "gone"));
        value.code = bad;
        let decoded = unsafe { error::from_ffi(value) };
        assert_eq!(decoded.code(), ErrorCode::Internal);
        assert_eq!(decoded.message(), "gone");
    }
}

#[test]
fn error_context_with_unknown_kind_or_partial_field_fails_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = error::context_to_ffi(&ErrorContext::Identity { new_etag: None });
        value.kind = bad;
        assert_unknown::<ffi::ErrorContextKindV1, _>(unsafe { error::context_from_ffi(value) });

        let partial = ErrorContext::Partial {
            completed: PartialStage::ObjectData,
            failed: PartialStage::UserMetadata,
            failed_outcome: StageOutcome::NotApplied,
            rollback: RollbackEffect::RestoresPriorState,
        };
        let pokes: [fn(&mut ffi::PartialErrorContextV1, u32); 4] = [
            |p, v| p.completed = v,
            |p, v| p.failed = v,
            |p, v| p.failed_outcome = v,
            |p, v| p.rollback = v,
        ];
        for poke in pokes {
            let mut value = error::context_to_ffi(&partial);
            // SAFETY: `context_to_ffi` initialized the partial slot.
            poke(unsafe { value.partial.assume_init_mut() }, bad);
            // A partial-completion context is dropped whole rather than
            // guessed, so the decode fails.
            let result = unsafe { error::context_from_ffi(value) };
            assert_eq!(result.unwrap_err().code(), ErrorCode::Internal);
        }
    }
}

#[test]
fn change_event_with_unknown_tag_or_kind_fails_to_decode() {
    let object = || BackendChangeEvent::Object {
        address: Url::parse("test://root/foo").unwrap(),
        kind: ChangeKind::Created,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        at: primitive::system_time_from_unix_ms(0),
    };
    for bad in UNKNOWN_U32 {
        let mut value = change::backend_change_event_to_ffi(object());
        value.tag = bad;
        assert_unknown::<ffi::BackendChangeEventTag, _>(unsafe {
            change::backend_change_event_from_ffi(value)
        });

        let mut value = change::backend_change_event_to_ffi(object());
        // SAFETY: the encoder initialized the object slot.
        unsafe { value.object.assume_init_mut() }.kind = bad;
        assert_unknown::<ffi::ChangeKind, _>(unsafe {
            change::backend_change_event_from_ffi(value)
        });

        let mut value =
            change::address_roots_change_to_ffi(crate::AddressRootsChange::Added(Vec::new()));
        value.tag = bad;
        assert_unknown::<ffi::BackendAddressRootsChangeTag, _>(unsafe {
            change::address_roots_change_from_ffi(value)
        });
    }
}

#[test]
fn capabilities_with_unknown_version_list_order_fail_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = capabilities::capabilities_to_ffi(Capabilities::empty());
        value.version_list_order = ffi::Optional::some(bad);
        assert_unknown::<ffi::VersionListOrder, _>(unsafe {
            capabilities::capabilities_from_ffi(value)
        });
    }
}

#[test]
fn auth_values_with_unknown_tags_fail_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value = auth::auth_reason_to_ffi(AuthReason::NeverAuthenticated);
        value.tag = bad;
        assert_unknown::<ffi::AuthReasonTag, _>(unsafe { auth::auth_reason_from_ffi(value) });

        let mut value = auth::connection_auth_state_to_ffi(ConnectionAuthState::Anonymous);
        value.tag = bad;
        assert_unknown::<ffi::ConnectionAuthStateTag, _>(unsafe {
            auth::connection_auth_state_from_ffi(value)
        });

        let mut value = auth::auth_event_to_ffi(AuthEvent::Cancelled);
        value.tag = bad;
        assert_unknown::<ffi::AuthEventTag, _>(unsafe { auth::auth_event_from_ffi(value) });
    }
}

/// A `next_fn` that returns a step no variant carries ends the stream with
/// an `Internal` error instead of reading either out-pointer.
#[test]
fn change_stream_with_unknown_step_ends_with_an_error() {
    unsafe extern "C" fn next(
        _state: *mut core::ffi::c_void,
        _out_item: *mut ffi::BackendChangeEvent,
        _out_error: *mut ffi::Error,
    ) -> u32 {
        99
    }
    unsafe extern "C" fn drop_state(_state: *mut core::ffi::c_void) {}

    let mut stream = unsafe {
        change::BackendChangeStream::from_ffi(ffi::BackendChangeStream {
            state: std::ptr::null_mut(),
            next_fn: next,
            drop_fn: drop_state,
        })
    };
    assert_unknown::<ffi::StreamStep, _>(stream.next().expect("the step is reported"));
    assert!(
        stream.next().is_none(),
        "the stream ends after the unknown step"
    );
}

/// A plugin writes `SecretValue::tag` in the credentials of
/// `AuthEvent::Succeeded`, so an unknown tag fails the decode.
#[test]
fn secret_value_with_unknown_tag_fails_to_decode() {
    for bad in UNKNOWN_U32 {
        let mut value =
            descriptor::secret_value_to_ffi(SecretValue::Bytes(SecretBytes(b"secret".to_vec())));
        value.tag = bad;
        assert_unknown::<ffi::SecretValueTag, _>(unsafe {
            descriptor::secret_value_from_ffi(value)
        });
    }
}
