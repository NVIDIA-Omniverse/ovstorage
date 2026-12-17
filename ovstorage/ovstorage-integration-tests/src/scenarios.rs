// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The shared scenario contract, written against the routed
//! [`ovstorage::Stack`] and the ergonomic [`ovstorage::ext::LayerExt`] verbs.
//! Each scenario is `async fn(&AppState, Backend)`, picks its
//! [`Target`], gates on the backend's real advertised
//! [`Capabilities`](ovstorage::Capabilities), and skips (visibly) when its
//! backend/access/capability isn't configured. The Rust runner
//! (`tests/live.rs`) exercises this set.
//!
//! ## Why some calls are fully-qualified
//!
//! [`ovstorage::Layer`] is deliberately NOT imported here. `LayerExt` shadows
//! eleven `Layer` primitive names (`stat`, `write`, `delete`, `copy`, …), so
//! importing both would make every ergonomic call ambiguous. The four verbs
//! `LayerExt` has no shortcut for — `check_access`, `write_stream`,
//! `list_versions`, `get_latest_version` — are spelled
//! `ovstorage::Layer::verb(stack, Request::new(..), cancel)` instead.

use std::collections::HashMap;
use std::sync::Arc;

use futures::StreamExt;
use ovstorage::ext::LayerExt as _;
use ovstorage::{
    AccessOps, Body, BodyStream, ByteRange, CheckAccessRequest, CopyOptions,
    CreateDirectoryOptions, DeleteDirectoryOptions, ErrorCode, EtagStrength, IfDestExists,
    InfoFields, LayerHandle, ListOptions, ListVersionsOptions, ListVersionsRequest, ObjectInfo,
    ObjectKind, ReadOptions, ReadRequest, RenameOptions, Request, StatOptions, StatRequest,
    UpdateMetadataOptions, UpdateMetadataRequest, Url, UserMetadata, WriteOptions, WriteRequest,
};
use ovstorage_authz::{AttributionLayer, AttributionStrategy, AttributionWrapper};

use crate::{
    Access, AppState, Backend, Target, TempDirs, TempKeys, VersionedTempKeys, gcs_read_shape,
    payload_seed, scenario_exclusion, seeded_bytes, skip, unique_payload, unique_prefix,
};

/// Resolve the `(backend, access)` target or skip the scenario.
macro_rules! target_or_skip {
    ($app:expr, $backend:expr, $access:expr, $name:expr) => {
        match $app.target($backend, $access) {
            Some(t) => {
                if let Some(why) = scenario_exclusion(t, $name) {
                    return skip(t.backend, t.access, $name, why);
                }
                t
            }
            None => return skip($backend, $access, $name, "target not configured"),
        }
    };
}

/// Skip unless the target advertises `$cap`.
macro_rules! require_cap {
    ($t:expr, $cap:ident, $name:expr) => {
        if !$t.caps.$cap {
            return skip(
                $t.backend,
                $t.access,
                $name,
                concat!("missing capability ", stringify!($cap)),
            );
        }
    };
}

// === universal core ===

/// Write → stat (size) → read (byte-for-byte). The load-bearing cloud-read
/// validator: the redirect-followed read path runs here on every backend.
pub async fn write_stat_read(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "write_stat_read");
    require_cap!(t, supports_write, "write_stat_read");
    let key = format!("{}obj.bin", unique_prefix("write_stat_read"));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    let payload = unique_payload(b"hello-live-world");
    let written = t.put(&key, payload.clone()).await.expect("write");
    let info = t.stat(&key).await.expect("stat");
    assert_target_etag_strength(t.backend, &info, "stat after write");
    assert_eq!(info.size, Some(payload.len() as u64), "stat reports size");
    if t.backend == Backend::HuggingfaceWrite {
        // Almost every key of the suite ends in `.bin`, so this one pin says
        // how the run branch stores them all.
        assert_hub_storage_class(&info, HubStorageClass::Lfs, "stat after write");
    }
    if t.backend == Backend::HuggingfaceBucket {
        assert_bucket_etag_is_a_xet_hash(&info, "stat after write");
    }
    let (got, read_info) = t
        .stack()
        .read_bytes(t.addr(&key), ReadOptions::default(), None)
        .await
        .expect("read");
    assert_eq!(got, payload, "round-trip bytes match");

    // An unflagged stat may carry a pin the backend had for free; a flagged
    // one must carry it wherever the fixture versions.
    assert_target_versioned_address(t.backend, &info, false, "stat after write");
    let flagged = t
        .stat_with(
            &key,
            StatOptions {
                versioned_address: true,
                ..Default::default()
            },
        )
        .await
        .expect("flagged stat");
    assert_target_versioned_address(t.backend, &flagged, true, "flagged stat after write");
    // The write result agrees with the flagged stat about the pin. This is
    // the primary target, which need not version: the default S3 bucket and
    // Azurite answer no pin on either side. `get_latest_version` makes the
    // same check on the versioned fixtures, where the pin is present.
    assert_write_result_pin(t.backend, &written.info, &flagged, "write");
    if let Some(pin) = flagged.versioned_address.clone() {
        // The pin names the bytes: a read through it answers exactly what the
        // head read did.
        let (pinned, pinned_info) = t
            .stack()
            .read_bytes(pin.clone(), ReadOptions::default(), None)
            .await
            .expect("read through the versioned address");
        assert_eq!(pinned, payload, "the pinned read returns the written bytes");
        assert_eq!(
            pinned_info.etag, read_info.etag,
            "the pinned read reports the head read's etag",
        );
        // A pin is not a mutable handle: every versioning plugin refuses to
        // write through one rather than silently dropping the modifier.
        assert_error(
            t.stack()
                .write(
                    pin,
                    Body::Bytes(unique_payload(b"through-the-pin")),
                    WriteOptions::default(),
                    None,
                )
                .await
                .map(|_| ()),
            ErrorCode::InvalidArgument,
            "write through a versioned address",
        );
    }
    let again = t.get(&key).await.expect("repeat read");
    assert_eq!(again, payload, "repeat read bytes match");
    // A read pinned to the stat's etag, twice. S3 and Azure send the pin as
    // `If-Match`, the one payload read a usd-content-cache stores by default,
    // so through a cache the repeat is served from it: the content-cache leg's
    // log check requires that HIT of those two backends.
    if let Some(etag) = info.etag.as_deref() {
        for read in ["pinned read", "repeat pinned read"] {
            let pinned = t.get_pinned(&key, etag).await.expect(read);
            assert_eq!(pinned, payload, "{read} bytes match");
        }
    }
}

/// A write creates its path on every backend: flat stores do so by construction,
/// and real-directory stores create missing ancestors before the commit. This
/// scenario is deliberately not gated on `has_real_directories`.
///
/// Only objects need a cleanup guard: flat stores create no directory objects,
/// and the file backend's directory inodes live under the harness-owned scratch
/// root. No `TempDirs` guard is needed.
pub async fn write_creates_missing_ancestors(app: &AppState, backend: Backend) {
    const SCENARIO: &str = "write_creates_missing_ancestors";
    let t = target_or_skip!(app, backend, Access::Default, SCENARIO);
    require_cap!(t, supports_write, SCENARIO);
    let prefix = unique_prefix(SCENARIO);
    let leaf = format!("{prefix}fresh/nested/leaf.bin");
    let sibling = format!("{prefix}fresh/nested/sibling.bin");
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&leaf));
    guard.track(t.addr(&sibling));

    assert_error(
        t.stat(&leaf).await.map(|_| ()),
        ErrorCode::NotFound,
        "stat of the leaf before the write",
    );
    let payload = unique_payload(b"fresh nested leaf");
    t.put(&leaf, payload.clone()).await.expect("write leaf");
    let info = t.stat(&leaf).await.expect("stat leaf after write");
    assert_eq!(
        info.size,
        Some(payload.len() as u64),
        "stat reports leaf size"
    );
    assert_eq!(
        t.get(&leaf).await.expect("read leaf"),
        payload,
        "leaf round-trip"
    );

    let sibling_payload = unique_payload(b"sibling in the same folder");
    t.put(&sibling, sibling_payload.clone())
        .await
        .expect("write sibling");
    assert_eq!(
        t.get(&sibling).await.expect("read sibling"),
        sibling_payload,
        "sibling round-trip",
    );

    if t.caps.supports_list {
        let entries = t
            .stack()
            .list_collect(t.addr(&prefix), ListOptions::default(), usize::MAX, None)
            .await
            .expect("list scenario prefix")
            .items;
        assert!(
            entries.iter().any(|e| e.kind != ObjectKind::File),
            "list folds fresh/ into a directory entry; got {entries:#?}",
        );
        assert!(
            !entries.iter().any(|e| e.kind == ObjectKind::File),
            "non-recursive list must not return nested files; got {entries:#?}",
        );

        let recursive = t
            .stack()
            .list_collect(
                t.addr(&format!("{prefix}fresh/")),
                ListOptions {
                    recursive: true,
                    ..Default::default()
                },
                usize::MAX,
                None,
            )
            .await
            .expect("recursive list of fresh/")
            .items;
        assert!(
            recursive
                .iter()
                .any(|e| e.address.as_str().ends_with("fresh/nested/leaf.bin")),
            "recursive list returns the nested leaf; got {recursive:#?}",
        );
    }
}

/// Delete removes the object; a follow-up stat is `NotFound`.
pub async fn delete(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "delete");
    require_cap!(t, supports_write, "delete");
    require_cap!(t, supports_delete, "delete");
    let key = format!("{}gone.bin", unique_prefix("delete"));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    t.put(&key, unique_payload(b"x")).await.expect("write");
    t.rm(&key).await.expect("delete");
    assert_error(
        t.stat(&key).await.map(|_| ()),
        ErrorCode::NotFound,
        "stat after delete",
    );
}

/// Non-recursive list folds a child prefix into a directory entry.
pub async fn list_prefix_delimiter(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "list_prefix_delimiter");
    require_cap!(t, supports_write, "list_prefix_delimiter");
    require_cap!(t, supports_list, "list_prefix_delimiter");
    let prefix = unique_prefix("list_prefix_delimiter");
    let mut guard = TempKeys::new(t);

    for key in ["a.txt", "b.txt", "sub/c.txt"] {
        let full = format!("{prefix}{key}");
        guard.track(t.addr(&full));
        t.put(&full, unique_payload(b"data"))
            .await
            .expect("write child");
    }

    let entries = t
        .stack()
        .list_collect(t.addr(&prefix), ListOptions::default(), usize::MAX, None)
        .await
        .expect("list")
        .items;

    let files: Vec<&str> = entries
        .iter()
        .filter(|e| e.kind == ObjectKind::File)
        .map(|e| e.address.as_str())
        .collect();
    assert!(
        files.iter().any(|a| a.ends_with("a.txt")) && files.iter().any(|a| a.ends_with("b.txt")),
        "list returns the direct file children a.txt + b.txt; got {entries:#?}",
    );
    assert!(
        !files.iter().any(|a| a.ends_with("sub/c.txt")),
        "non-recursive list must not return nested files; got {entries:#?}",
    );
    assert!(
        entries.iter().any(|e| e.kind != ObjectKind::File),
        "list folds sub/ into a directory entry; got {entries:#?}",
    );
}

/// Recursive listing returns nested files, and the streamed listing is
/// complete: a bounded collection reports that it stopped early instead of
/// presenting its prefix as the whole directory, and the unbounded stream
/// carries every child exactly once.
///
/// The backend follows its own continuation inside `list_stream`, so on a
/// paginating cloud target this exercises REAL backend pagination without any
/// caller-visible token.
pub async fn list_recursive_and_streaming(app: &AppState, backend: Backend) {
    let t = target_or_skip!(
        app,
        backend,
        Access::Default,
        "list_recursive_and_streaming"
    );
    require_cap!(t, supports_write, "list_recursive_and_streaming");
    require_cap!(t, supports_list, "list_recursive_and_streaming");
    let prefix = unique_prefix("list_recursive_and_streaming");
    let mut guard = TempKeys::new(t);

    for key in ["a.txt", "b.txt", "sub/c.txt"] {
        let full = format!("{prefix}{key}");
        guard.track(t.addr(&full));
        t.put(&full, unique_payload(b"data"))
            .await
            .expect("write child");
    }

    let bounded = t
        .stack()
        .list_collect(
            t.addr(&prefix),
            ListOptions {
                fields: InfoFields::SIZE,
                ..Default::default()
            },
            1,
            None,
        )
        .await
        .expect("bounded list");
    assert_eq!(bounded.items.len(), 1, "bounded collection size");
    assert!(
        bounded.truncated,
        "a bound below the child count must be reported as truncated; got {bounded:#?}",
    );
    assert!(
        bounded.items[0].size.is_some() || bounded.items[0].kind != ObjectKind::File,
        "listing requesting size returns file sizes; got {bounded:#?}",
    );

    let complete = t
        .stack()
        .list_collect(t.addr(&prefix), ListOptions::default(), usize::MAX, None)
        .await
        .expect("complete list");
    assert!(
        !complete.truncated,
        "an unbounded collection drains the stream; got {complete:#?}",
    );
    // Three children under a unique prefix (two files and one folded
    // directory): the stream carries each exactly once. A backend whose
    // internal continuation restarted the listing would repeat entries, which a
    // "did we get enough rows?" assertion alone would accept.
    let mut addresses: Vec<&str> = complete
        .items
        .iter()
        .map(|entry| entry.address.as_str())
        .collect();
    addresses.sort_unstable();
    let distinct = addresses.len();
    addresses.dedup();
    assert_eq!(
        addresses.len(),
        distinct,
        "the streamed listing must not repeat entries; got {complete:#?}",
    );
    assert_eq!(
        complete.items.len(),
        3,
        "the streamed listing carries a.txt, b.txt and the folded sub/ entry; got {complete:#?}",
    );
    assert!(
        complete
            .items
            .iter()
            .any(|entry| entry.address == bounded.items[0].address),
        "the bounded prefix is a prefix of the complete listing; got {bounded:#?} vs {complete:#?}",
    );

    let recursive = t
        .stack()
        .list_collect(
            t.addr(&prefix),
            ListOptions {
                recursive: true,
                ..Default::default()
            },
            usize::MAX,
            None,
        )
        .await
        .expect("recursive list");
    assert!(
        recursive
            .items
            .iter()
            .any(|entry| entry.address.as_str().ends_with("sub/c.txt")),
        "recursive list includes nested file; got {recursive:#?}",
    );

    // The file backend cannot version, so paying for pins changes nothing:
    // every entry still answers `None`. Cloud fixtures exercise the flagged
    // list where the pin is meaningful, in `get_latest_version`.
    if t.backend == Backend::File {
        let flagged = t
            .stack()
            .list_collect(
                t.addr(&prefix),
                ListOptions {
                    recursive: true,
                    versioned_address: true,
                    ..Default::default()
                },
                usize::MAX,
                None,
            )
            .await
            .expect("flagged recursive list");
        assert!(
            !flagged.items.is_empty(),
            "flagged recursive list still returns the children",
        );
        for item in &flagged.items {
            assert_target_versioned_address(t.backend, item, true, "flagged recursive list entry");
        }
    }
}

/// Copy duplicates the object (server-side when supported, else host-buffered).
pub async fn copy(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "copy");
    require_cap!(t, supports_write, "copy");
    let prefix = unique_prefix("copy");
    let (src, dst) = (format!("{prefix}src.bin"), format!("{prefix}dst.bin"));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&src));
    guard.track(t.addr(&dst));

    let payload = unique_payload(b"copy-me");
    t.put(&src, payload.clone()).await.expect("write src");
    t.stack()
        .copy(t.addr(&src), t.addr(&dst), CopyOptions::default(), None)
        .await
        .expect("copy");
    assert_eq!(
        t.get(&dst).await.expect("read dst"),
        payload,
        "copy preserved bytes"
    );
    // Copy is not move. Asserting only the destination passes a backend (or a
    // host fallback) that implemented copy as copy+delete, or that streamed the
    // source and truncated it — the source has to be intact and unchanged, not
    // merely present.
    assert_eq!(
        t.get(&src).await.expect("read src after copy"),
        payload,
        "copy left the source unchanged",
    );
}

/// Rename moves the object (server-side or copy+delete fallback).
pub async fn rename(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "rename");
    require_cap!(t, supports_write, "rename");
    require_cap!(t, supports_delete, "rename");
    let prefix = unique_prefix("rename");
    let (src, dst) = (format!("{prefix}from.bin"), format!("{prefix}to.bin"));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&src));
    guard.track(t.addr(&dst));

    let payload = unique_payload(b"move-me");
    t.put(&src, payload.clone()).await.expect("write src");
    t.stack()
        .rename(t.addr(&src), t.addr(&dst), RenameOptions::default(), None)
        .await
        .expect("rename");
    assert_eq!(
        t.get(&dst).await.expect("read dst"),
        payload,
        "rename preserved bytes"
    );
    assert_error(
        t.stat(&src).await.map(|_| ()),
        ErrorCode::NotFound,
        "src gone after rename",
    );
}

/// Set a user-metadata key (a C# identifier, for Azure portability) and read it
/// back, then remove one and confirm it is gone.
pub async fn update_metadata(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "update_metadata");
    require_cap!(t, supports_write, "update_metadata");
    if !t.caps.supports_native_metadata_patch && !t.caps.supports_metadata_rewrite_emulation {
        return skip(
            t.backend,
            t.access,
            "update_metadata",
            "no metadata-patch capability",
        );
    }
    let key = format!("{}meta.bin", unique_prefix("update_metadata"));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    let payload = unique_payload(b"with-metadata");
    t.put(&key, payload.clone()).await.expect("write");
    let mut set = std::collections::HashMap::new();
    set.insert("ov_test_key".to_string(), "ov_test_value".to_string());
    set.insert("ov_remove_key".to_string(), "remove_me".to_string());
    let opts = UpdateMetadataOptions {
        user_metadata_set: set,
        allow_rewrite_emulation: true,
        ..Default::default()
    };
    t.stack()
        .update_metadata(t.addr(&key), opts, None)
        .await
        .expect("update_metadata");

    let remove = UpdateMetadataOptions {
        user_metadata_remove: vec!["ov_remove_key".to_string()],
        allow_rewrite_emulation: true,
        ..Default::default()
    };
    t.stack()
        .update_metadata(t.addr(&key), remove, None)
        .await
        .expect("update_metadata remove");

    let info = t
        .stack()
        .stat(
            t.addr(&key),
            ovstorage::StatOptions {
                fields: InfoFields::USER_METADATA,
                versioned_address: false,
            },
            None,
        )
        .await
        .expect("stat requesting user metadata");
    let echoed = info
        .user_metadata
        .as_ref()
        .and_then(|m| m.get("ov_test_key"))
        .map(String::as_str);
    assert_eq!(echoed, Some("ov_test_value"), "metadata key echoed back");
    assert!(
        !info
            .user_metadata
            .as_ref()
            .is_some_and(|m| m.contains_key("ov_remove_key")),
        "metadata removal should drop ov_remove_key; got {info:#?}",
    );
    // A metadata patch must not touch the payload. This is the whole risk of
    // the rewrite-emulation path S3 takes: `update_metadata` there is a
    // server-side copy-onto-itself carrying new metadata, so an emulation that
    // dropped or truncated the body would satisfy every assertion above.
    assert_eq!(
        t.get(&key).await.expect("read after metadata updates"),
        payload,
        "updating metadata must leave the object's bytes intact",
    );
    assert_eq!(
        info.size,
        Some(payload.len() as u64),
        "stat after a metadata update still reports the payload size; got {info:#?}",
    );
}

/// A request carrying `principal` under `ovstorage::wrappers::ext::PRINCIPAL_ID`,
/// the way the auth Layer above an attribution wrapper stamps it.
fn attributed<T>(input: T, principal: &str) -> Request<T> {
    let mut request = Request::new(input);
    request.extensions.insert(
        ovstorage::wrappers::ext::PRINCIPAL_ID,
        principal.as_bytes().to_vec(),
    );
    request
}

/// `Layer::stat` requesting all fields through an arbitrary handle (the
/// attributing host or the raw Stack).
async fn stat_full(layer: &dyn ovstorage::Layer, address: Url) -> ovstorage::Result<ObjectInfo> {
    ovstorage::Layer::stat(
        layer,
        Request::new(StatRequest {
            address,
            options: ovstorage::StatOptions {
                fields: InfoFields::all(),
                ..Default::default()
            },
        }),
        None,
    )
    .await
}

/// The reserved namespace as a caller sees it through an attributing host:
/// absent, whatever the key's case. Spelled as the literal prefix so this
/// scenario pins the namespace independently of the host constant.
fn assert_reserved_namespace_hidden(user_metadata: &Option<UserMetadata>, context: &str) {
    let leaked: Vec<&String> = user_metadata
        .iter()
        .flat_map(|map| map.keys())
        .filter(|key| key.to_ascii_lowercase().starts_with("ovstorage_"))
        .collect();
    assert!(
        leaked.is_empty(),
        "{context}: reserved-namespace keys leaked through the host: {leaked:?}",
    );
}

/// What a mutating verb's own result says about attribution. The plugin
/// conformance guide makes `user_metadata` optional on a write or patch
/// result, so a backend that reports none gives the host nothing to harvest
/// and the typed slot stays empty; a backend that does report it must report
/// the principal, and the reserved key must never come back raw. `stat` is the
/// authority on what is stored, and is asserted strictly by the caller.
fn assert_reported_attribution(
    user_metadata: &Option<UserMetadata>,
    modified_by: &Option<String>,
    principal: &str,
    context: &str,
) {
    if let Some(reported) = modified_by.as_deref() {
        assert_eq!(
            reported, principal,
            "{context}: modified_by names a different principal than the one who wrote",
        );
    }
    assert_reserved_namespace_hidden(user_metadata, context);
}

/// Write, stream and patch through an attributing host, then pin what lands
/// on the wire: the host stamps the principal under the reserved key
/// `ovstorage_modified_by`, hides the reserved namespace from its callers,
/// harvests the stamp back into `ObjectInfo::modified_by`, and treats the
/// hyphenated spelling as ordinary caller metadata.
///
/// The attribution wrapper is composed at the root of the routed Stack.
/// Production places one instance per branch below the router, which differs
/// only for emulated copies (not exercised here).
pub async fn attribution_round_trip(app: &AppState, backend: Backend) {
    const SCENARIO: &str = "attribution_round_trip";
    let t = target_or_skip!(app, backend, Access::Default, SCENARIO);
    require_cap!(t, supports_write, SCENARIO);
    let inner: LayerHandle = t.stack().clone();
    let host: LayerHandle = Arc::new(AttributionWrapper::new(
        "attribution",
        inner,
        AttributionLayer::new(AttributionStrategy::UserMetadata)
            .expect("the user_metadata attribution strategy constructs"),
    ));
    let prefix = unique_prefix(SCENARIO);
    let mut guard = TempKeys::new(t);

    // A buffered write through the host, as alice, beside caller metadata.
    let attributed_key = format!("{prefix}attributed.bin");
    guard.track(t.addr(&attributed_key));
    let caller: UserMetadata = HashMap::from([("author".to_string(), "caller".to_string())]);
    let written = ovstorage::Layer::write(
        host.as_ref(),
        attributed(
            WriteRequest {
                address: t.addr(&attributed_key),
                body: Body::Bytes(unique_payload(b"attributed")),
                options: WriteOptions {
                    user_metadata: Some(caller.clone()),
                    ..Default::default()
                },
            },
            "alice@example.com",
        ),
        None,
    )
    .await
    .expect("attributed write");
    assert_reported_attribution(
        &written.info.user_metadata,
        &written.info.modified_by,
        "alice@example.com",
        "write result",
    );

    // Through the host: the typed slot carries the stamp, the caller's own
    // metadata is exactly what was written, and the reserved namespace is
    // hidden whatever its case.
    let seen = stat_full(host.as_ref(), t.addr(&attributed_key))
        .await
        .expect("stat through the attributing host");
    assert_eq!(
        seen.modified_by.as_deref(),
        Some("alice@example.com"),
        "the host harvests the stamp into modified_by; got {seen:#?}",
    );
    assert_eq!(
        seen.user_metadata.as_ref(),
        Some(&caller),
        "caller metadata survives the stamp exactly; got {seen:#?}",
    );
    assert_reserved_namespace_hidden(&seen.user_metadata, "stat through host");

    // Raw, below the host: the stamp is stored under the literal reserved key.
    // S3 lowercases metadata names, the Azure plugin reads them back from
    // lowercased response headers, and GCS preserves case; the stamp is already
    // lowercase, so the same literal round-trips on all three. This is the
    // wire-spelling pin.
    let raw = t
        .stack()
        .stat(
            t.addr(&attributed_key),
            ovstorage::StatOptions {
                fields: InfoFields::USER_METADATA,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("raw stat below the host");
    let stored = raw
        .user_metadata
        .as_ref()
        .unwrap_or_else(|| panic!("raw stat reports user_metadata; got {raw:#?}"));
    assert_eq!(
        stored.get("ovstorage_modified_by").map(String::as_str),
        Some("alice@example.com"),
        "the stamp is stored under the literal reserved key; got {raw:#?}",
    );
    assert_eq!(
        stored.get("author").map(String::as_str),
        Some("caller"),
        "caller metadata is stored beside the stamp; got {raw:#?}",
    );
    assert_eq!(
        ovstorage::ATTRIBUTION_KEY_MODIFIED_BY,
        "ovstorage_modified_by",
        "the host constant spells the key this scenario pins on the wire",
    );

    // Case normalization, pinned per backend. A raw write below the host plants
    // a mixed-case caller key beside a mixed-case variant of the reserved key;
    // both are C# identifiers, so Azure takes them too. S3 lowercases names and
    // the Azure plugin reads them back lowercased, so on those two the variant
    // lands on the reserved key itself and the host harvests it: a writer below
    // the host is outside the attribution trust boundary, which is why a host
    // composes the layer above every writer it vouches for. GCS preserves
    // case, so there the variant is a distinct key that the host hides and
    // does not harvest.
    let cased_key = format!("{prefix}cased.bin");
    guard.track(t.addr(&cased_key));
    t.stack()
        .write(
            t.addr(&cased_key),
            Body::Bytes(unique_payload(b"cased")),
            WriteOptions {
                user_metadata: Some(HashMap::from([
                    ("Author".to_string(), "mixed".to_string()),
                    ("OVSTORAGE_Modified_By".to_string(), "mallory".to_string()),
                ])),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("raw write carrying mixed-case keys");
    let folds_case = matches!(t.backend, Backend::S3 | Backend::Azure);
    let raw = t
        .stack()
        .stat(
            t.addr(&cased_key),
            ovstorage::StatOptions {
                fields: InfoFields::USER_METADATA,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("raw stat of the mixed-case object");
    let stored = raw
        .user_metadata
        .as_ref()
        .unwrap_or_else(|| panic!("raw stat reports user_metadata; got {raw:#?}"));
    if folds_case {
        assert_eq!(
            stored.get("author").map(String::as_str),
            Some("mixed"),
            "S3 and Azure hand a mixed-case name back lowercased; got {raw:#?}",
        );
        assert_eq!(
            stored.get("ovstorage_modified_by").map(String::as_str),
            Some("mallory"),
            "a folding backend lands the case variant on the reserved key; got {raw:#?}",
        );
    } else {
        assert_eq!(
            stored.get("Author").map(String::as_str),
            Some("mixed"),
            "GCS and file preserve key case; got {raw:#?}",
        );
        assert_eq!(
            stored.get("OVSTORAGE_Modified_By").map(String::as_str),
            Some("mallory"),
            "a case-preserving backend keeps the variant as a distinct key; got {raw:#?}",
        );
        assert!(
            !stored.contains_key("ovstorage_modified_by"),
            "a case-preserving backend does not fold the variant onto the reserved key; got {raw:#?}",
        );
    }
    let seen = stat_full(host.as_ref(), t.addr(&cased_key))
        .await
        .expect("stat the mixed-case object through the attributing host");
    assert_reserved_namespace_hidden(&seen.user_metadata, "stat mixed-case object through host");
    if folds_case {
        assert_eq!(
            seen.modified_by.as_deref(),
            Some("mallory"),
            "on a folding backend the variant is the reserved key, and the host harvests what is stored; got {seen:#?}",
        );
    } else {
        assert_ne!(
            seen.modified_by.as_deref(),
            Some("mallory"),
            "on a case-preserving backend the variant is hidden, not harvested; got {seen:#?}",
        );
    }

    // The streaming path (Azure's Put Block List, S3 multipart) stamps the
    // same key; the buffered write above is Put Blob / a single PUT.
    if t.caps.supports_write_stream {
        let streamed_key = format!("{prefix}streamed.bin");
        guard.track(t.addr(&streamed_key));
        let (_, chunks) = streamed_payload(t.backend, payload_seed());
        let streamed = ovstorage::Layer::write_stream(
            host.as_ref(),
            attributed(
                WriteRequest {
                    address: t.addr(&streamed_key),
                    body: Body::Stream(BodyStream::from_iter(chunks)),
                    options: WriteOptions {
                        size_hint: None,
                        ..Default::default()
                    },
                },
                "bob@example.com",
            ),
            None,
        )
        .await
        .expect("attributed streaming write");
        assert_reported_attribution(
            &streamed.info.user_metadata,
            &streamed.info.modified_by,
            "bob@example.com",
            "write_stream result",
        );
        let seen = stat_full(host.as_ref(), t.addr(&streamed_key))
            .await
            .expect("stat the streamed object through the attributing host");
        assert_eq!(
            seen.modified_by.as_deref(),
            Some("bob@example.com"),
            "the streaming path stamps the principal; got {seen:#?}",
        );
        assert_reserved_namespace_hidden(&seen.user_metadata, "stat streamed object through host");
    }

    // A metadata patch through the host re-stamps as the patching principal
    // and keeps the caller's patch.
    if t.caps.supports_native_metadata_patch || t.caps.supports_metadata_rewrite_emulation {
        let patched = ovstorage::Layer::update_metadata(
            host.as_ref(),
            attributed(
                UpdateMetadataRequest {
                    address: t.addr(&attributed_key),
                    options: UpdateMetadataOptions {
                        user_metadata_set: HashMap::from([(
                            "author".to_string(),
                            "patched".to_string(),
                        )]),
                        allow_rewrite_emulation: true,
                        ..Default::default()
                    },
                },
                "carol@example.com",
            ),
            None,
        )
        .await
        .expect("attributed update_metadata");
        assert_reported_attribution(
            &patched.user_metadata,
            &patched.modified_by,
            "carol@example.com",
            "update_metadata result",
        );
        let seen = stat_full(host.as_ref(), t.addr(&attributed_key))
            .await
            .expect("stat the patched object through the attributing host");
        assert_eq!(
            seen.modified_by.as_deref(),
            Some("carol@example.com"),
            "a metadata patch re-stamps as the patching principal; got {seen:#?}",
        );
        assert_eq!(
            seen.user_metadata
                .as_ref()
                .and_then(|m| m.get("author"))
                .map(String::as_str),
            Some("patched"),
            "the caller's patch lands beside the stamp; got {seen:#?}",
        );
        assert_reserved_namespace_hidden(&seen.user_metadata, "stat patched object through host");
    } else {
        skip(
            t.backend,
            t.access,
            SCENARIO,
            "no metadata-patch capability",
        );
    }

    // The hyphenated spelling is ordinary caller metadata: neither harvested
    // nor hidden. Azure's own metadata-name rule refuses a hyphen, which is
    // the backend's rule, not the host's, so that backend is not asked.
    if !matches!(t.backend, Backend::Azure) {
        let planted_key = format!("{prefix}planted.bin");
        guard.track(t.addr(&planted_key));
        ovstorage::Layer::write(
            host.as_ref(),
            attributed(
                WriteRequest {
                    address: t.addr(&planted_key),
                    body: Body::Bytes(unique_payload(b"planted")),
                    options: WriteOptions {
                        user_metadata: Some(HashMap::from([(
                            "ovstorage-modified-by".to_string(),
                            "planted".to_string(),
                        )])),
                        ..Default::default()
                    },
                },
                "dave@example.com",
            ),
            None,
        )
        .await
        .expect("write carrying the hyphenated key");
        let seen = stat_full(host.as_ref(), t.addr(&planted_key))
            .await
            .expect("stat the planted object through the attributing host");
        assert_eq!(
            seen.modified_by.as_deref(),
            Some("dave@example.com"),
            "the hyphenated key is not harvested into modified_by; got {seen:#?}",
        );
        assert_eq!(
            seen.user_metadata
                .as_ref()
                .and_then(|m| m.get("ovstorage-modified-by"))
                .map(String::as_str),
            Some("planted"),
            "the hyphenated key is ordinary metadata and is not hidden; got {seen:#?}",
        );
    }
}

/// The user metadata a raw `stat` reports for `key`.
/// A backend that keeps user metadata reports it here, so an absent map is a
/// failure, not a skip.
async fn stored_user_metadata(t: &Target, key: &str, context: &str) -> UserMetadata {
    let info = t
        .stack()
        .stat(
            t.addr(key),
            StatOptions {
                fields: InfoFields::USER_METADATA,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_or_else(|error| {
            panic!("{context}: stat requesting user metadata failed: {error:?}")
        });
    info.user_metadata
        .clone()
        .unwrap_or_else(|| panic!("{context}: stat reports no user_metadata; got {info:#?}"))
}

/// Write, copy, and patch carrying a caller `message`, then pin where the
/// annotation lands: in user metadata under the literal key `x_ov_message`,
/// beside the caller's own keys.
///
/// The key is spelled inside the portable subset because every backend that
/// stashes the annotation has to be able to store it, and Azure refuses a
/// metadata name that is not a C# identifier. It is spelled OUTSIDE the
/// reserved `ovstorage_` namespace on purpose: an attributing host strips and
/// hides that namespace, and the annotation is the caller's own note, so it
/// stays visible through such a host. Every write-family row in the coverage
/// baseline whose backend stores user metadata owes this scenario (the file
/// backend stores none, and its row excludes it); it is the coverage whose
/// absence let a metadata header that Azure refuses ship. The literal is the
/// wire-spelling pin, and the shared constant is asserted against it so drift
/// is loud. Every backend that stashes the annotation records it on a write
/// and on a patch, so both halves run wherever the scenario runs. Every
/// backend keeps the source's own keys on a copy that carries a message;
/// whether the copy also records the annotation is per backend, and the
/// scenario pins each answer.
pub async fn message_annotation(app: &AppState, backend: Backend) {
    const SCENARIO: &str = "message_annotation";
    let t = target_or_skip!(app, backend, Access::Default, SCENARIO);
    require_cap!(t, supports_write, SCENARIO);
    let prefix = unique_prefix(SCENARIO);
    let key = format!("{prefix}annotated.bin");
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    let caller: UserMetadata = HashMap::from([("author".to_string(), "caller".to_string())]);
    t.stack()
        .write(
            t.addr(&key),
            Body::Bytes(unique_payload(b"annotated")),
            WriteOptions {
                user_metadata: Some(caller),
                message: Some("suite annotation".to_string()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write carrying a message");

    let stored = stored_user_metadata(t, &key, "stat after the annotated write").await;
    assert_eq!(
        stored.get("x_ov_message").map(String::as_str),
        Some("suite annotation"),
        "a write carrying a message stores it under the literal portable key; got {stored:#?}",
    );
    assert_eq!(
        stored.get("author").map(String::as_str),
        Some("caller"),
        "caller metadata is stored beside the annotation; got {stored:#?}",
    );
    assert_eq!(
        ovstorage::MESSAGE_METADATA_KEY,
        "x_ov_message",
        "the shared constant spells the key this scenario pins on the wire",
    );

    // A copy carrying a message keeps the source's own keys: no backend drops
    // caller metadata on a copy. Whether the copy also records the annotation
    // is per backend: the file backend and GCS write it into the destination,
    // while S3 and Azure copy the source's metadata verbatim, so there the
    // destination carries the source's annotation.
    let copied_key = format!("{prefix}copied.bin");
    guard.track(t.addr(&copied_key));
    t.stack()
        .copy(
            t.addr(&key),
            t.addr(&copied_key),
            CopyOptions {
                message: Some("copy note".to_string()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("copy carrying a message");
    let copied = stored_user_metadata(t, &copied_key, "stat after the annotated copy").await;
    assert_eq!(
        copied.get("author").map(String::as_str),
        Some("caller"),
        "a copy carrying a message keeps the source's own keys; got {copied:#?}",
    );
    // The annotation must not cost the copy its system metadata either: a
    // backend that reports the source's content type reports the same one on
    // the annotated copy. On GCS an annotated rewrite sends a body, which
    // replaces the destination's editable metadata wholesale, so the plugin
    // has to carry the source's fields itself.
    let source_info = stat_full(t.stack().as_ref(), t.addr(&key))
        .await
        .expect("stat the annotated source");
    let copied_info = stat_full(t.stack().as_ref(), t.addr(&copied_key))
        .await
        .expect("stat the annotated copy");
    let content_type = |info: &ObjectInfo| {
        info.system_metadata
            .as_ref()
            .and_then(|m| m.get("content-type"))
            .cloned()
    };
    if let Some(source_type) = content_type(&source_info) {
        assert_eq!(
            content_type(&copied_info),
            Some(source_type),
            "an annotated copy keeps the source's content type; source {source_info:#?}, copy {copied_info:#?}",
        );
    }
    let expected_annotation = if t.backend == Backend::Gcs {
        "copy note"
    } else {
        "suite annotation"
    };
    assert_eq!(
        copied.get("x_ov_message").map(String::as_str),
        Some(expected_annotation),
        "the copy carries the annotation its backend records; got {copied:#?}",
    );

    // A patch carrying a message stores the annotation, replacing any earlier
    // one, and leaves the caller's keys alone, whether the backend patches
    // natively or rewrites the object to carry the new metadata.
    if t.caps.supports_native_metadata_patch || t.caps.supports_metadata_rewrite_emulation {
        t.stack()
            .update_metadata(
                t.addr(&key),
                UpdateMetadataOptions {
                    message: Some("patched annotation".to_string()),
                    allow_rewrite_emulation: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("update_metadata carrying a message");
        let stored = stored_user_metadata(t, &key, "stat after the annotated patch").await;
        assert_eq!(
            stored.get("x_ov_message").map(String::as_str),
            Some("patched annotation"),
            "a patch carrying a message stores the annotation under the literal portable key; \
             got {stored:#?}",
        );
        assert_eq!(
            stored.get("author").map(String::as_str),
            Some("caller"),
            "caller metadata survives an annotated patch; got {stored:#?}",
        );
    } else {
        skip(
            t.backend,
            t.access,
            SCENARIO,
            "no metadata-patch capability",
        );
    }
}

/// `check_access` on a configured target's own root must ALLOW read.
///
/// The verdict is asserted, not merely well-formedness: every credential this
/// suite configures is one the fixture grants read on, so a deny here is a real
/// regression (a broken principal, a mis-scoped SAS) rather than a legitimate
/// policy answer. A scenario that accepted either verdict would pass through
/// exactly that failure.
pub async fn check_access(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "check_access");
    require_cap!(t, supports_access_check, "check_access");
    let decision = ovstorage::Layer::check_access(
        t.stack().as_ref(),
        Request::new(CheckAccessRequest {
            address: t.addr(""),
            operations: AccessOps {
                read: true,
                ..Default::default()
            },
        }),
        None,
    )
    .await
    .expect("check_access");
    assert!(
        decision.allowed && !decision.denied_ops.read,
        "configured default target should allow read access, got {decision:#?}",
    );
}

/// stat/read of a missing key both surface `NotFound`.
pub async fn error_path_not_found(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "error_path_not_found");
    let key = format!("{}missing.bin", unique_prefix("error_path_not_found"));
    assert_error(
        t.stat(&key).await.map(|_| ()),
        ErrorCode::NotFound,
        "stat missing",
    );
    assert_error(
        t.get(&key).await.map(|_| ()),
        ErrorCode::NotFound,
        "read missing",
    );
}

// === extended coverage ===

/// Byte-range read returns exactly the requested sub-range.
pub async fn range_read(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "range_read");
    require_cap!(t, supports_write, "range_read");
    let key = format!("{}ranged.bin", unique_prefix("range_read"));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    let payload = unique_payload(&(0u8..32).collect::<Vec<u8>>());
    t.put(&key, payload.clone()).await.expect("write");
    let opts = ReadOptions {
        range: Some(ByteRange {
            start: 4,
            end_inclusive: Some(11),
        }),
        ..Default::default()
    };
    match t.stack().read_bytes(t.addr(&key), opts, None).await {
        Ok((bytes, _)) => assert_eq!(bytes, payload[4..=11], "range slice matches"),
        Err(e) if e.code() == ErrorCode::Unsupported => skip(
            t.backend,
            t.access,
            "range_read",
            "backend does not support range reads",
        ),
        Err(e) => panic!("range read failed: {e:?}"),
    }
}

/// Streamed reads and materialization both return the same bytes as a buffered
/// read. On cloud targets `materialize` is served by the redirect follower's
/// staged-temp-file fallback, with no byte cache composed.
pub async fn read_stream_and_materialize(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "read_stream_and_materialize");
    require_cap!(t, supports_write, "read_stream_and_materialize");
    let key = format!(
        "{}stream-read.bin",
        unique_prefix("read_stream_and_materialize")
    );
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    let payload = seeded_bytes(payload_seed(), 0, 4096);
    t.put(&key, payload.clone()).await.expect("write");

    let (mut stream, info) = t
        .stack()
        .read_stream(t.addr(&key), ReadOptions::default(), None)
        .await
        .expect("read_stream");
    assert_eq!(info.size, Some(payload.len() as u64), "stream info size");
    let mut streamed = Vec::new();
    while let Some(chunk) = stream.next().await {
        streamed.extend(chunk.expect("read_stream chunk"));
    }
    assert_eq!(streamed, payload, "read_stream bytes match");

    let delegate = t
        .stack()
        .materialize(t.addr(&key), ReadOptions::default(), None)
        .await
        .expect("materialize");
    let materialized = std::fs::read(&delegate.path)
        .unwrap_or_else(|e| panic!("read materialized file {}: {e}", delegate.path.display()));
    assert_eq!(materialized, payload, "materialized bytes match");
}

/// Address composition preserves keys containing URL-reserved characters.
pub async fn key_encoding(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "key_encoding");
    require_cap!(t, supports_write, "key_encoding");
    let key = format!(
        "{}dir/a b%literal?query#fragment.txt",
        unique_prefix("key_encoding")
    );
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    let payload = unique_payload(b"reserved-address-chars");
    t.put(&key, payload.clone())
        .await
        .expect("write encoded key");
    assert_eq!(
        t.get(&key).await.expect("read encoded key"),
        payload,
        "encoded key round-trips",
    );
}

/// Conditional writes: create-only (no-overwrite) and etag compare-and-set.
pub async fn conditional_write(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "conditional_write");
    require_cap!(t, supports_write, "conditional_write");
    if !t.caps.supports_no_overwrite_write && !t.caps.supports_if_match_write {
        return skip(
            t.backend,
            t.access,
            "conditional_write",
            "no conditional-write capability",
        );
    }
    let key = format!("{}cas.bin", unique_prefix("conditional_write"));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));
    let v1 = unique_payload(b"v1");
    let v2 = unique_payload(b"v2");
    let v3 = unique_payload(b"v3-rewritten-content");
    let v4 = unique_payload(b"v4");
    t.put(&key, v1.clone()).await.expect("seed write");
    // What the object must still contain after each REJECTED write. An error
    // code proves the call was refused; it does not prove nothing was written.
    // A backend that streams the body first and evaluates the precondition
    // afterwards returns the right error and still clobbers the object, and
    // that is the failure a conditional write exists to prevent.
    let mut expected: &[u8] = &v1;

    if t.caps.supports_no_overwrite_write {
        let opts = WriteOptions {
            if_dest: IfDestExists::Fail,
            ..Default::default()
        };
        let res = t
            .stack()
            .write(t.addr(&key), Body::Bytes(v2.clone()), opts, None)
            .await;
        // Create-only on an existing key: the file backend returns
        // AlreadyExists, while the cloud backends implement no-overwrite as
        // If-None-Match:* and surface the 412 as PreconditionFailed.
        assert_error_one_of(
            res.map(|_| ()),
            &[ErrorCode::AlreadyExists, ErrorCode::PreconditionFailed],
            "create-only on existing key",
        );
        assert_eq!(
            t.get(&key).await.expect("read after rejected create-only"),
            expected,
            "a rejected create-only write must leave the existing object untouched",
        );
    }

    if t.caps.supports_if_match_write {
        let info = t.stat(&key).await.expect("stat for etag");
        assert_target_etag_strength(t.backend, &info, "stat for conditional write");
        let etag = match info.etag {
            Some(e) => e,
            None => {
                return skip(
                    t.backend,
                    t.access,
                    "conditional_write",
                    "backend exposes no etag",
                );
            }
        };
        // Matching etag → success. The new content is a *different size* so the
        // object's etag definitively advances on every backend — including the
        // file backend, whose etag is `size:N,mtime:T` and could otherwise
        // collide for two same-size writes in the same mtime tick.
        let ok = WriteOptions {
            if_dest: IfDestExists::MatchEtag(etag.clone()),
            ..Default::default()
        };
        let written = t
            .stack()
            .write(t.addr(&key), Body::Bytes(v3.clone()), ok, None)
            .await
            .expect("if-match write with current etag");
        expected = &v3;
        // Read-your-writes goes through the validator the write handed back
        // (falling back to a fresh stat when the backend reports none), so
        // the assertion is that the accepted write stored the new bytes under
        // that validator, not merely that some read returned them.
        let new_etag = match written.info.etag {
            Some(e) => e,
            None => t
                .stat(&key)
                .await
                .expect("stat after accepted if-match")
                .etag
                .expect("backend exposes an etag after the accepted write"),
        };
        assert_ne!(new_etag, etag, "the accepted write advanced the etag");
        assert_eq!(
            t.get_pinned(&key, &new_etag)
                .await
                .expect("read after accepted if-match"),
            expected,
            "an accepted if-match write must store the new bytes",
        );
        let stale_read = t.get_pinned(&key, &etag).await.map(|_| ());
        // A stale caller etag precondition rejects the read with
        // PreconditionFailed on every backend.
        assert_error(
            stale_read,
            ErrorCode::PreconditionFailed,
            "read pinned to the superseded etag",
        );
        if t.backend == Backend::Gcs {
            eprintln!(
                "ℹ conditional_write [gcs:{}] pinned reads ran as: {}",
                t.access.label(),
                gcs_read_shape(),
            );
        }
        // The matching write advanced the etag, so the *prior* `etag` is now
        // stale and must be rejected. Reusing a real prior etag (rather than a
        // synthetic string) keeps the value a valid shape for every backend:
        // GCS maps MatchEtag to a numeric `ifGenerationMatch` and 400s a
        // non-numeric value before it can evaluate the precondition.
        let stale = WriteOptions {
            if_dest: IfDestExists::MatchEtag(etag),
            ..Default::default()
        };
        let res = t
            .stack()
            .write(t.addr(&key), Body::Bytes(v4.clone()), stale, None)
            .await;
        // A stale caller etag precondition rejects the write with
        // PreconditionFailed on every backend.
        assert_error(
            res.map(|_| ()),
            ErrorCode::PreconditionFailed,
            "if-match write with stale etag",
        );
        assert_eq!(
            t.get_pinned(&key, &new_etag)
                .await
                .expect("read after rejected if-match"),
            expected,
            "a rejected if-match write must leave the object at its current content",
        );
    }
}

/// Check the declaration promised by the concrete fixtures this suite drives.
/// This is not a universal `ObjectInfo` invariant: other plugins may return an
/// opaque etag with [`EtagStrength::Unspecified`].
fn assert_target_etag_strength(backend: Backend, info: &ObjectInfo, context: &str) {
    let expected = match (&info.etag, backend) {
        (None, _) => EtagStrength::Unspecified,
        (Some(_), Backend::File) => EtagStrength::Weak,
        (
            Some(_),
            Backend::Azure
            | Backend::S3
            | Backend::Gcs
            | Backend::Huggingface
            | Backend::HuggingfaceWrite
            | Backend::HuggingfaceBucket
            | Backend::HuggingfacePublicBucket,
        ) => EtagStrength::Strong,
    };
    assert_eq!(
        info.etag_strength,
        expected,
        "{context}: {} fixture returned unexpected etag strength",
        backend.label(),
    );
}

/// Check the pin promised by the concrete fixtures this suite drives. This is
/// not a universal `ObjectInfo` invariant: other plugins may answer `None`.
///
/// `flagged` says whether the request set `versioned_address`. Only then is
/// the per-backend table enforced; an unflagged answer may still carry a pin
/// the backend had for free (over-delivery is legal), so it gets the
/// consistency checks alone.
fn assert_target_versioned_address(
    backend: Backend,
    info: &ObjectInfo,
    flagged: bool,
    context: &str,
) {
    // The query key each fixture pins with; `None` for a backend that never
    // versions. Azure's HNS target answers `None` too, and no call site routes
    // an `Access::Hns` target here.
    let key = match backend {
        // A Storage Bucket keeps no history, so it never reports a pin.
        Backend::File | Backend::HuggingfaceBucket | Backend::HuggingfacePublicBucket => None,
        Backend::S3 => Some("versionId"),
        Backend::Azure => Some("versionid"),
        Backend::Gcs => Some("generation"),
        Backend::Huggingface | Backend::HuggingfaceWrite => Some("revision"),
    };
    // Whether a flagged request may still answer `None`: the default S3
    // bucket is unversioned (no id, or the literal `null` of a suspended or
    // never-versioned bucket), Azurite reports no version id, and a Hugging
    // Face object without a resolved revision has nothing to pin; a GCS
    // object always has a generation.
    let none_is_legal = match backend {
        Backend::File | Backend::HuggingfaceBucket | Backend::HuggingfacePublicBucket => true,
        Backend::Gcs => false,
        Backend::S3 => info.version.as_deref().is_none_or(|v| v == "null"),
        Backend::Azure | Backend::Huggingface | Backend::HuggingfaceWrite => info.version.is_none(),
    };
    match (&info.versioned_address, key) {
        (None, None) => {}
        (Some(pin), None) => panic!(
            "{context}: {} never versions, yet it reported the pin {pin}",
            backend.label(),
        ),
        (None, Some(_)) => assert!(
            !flagged || none_is_legal,
            "{context}: a flagged request on a versioned {} object returned no pin: {info:#?}",
            backend.label(),
        ),
        (Some(pin), Some(key)) => {
            assert_eq!(
                pin.path(),
                info.address.path(),
                "{context}: the pin {pin} names another object than {}",
                info.address,
            );
            let value = pin
                .query_pairs()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.into_owned());
            assert!(
                value.is_some(),
                "{context}: the pin {pin} carries no `{key}` query key",
            );
            // Hugging Face may pin a stat that reports no `version`; every
            // other fixture's `version` IS the pin value.
            if !backend.is_hub() || info.version.is_some() {
                assert_eq!(
                    value.as_deref(),
                    info.version.as_deref(),
                    "{context}: the pin's `{key}` differs from `version` on {info:#?}",
                );
            }
        }
    }
}

/// Check a write result's pin against the flagged stat of the object that
/// write committed, with no other writer in between.
///
/// S3, Azure and GCS name the version a write creates in the response to it,
/// so their result carries exactly the pin the flagged stat reports: that
/// address where the target versions, none where it does not. Any other
/// backend may leave its write results unpinned, and a pin it does report is
/// the flagged stat's.
fn assert_write_result_pin(
    backend: Backend,
    written: &ObjectInfo,
    flagged: &ObjectInfo,
    context: &str,
) {
    match backend {
        Backend::S3 | Backend::Azure | Backend::Gcs => assert_eq!(
            written.versioned_address, flagged.versioned_address,
            "{context}: the write result's pin is the flagged stat's: {written:#?}",
        ),
        Backend::File
        | Backend::Huggingface
        | Backend::HuggingfaceWrite
        | Backend::HuggingfaceBucket
        | Backend::HuggingfacePublicBucket => {
            if let Some(pin) = &written.versioned_address {
                assert_eq!(
                    Some(pin),
                    flagged.versioned_address.as_ref(),
                    "{context}: a pin on the write result is the flagged stat's: {written:#?}",
                );
            }
        }
    }
}

/// The pin of a write that a later write to the same address superseded, on a
/// target that versions.
///
/// S3, Azure and GCS name the version each write creates in the response to
/// it, so the first result carries a pin and it differs from the second's.
/// Any other backend may leave its write results unpinned, and a pin it does
/// report still differs from the second's.
fn superseded_write_pin(backend: Backend, first: &ObjectInfo, second: &ObjectInfo) -> Option<Url> {
    let pin = match backend {
        Backend::S3 | Backend::Azure | Backend::Gcs => {
            Some(first.versioned_address.clone().unwrap_or_else(|| {
                panic!("the first write's result carries a pin on a versioned target: {first:#?}")
            }))
        }
        Backend::File
        | Backend::Huggingface
        | Backend::HuggingfaceWrite
        | Backend::HuggingfaceBucket
        | Backend::HuggingfacePublicBucket => first.versioned_address.clone(),
    };
    if let Some(pin) = &pin {
        assert_ne!(
            Some(pin),
            second.versioned_address.as_ref(),
            "each write's pin names the version that write created: {first:#?} {second:#?}",
        );
    }
    pin
}

/// How the Hub stores a repository file, read off the etag the plugin
/// reports for it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum HubStorageClass {
    /// A file the repository's `.gitattributes` tracks: the etag is the
    /// sha256 of the content, 64 hex characters.
    Lfs,
    /// A file committed inline: the etag is its git blob id, 40 hex
    /// characters.
    Inline,
}

/// The storage class an etag of a Hub repository file names, or `None` for a
/// value that is neither shape.
fn hub_storage_class(etag: &str) -> Option<HubStorageClass> {
    if !etag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match etag.len() {
        64 => Some(HubStorageClass::Lfs),
        40 => Some(HubStorageClass::Inline),
        _ => None,
    }
}

/// Assert that the Hub stored the file behind `info` the way the suite counts
/// on.
///
/// Which class a path gets is decided by the `.gitattributes` on the branch,
/// not by the suite: a tracked path is an LFS file at any size, an untracked
/// small one is committed inline. The scenarios rely on that split. `copy`
/// only works natively on an LFS source, and the inline commit path is
/// reached only through the untracked keys. A branch that does not carry the
/// fixture's `.gitattributes` would flip both without any other scenario
/// noticing, so the class is asserted where it is cheap to read.
fn assert_hub_storage_class(info: &ObjectInfo, expected: HubStorageClass, context: &str) {
    let class = info.etag.as_deref().and_then(hub_storage_class);
    assert_eq!(
        class,
        Some(expected),
        "{context}: the Hub stored {} as {class:?}, not {expected:?} (etag {:?}). The run branch \
         does not carry the fixture's `.gitattributes`: it must be cut from `main`, where \
         `*.bin` is tracked and `*.txt` is not.",
        info.address,
        info.etag,
    );
}

/// Whether `etag` is a Xet content hash as the Hugging Face plugin reports
/// one: 64 lowercase hexadecimal characters.
fn is_xet_hash(etag: &str) -> bool {
    etag.len() == 64
        && etag
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Assert that a Storage Bucket object's etag is its Xet content hash. A
/// bucket stores every object through Xet, so any other shape means the
/// identity came from somewhere else.
fn assert_bucket_etag_is_a_xet_hash(info: &ObjectInfo, context: &str) {
    assert!(
        info.etag.as_deref().is_some_and(is_xet_hash),
        "{context}: a Storage Bucket object's etag is its Xet hash, 64 lowercase hex \
         characters, not {:?} ({})",
        info.etag,
        info.address,
    );
}

/// How many 1 MiB chunks the streaming-write scenarios upload to `backend`.
///
/// Eight crosses every object store's multipart or block threshold. A Hugging
/// Face repository reads ahead ten mebibytes of a streamed body and writes a
/// stream that ends inside that window as plain bytes; only a longer one
/// takes the streamed upload path, so that target gets twelve. A Storage
/// Bucket streams a body of any size through Xet and keeps eight.
/// `OVSTORAGE_LIVE_FAST` shrinks every target to one.
fn streamed_chunk_count(backend: Backend, fast: bool) -> usize {
    match (fast, backend) {
        (true, _) => 1,
        (false, Backend::HuggingfaceWrite) => 12,
        (
            false,
            Backend::File
            | Backend::Azure
            | Backend::S3
            | Backend::Gcs
            | Backend::Huggingface
            | Backend::HuggingfaceBucket
            | Backend::HuggingfacePublicBucket,
        ) => 8,
    }
}

/// The streamed payload the streaming-write scenarios upload: 1 MiB chunks
/// (see [`streamed_chunk_count`]) that together are the [`seeded_bytes`]
/// sequence of `seed`, so a read-back can verify every byte against the same
/// seed, and two seeds give two different whole streams. Returns
/// the total size and the chunk iterator.
fn streamed_payload(
    backend: Backend,
    seed: u64,
) -> (
    usize,
    impl Iterator<Item = ovstorage::Result<Vec<u8>>> + Send + 'static,
) {
    let chunk = 1usize << 20; // 1 MiB
    let mib = streamed_chunk_count(backend, std::env::var("OVSTORAGE_LIVE_FAST").is_ok());
    let chunks = (0..mib).map(move |i| -> ovstorage::Result<Vec<u8>> {
        Ok(seeded_bytes(seed, (i * chunk) as u64, chunk))
    });
    (chunk * mib, chunks)
}

/// Streaming upload that crosses the multipart/block threshold, with a
/// byte-integrity read-back. Size is shrinkable via `OVSTORAGE_LIVE_FAST`.
pub async fn write_stream(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Default, "write_stream");
    require_cap!(t, supports_write_stream, "write_stream");
    let key = format!("{}stream.bin", unique_prefix("write_stream"));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    let seed = payload_seed();
    let (total, chunks) = streamed_payload(t.backend, seed);
    // `Layer::write_stream` (not the ergonomic `LayerExt::write`, which always
    // dispatches the buffered `write` slot) with size_hint=None routes through
    // the block-staging / multipart streaming path rather than a single
    // presigned PUT. A presigned PUT can't accept a streamed body — the
    // follower would send Transfer-Encoding: chunked, which Azure (400
    // UnsupportedHeader) and S3 (501) reject.
    ovstorage::Layer::write_stream(
        t.stack().as_ref(),
        Request::new(WriteRequest {
            address: t.addr(&key),
            body: Body::Stream(BodyStream::from_iter(chunks)),
            options: WriteOptions {
                size_hint: None,
                ..Default::default()
            },
        }),
        None,
    )
    .await
    .expect("streaming write");

    let got = t.get(&key).await.expect("read back streamed object");
    assert_eq!(got.len(), total, "streamed object size");
    // `assert!`, not `assert_eq!`: a mismatch must not print both bodies.
    assert!(
        got == seeded_bytes(seed, 0, total),
        "streamed object byte-integrity",
    );
}

/// Directory create → stat-classify → delete, on a backend with real
/// directories (file = native, Azure = ADLS Gen2 HNS). Pins the host
/// dispatcher's directory-stat path end to end.
pub async fn directory_ops(app: &AppState, backend: Backend) {
    let Some(t) = app.target_where(backend, |c| {
        c.has_real_directories && c.supports_create_directory && c.supports_delete_directory
    }) else {
        return skip(
            backend,
            Access::Default,
            "directory_ops",
            "no real-directory target",
        );
    };
    let dir = format!("{}adir", unique_prefix("directory_ops"));
    let mut guard = TempDirs::new(t);
    guard.track(t.addr(&dir));

    t.stack()
        .create_directory(t.addr(&dir), CreateDirectoryOptions::default(), None)
        .await
        .expect("create_directory");

    let info = t
        .stack()
        .stat(
            t.addr(&format!("{dir}/")),
            ovstorage::StatOptions::default(),
            None,
        )
        .await
        .expect("stat directory");
    assert!(
        matches!(
            info.kind,
            ObjectKind::Directory | ObjectKind::DirectoryMarker | ObjectKind::DirectoryInferred
        ),
        "directory must classify as a directory kind, got {:?}",
        info.kind,
    );

    t.stack()
        .delete_directory(t.addr(&dir), DeleteDirectoryOptions, None)
        .await
        .expect("delete_directory");
}

/// Flat object stores expose directory creation through marker objects rather
/// than real directory inodes. Exercise that advertised surface separately from
/// HNS/file real-directory semantics.
pub async fn directory_marker_ops(app: &AppState, backend: Backend) {
    let Some(t) = app.target_where(backend, |c| {
        !c.has_real_directories && c.supports_create_directory && c.supports_delete_directory
    }) else {
        return skip(
            backend,
            Access::Default,
            "directory_marker_ops",
            "no flat directory-marker target",
        );
    };
    if let Some(why) = scenario_exclusion(t, "directory_marker_ops") {
        return skip(t.backend, t.access, "directory_marker_ops", why);
    }
    let dir = format!("{}marker", unique_prefix("directory_marker_ops"));
    let mut guard = TempDirs::new(t);
    guard.track(t.addr(&dir));

    t.stack()
        .create_directory(t.addr(&dir), CreateDirectoryOptions::default(), None)
        .await
        .expect("create directory marker");
    let info = t
        .stack()
        .stat(
            t.addr(&format!("{dir}/")),
            ovstorage::StatOptions::default(),
            None,
        )
        .await
        .expect("stat directory marker");
    assert!(
        matches!(
            info.kind,
            ObjectKind::DirectoryMarker | ObjectKind::DirectoryInferred | ObjectKind::Directory
        ),
        "flat directory create should classify as directory-like, got {:?}",
        info.kind,
    );
    t.stack()
        .delete_directory(t.addr(&dir), DeleteDirectoryOptions, None)
        .await
        .expect("delete directory marker");
}

/// Two writes to a versioning-enabled target expose ≥2 distinct versions.
pub async fn list_versions(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Versioned, "list_versions");
    require_cap!(t, supports_version_listing, "list_versions");
    let key = format!("{}versioned.bin", unique_prefix("list_versions"));
    let mut guard = VersionedTempKeys::new(t);
    guard.track_base(t.addr(&key));

    let v1 = unique_payload(b"v1");
    let v2 = unique_payload(b"v2");
    t.put(&key, v1.clone()).await.expect("write v1");
    t.put(&key, v2.clone()).await.expect("write v2");

    let versions = ovstorage::Layer::list_versions(
        t.stack().as_ref(),
        Request::new(ListVersionsRequest {
            address: t.addr(&key),
            options: ListVersionsOptions::default(),
        }),
        None,
    )
    .await
    .expect("list_versions");
    let versions = ovstorage::collect_complete_list_stream(versions, usize::MAX)
        .await
        .expect("drain list_versions");
    let distinct: std::collections::HashSet<_> =
        versions.iter().filter_map(|v| v.version.clone()).collect();
    assert!(
        distinct.len() >= 2,
        "a versioned target must retain ≥2 distinct versions, got {}: {versions:#?}",
        distinct.len(),
    );
    for v in &versions {
        // A version entry's address is already the pin, so it names itself.
        assert_eq!(
            v.versioned_address.as_ref(),
            Some(&v.address),
            "list_versions entry names itself as its pin: {v:#?}",
        );
        if v.version.is_some() {
            guard.track_pinned(v.address.clone());
        }
    }
    let mut bodies = std::collections::HashSet::new();
    if t.backend == Backend::HuggingfaceWrite {
        // The listing is the history of the run branch, newest commit first,
        // so it also names commits older than this file, and a pin older
        // than the file answers `NotFound`. No other case commits while this
        // one runs, so the two newest entries are exactly the two writes:
        // every pin down to the one that reads `v1` must be readable, and
        // the entry after it predates the file.
        let mut history = versions.iter().filter(|v| v.version.is_some());
        for v in history.by_ref() {
            let (bytes, _) = t
                .stack()
                .read_bytes(v.address.clone(), ReadOptions::default(), None)
                .await
                .expect("read a pin no older than the first write");
            let first_write = bytes == v1;
            bodies.insert(bytes);
            if first_write {
                break;
            }
        }
        let older = history.next().unwrap_or_else(|| {
            panic!(
                "the history of a run branch cut from `main` holds a commit older than the \
                 first write: {versions:#?}"
            )
        });
        assert_error(
            t.stack()
                .read_bytes(older.address.clone(), ReadOptions::default(), None)
                .await
                .map(|_| ()),
            ErrorCode::NotFound,
            "read through a pin older than the file",
        );
    } else {
        for v in versions.iter().filter(|v| v.version.is_some()) {
            let (bytes, _) = t
                .stack()
                .read_bytes(v.address.clone(), ReadOptions::default(), None)
                .await
                .expect("read pinned version");
            bodies.insert(bytes);
        }
    }
    assert!(
        bodies.contains(v1.as_slice()) && bodies.contains(v2.as_slice()),
        "version list should expose readable v1 and v2 pins; got bodies={bodies:?}, versions={versions:#?}",
    );
}

/// get_latest_version returns a concrete version id on a versioned target.
pub async fn get_latest_version(app: &AppState, backend: Backend) {
    let t = target_or_skip!(app, backend, Access::Versioned, "get_latest_version");
    require_cap!(t, supports_version_listing, "get_latest_version");
    let prefix = unique_prefix("get_latest_version");
    let key = format!("{prefix}latest.bin");
    let mut guard = VersionedTempKeys::new(t);
    guard.track_base(t.addr(&key));

    let v1 = unique_payload(b"v1");
    let v2 = unique_payload(b"v2");
    let first = t.put(&key, v1.clone()).await.expect("write v1");
    let second = t.put(&key, v2.clone()).await.expect("write v2");

    // The first write's pin names the bytes that write committed, and still
    // does after the second write has replaced the head.
    if let Some(pin) = superseded_write_pin(t.backend, &first.info, &second.info) {
        guard.track_pinned(pin.clone());
        let (superseded, _) = t
            .stack()
            .read_bytes(pin, ReadOptions::default(), None)
            .await
            .expect("read through the first write's pin");
        assert_eq!(
            superseded, v1,
            "the first write's pin reads the bytes the first write committed"
        );
    }

    let info = ovstorage::Layer::get_latest_version(
        t.stack().as_ref(),
        Request::new(ReadRequest {
            address: t.addr(&key),
            options: ReadOptions::default(),
        }),
        None,
    )
    .await
    .expect("get_latest_version");
    assert!(
        info.version.is_some(),
        "get_latest_version must return a concrete version id, got {info:#?}",
    );
    assert!(
        info.address.as_str().contains('?'),
        "get_latest_version should return a version-pinned address, got {}",
        info.address,
    );
    assert_eq!(
        info.versioned_address.as_ref(),
        Some(&info.address),
        "get_latest_version names itself as its pin: {info:#?}",
    );
    guard.track_pinned(info.address.clone());
    let latest = t
        .stack()
        .read_bytes(info.address.clone(), ReadOptions::default(), None)
        .await
        .expect("read latest pinned version")
        .0;
    assert_eq!(latest, v2, "latest pinned version reads the newest body");

    // The two cheaper routes to the same pin must agree with it: a flagged
    // stat of the head, and a flagged list of the parent prefix.
    let flagged = t
        .stat_with(
            &key,
            StatOptions {
                versioned_address: true,
                ..Default::default()
            },
        )
        .await
        .expect("flagged stat of the head");
    assert_target_versioned_address(t.backend, &flagged, true, "flagged stat of the head");
    assert_eq!(
        flagged.versioned_address.as_ref(),
        Some(&info.address),
        "a flagged stat of the head agrees with get_latest_version: {flagged:#?}",
    );
    // The fixture versions, so the flagged stat's pin is present, and the
    // write that created the head reported that same pin in its result.
    assert_write_result_pin(t.backend, &second.info, &flagged, "write of the head");
    let listed = t
        .stack()
        .list_collect(
            t.addr(&prefix),
            ListOptions {
                versioned_address: true,
                ..Default::default()
            },
            usize::MAX,
            None,
        )
        .await
        .expect("flagged list of the parent prefix");
    let entry = listed
        .items
        .iter()
        .find(|item| item.address.as_str().ends_with("latest.bin"))
        .unwrap_or_else(|| panic!("flagged list of {prefix} misses latest.bin: {listed:#?}"));
    assert_target_versioned_address(t.backend, entry, true, "flagged list entry for the head");
    assert_eq!(
        entry.versioned_address.as_ref(),
        Some(&info.address),
        "a flagged list of the parent prefix pins the head at the version get_latest_version reports: {entry:#?}",
    );

    // Azure's recursive path requests all retained versions in each page;
    // only live heads may emerge as list entries.
    if backend == Backend::Azure {
        let deleted_key = format!("{prefix}deleted.bin");
        guard.track_base(t.addr(&deleted_key));
        t.put(&deleted_key, unique_payload(b"deleted"))
            .await
            .expect("write the blob to delete");
        t.stack()
            .delete(
                t.addr(&deleted_key),
                ovstorage::DeleteOptions::default(),
                None,
            )
            .await
            .expect("delete the current blob, retaining its version");
        let recursive = t
            .stack()
            .list_collect(
                t.addr(&prefix),
                ListOptions {
                    recursive: true,
                    versioned_address: true,
                    ..Default::default()
                },
                usize::MAX,
                None,
            )
            .await
            .expect("flagged recursive list on versioned Azure");
        assert!(!recursive.truncated);
        assert_eq!(
            recursive.items.len(),
            1,
            "only the live head is listed: {recursive:#?}"
        );
        assert_eq!(recursive.items[0].address, t.addr(&key));
        assert_eq!(
            recursive.items[0].versioned_address.as_ref(),
            Some(&info.address)
        );
    }
}

/// A write's `message` becomes the commit the write creates, on a Hugging
/// Face repository: the first line is the commit title.
///
/// This is the repository counterpart of `message_annotation`, which that
/// target cannot run because it stores no user metadata. The title is read
/// back two ways: from the version entry of the commit the write reported,
/// and from a full-metadata stat of the file. The author is not asserted,
/// since it depends on whose token committed.
///
/// The key ends in `.txt` on purpose. It is the suite's check that an
/// untracked path is committed inline.
pub async fn hf_commit_message_lands(app: &AppState, backend: Backend) {
    const SCENARIO: &str = "hf_commit_message_lands";
    if backend != Backend::HuggingfaceWrite {
        return skip(
            backend,
            Access::Default,
            SCENARIO,
            "a commit message is a Hugging Face repository write",
        );
    }
    let t = target_or_skip!(app, backend, Access::Default, SCENARIO);
    require_cap!(t, supports_write, SCENARIO);
    require_cap!(t, supports_version_listing, SCENARIO);
    let key = format!("{}note.txt", unique_prefix(SCENARIO));
    let mut guard = TempKeys::new(t);
    guard.track(t.addr(&key));

    const TITLE: &str = "suite commit title";
    let written = t
        .stack()
        .write(
            t.addr(&key),
            Body::Bytes(unique_payload(b"a note committed with a message\n")),
            WriteOptions {
                message: Some(format!("{TITLE}\n\nsuite commit body")),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write carrying a commit message");
    let commit = written.info.version.clone().unwrap_or_else(|| {
        panic!(
            "a repository write reports the commit it created: {:#?}",
            written.info
        )
    });
    assert_hub_storage_class(&written.info, HubStorageClass::Inline, "write result");

    let versions = ovstorage::Layer::list_versions(
        t.stack().as_ref(),
        Request::new(ListVersionsRequest {
            address: t.addr(&key),
            options: ListVersionsOptions::default(),
        }),
        None,
    )
    .await
    .expect("list_versions");
    let versions = ovstorage::collect_complete_list_stream(versions, usize::MAX)
        .await
        .expect("drain list_versions");
    // Matched by commit id and not by position, so the check does not depend
    // on this write still being the newest commit of the branch.
    let entry = versions
        .iter()
        .find(|v| v.version.as_deref() == Some(commit.as_str()))
        .unwrap_or_else(|| panic!("the history misses the write's commit {commit}: {versions:#?}"));
    let system = |info: &ObjectInfo, name: &str| {
        info.system_metadata
            .as_ref()
            .and_then(|m| m.get(name))
            .cloned()
    };
    assert_eq!(
        system(entry, "hf.commit.title").as_deref(),
        Some(TITLE),
        "the commit's title is the first line of the write's message: {entry:#?}",
    );

    let stat = stat_full(t.stack().as_ref(), t.addr(&key))
        .await
        .expect("full-metadata stat");
    assert_hub_storage_class(&stat, HubStorageClass::Inline, "full-metadata stat");
    assert_eq!(
        system(&stat, "hf.last-commit.title").as_deref(),
        Some(TITLE),
        "the file's last commit carries the title: {stat:#?}",
    );
}

// === read-only live fixtures ===
//
// The read family: scenarios for a backend that advertises listing but not
// writing (supports_list && !supports_write). They discover an object from the
// fixture itself, pin their follow-up operations to the version the listing
// reported wherever the backend supplies one, and assert only
// self-consistency — stat size == list size == read length, range == slice of
// the full read, streamed read == buffered read, one-level list ⊆ recursive
// list, pinned re-read == unpinned read — never names, counts, or hashes of
// the fixture, which the environment names and may repoint.
//
// The fixture contract is therefore a set of properties, not of names: at
// least one file below a directory, one file whose key needs percent-encoding
// in an address, one file of at least 3 bytes and at most
// MAX_READ_OBJECT_BYTES, and one file of at most MAX_READ_OBJECT_BYTES with a
// non-ASCII character in its name and in the name of a directory above it.
// Discovery fails with the missing property and the variable to repoint.
// The one exception to "not of names" is the project's own two fixtures,
// which also owe their five non-ASCII names; see
// PROJECT_FIXTURE_NON_ASCII_KEYS.
// Write-capable targets skip them visibly: the write family already covers
// this surface with fixtures it mints itself.

/// Read-family transfer bound: discovery ignores fixture files above this, and
/// buffered reads carry it as `max_bytes`, so a mispointed fixture cannot turn
/// the suite into a download job.
const MAX_READ_OBJECT_BYTES: u64 = 4 * 1024 * 1024;
/// Upper bound on the entries the discovery listing walk examines.
const MAX_DISCOVERY_ENTRIES: usize = 20_000;
/// Upper bound on the listed files with a non-ASCII key that
/// `read_only_list_stat_read` stats and reads. The C++ and Python legs keep
/// the same number.
const MAX_NON_ASCII_FILES: usize = 8;
/// Upper bound on the one-level listings `read_only_list_stat_read` makes of
/// the directories above those files. The C++ and Python legs keep the same
/// number.
const MAX_NON_ASCII_DIRECTORY_LISTS: usize = 16;
/// The address roots of the project's two public fixtures, the dataset and
/// the bucket `nvidia/ovstorage-cicd-public`.
const PROJECT_FIXTURE_ROOTS: [&str; 2] = [
    "hf://datasets/nvidia/ovstorage-cicd-public/",
    "hf://buckets/nvidia/ovstorage-cicd-public/",
];
/// The keys of the five files with a non-ASCII name that each project
/// fixture holds, as a listing spells them, in listing order. On those two
/// fixtures `read_only_list_stat_read` owes each of them by name; see
/// [`project_fixture_key_not_walked`]. The C++ and Python legs keep the same
/// five.
const PROJECT_FIXTURE_NON_ASCII_KEYS: [&str; 5] = [
    "espa%C3%B1ol/a%C3%B1o%20nuevo/%C2%BFqu%C3%A9%20tal%3F.txt",
    "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/c%C5%93ur.txt",
    "nfd/cafe%CC%81/man%CC%83ana.txt",
    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%B4%D0%B0%D0%BD%D0%BD%D1%8B%D0%B5/\
     %D0%B1%D0%BE%D0%BB%D1%8C%D1%88%D0%BE%D0%B9%20%D1%84%D0%B0%D0%B9%D0%BB.bin",
    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0/\
     %D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82%20%D0%BC%D0%B8%D1%80.txt",
];
/// A syntactically valid version id no repository resolves (the all-zeros git
/// object id), used to prove the backend honors — rather than ignores — a
/// revision pin.
const ABSENT_REVISION: &str = "0000000000000000000000000000000000000000";

/// The variable that names the fixture a read-family target reads, for a
/// failure text that says which one to repoint.
fn fixture_variable(backend: Backend) -> &'static str {
    match backend {
        Backend::HuggingfacePublicBucket => crate::HUGGINGFACE_PUBLIC_BUCKET,
        Backend::File
        | Backend::Azure
        | Backend::S3
        | Backend::Gcs
        | Backend::Huggingface
        | Backend::HuggingfaceWrite
        | Backend::HuggingfaceBucket => "OVSTORAGE_HUGGINGFACE_REPO_ID",
    }
}

/// Whether `escaped`, a key or one segment of a key as an address spells it,
/// holds the escape of a byte at or above 0x80: a `%`, a hexadecimal digit
/// from `8` to `F` in either case, and one more hexadecimal digit. Every
/// byte of a non-ASCII character is such a byte and an address escapes each
/// of them, while a literal `%` is itself escaped as `%25`, so this is true
/// exactly for a name with a non-ASCII character.
fn has_non_ascii_escape(escaped: &str) -> bool {
    escaped.as_bytes().windows(3).any(|window| {
        window[0] == b'%'
            && matches!(window[1], b'8' | b'9' | b'A'..=b'F' | b'a'..=b'f')
            && window[2].is_ascii_hexdigit()
    })
}

/// The first of [`PROJECT_FIXTURE_NON_ASCII_KEYS`] that is not among `walk`,
/// the files the non-ASCII walk covers, when `root` is one of
/// [`PROJECT_FIXTURE_ROOTS`]; `None` for any other root, where the fixture
/// owes the property and no name. A substitute fixture is judged by its
/// properties alone, while on the project's own fixtures a listing that
/// dropped one seeded name would otherwise pass on the other four.
fn project_fixture_key_not_walked(root: &str, walk: &[&ListedFile]) -> Option<&'static str> {
    if !PROJECT_FIXTURE_ROOTS.contains(&root) {
        return None;
    }
    PROJECT_FIXTURE_NON_ASCII_KEYS
        .into_iter()
        .find(|key| !walk.iter().any(|file| file.key == *key))
}

/// A file the discovery listing reported.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ListedFile {
    address: Url,
    /// The address path below the target root, escaped as the listing spelled
    /// it: a `/` separates directories and a `%` starts an escape.
    key: String,
    size: u64,
    /// The listing's version id, when the backend supplies one.
    version: Option<String>,
    /// Whether the Hub stores the file through LFS, the one storage class
    /// whose payload a repository serves from the CDN.
    lfs: bool,
}

impl ListedFile {
    /// The address pinned at the listed version; see [`listed_snapshot`].
    fn snapshot(&self) -> Url {
        listed_snapshot(&self.address, &self.version)
    }

    /// The directory that holds the file, or `None` for a child of the root.
    fn parent(&self) -> Option<Url> {
        let (directories, _name) = self.key.rsplit_once('/')?;
        Some(self.directory(directories))
    }

    /// The address of the directory whose key is `directory`, a prefix of
    /// the file's key that ends before a `/`.
    fn directory(&self, directory: &str) -> Url {
        let path = self.address.path();
        let cut = path.len() - (self.key.len() - directory.len() - 1);
        let mut address = self.address.clone();
        address.set_path(&path[..cut]);
        address
    }

    /// Every directory between the root and the file, from the one that
    /// holds the file up to the one the root holds: its address and its key.
    /// Empty for a child of the root.
    fn directories(&self) -> Vec<(Url, &str)> {
        let mut found = Vec::new();
        let mut below = self.key.as_str();
        while let Some((directory, _name)) = below.rsplit_once('/') {
            found.push((self.directory(directory), directory));
            below = directory;
        }
        found
    }

    /// Whether the file's own name and the name of at least one directory
    /// above it each hold a non-ASCII character: the property a read fixture
    /// owes, which puts such a name on both the read and the list path.
    fn has_non_ascii_name_below_directory(&self) -> bool {
        let mut segments = self.key.rsplit('/');
        segments.next().is_some_and(has_non_ascii_escape) && segments.any(has_non_ascii_escape)
    }

    /// The key of the directory of the root that holds the file, or `None`
    /// for a child of the root.
    fn top_directory(&self) -> Option<&str> {
        self.key
            .split_once('/')
            .map(|(directory, _below)| directory)
    }
}

/// One recursive listing of a read-family target, reduced to its sized files
/// in listing order. Every scenario of the family picks its objects from one
/// of these, so the picks of a scenario describe one observation.
struct Discovery {
    files: Vec<ListedFile>,
    /// Whether the listing stopped at [`MAX_DISCOVERY_ENTRIES`], which makes
    /// an absent property unproven rather than absent.
    truncated: bool,
}

impl Discovery {
    /// The files a buffered read may fetch: at least `min_size` bytes and at
    /// most [`MAX_READ_OBJECT_BYTES`].
    fn readable(&self, min_size: u64) -> impl Iterator<Item = &ListedFile> {
        self.files
            .iter()
            .filter(move |file| file.size >= min_size && file.size <= MAX_READ_OBJECT_BYTES)
    }

    /// The smallest readable file, the first listed among equals; an LFS one
    /// when `require_lfs`. A file whose key carries no escape is preferred, so
    /// that this pick and [`Self::first_encoded`] are two files wherever the
    /// fixture has both and a plain key is stat-ed and read as well.
    fn smallest(&self, min_size: u64, require_lfs: bool) -> Option<&ListedFile> {
        let pick = |plain_only: bool| {
            self.readable(min_size)
                .filter(|file| file.lfs || !require_lfs)
                .filter(|file| !plain_only || !file.key.contains('%'))
                // `min_by_key` keeps the first of equal minima.
                .min_by_key(|file| file.size)
        };
        pick(true).or_else(|| pick(false))
    }

    /// The largest readable file, the first listed among equals.
    fn largest(&self, min_size: u64) -> Option<&ListedFile> {
        self.readable(min_size)
            .fold(None, |best: Option<&ListedFile>, file| match best {
                Some(best) if best.size >= file.size => Some(best),
                _ => Some(file),
            })
    }

    /// The first readable file whose listed address carries a percent-escape:
    /// a key the plugin had to encode to spell as an address.
    fn first_encoded(&self) -> Option<&ListedFile> {
        self.readable(1).find(|file| file.key.contains('%'))
    }

    /// The first file that has a directory between it and the root.
    fn first_nested(&self) -> Option<&ListedFile> {
        self.files.iter().find(|file| file.key.contains('/'))
    }

    /// The readable files whose key holds a non-ASCII character, in listing
    /// order.
    fn non_ascii(&self) -> impl Iterator<Item = &ListedFile> {
        self.readable(1)
            .filter(|file| has_non_ascii_escape(&file.key))
    }

    /// The first readable file with a non-ASCII name below a directory with
    /// a non-ASCII name; see [`ListedFile::has_non_ascii_name_below_directory`].
    fn first_non_ascii_name_below_directory(&self) -> Option<&ListedFile> {
        self.non_ascii()
            .find(|file| file.has_non_ascii_name_below_directory())
    }

    /// The files of [`Self::non_ascii`] the scenario walks, at most
    /// [`MAX_NON_ASCII_FILES`], in the order it walks them: the first file
    /// that meets the fixture contract, so that the bound on directory
    /// listings cannot keep the listings of a non-ASCII directory from
    /// running, then the others in listing order. Where that file is among
    /// the first [`MAX_NON_ASCII_FILES`] these are exactly those files;
    /// where it is listed later it takes the place of the last of them.
    /// `None` when no file meets the contract.
    fn non_ascii_walk(&self) -> Option<Vec<&ListedFile>> {
        let contract = self.first_non_ascii_name_below_directory()?;
        let others = self
            .non_ascii()
            .filter(|file| !std::ptr::eq(*file, contract))
            .take(MAX_NON_ASCII_FILES - 1);
        Some(std::iter::once(contract).chain(others).collect())
    }
}

/// Recursively list from the target root, examining at most
/// [`MAX_DISCOVERY_ENTRIES`] streamed entries — an accepted truncation on a
/// larger fixture. The stream is dropped once the bound is reached;
/// [`MAX_READ_OBJECT_BYTES`] bounds the transfer that matters.
async fn discover(t: &Target, scenario: &str) -> Discovery {
    let listing = t
        .stack()
        .list_collect(
            t.root.clone(),
            ListOptions {
                recursive: true,
                fields: InfoFields::SIZE | InfoFields::VERSION | InfoFields::SYSTEM_METADATA,
                versioned_address: false,
            },
            MAX_DISCOVERY_ENTRIES,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{scenario}: recursive list of {} failed: {e:?}", t.root));
    let files = listing
        .items
        .into_iter()
        .filter(|entry| entry.kind == ObjectKind::File)
        .filter_map(|entry| {
            let size = entry.size?;
            let key = key_below(&t.root, &entry.address).unwrap_or_else(|| {
                panic!(
                    "{scenario}: the recursive list of {} returned {}, which is not below it",
                    t.root, entry.address,
                )
            });
            let lfs = entry
                .system_metadata
                .as_ref()
                .is_some_and(|metadata| metadata.contains_key("hf.lfs.pointer-size"));
            Some(ListedFile {
                key: key.to_owned(),
                address: entry.address,
                size,
                version: entry.version,
                lfs,
            })
        })
        .collect();
    Discovery {
        files,
        truncated: listing.truncated,
    }
}

/// The path of `address` below `root`, still escaped; `None` when the address
/// is not below the root or is the root itself.
fn key_below<'a>(root: &Url, address: &'a Url) -> Option<&'a str> {
    if (root.scheme(), root.host_str()) != (address.scheme(), address.host_str()) {
        return None;
    }
    let below = address.path().strip_prefix(root.path())?;
    let key = if root.path().ends_with('/') {
        below
    } else {
        below.strip_prefix('/')?
    };
    (!key.is_empty()).then_some(key)
}

/// Fail a read-family scenario whose fixture lacks a property the scenario
/// needs. The target connected and listed, so this is a broken fixture
/// contract and not a missing capability.
fn broken_fixture(t: &Target, discovery: &Discovery, scenario: &str, missing: &str) -> ! {
    let variable = fixture_variable(t.backend);
    if discovery.truncated {
        panic!(
            "{scenario}: the fixture's first {MAX_DISCOVERY_ENTRIES} listed entries hold no \
             {missing} under {}; a later entry may — point the fixture ({variable}) at one \
             that lists such a file early",
            t.root,
        )
    }
    panic!(
        "{scenario}: the fixture lists no {missing} under {}; point the fixture ({variable}) \
         at one that has such a file",
        t.root,
    )
}

/// The smallest listed file of at least `min_size` bytes.
///
/// Cache-enabled Hugging Face runs select an LFS file to exercise the CDN.
/// Inline Hub files use the metadata route and do not exercise payload caching.
fn smallest_listed_object<'a>(
    t: &Target,
    discovery: &'a Discovery,
    min_size: u64,
    scenario: &str,
) -> &'a ListedFile {
    let require_lfs =
        t.backend == Backend::Huggingface && crate::env(crate::CONTENT_CACHE_URL).is_some();
    let found = discovery.smallest(min_size, require_lfs);
    assert!(
        !require_lfs || found.is_some(),
        "{scenario}: the cache-enabled Hugging Face fixture must list an LFS file \
         between {min_size} and {MAX_READ_OBJECT_BYTES} bytes within {MAX_DISCOVERY_ENTRIES} entries",
    );
    found.unwrap_or_else(|| {
        broken_fixture(
            t,
            discovery,
            scenario,
            &format!("file between {min_size} and {MAX_READ_OBJECT_BYTES} bytes"),
        )
    })
}

/// The largest listed file of at least `min_size` bytes that a buffered read
/// may fetch: the body on which a range and a stream cross the most chunks.
fn largest_listed_object<'a>(
    t: &Target,
    discovery: &'a Discovery,
    min_size: u64,
    scenario: &str,
) -> &'a ListedFile {
    discovery.largest(min_size).unwrap_or_else(|| {
        broken_fixture(
            t,
            discovery,
            scenario,
            &format!("file between {min_size} and {MAX_READ_OBJECT_BYTES} bytes"),
        )
    })
}

/// The first listed file whose key needs percent-encoding in an address.
fn first_encoded_key<'a>(t: &Target, discovery: &'a Discovery, scenario: &str) -> &'a ListedFile {
    discovery.first_encoded().unwrap_or_else(|| {
        broken_fixture(
            t,
            discovery,
            scenario,
            &format!(
                "file of at most {MAX_READ_OBJECT_BYTES} bytes whose name needs \
                 percent-encoding (a space, for one)"
            ),
        )
    })
}

/// The listed files with a non-ASCII key that the scenario walks, in walk
/// order; see [`Discovery::non_ascii_walk`]. A fixture without a non-ASCII
/// file name below a non-ASCII directory name is broken: without that rule
/// the walk would pass on nothing if such names stopped being listed. On a
/// project fixture each of its five non-ASCII names must be among the files;
/// see [`project_fixture_key_not_walked`].
fn non_ascii_files<'a>(
    t: &Target,
    discovery: &'a Discovery,
    scenario: &str,
) -> Vec<&'a ListedFile> {
    let walk = discovery.non_ascii_walk().unwrap_or_else(|| {
        broken_fixture(
            t,
            discovery,
            scenario,
            &format!(
                "file of at most {MAX_READ_OBJECT_BYTES} bytes with a non-ASCII character in \
                 its name and in the name of a directory above it"
            ),
        )
    });
    if let Some(key) = project_fixture_key_not_walked(t.root.as_str(), &walk) {
        panic!(
            "{scenario}: the project fixture {} holds {key}, which is not among the non-ASCII \
             names the scenario walks: the recursive list did not return it as a file of at \
             most {MAX_READ_OBJECT_BYTES} bytes",
            t.root,
        )
    }
    walk
}

/// The first listed file that lies below a directory of the fixture.
fn first_nested_file<'a>(t: &Target, discovery: &'a Discovery, scenario: &str) -> &'a ListedFile {
    discovery
        .first_nested()
        .unwrap_or_else(|| broken_fixture(t, discovery, scenario, "file below a directory"))
}

/// Whether `entries`, the entries of a one-level list each as its key below
/// the root and whether it is a file, hold the directory whose key is
/// `directory` as an entry that is not a file. An entry's key is compared
/// without a trailing `/`, which a listing may or may not write.
fn lists_directory(entries: &[(&str, bool)], directory: &str) -> bool {
    entries
        .iter()
        .any(|(key, is_file)| !is_file && key.strip_suffix('/').unwrap_or(key) == directory)
}

/// What a one-level list of the root lacks. `top` is its entries, each as
/// its key below the root and whether it is a file. A listing that stopped at
/// its bound proves nothing about an entry it lacks, so:
/// - when `top_complete`, the directory of the root that holds `nested`, as
///   [`lists_directory`] finds it;
/// - when `top_complete` and `recursive_complete`, every file the recursive
///   listing found directly in the root.
fn root_level_gaps(
    discovery: &Discovery,
    nested: &ListedFile,
    top: &[(&str, bool)],
    top_complete: bool,
    recursive_complete: bool,
) -> Vec<String> {
    let mut gaps = Vec::new();
    if top_complete
        && let Some(directory) = nested.top_directory()
        && !lists_directory(top, directory)
    {
        gaps.push(format!(
            "no directory entry {directory}, which holds {}",
            nested.key
        ));
    }
    if top_complete && recursive_complete {
        let top_files: std::collections::HashSet<&str> = top
            .iter()
            .filter(|(_, is_file)| *is_file)
            .map(|(key, _)| *key)
            .collect();
        gaps.extend(
            discovery
                .files
                .iter()
                .filter(|file| !file.key.contains('/'))
                .filter(|file| !top_files.contains(file.key.as_str()))
                .map(|file| format!("no file entry {}", file.key)),
        );
    }
    gaps
}

/// A one-level list of `directory`: its entries, and whether the list
/// stopped at [`MAX_DISCOVERY_ENTRIES`].
async fn list_one_level(t: &Target, directory: &Url, scenario: &str) -> (Vec<ObjectInfo>, bool) {
    let listing = t
        .stack()
        .list_collect(
            directory.clone(),
            ListOptions::default(),
            MAX_DISCOVERY_ENTRIES,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{scenario}: one-level list of {directory} failed: {e:?}"));
    (listing.items, listing.truncated)
}

/// Require `siblings`, a one-level list of `parent`, to hold `file` as a
/// file of its listed size. An entry the list returns is checked whatever
/// the list's length; only a list that stopped at its bound may lack the
/// file.
fn assert_listed_in_parent(
    parent: &Url,
    file: &ListedFile,
    siblings: &[ObjectInfo],
    siblings_truncated: bool,
) {
    match siblings.iter().find(|entry| entry.address == file.address) {
        Some(entry) => assert!(
            entry.kind == ObjectKind::File && entry.size == Some(file.size),
            "a one-level list of {parent} holds {} as a file of {} bytes; got {entry:#?}",
            file.address,
            file.size,
        ),
        None => assert!(
            siblings_truncated,
            "a one-level list of {parent} holds {}; got {siblings:#?}",
            file.address,
        ),
    }
}

/// The one-level listings the non-ASCII walk made, by directory address, so
/// that a directory several files share is listed once, and the directories
/// it left unlisted because [`MAX_NON_ASCII_DIRECTORY_LISTS`] were made.
#[derive(Default)]
struct DirectoryListings {
    listed: HashMap<Url, (Vec<ObjectInfo>, bool)>,
    skipped: std::collections::HashSet<Url>,
}

impl DirectoryListings {
    /// The entries of a one-level list of `directory` and whether the list
    /// stopped at its bound, or `None` when the walk has no listing left.
    async fn list(
        &mut self,
        t: &Target,
        directory: &Url,
        scenario: &str,
    ) -> Option<&(Vec<ObjectInfo>, bool)> {
        if !self.listed.contains_key(directory) {
            if self.listed.len() >= MAX_NON_ASCII_DIRECTORY_LISTS {
                self.skipped.insert(directory.clone());
                return None;
            }
            let listing = list_one_level(t, directory, scenario).await;
            self.listed.insert(directory.clone(), listing);
        }
        self.listed.get(directory)
    }
}

/// One file of the non-ASCII walk:
/// - stat and a full read through the listed address at the listed version,
///   with the three sizes agreeing;
/// - a one-level list of its directory, which is the root for a child of the
///   root, holds it as a file of the listed size;
/// - for every directory above it, a one-level list of that directory's
///   parent holds the directory as an entry that is not a file.
///
/// `top_entries` is the one-level list of the root the scenario already made
/// and `top` the same list as [`lists_directory`] reads it.
///
/// A list that stopped at its bound proves nothing about an entry it lacks,
/// and a directory `listings` has no listing left for is not checked.
async fn assert_non_ascii_file_reads_and_lists(
    t: &Target,
    file: &ListedFile,
    top_entries: &[ObjectInfo],
    top: &[(&str, bool)],
    top_complete: bool,
    listings: &mut DirectoryListings,
    scenario: &str,
) {
    stat_and_read_listed(
        t,
        file,
        &format!("the listed object with a non-ASCII name {}", file.address),
    )
    .await;

    let chain = file.directories();
    for (index, (directory, _key)) in chain.iter().enumerate() {
        let Some((entries, truncated)) = listings.list(t, directory, scenario).await else {
            continue;
        };
        // The list of the file's own directory owes the file; the list of a
        // directory further up owes the directory just below it.
        let Some(below) = index.checked_sub(1) else {
            assert_listed_in_parent(directory, file, entries, *truncated);
            continue;
        };
        let child = chain[below].1;
        let keys: Vec<(&str, bool)> = entries
            .iter()
            .map(|entry| {
                let key = key_below(&t.root, &entry.address).unwrap_or_else(|| {
                    panic!(
                        "{scenario}: the one-level list of {directory} returned {}, which is \
                         not below {}",
                        entry.address, t.root,
                    )
                });
                (key, entry.kind == ObjectKind::File)
            })
            .collect();
        assert!(
            *truncated || lists_directory(&keys, child),
            "a one-level list of {directory} holds the directory {child}, which is above {}, \
             as an entry that is not a file; got {entries:#?}",
            file.address,
        );
    }
    match chain.last() {
        Some((_address, top_directory)) => assert!(
            !top_complete || lists_directory(top, top_directory),
            "a one-level list of {} holds the directory {top_directory}, which is above {}, \
             as an entry that is not a file; got {top:?}",
            t.root,
            file.address,
        ),
        // A child of the root has no directory to list: the root holds it.
        None => assert_listed_in_parent(&t.root, file, top_entries, !top_complete),
    }
}

/// Stat and read `file` at the listing's snapshot and require the three sizes
/// to agree; returns the bytes.
async fn stat_and_read_listed(t: &Target, file: &ListedFile, what: &str) -> Vec<u8> {
    let snapshot = file.snapshot();
    let info = t
        .stack()
        .stat(
            snapshot.clone(),
            ovstorage::StatOptions {
                fields: InfoFields::empty(),
                versioned_address: false,
            },
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("stat {what} {snapshot}: {e:?}"));
    assert_eq!(
        info.size,
        Some(file.size),
        "stat size of {what} agrees with the listing",
    );
    let (bytes, _) = t
        .stack()
        .read_bytes(snapshot.clone(), bounded_read(), None)
        .await
        .unwrap_or_else(|e| panic!("read {what} {snapshot}: {e:?}"));
    assert_eq!(
        bytes.len() as u64,
        file.size,
        "read length of {what} agrees with the listing",
    );
    bytes
}

/// Pin `address` to `version` with the `revision` query key — the pin grammar
/// of the `hf://` scheme, the suite's one read-only address family.
fn revision_pinned(address: &Url, version: &str) -> Url {
    ovstorage::address::with_query_pair(address, "revision", version)
        .expect("append the revision pin")
}

/// `address` pinned at the listing's version when the backend supplied one:
/// list, stat, and read then observe one snapshot, so a fixture push between
/// the calls cannot skew their agreement.
fn listed_snapshot(address: &Url, version: &Option<String>) -> Url {
    match version {
        Some(version) => revision_pinned(address, version),
        None => address.clone(),
    }
}

/// Bounded buffered read: the discovery size cap, enforced on the wire too.
fn bounded_read() -> ReadOptions {
    ReadOptions {
        max_bytes: Some(MAX_READ_OBJECT_BYTES),
        ..Default::default()
    }
}

/// The read family's load-bearing scenario, over one recursive list from the
/// fixture root:
/// - stat + full read of the smallest listed object, with three-way size
///   agreement (list == stat == read length) and a repeat read;
/// - a one-level list of the root, whose files are all direct children and
///   all in the recursive listing at the same size, which, unless it stopped
///   at its bound, holds the top-level directory of the nested file as a
///   directory entry, and which, when neither listing stopped at its bound,
///   holds every file the recursive listing found directly in the root;
/// - a one-level list of the nested file's directory, which holds that file
///   unless it stopped at its bound;
/// - stat + full read of a file whose key needs percent-encoding, addressed
///   as the listing spelled it, with the same three-way agreement;
/// - for each of the first `MAX_NON_ASCII_FILES` listed files whose key
///   holds a non-ASCII character, of which the fixture owes one with such a
///   character in its name and in the name of a directory above it: stat +
///   full read through the listed address with the same three-way agreement,
///   a one-level list of its directory, which holds it unless the list
///   stopped at its bound, and for every directory above it a one-level list
///   of that directory's parent, which holds the directory as a directory
///   entry unless the list stopped at its bound. Each directory is listed
///   once and at most `MAX_NON_ASCII_DIRECTORY_LISTS` are listed; past that
///   bound a file keeps its stat and read, and the scenario logs how many
///   directories it left unlisted. On a project fixture each of
///   `PROJECT_FIXTURE_NON_ASCII_KEYS` must be one of those files.
pub async fn read_only_list_stat_read(app: &AppState, backend: Backend) {
    const NAME: &str = "read_only_list_stat_read";
    let t = target_or_skip!(app, backend, Access::Default, NAME);
    require_cap!(t, supports_list, NAME);
    if t.caps.supports_write {
        return skip(
            t.backend,
            t.access,
            NAME,
            "write-capable target; the write family covers it",
        );
    }

    let discovery = discover(t, NAME).await;
    let smallest = smallest_listed_object(t, &discovery, 1, NAME);
    let bytes = stat_and_read_listed(t, smallest, "the smallest listed object").await;
    let (again, _) = t
        .stack()
        .read_bytes(smallest.snapshot(), bounded_read(), None)
        .await
        .expect("repeat read listed object");
    assert_eq!(again, bytes, "repeat read bytes match");

    let nested = first_nested_file(t, &discovery, NAME);
    let (top, top_truncated) = list_one_level(t, &t.root, NAME).await;
    let mut top_keys = Vec::with_capacity(top.len());
    for entry in &top {
        let key = key_below(&t.root, &entry.address).unwrap_or_else(|| {
            panic!(
                "the one-level list of {} returned {}, which is not below it",
                t.root, entry.address,
            )
        });
        top_keys.push((key, entry.kind == ObjectKind::File));
        if entry.kind != ObjectKind::File {
            continue;
        }
        assert!(
            !key.contains('/'),
            "a one-level list of the root returns direct children only; got {}",
            entry.address,
        );
        // A truncated recursive listing proves nothing about a file it lacks.
        if discovery.truncated {
            continue;
        }
        let listed = discovery
            .files
            .iter()
            .find(|file| file.address == entry.address)
            .unwrap_or_else(|| {
                panic!(
                    "the one-level list of the root returned {}, which the recursive list \
                     did not",
                    entry.address,
                )
            });
        assert_eq!(
            entry.size,
            Some(listed.size),
            "the one-level and the recursive list agree on the size of {}",
            entry.address,
        );
    }
    // The files above are checked against the recursive listing; this is the
    // other direction, which an answer that dropped entries would fail.
    let gaps = root_level_gaps(
        &discovery,
        nested,
        &top_keys,
        !top_truncated,
        !discovery.truncated,
    );
    assert!(
        gaps.is_empty(),
        "a one-level list of the root holds the directory of the nested file and every \
         file the recursive list found in the root; it has {gaps:?}; got {top:#?}",
    );

    let parent = nested.parent().expect("a nested file has a parent");
    let (siblings, siblings_truncated) = list_one_level(t, &parent, NAME).await;
    assert_listed_in_parent(&parent, nested, &siblings, siblings_truncated);

    let encoded = first_encoded_key(t, &discovery, NAME);
    stat_and_read_listed(t, encoded, "the listed object whose key needs encoding").await;

    let mut listings = DirectoryListings::default();
    for file in non_ascii_files(t, &discovery, NAME) {
        assert_non_ascii_file_reads_and_lists(
            t,
            file,
            &top,
            &top_keys,
            !top_truncated,
            &mut listings,
            NAME,
        )
        .await;
    }
    if !listings.skipped.is_empty() {
        eprintln!(
            "\u{2139} {NAME} [{}:{}] listed {MAX_NON_ASCII_DIRECTORY_LISTS} directories above \
             the non-ASCII names and left {} unlisted",
            t.backend.label(),
            t.access.label(),
            listings.skipped.len(),
        );
    }
}

/// Read bytes `start..=end_inclusive` of `snapshot` and require them to equal
/// that slice of `full`, its buffered read. Returns `false`, having asserted
/// nothing, when the backend refuses ranges as `Unsupported`.
async fn ranged_read_is_slice(
    t: &Target,
    snapshot: &Url,
    full: &[u8],
    start: u64,
    end_inclusive: u64,
) -> bool {
    let opts = ReadOptions {
        range: Some(ByteRange {
            start,
            end_inclusive: Some(end_inclusive),
        }),
        ..Default::default()
    };
    match t.stack().read_bytes(snapshot.clone(), opts, None).await {
        Ok((ranged, _)) => {
            assert!(
                ranged.len() < full.len(),
                "a honored range returns strictly fewer bytes than the full body",
            );
            // Not assert_eq: a mismatch would print both bodies.
            assert!(
                ranged == full[start as usize..=end_inclusive as usize],
                "bytes {start}..={end_inclusive} of {snapshot} equal the slice of the full \
                 read; the ranged read returned {} bytes",
                ranged.len(),
            );
            true
        }
        Err(e) if e.code() == ErrorCode::Unsupported => false,
        Err(e) => panic!("ranged read of {snapshot} failed: {e:?}"),
    }
}

/// Byte-range and streamed reads of discovered objects agree with their
/// buffered reads, every read observing the listing's snapshot:
/// - on the smallest object, the range that excludes only byte 0 and the last
///   byte equals that slice of the full read;
/// - on the largest object, the middle third equals that slice of the full
///   read, and a streamed read equals the buffered one.
///
/// Every range excludes both endpoints, so a backend that ignored the range
/// and returned the whole body cannot pass.
pub async fn read_only_range_read(app: &AppState, backend: Backend) {
    const NAME: &str = "read_only_range_read";
    let t = target_or_skip!(app, backend, Access::Default, NAME);
    require_cap!(t, supports_list, NAME);
    if t.caps.supports_write {
        return skip(
            t.backend,
            t.access,
            NAME,
            "write-capable target; the write family covers it",
        );
    }

    let discovery = discover(t, NAME).await;
    let smallest = smallest_listed_object(t, &discovery, 3, NAME);
    let largest = largest_listed_object(t, &discovery, 3, NAME);

    let snapshot = smallest.snapshot();
    let (full, _) = t
        .stack()
        .read_bytes(snapshot.clone(), bounded_read(), None)
        .await
        .expect("full read");
    assert!(full.len() >= 3, "discovery guarantees at least three bytes");
    // Strict interior for every len >= 3: excludes byte 0 and the last byte,
    // so the expected slice is provably shorter than the full body.
    if !ranged_read_is_slice(t, &snapshot, &full, 1, full.len() as u64 - 2).await {
        return skip(
            t.backend,
            t.access,
            NAME,
            "backend does not support range reads",
        );
    }

    let snapshot = largest.snapshot();
    let (full, _) = t
        .stack()
        .read_bytes(snapshot.clone(), bounded_read(), None)
        .await
        .expect("full read of the largest listed object");
    assert_eq!(
        full.len() as u64,
        largest.size,
        "read length of the largest listed object agrees with the listing",
    );
    // The middle third: for every len >= 3 it starts after byte 0 and ends
    // before the last byte.
    let third = largest.size / 3;
    assert!(
        ranged_read_is_slice(t, &snapshot, &full, third, largest.size - third - 1).await,
        "a backend that served one range serves the next",
    );

    let (mut stream, info) = t
        .stack()
        .read_stream(snapshot.clone(), ReadOptions::default(), None)
        .await
        .expect("read_stream of the largest listed object");
    assert_eq!(
        info.size,
        Some(largest.size),
        "stream info size agrees with the listing",
    );
    let mut streamed = Vec::with_capacity(full.len());
    while let Some(chunk) = stream.next().await {
        streamed.extend(chunk.expect("read_stream chunk"));
        // The stream carries no max_bytes; stop a body that outgrew its
        // listing instead of downloading it.
        assert!(
            streamed.len() <= full.len(),
            "the streamed read of {snapshot} is longer than its {} listed bytes",
            full.len(),
        );
    }
    // Not assert_eq: a mismatch would print both bodies.
    assert!(
        streamed == full,
        "the streamed read of {snapshot} equals the buffered read; it returned {} of {} bytes",
        streamed.len(),
        full.len(),
    );
}

/// Version pinning is honored, not merely tolerated: a pinned re-read at the
/// serving version returns the same bytes, a pin no repository resolves is
/// `NotFound` (an ignored pin would answer the current body instead), and
/// `get_latest_version` returns the discovered address pinned at exactly the
/// version it reports. The listing asserts shape only — mutable refs can be
/// rewritten between calls, so ids observed earlier are not required to remain
/// members; a run whose connection pins `OVSTORAGE_HUGGINGFACE_REVISION` roots
/// every observation in one immutable commit.
pub async fn read_only_version_pinning(app: &AppState, backend: Backend) {
    const NAME: &str = "read_only_version_pinning";
    let t = target_or_skip!(app, backend, Access::Default, NAME);
    require_cap!(t, supports_list, NAME);
    require_cap!(t, supports_version_listing, NAME);
    if t.caps.supports_write {
        return skip(
            t.backend,
            t.access,
            NAME,
            "write-capable target; the write family covers it",
        );
    }

    let discovery = discover(t, NAME).await;
    let address = smallest_listed_object(t, &discovery, 1, NAME)
        .address
        .clone();
    let (unpinned, info) = t
        .stack()
        .read_bytes(address.clone(), bounded_read(), None)
        .await
        .expect("unpinned read");
    let serving = info
        .version
        .clone()
        .unwrap_or_else(|| panic!("an unpinned read reports its serving version, got {info:#?}"));

    let (pinned, _) = t
        .stack()
        .read_bytes(revision_pinned(&address, &serving), bounded_read(), None)
        .await
        .expect("pinned re-read");
    assert_eq!(
        pinned, unpinned,
        "the pinned re-read returns the same bytes"
    );

    // The pin must steer the read, not decorate it: a version id no repository
    // resolves has to answer NotFound, where an ignored pin would answer the
    // current body.
    assert_error(
        t.stack()
            .read_bytes(
                revision_pinned(&address, ABSENT_REVISION),
                bounded_read(),
                None,
            )
            .await
            .map(|_| ()),
        ErrorCode::NotFound,
        "read pinned at a version no repository resolves",
    );

    let latest = ovstorage::Layer::get_latest_version(
        t.stack().as_ref(),
        Request::new(ReadRequest {
            address: address.clone(),
            options: ReadOptions::default(),
        }),
        None,
    )
    .await
    .expect("get_latest_version");
    let latest_version = latest.version.clone().unwrap_or_else(|| {
        panic!("get_latest_version must return a concrete version id, got {latest:#?}")
    });
    assert_eq!(
        latest.address,
        revision_pinned(&address, &latest_version),
        "get_latest_version pins the discovered address at exactly the version it reports",
    );
    assert_eq!(
        latest.versioned_address.as_ref(),
        Some(&latest.address),
        "get_latest_version names itself as its pin: {latest:#?}",
    );

    let flagged = t
        .stack()
        .stat(
            address.clone(),
            StatOptions {
                versioned_address: true,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("flagged stat of the discovered object");
    assert_target_versioned_address(
        t.backend,
        &flagged,
        true,
        "flagged stat of the discovered object",
    );

    let versions = ovstorage::Layer::list_versions(
        t.stack().as_ref(),
        Request::new(ListVersionsRequest {
            address,
            options: ListVersionsOptions::default(),
        }),
        None,
    )
    .await
    .expect("list_versions");
    let versions = ovstorage::collect_complete_list_stream(versions, usize::MAX)
        .await
        .expect("drain list_versions");
    assert!(
        !versions.is_empty(),
        "a readable object lists at least one version",
    );
    assert!(
        versions.iter().all(|v| v.version.is_some()),
        "every listed version carries an id; got {versions:#?}",
    );
    assert!(
        versions
            .iter()
            .all(|v| v.versioned_address.as_ref() == Some(&v.address)),
        "every listed version names itself as its pin; got {versions:#?}",
    );
}

// === helpers ===

/// Assert `result` is an `Err` carrying exactly `code`.
fn assert_error(result: ovstorage::Result<()>, code: ErrorCode, what: &str) {
    assert_error_one_of(result, &[code], what)
}

/// Assert `result` is an `Err` whose code is one of `codes` (for behaviors
/// whose normalized error differs across backends).
fn assert_error_one_of(result: ovstorage::Result<()>, codes: &[ErrorCode], what: &str) {
    match result {
        Ok(()) => panic!("{what}: expected one of {codes:?}, got Ok"),
        Err(e) => assert!(
            codes.contains(&e.code()),
            "{what}: got {:?} ({}), expected one of {codes:?}",
            e.code(),
            e.message(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two etag shapes the Hugging Face plugin reports, and nothing else.
    #[test]
    fn hub_storage_class_reads_the_two_etag_shapes() {
        assert_eq!(
            hub_storage_class(&"a1".repeat(32)),
            Some(HubStorageClass::Lfs)
        );
        assert_eq!(
            hub_storage_class(&"0f".repeat(20)),
            Some(HubStorageClass::Inline)
        );
        assert_eq!(hub_storage_class(&"a".repeat(39)), None);
        assert_eq!(hub_storage_class(&"a".repeat(41)), None);
        assert_eq!(hub_storage_class(&"g".repeat(40)), None);
        assert_eq!(hub_storage_class(""), None);
        // A quoted validator is another backend's shape.
        assert_eq!(hub_storage_class(&format!("\"{}\"", "a".repeat(38))), None);
    }

    const READ_ROOT: &str = "hf://buckets/acme/demo/";

    /// A listed file named `name`, addressed as a plugin spells a backend key.
    fn listed(name: &str, size: u64, lfs: bool) -> ListedFile {
        let root = Url::parse(READ_ROOT).expect("root");
        let address = ovstorage::address::join_relative(&root, name).expect("address");
        ListedFile {
            key: key_below(&root, &address)
                .expect("below the root")
                .to_owned(),
            address,
            size,
            version: None,
            lfs,
        }
    }

    fn discovery(files: &[(&str, u64, bool)]) -> Discovery {
        Discovery {
            files: files
                .iter()
                .map(|(key, size, lfs)| listed(key, *size, *lfs))
                .collect(),
            truncated: false,
        }
    }

    /// The size picks stay inside the read window, take the first listed
    /// among equals, and only `smallest` honours the LFS filter.
    #[test]
    fn discovery_picks_the_smallest_and_the_largest_readable_file() {
        let found = discovery(&[
            ("empty.txt", 0, false),
            ("a.txt", 200, false),
            ("b.txt", 200, false),
            ("lfs/blob.bin", 524_288, true),
            ("big/first.bin", 3_145_728, false),
            ("big/second.bin", 3_145_728, false),
            ("huge.bin", MAX_READ_OBJECT_BYTES + 1, true),
        ]);
        assert_eq!(
            found.smallest(1, false).map(|f| f.key.as_str()),
            Some("a.txt")
        );
        assert_eq!(
            found.smallest(1, true).map(|f| f.key.as_str()),
            Some("lfs/blob.bin"),
        );
        assert_eq!(
            found.smallest(201, false).map(|f| f.key.as_str()),
            Some("lfs/blob.bin"),
        );
        assert_eq!(
            found.largest(3).map(|f| f.key.as_str()),
            Some("big/first.bin"),
        );
        assert_eq!(
            found.smallest(0, false).map(|f| f.key.as_str()),
            Some("empty.txt")
        );

        // A key without an escape wins over a smaller or earlier one with an
        // escape; an escaped key is taken only when nothing else is readable.
        let mixed = discovery(&[
            ("a b.txt", 100, false),
            ("plain.txt", 200, false),
            ("c d.bin", 300, true),
        ]);
        assert_eq!(
            mixed.smallest(1, false).map(|f| f.key.as_str()),
            Some("plain.txt"),
        );
        assert_eq!(
            mixed.smallest(1, true).map(|f| f.key.as_str()),
            Some("c%20d.bin"),
        );

        let unreadable = discovery(&[("empty.txt", 0, false), ("huge.bin", u64::MAX, true)]);
        assert_eq!(unreadable.smallest(1, false), None);
        assert_eq!(unreadable.largest(3), None);
    }

    /// An encoded key is one whose listed address carries an escape, and a
    /// nested file is one with a directory between it and the root; both are
    /// read from the path below the root, never from the root's own spelling.
    #[test]
    fn discovery_finds_the_encoded_key_and_the_nested_file() {
        let found = discovery(&[
            ("plain.txt", 300, false),
            ("too large %.bin", MAX_READ_OBJECT_BYTES + 1, false),
            ("encoded/a b+(1) %literal.txt", 200, false),
            ("nested/dir/inner.txt", 200, false),
        ]);
        let encoded = found.first_encoded().expect("an encoded key");
        assert_eq!(encoded.key, "encoded/a%20b+(1)%20%25literal.txt");
        let nested = found.first_nested().expect("a nested file");
        assert_eq!(
            nested.key, encoded.key,
            "the first nested file in listing order"
        );
        assert_eq!(
            nested.parent().as_ref().map(Url::as_str),
            Some("hf://buckets/acme/demo/encoded/"),
        );
        assert_eq!(
            found.files[3].parent().as_ref().map(Url::as_str),
            Some("hf://buckets/acme/demo/nested/dir/"),
        );
        assert_eq!(
            found.files[0].parent(),
            None,
            "a child of the root has no parent"
        );

        let flat = discovery(&[("plain.txt", 300, false), ("other.bin", 3, false)]);
        assert_eq!(flat.first_encoded(), None);
        assert_eq!(flat.first_nested(), None);
    }

    /// Four names the project fixtures hold, in listing (byte) order,
    /// each as `(name, listed key)`. The names are written with escapes so
    /// that the decomposed one cannot be recomposed by an editor.
    const NON_ASCII_NAMES: [(&str, &str); 4] = [
        (
            "espa\u{f1}ol/a\u{f1}o nuevo/\u{bf}qu\u{e9} tal?.txt",
            "espa%C3%B1ol/a%C3%B1o%20nuevo/%C2%BFqu%C3%A9%20tal%3F.txt",
        ),
        (
            "fran\u{e7}ais/\u{e9}l\u{e8}ve \u{e0} l'\u{e9}cole/c\u{153}ur.txt",
            "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/c%C5%93ur.txt",
        ),
        // Decomposed: `e` + U+0301 and `n` + U+0303.
        (
            "nfd/cafe\u{301}/man\u{303}ana.txt",
            "nfd/cafe%CC%81/man%CC%83ana.txt",
        ),
        (
            "\u{440}\u{443}\u{441}\u{441}\u{43a}\u{438}\u{439}/\u{43f}\u{430}\u{43f}\u{43a}\u{430}/\
             \u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{43c}\u{438}\u{440}.txt",
            "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0/\
             %D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82%20%D0%BC%D0%B8%D1%80.txt",
        ),
    ];

    /// An escape of a byte at or above 0x80 is read in either hex case, and
    /// neither an ASCII escape, an escaped `%`, nor a cut-off escape is one.
    #[test]
    fn a_non_ascii_escape_is_a_high_byte_in_either_hex_case() {
        for escaped in [
            "%C3%A9",
            "%c3%a9",
            "caf%C3%A9.txt",
            "cafe%CC%81",
            "%80",
            "%8f",
            "%FF",
            "%ff",
            "a/%D0%BF/b",
        ] {
            assert!(has_non_ascii_escape(escaped), "{escaped}");
        }
        for escaped in [
            "",
            "plain.txt",
            "a%20b",
            "a%7Fb",
            "a%7fb",
            "a+b.txt",
            // A literal `%` is listed as `%25`, whatever follows it.
            "100%25C3",
            "%25C3%25A9",
            // Not an escape: too short, or not hexadecimal.
            "%C",
            "%8",
            "%CG",
            "%G9",
            "C3A9",
        ] {
            assert!(!has_non_ascii_escape(escaped), "{escaped}");
        }
        for (_name, key) in NON_ASCII_NAMES {
            assert!(has_non_ascii_escape(key), "{key}");
            assert!(has_non_ascii_escape(&key.to_lowercase()), "{key}");
        }
    }

    /// The non-ASCII pick is every readable file whose key holds a non-ASCII
    /// character, in listing order; a key that only needs an ASCII escape is
    /// not one. The keys are the addresses a listing spells for the names.
    #[test]
    fn discovery_finds_the_non_ascii_names() {
        let [spanish, french, nfd, russian] = NON_ASCII_NAMES;
        let found = discovery(&[
            ("README.txt", 326, false),
            ("a b%.txt", 100, false),
            ("a+b.txt", 100, false),
            ("encoded/a b+(1) %literal.txt", 200, false),
            (spanish.0, 220, false),
            (french.0, 210, false),
            ("nested/dir/inner.txt", 200, false),
            (nfd.0, 240, false),
            ("plain.txt", 300, false),
            (russian.0, 230, false),
        ]);
        let keys = |files: Vec<&ListedFile>| -> Vec<String> {
            files.into_iter().map(|file| file.key.clone()).collect()
        };
        let expected = [spanish.1, french.1, nfd.1, russian.1];
        assert_eq!(keys(found.non_ascii().collect()), expected);
        // Every one of the four meets the contract, so the walk starts at
        // the first and keeps the listing order.
        assert_eq!(
            keys(found.non_ascii_walk().expect("the contract is met")),
            expected
        );
        assert_eq!(
            found.first_encoded().map(|file| file.key.as_str()),
            Some("a%20b%25.txt"),
            "the encoded-key pick stays on the first ASCII escape",
        );

        // No normalization: the composed and the decomposed spelling of one
        // name are two keys, and both are non-ASCII.
        let composed = listed("nfd/caf\u{e9}/ma\u{f1}ana.txt", 240, false);
        let decomposed = listed(nfd.0, 240, false);
        assert_eq!(composed.key, "nfd/caf%C3%A9/ma%C3%B1ana.txt");
        assert_ne!(composed.key, decomposed.key);
        assert_ne!(composed.address, decomposed.address);
        assert!(composed.has_non_ascii_name_below_directory());
        assert!(decomposed.has_non_ascii_name_below_directory());

        // An empty file and one above the read bound are not picked.
        let unreadable = discovery(&[
            ("\u{e9}/\u{e9}.txt", 0, false),
            ("\u{e9}/\u{e8}.bin", MAX_READ_OBJECT_BYTES + 1, false),
        ]);
        assert_eq!(unreadable.non_ascii().count(), 0);
        assert!(unreadable.non_ascii_walk().is_none());
    }

    /// The walk stops at its bound: of ten such files it takes the first
    /// eight.
    #[test]
    fn the_non_ascii_pick_stops_at_its_bound() {
        let names: Vec<String> = (0..10).map(|n| format!("\u{e9}/\u{e9}{n}.txt")).collect();
        let files: Vec<(&str, u64, bool)> = names
            .iter()
            .map(|name| (name.as_str(), 10, false))
            .collect();
        let found = discovery(&files);
        assert_eq!(found.non_ascii().count(), 10);
        let picked: Vec<&str> = found
            .non_ascii()
            .take(MAX_NON_ASCII_FILES)
            .map(|file| file.key.as_str())
            .collect();
        assert_eq!(picked.len(), 8);
        assert_eq!(picked[0], "%C3%A9/%C3%A90.txt");
        assert_eq!(picked[7], "%C3%A9/%C3%A97.txt");
        let walk = found.non_ascii_walk().expect("the contract is met");
        assert_eq!(
            walk.iter()
                .map(|file| file.key.as_str())
                .collect::<Vec<_>>(),
            picked
        );
    }

    /// The fixture contract wants one file with a non-ASCII character in its
    /// own name and in the name of a directory above it; either alone does
    /// not meet it. The file that meets it is walked first.
    #[test]
    fn a_fixture_needs_a_non_ascii_name_below_a_non_ascii_directory() {
        let met = |name: &str| listed(name, 10, false).has_non_ascii_name_below_directory();
        assert!(!met("dir/\u{e9}.txt"));
        assert!(!met("\u{e9}/a.txt"));
        assert!(!met("\u{e9}.txt"), "a child of the root has no directory");
        assert!(!met("a b/c d.txt"), "ASCII escapes only");
        assert!(met("\u{e9}/\u{e9}.txt"));
        assert!(met("\u{e9}/plain/\u{e9}.txt"), "any directory above it");
        assert!(met("plain/\u{e9}/\u{e9}.txt"));
        for (name, _key) in NON_ASCII_NAMES {
            assert!(met(name), "{name}");
        }

        let neither = discovery(&[
            ("dir/\u{e9}.txt", 10, false),
            ("\u{e9}/a.txt", 10, false),
            ("plain.txt", 10, false),
        ]);
        assert_eq!(neither.non_ascii().count(), 2);
        assert!(neither.first_non_ascii_name_below_directory().is_none());
        assert!(neither.non_ascii_walk().is_none());

        let late = discovery(&[
            ("dir/\u{e9}.txt", 10, false),
            ("\u{e9}/a.txt", 10, false),
            ("\u{e9}/\u{e9}.txt", 10, false),
        ]);
        let walk: Vec<&str> = late
            .non_ascii_walk()
            .expect("the contract is met")
            .into_iter()
            .map(|file| file.key.as_str())
            .collect();
        assert_eq!(
            walk,
            ["%C3%A9/%C3%A9.txt", "dir/%C3%A9.txt", "%C3%A9/a.txt"],
            "the file that meets the contract first, then listing order",
        );

        // A file that meets the contract after the pick's bound is walked
        // all the same, in place of the pick's last file.
        let mut names: Vec<String> = (0..10).map(|n| format!("dir/\u{e9}{n}.txt")).collect();
        names.push("\u{e9}/\u{e9}.txt".to_owned());
        let files: Vec<(&str, u64, bool)> = names
            .iter()
            .map(|name| (name.as_str(), 10, false))
            .collect();
        let beyond = discovery(&files);
        let walk = beyond.non_ascii_walk().expect("the contract is met");
        assert_eq!(walk.len(), MAX_NON_ASCII_FILES);
        assert_eq!(walk[0].key, "%C3%A9/%C3%A9.txt");
        assert_eq!(walk[1].key, "dir/%C3%A90.txt");
        assert_eq!(walk[7].key, "dir/%C3%A96.txt");
    }

    /// On a project fixture each of the five seeded names is owed: a listing
    /// that leaves out only the decomposed one fails there by that key, and
    /// meets the property rule of any other fixture.
    #[test]
    fn a_project_fixture_owes_each_of_its_non_ascii_names() {
        let [spanish, french, nfd, russian] = NON_ASCII_NAMES;
        // The fifth name, the one LFS file among them.
        let binary = "\u{440}\u{443}\u{441}\u{441}\u{43a}\u{438}\u{439}/\
                      \u{434}\u{430}\u{43d}\u{43d}\u{44b}\u{435}/\
                      \u{431}\u{43e}\u{43b}\u{44c}\u{448}\u{43e}\u{439} \
                      \u{444}\u{430}\u{439}\u{43b}.bin";
        let seeded = discovery(&[
            (spanish.0, 220, false),
            (french.0, 210, false),
            (nfd.0, 240, false),
            (binary, 262_144, true),
            (russian.0, 230, false),
        ]);
        let walk = seeded.non_ascii_walk().expect("the contract is met");
        assert_eq!(
            walk.iter()
                .map(|file| file.key.as_str())
                .collect::<Vec<_>>(),
            PROJECT_FIXTURE_NON_ASCII_KEYS,
            "the table holds the keys a listing spells for the five names",
        );
        for root in PROJECT_FIXTURE_ROOTS {
            assert_eq!(project_fixture_key_not_walked(root, &walk), None, "{root}");
        }

        let without_nfd = discovery(&[
            (spanish.0, 220, false),
            (french.0, 210, false),
            (binary, 262_144, true),
            (russian.0, 230, false),
        ]);
        let walk = without_nfd
            .non_ascii_walk()
            .expect("the property rule is met without the decomposed name");
        for root in PROJECT_FIXTURE_ROOTS {
            assert_eq!(
                project_fixture_key_not_walked(root, &walk),
                Some(nfd.1),
                "{root}"
            );
        }
        // Another fixture owes the property, not the names: another id, or
        // the same id as another kind of repository.
        for root in [
            READ_ROOT,
            "hf://datasets/acme/ovstorage-cicd-public/",
            "hf://models/nvidia/ovstorage-cicd-public/",
        ] {
            assert_eq!(project_fixture_key_not_walked(root, &walk), None, "{root}");
        }
    }

    /// The directories above a file run from the one that holds it to the
    /// one the root holds, each addressed with a trailing `/` and keyed as
    /// the file's key spells it.
    #[test]
    fn directories_walks_from_the_parent_to_the_top() {
        let chain = |file: &ListedFile| -> Vec<(String, String)> {
            file.directories()
                .into_iter()
                .map(|(address, key)| (address.to_string(), key.to_owned()))
                .collect()
        };
        let pair = |address: &str, key: &str| (format!("{READ_ROOT}{address}"), key.to_owned());

        let [spanish, french, nfd, russian] = NON_ASCII_NAMES;
        let file = listed(french.0, 210, false);
        assert_eq!(file.key, french.1);
        assert_eq!(
            chain(&file),
            [
                pair(
                    "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/",
                    "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole",
                ),
                pair("fran%C3%A7ais/", "fran%C3%A7ais"),
            ],
        );
        assert_eq!(file.parent(), Some(file.directories()[0].0.clone()));
        assert_eq!(file.top_directory(), Some("fran%C3%A7ais"));

        assert_eq!(
            chain(&listed(spanish.0, 220, false)),
            [
                pair(
                    "espa%C3%B1ol/a%C3%B1o%20nuevo/",
                    "espa%C3%B1ol/a%C3%B1o%20nuevo"
                ),
                pair("espa%C3%B1ol/", "espa%C3%B1ol"),
            ],
        );
        assert_eq!(
            chain(&listed(nfd.0, 240, false)),
            [
                pair("nfd/cafe%CC%81/", "nfd/cafe%CC%81"),
                pair("nfd/", "nfd")
            ],
        );
        assert_eq!(
            chain(&listed(russian.0, 230, false)),
            [
                pair(
                    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0/",
                    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0",
                ),
                pair(
                    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/",
                    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9",
                ),
            ],
        );
        assert!(chain(&listed("plain.txt", 300, false)).is_empty());
        assert_eq!(
            chain(&listed("a/b/c/d.txt", 1, false)),
            [
                pair("a/b/c/", "a/b/c"),
                pair("a/b/", "a/b"),
                pair("a/", "a")
            ],
        );

        // A pinned address keeps its pin on the directories; the chain is
        // cut from the path alone.
        let mut pinned = listed(nfd.0, 240, false);
        pinned.address = revision_pinned(&pinned.address, "abc");
        assert_eq!(
            pinned.directories()[0].0.as_str(),
            "hf://buckets/acme/demo/nfd/cafe%CC%81/?revision=abc",
        );
    }

    /// A directory is listed by an entry that is not a file and whose key
    /// below the root is the directory's, with or without a trailing `/`.
    #[test]
    fn lists_directory_matches_a_directory_entry_by_its_key() {
        let entries = [
            ("nfd/cafe%CC%81", false),
            ("nfd/caf%C3%A9/", false),
            ("nfd/file", true),
        ];
        assert!(lists_directory(&entries, "nfd/cafe%CC%81"));
        assert!(lists_directory(&entries, "nfd/caf%C3%A9"));
        assert!(!lists_directory(&entries, "nfd/file"), "a file of the name");
        assert!(!lists_directory(&entries, "cafe%CC%81"), "the whole key");
        assert!(!lists_directory(&entries, "nfd/cafe"));
        assert!(!lists_directory(&[], "nfd"));
    }

    /// The value another leg declares for `name`, read from its source: the
    /// C++ driver and the Python module are built apart from this crate and
    /// keep their own copies of the walk's bounds.
    fn declared_bound(source: &str, name: &str) -> usize {
        let declaration = format!("{name} = ");
        let (_, rest) = source
            .split_once(&declaration)
            .unwrap_or_else(|| panic!("the leg declares {name}"));
        assert!(!rest.contains(&declaration), "{name} is declared once");
        let digits: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '_')
            .filter(char::is_ascii_digit)
            .collect();
        digits
            .parse()
            .unwrap_or_else(|_| panic!("{name} is declared as an integer"))
    }

    /// The three legs walk the same number of non-ASCII names and list the
    /// same number of directories, so a fixture is judged alike by each.
    #[test]
    fn the_three_legs_agree_on_the_non_ascii_bounds() {
        assert_eq!(MAX_NON_ASCII_FILES, 8);
        assert_eq!(MAX_NON_ASCII_DIRECTORY_LISTS, 16);
        for (leg, source) in [
            ("C++", include_str!("../tests/cpp/cloud_driver.cpp")),
            ("Python", include_str!("../tests/python/test_cloud_app.py")),
        ] {
            assert_eq!(
                declared_bound(source, "MAX_NON_ASCII_FILES"),
                MAX_NON_ASCII_FILES,
                "{leg}"
            );
            assert_eq!(
                declared_bound(source, "MAX_NON_ASCII_DIRECTORY_LISTS"),
                MAX_NON_ASCII_DIRECTORY_LISTS,
                "{leg}"
            );
        }
    }

    /// A complete one-level list of the root owes the top-level directory of
    /// the nested file, under either spelling of a directory key, and, when
    /// the recursive listing is complete too, every file that listing found
    /// in the root. A truncated one owes neither.
    #[test]
    fn root_level_gaps_names_the_missing_directory_and_root_files() {
        let found = discovery(&[
            ("README.txt", 326, false),
            ("encoded/a b.txt", 200, false),
            ("nested/deeper/small-c.txt", 300, false),
            ("small-a.txt", 200, false),
        ]);
        let nested = &found.files[2];
        assert_eq!(nested.top_directory(), Some("nested"));
        assert_eq!(found.files[0].top_directory(), None);

        let whole = [
            ("README.txt", true),
            ("encoded", false),
            ("nested", false),
            ("small-a.txt", true),
        ];
        assert!(root_level_gaps(&found, nested, &whole, true, true).is_empty());
        let slashed = [
            ("README.txt", true),
            ("nested/", false),
            ("small-a.txt", true),
        ];
        assert!(root_level_gaps(&found, nested, &slashed, true, true).is_empty());

        // Another directory, or a file of the directory's name, does not
        // stand in for it. A truncated one-level list may have stopped
        // before the directory, so its absence there is not a gap.
        let stand_ins = [("encoded", false), ("nested", true)];
        assert_eq!(
            root_level_gaps(&found, nested, &stand_ins, true, false),
            ["no directory entry nested, which holds nested/deeper/small-c.txt"],
        );
        assert!(root_level_gaps(&found, nested, &stand_ins, false, true).is_empty());
        // A dropped root file is a gap only against complete listings.
        let dropped = [("nested", false), ("small-a.txt", true)];
        assert_eq!(
            root_level_gaps(&found, nested, &dropped, true, true),
            ["no file entry README.txt"],
        );
        assert!(root_level_gaps(&found, nested, &dropped, true, false).is_empty());
        assert!(root_level_gaps(&found, nested, &dropped, false, true).is_empty());
        assert_eq!(root_level_gaps(&found, nested, &[], true, true).len(), 3);
        assert!(root_level_gaps(&found, nested, &[], false, false).is_empty());
    }

    /// The key below a root is the escaped remainder of the path; an address
    /// that only shares a spelling prefix with the root is not below it.
    #[test]
    fn key_below_reads_the_path_under_the_root() {
        let root = Url::parse(READ_ROOT).expect("root");
        let key = |address: &str| {
            let address = Url::parse(address).expect("address");
            key_below(&root, &address).map(str::to_owned)
        };
        assert_eq!(
            key("hf://buckets/acme/demo/a.txt").as_deref(),
            Some("a.txt")
        );
        assert_eq!(
            key("hf://buckets/acme/demo/d/a%20b.txt?revision=abc").as_deref(),
            Some("d/a%20b.txt"),
        );
        assert_eq!(key(READ_ROOT), None);
        assert_eq!(key("hf://buckets/acme/demo-public/a.txt"), None);
        assert_eq!(key("hf://datasets/acme/demo/a.txt"), None);
        assert_eq!(key("s3://buckets/acme/demo/a.txt"), None);

        let bare = Url::parse("hf://buckets/acme/demo").expect("root");
        let under = Url::parse("hf://buckets/acme/demo/a.txt").expect("address");
        let beside = Url::parse("hf://buckets/acme/demo-public/a.txt").expect("address");
        assert_eq!(key_below(&bare, &under), Some("a.txt"));
        assert_eq!(key_below(&bare, &beside), None);
    }

    /// A Xet hash is 64 lowercase hexadecimal characters and nothing else.
    #[test]
    fn a_xet_hash_is_sixty_four_lowercase_hex_characters() {
        assert!(is_xet_hash(&"a1".repeat(32)));
        assert!(is_xet_hash(&"0".repeat(64)));
        assert!(!is_xet_hash(&"A1".repeat(32)));
        assert!(!is_xet_hash(&"a".repeat(63)));
        assert!(!is_xet_hash(&"a".repeat(65)));
        assert!(!is_xet_hash(&"g".repeat(64)));
        // A git blob id and a quoted validator are other shapes.
        assert!(!is_xet_hash(&"0f".repeat(20)));
        assert!(!is_xet_hash(&format!("\"{}\"", "a".repeat(62))));
        assert!(!is_xet_hash(""));
    }

    /// The Hugging Face plugin's read-ahead for a streamed repository write,
    /// in bytes, read from the plugin's own declaration. The harness loads
    /// that plugin at run time and does not link it, so the source is the
    /// only place the value can be taken from.
    fn repository_stream_prefix_bytes() -> usize {
        const DECLARATION: &str = "pub const REPOSITORY_STREAM_PREFIX_BYTES: usize =";
        let source = include_str!(
            "../../ovstorage-cloud/ovstorage-plugin-huggingface/src/backend/repo_stream.rs"
        );
        let (_, rest) = source
            .split_once(DECLARATION)
            .expect("the plugin declares REPOSITORY_STREAM_PREFIX_BYTES");
        assert!(!rest.contains(DECLARATION), "declared once");
        let (value, _) = rest.split_once(';').expect("the declaration ends");
        value
            .split('*')
            .map(|factor| {
                factor
                    .trim()
                    .replace('_', "")
                    .parse::<usize>()
                    .unwrap_or_else(|_| panic!("{value:?} is not a product of integers"))
            })
            .product()
    }

    /// The chunk counts the C++ driver streams, `(write target, elsewhere)`,
    /// read from the driver's source: it is compiled apart from this crate
    /// and keeps its own copy of the two numbers.
    fn cpp_streamed_chunk_counts() -> (usize, usize) {
        const DECLARATION: &str = "const std::size_t full_chunk_count = is_hub_repository(ctx) ?";
        let source = include_str!("../tests/cpp/cloud_driver.cpp");
        let (_, rest) = source
            .split_once(DECLARATION)
            .expect("the C++ driver chooses its chunk count by root");
        let (value, _) = rest.split_once(';').expect("the declaration ends");
        let (hub, other) = value.split_once(':').expect("two counts");
        let count = |text: &str| text.trim().parse::<usize>().expect("a chunk count");
        (count(hub), count(other))
    }

    /// A streamed repository write shorter than the plugin's read-ahead never
    /// reaches the streamed upload path, so that target's payload must be
    /// longer than the read-ahead the plugin declares, while every other
    /// target keeps eight mebibytes.
    #[test]
    fn the_streamed_payload_outgrows_the_repository_read_ahead() {
        let read_ahead = repository_stream_prefix_bytes();
        assert_eq!(read_ahead, 10 << 20, "the value the scenario docs quote");
        let streamed = streamed_chunk_count(Backend::HuggingfaceWrite, false) << 20;
        assert!(
            streamed > read_ahead,
            "write_stream sends {streamed} bytes to the Hugging Face write target, which no \
             longer outgrows the plugin's read-ahead of {read_ahead}: the stream would be \
             written as plain bytes and the streamed upload path would go untested. Raise \
             streamed_chunk_count for that target in all three legs."
        );
        assert_eq!(
            cpp_streamed_chunk_counts(),
            (
                streamed_chunk_count(Backend::HuggingfaceWrite, false),
                streamed_chunk_count(Backend::File, false)
            ),
            "the C++ driver streams what the Rust leg streams"
        );
        assert_eq!(streamed_chunk_count(Backend::HuggingfaceWrite, false), 12);
        for backend in [
            Backend::File,
            Backend::Azure,
            Backend::S3,
            Backend::Gcs,
            Backend::Huggingface,
            Backend::HuggingfaceBucket,
            Backend::HuggingfacePublicBucket,
        ] {
            assert_eq!(
                streamed_chunk_count(backend, false),
                8,
                "{}",
                backend.label()
            );
            assert_eq!(
                streamed_chunk_count(backend, true),
                1,
                "{}",
                backend.label()
            );
        }
        assert_eq!(streamed_chunk_count(Backend::HuggingfaceWrite, true), 1);

        let (total, chunks) = streamed_payload(Backend::File, 7);
        let fast = std::env::var("OVSTORAGE_LIVE_FAST").is_ok();
        assert_eq!(total, streamed_chunk_count(Backend::File, fast) << 20);
        // One chunk under the fast switch, so the first may also be the last.
        let chunks: Vec<Vec<u8>> = chunks.map(Result::unwrap).collect();
        assert_eq!(chunks.len(), total >> 20);
        assert!(chunks.iter().all(|chunk| chunk.len() == 1 << 20));
        assert!(chunks[0] != seeded_bytes(8, 0, 1 << 20));
        // The chunks join into the one sequence the seed names.
        assert!(chunks.concat() == seeded_bytes(7, 0, total));
    }

    /// The legs that write scenario bodies, each in its own source file.
    #[derive(Clone, Copy, Debug)]
    enum Leg {
        Rust,
        Python,
        Cpp,
    }

    fn is_identifier(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }

    /// Whether the text ends in an identifier character, so that what follows
    /// it is the tail of a longer name.
    fn ends_in_identifier(text: &str) -> bool {
        text.chars().next_back().is_some_and(is_identifier)
    }

    /// Every identifier of `source` with the offset it starts at.
    fn identifiers(source: &str) -> Vec<(usize, &str)> {
        let mut out = Vec::new();
        let mut start = None;
        let end = std::iter::once((source.len(), ' '));
        for (at, c) in source.char_indices().chain(end) {
            match (is_identifier(c), start) {
                (true, None) => start = Some(at),
                (false, Some(from)) => {
                    out.push((from, &source[from..at]));
                    start = None;
                }
                _ => {}
            }
        }
        out
    }

    /// A finding at offset `at` of `source`: the line number, what is wrong
    /// and the line itself.
    fn finding(source: &str, at: usize, what: &str) -> String {
        let line = source[..at].matches('\n').count() + 1;
        let text = source.lines().nth(line - 1).unwrap_or_default().trim();
        format!("line {line}: {what}: {text}")
    }

    /// The places in a leg's source where a written body could be bytes that
    /// another writer also produces. The Hugging Face targets store content by
    /// its hash, so two writers of the same bytes share one stored object, and
    /// a delete by one of them can withdraw it while the other is writing.
    /// Every body therefore comes from `unique_payload` or `seeded_bytes`.
    ///
    /// The check is lexical: it knows the forms a constant body has taken in
    /// these files and nothing else. It reads a text string that ends in the
    /// letter `b` as the start of a bytes literal. It does not follow a body
    /// through a helper function that returns a constant, and it does not see
    /// constant bytes built another way, such as text converted to bytes or a
    /// buffer filled with one value. It checks how a body is built, not how
    /// often it is sent: one helper result written under several keys passes.
    fn bare_payloads(leg: Leg, source: &str) -> Vec<String> {
        const WRAPPER: &str = "unique_payload(";
        let mut found = Vec::new();
        match leg {
            Leg::Rust => {
                // The unit tests below quote violations on purpose.
                // A checkout with CRLF line ends has the same boundary.
                let source = source.replace("\r\n", "\n");
                let source = source
                    .split_once("#[cfg(test)]\nmod tests")
                    .map_or(source.as_str(), |(scenarios, _)| scenarios);
                for opener in ["b\"", "br\"", "br#"] {
                    for (at, _) in source.match_indices(opener) {
                        let before = &source[..at];
                        if !ends_in_identifier(before) && !before.ends_with(WRAPPER) {
                            found.push(finding(
                                source,
                                at,
                                "a bytes literal outside unique_payload(",
                            ));
                        }
                    }
                }
                for (at, _) in source.match_indices("% 251") {
                    found.push(finding(source, at, "a repeating byte pattern"));
                }
                for (at, _) in source.match_indices("(0u8..") {
                    if !source[..at].ends_with("unique_payload(&") {
                        found.push(finding(source, at, "a byte ramp outside unique_payload(&"));
                    }
                }
                // `seeded_bytes` repeats the body of any call with the same
                // seed, so a seed is `payload_seed()` or a `seed` bound to it.
                let fresh = |value: &str| {
                    value.starts_with("payload_seed()")
                        || value
                            .strip_prefix("seed")
                            .is_some_and(|rest| !rest.starts_with(is_identifier))
                };
                for (at, word) in identifiers(source) {
                    let before = &source[..at];
                    let rest = &source[at + word.len()..];
                    if before.ends_with("fn ") {
                        continue;
                    }
                    let call = rest.strip_prefix('(');
                    let seed = match word {
                        "seeded_bytes" if call.is_some() => call,
                        // The seed is the second argument.
                        "streamed_payload" if call.is_some() => call
                            .and_then(|args| args.split_once(", "))
                            .map(|(_, seed)| seed),
                        "seed" if before.ends_with("let ") => rest.strip_prefix(" = "),
                        _ => continue,
                    };
                    if !seed.is_some_and(fresh) {
                        found.push(finding(
                            source,
                            at,
                            "a seed that does not come from payload_seed()",
                        ));
                    }
                }
            }
            Leg::Python => {
                for (at, _) in source.match_indices(['"', '\'']) {
                    // The prefix of a bytes literal is `b`, `rb` or `br`, in
                    // either case.
                    let before = &source[..at];
                    let raw = |text: &'_ str| -> usize {
                        text.strip_suffix(['r', 'R']).map_or(text.len(), str::len)
                    };
                    let tail = &before[..raw(before)];
                    let Some(head) = tail.strip_suffix(['b', 'B']) else {
                        continue;
                    };
                    let head = &head[..raw(head)];
                    if !ends_in_identifier(head) && !head.ends_with(WRAPPER) {
                        found.push(finding(
                            source,
                            at,
                            "a bytes literal outside unique_payload(",
                        ));
                    }
                }
                for (at, _) in source.match_indices("bytes(range(") {
                    let before = &source[..at];
                    if !ends_in_identifier(before) && !before.ends_with(WRAPPER) {
                        found.push(finding(source, at, "a byte ramp outside unique_payload("));
                    }
                }
                for (at, _) in source.match_indices("% 251") {
                    found.push(finding(source, at, "a repeating byte pattern"));
                }
            }
            Leg::Cpp => {
                let from_a_helper = |value: &str| {
                    value.starts_with("unique_payload(ctx,")
                        || value.starts_with("seeded_bytes(ctx,")
                };
                let words = identifiers(source);

                // `as_bytes` is what turns a string into a written body, so
                // its argument is a named string and nothing else.
                let mut bodies: Vec<(usize, &str)> = Vec::new();
                for (at, opener) in source.match_indices("as_bytes(") {
                    if ends_in_identifier(&source[..at]) {
                        continue;
                    }
                    let rest = &source[at + opener.len()..];
                    if rest.starts_with("const std::string&") {
                        // The definition of `as_bytes` itself.
                        continue;
                    }
                    if rest.starts_with("std::string(") || rest.starts_with('"') {
                        found.push(finding(source, at, "a literal passed to as_bytes("));
                        continue;
                    }
                    let end = rest.find(|c| !is_identifier(c)).unwrap_or(rest.len());
                    let name = &rest[..end];
                    if name.is_empty() || !rest[end..].starts_with(')') {
                        found.push(finding(
                            source,
                            at,
                            "as_bytes( of something other than a named body",
                        ));
                    } else if !bodies.iter().any(|(_, known)| *known == name) {
                        bodies.push((at, name));
                    }
                }
                // A streamed body reaches the layer as the `chunks` of the
                // stream state, not through `as_bytes`: each chunk is a
                // slice of a named body.
                for (at, opener) in source.match_indices("chunks.push_back(") {
                    let rest = &source[at + opener.len()..];
                    let end = rest.find(|c| !is_identifier(c)).unwrap_or(rest.len());
                    let name = &rest[..end];
                    if name.is_empty() || !rest[end..].starts_with(".substr(") {
                        found.push(finding(
                            source,
                            at,
                            "a streamed chunk that is not a slice of a named body",
                        ));
                    } else if !bodies.iter().any(|(_, known)| *known == name) {
                        bodies.push((at, name));
                    }
                }
                for (at, opener) in source.match_indices("StreamState{") {
                    if !source[at + opener.len()..].starts_with("std::move(chunks)") {
                        found.push(finding(source, at, "a stream that does not send `chunks`"));
                    }
                }
                // A name is file-wide here: every place the file declares or
                // gives a value to a name that is written anywhere must take
                // the value from a helper.
                let types = [
                    "std::string",
                    "std::string&",
                    "std::string_view",
                    "auto",
                    "auto&",
                ];
                for (first_use, name) in bodies {
                    let mut assigned = false;
                    for (at, word) in &words {
                        if *word != name {
                            continue;
                        }
                        let rest = source[at + word.len()..].trim_start();
                        let Some(value) = rest.strip_prefix('=') else {
                            // A direct initialiser, a parameter or a bare
                            // declaration: the name follows a type.
                            let before = source[..*at].trim_end();
                            if types.iter().any(|ty| before.ends_with(ty)) {
                                found.push(finding(
                                    source,
                                    *at,
                                    "a written body declared without a `= helper(ctx, ...)` \
                                     initialiser",
                                ));
                            }
                            continue;
                        };
                        if value.starts_with('=') {
                            continue;
                        }
                        assigned = true;
                        if !from_a_helper(value.trim_start()) {
                            found.push(finding(
                                source,
                                *at,
                                "a written body that does not come from unique_payload(ctx, \
                                 or seeded_bytes(ctx,",
                            ));
                        }
                    }
                    if !assigned {
                        found.push(finding(
                            source,
                            first_use,
                            "a written body with no `name = helper(ctx, ...)` initialiser",
                        ));
                    }
                }

                for (at, word) in &words {
                    let before = &source[..*at];
                    let rest = source[at + word.len()..].trim_start();
                    // `ramp` is the same bytes in every process.
                    if *word == "ramp"
                        && rest.starts_with('(')
                        && !before.ends_with("std::string ")
                        && !before.ends_with("unique_payload(ctx, ")
                    {
                        found.push(finding(source, *at, "ramp( outside unique_payload(ctx, "));
                    }
                    // The names bodies go by are checked wherever they are
                    // declared, written or not.
                    let names_a_body =
                        *word == "body" || (word.contains("payload") && *word != "unique_payload");
                    // The value a declaration gives the name: after `=`, or
                    // inside the brackets of a direct initialiser.
                    let value = match rest.strip_prefix('=') {
                        Some(value) if value.starts_with('=') => None,
                        Some(value) => Some(value.trim_start()),
                        None => rest.strip_prefix(['(', '{']).map(str::trim_start),
                    };
                    let literal = ["\"", "R\"", "std::string("];
                    if names_a_body
                        && value
                            .is_some_and(|value| literal.iter().any(|open| value.starts_with(open)))
                    {
                        found.push(finding(
                            source,
                            *at,
                            "a body initialised from a string literal",
                        ));
                    }
                }
            }
        }
        found
    }

    /// No leg writes a body that another writer could also produce.
    #[test]
    fn every_written_body_is_unique_to_its_write() {
        let legs = [
            (Leg::Rust, "src/scenarios.rs", include_str!("scenarios.rs")),
            (
                Leg::Python,
                "tests/python/test_cloud_app.py",
                include_str!("../tests/python/test_cloud_app.py"),
            ),
            (
                Leg::Cpp,
                "tests/cpp/cloud_driver.cpp",
                include_str!("../tests/cpp/cloud_driver.cpp"),
            ),
        ];
        for (leg, path, source) in legs {
            let found = bare_payloads(leg, source);
            assert!(
                found.is_empty(),
                "{path} writes a body that is not unique to the write. Build it with \
                 unique_payload or seeded_bytes:\n{}",
                found.join("\n")
            );
        }
    }

    /// Each rule of `bare_payloads` reports the body it is there for, and
    /// passes the form the legs use.
    #[test]
    fn a_bare_payload_is_reported_in_every_leg() {
        let refused = [
            (Leg::Rust, r#"t.put(&key, b"x".to_vec())"#, "bytes literal"),
            (Leg::Rust, r#"Body::Bytes(b"x".to_vec())"#, "bytes literal"),
            (
                Leg::Rust,
                r##"t.put(&key, br#"x"#.to_vec())"##,
                "bytes literal",
            ),
            (Leg::Rust, "vec![(i % 251) as u8; n]", "repeating"),
            (
                Leg::Rust,
                "let payload: Vec<u8> = (0u8..32).collect();",
                "byte ramp",
            ),
            (Leg::Rust, "seeded_bytes(0, 0, 4096)", "seed that does not"),
            (
                Leg::Rust,
                "let seed = 7;\nseeded_bytes(seed, 0, 4096)",
                "seed that does not",
            ),
            (
                Leg::Rust,
                "streamed_payload(t.backend, 7)",
                "seed that does not",
            ),
            (
                Leg::Python,
                r#"await target.put(key, b"x")"#,
                "bytes literal",
            ),
            (Leg::Python, "payload = b'data'", "bytes literal"),
            (Leg::Python, r#"payload = rb"data""#, "bytes literal"),
            (Leg::Python, r#"payload = Br"data""#, "bytes literal"),
            (Leg::Python, "payload = bytes(range(32))", "byte ramp"),
            (Leg::Python, "bytes(i % 251 for i in range(n))", "repeating"),
            (
                Leg::Cpp,
                r#"layer.write(a, as_bytes(std::string("x")));"#,
                "literal passed",
            ),
            (
                Leg::Cpp,
                r#"layer.write(a, as_bytes("x"));"#,
                "literal passed",
            ),
            (
                Leg::Cpp,
                "layer.write(a, as_bytes(make_body()));",
                "named body",
            ),
            (
                Leg::Cpp,
                "const std::string v1 = \"v1\";\nlayer.write(a, as_bytes(v1));",
                "does not come from",
            ),
            (
                Leg::Cpp,
                "const std::string v1 = unique_payload(ctx, \"v1\");\nv1 = other;\n\
                 layer.write(a, as_bytes(v1));",
                "does not come from",
            ),
            (
                Leg::Cpp,
                "std::string note{text};\nlayer.write(a, as_bytes(note));",
                "no `name = helper",
            ),
            // A name another scenario takes from a helper does not cover a
            // declaration that takes it from somewhere else.
            (
                Leg::Cpp,
                "const std::string v1 = unique_payload(ctx, \"v1\");\n\
                 layer.write(a, as_bytes(v1));\nconst std::string v1(\"v1\");\n\
                 layer.write(b, as_bytes(v1));",
                "declared without",
            ),
            (
                Leg::Cpp,
                "const std::string payload = seeded_bytes(ctx, 4096);\n\
                 layer.write(a, as_bytes(payload));\n\
                 void put(const std::string& payload) { layer.write(a, as_bytes(payload)); }",
                "declared without",
            ),
            (
                Leg::Cpp,
                "chunks.push_back(std::string(chunk_size, 'a'));",
                "not a slice",
            ),
            (
                Leg::Cpp,
                "const std::string data(chunk_size, 'a');\n\
                 chunks.push_back(data.substr(0, chunk_size));",
                "declared without",
            ),
            (
                Leg::Cpp,
                "auto* state = new StreamState{std::move(parts), 0};",
                "does not send",
            ),
            (
                Leg::Cpp,
                "const std::string chunk = ramp(32);",
                "ramp( outside",
            ),
            (
                Leg::Cpp,
                r#"const std::string payload = "data";"#,
                "string literal",
            ),
            (
                Leg::Cpp,
                r#"std::string sibling_payload("data");"#,
                "string literal",
            ),
            (Leg::Cpp, r#"std::string body{"data"};"#, "string literal"),
            (
                Leg::Cpp,
                r#"auto body = std::string("data");"#,
                "string literal",
            ),
        ];
        for (leg, snippet, what) in refused {
            let found = bare_payloads(leg, snippet);
            assert!(
                found.iter().any(|line| line.contains(what)),
                "{leg:?} snippet {snippet:?} should be reported as {what:?}, got {found:?}"
            );
        }

        let accepted = [
            (
                Leg::Rust,
                "let payload = unique_payload(b\"x\");\nt.put(&key, payload.clone());\n\
                 let stream = seeded_bytes(payload_seed(), 0, 4096);\nlet tab = \"sub\";\n\
                 let ramp = unique_payload(&(0u8..32).collect::<Vec<u8>>());\n\
                 fn streamed_payload(backend: Backend, seed: u64) {}\n\
                 let seed = payload_seed();\n\
                 let (total, chunks) = streamed_payload(t.backend, seed);\n\
                 let (_, chunks) = streamed_payload(t.backend, payload_seed());\n\
                 assert!(got == seeded_bytes(seed, (i * chunk) as u64, chunk));",
            ),
            (
                Leg::Python,
                "payload = unique_payload(b\"x\")\nramp = unique_payload(bytes(range(32)))\n\
                 stream = seeded_bytes(4096)\nname = \"sub\" + 'tab'",
            ),
            (
                Leg::Cpp,
                "std::span<const std::byte> as_bytes(const std::string& value)\n\
                 std::string ramp(std::size_t len)\n\
                 const std::string payload = unique_payload(ctx, ramp(32));\n\
                 const std::string v1 = seeded_bytes(ctx, 4096);\n\
                 layer.write(a, as_bytes(payload));\nlayer.write(a, as_bytes(v1));\n\
                 struct StreamState {\n    std::vector<std::string> chunks;\n};\n\
                 const std::string stream = seeded_bytes(ctx, chunk_size * chunk_count);\n\
                 chunks.push_back(stream.substr(i * chunk_size, chunk_size));\n\
                 auto* state = new StreamState{std::move(chunks), 0};\n\
                 auto body = co_await layer.read_bytes(a);\nif (body == payload) {}",
            ),
        ];
        for (leg, snippet) in accepted {
            let found = bare_payloads(leg, snippet);
            assert!(found.is_empty(), "{leg:?} snippet reported: {found:?}");
        }
    }
}
